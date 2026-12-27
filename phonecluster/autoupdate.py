"""Zero-Trust Canary Auto-Update Engine for PhoneCluster.

Implements hardened, opt-in, cryptographically verified updates across a Master
and its Worker phone fleet with zero external pip dependencies:
- Hardened `git` subprocess wrapper (`shell=False`, hooks/fsmonitor/ext/file/http
  protocols disabled, `transfer.fsckObjects=true`, strict HTTPS `allowed_remote_url`).
- Unattended updates strictly require semver tags (`^v[0-9]+\\.[0-9]+\\.[0-9]+$`)
  and cryptographic tag + commit signature verification (OpenSSH `allowed_signers`
  or GPG) with external non-writable `allowed_signers_file` validation.
- Monotonic `min_allowed_version` anti-downgrade floor & `blocked_refs` persisted
  in `~/.phonecluster/update_state.json` (`0600`).
- Pre-update coordinated Profile Vault snapshots via `StateVault` across the
  operator's chosen destination (`both`, `master`, `worker`, `storage_node`).
- Strict pinned-TLS + HMAC-SHA256 code-only staging & atomic swap on Workers
  (refuses plaintext / `legacy_http` / unpinned nodes).
- Canary-first rollout with `GET /health` + `GET /services` profile-integrity
  gating and automatic fleet rollback + Vault restore on any failure.
"""

from __future__ import annotations

import datetime
import http.client
import json
import logging
import os
import re
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from . import __version__ as PACKAGE_VERSION
from .auth import build_signed_auth_headers, safe_json_dumps
from .config import (
    AutoUpdateConfig,
    ClusterConfig,
    NodeConfig,
    save_config,
    validate_allowed_remote_url,
)
from .state_vault import (
    StateVault,
    _atomic_write_bytes,
    build_signed_update_manifest,
    ensure_secure_dir,
    update_operation_lock,
    validate_backup_path,
)
from .workertls import (
    WorkerTLSPolicyError,
    build_worker_opener,
    worker_request,
)

LOG = logging.getLogger("phonecluster.autoupdate")

SEMVER_TAG_RE = re.compile(r"^v([0-9]+)\.([0-9]+)\.([0-9]+)$")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_VALID_TRIGGERS = frozenset({"manual", "timer", "apt", "api"})


# ---------------------------------------------------------------------------
# Semver & Maintenance Window Helpers
# ---------------------------------------------------------------------------

def parse_semver_tag(ref: str) -> tuple[int, int, int] | None:
    """Parse strict `vMAJOR.MINOR.PATCH` tags into a comparable 3-tuple."""
    clean = str(ref or "").strip()
    m = SEMVER_TAG_RE.fullmatch(clean)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _active_jobs(health: dict[str, Any]) -> int:
    """The number of running jobs a phone reports; 0 for nonsense, so that one phone cannot stop every update."""
    try:
        return max(0, int(health.get("active_jobs") or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def _service_states(answer: dict[str, Any]) -> dict[str, str]:
    """`{name: status}` from a phone's `/services` answer, without anything malformed."""
    services = answer.get("services")
    return {
        str(s.get("name")): str(s.get("status") or "")
        for s in (services if isinstance(services, list) else [])
        if isinstance(s, dict) and s.get("name")
    }


def normalize_version_tag(raw: str) -> str:
    clean = str(raw or "").strip()
    if not clean:
        return ""
    if SEMVER_TAG_RE.fullmatch(clean):
        return clean
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", clean):
        return f"v{clean}"
    return clean


def is_within_maintenance_window(window: str, now_dt: datetime.datetime | None = None) -> bool:
    """Return True if local wall-clock time falls inside `HH:MM-HH:MM` (empty = always allowed)."""
    w = str(window or "").strip()
    if not w:
        return True
    m = re.fullmatch(r"([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])", w)
    if not m:
        return False
    start_min = int(m.group(1)) * 60 + int(m.group(2))
    end_min = int(m.group(3)) * 60 + int(m.group(4))
    dt = now_dt if now_dt is not None else datetime.datetime.now()
    cur_min = dt.hour * 60 + dt.minute
    if start_min == end_min:
        return True
    if start_min < end_min:
        return start_min <= cur_min < end_min
    # Window wraps across midnight (e.g. 23:00-04:00)
    return cur_min >= start_min or cur_min < end_min


def _normalize_remote_url(raw: str) -> str:
    s = str(raw or "").strip().rstrip("/")
    if s.endswith(".git"):
        s = s[:-4]
    return s.lower()


# ---------------------------------------------------------------------------
# Hardened Git Execution & Cryptographic Tag Signature Verification
# ---------------------------------------------------------------------------

def run_hardened_git(
    repo_root: Path,
    args: list[str],
    *,
    timeout_sec: float = 60.0,
    extra_config: list[str] | None = None,
    allow_local_remote: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run `git` with `shell=False` and strict zero-trust security flags."""
    cmd: list[str] = [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "protocol.ext.allow=never",
        "-c", "protocol.http.allow=never",
        "-c", "transfer.fsckObjects=true",
        "-c", "fetch.fsckObjects=true",
        "-c", "receive.fsckObjects=true",
    ]
    if not allow_local_remote:
        cmd.extend(["-c", "protocol.file.allow=never"])
    if extra_config:
        for kv in extra_config:
            cmd.extend(["-c", kv])
    cmd.extend(args)

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        cmd,
        cwd=str(Path(repo_root).resolve()),
        env=env,
        shell=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout_sec,
    )


def validate_allowed_signers_file(raw_path: str, *, repo_root: Path) -> Path:
    """Validate an OpenSSH `allowed_signers` file (must be outside repo, non-symlink, non-group/world-writable)."""
    raw = str(raw_path or "").strip()
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError("allowed_signers_file path is empty or contains control characters")
    p = Path(raw).expanduser()
    if not p.is_absolute():
        raise ValueError(f"allowed_signers_file must be an absolute path: {raw!r}")
    if p.is_symlink():
        raise ValueError(f"allowed_signers_file cannot be a symlink: {p}")
    resolved = p.resolve()
    repo_real = Path(repo_root).resolve()
    try:
        resolved.relative_to(repo_real)
        raise ValueError(
            f"allowed_signers_file ('{resolved}') MUST live outside the git repository ('{repo_real}')"
        )
    except ValueError as exc:
        if "MUST live outside" in str(exc):
            raise
    if not resolved.is_file():
        raise ValueError(f"allowed_signers_file does not exist or is not a regular file: {resolved}")
    st = resolved.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"allowed_signers_file must be a regular file: {resolved}")
    if os.name != "nt" and (st.st_mode & 0o022):
        raise ValueError(
            f"allowed_signers_file ('{resolved}') is group- or world-writable (mode {oct(st.st_mode & 0o777)}); "
            "run `chmod 600` on it first."
        )
    return resolved


def verify_git_tag_signature(
    repo_root: Path,
    tag: str,
    *,
    allowed_signers_file: str = "",
    allow_local_remote: bool = False,
) -> tuple[bool, str, str]:
    """Verify an annotated/signed git tag and its peeled commit via OpenSSH `allowed_signers` or GPG.

    Returns `(verified, commit_sha, detail_or_error)`.
    """
    clean_tag = str(tag or "").strip()
    if not clean_tag or not _SAFE_REF_RE.fullmatch(clean_tag) or ".." in clean_tag:
        return False, "", f"Invalid tag name: {tag!r}"

    # Must be an annotated/signed tag object (never a lightweight tag)
    t_res = run_hardened_git(
        repo_root,
        ["cat-file", "-t", f"refs/tags/{clean_tag}"],
        allow_local_remote=allow_local_remote,
    )
    if t_res.returncode != 0 or t_res.stdout.strip() != "tag":
        return False, "", f"Tag '{clean_tag}' is not a signed annotated tag object"

    # The signature covers the name inside the tag object, not the ref it was fetched as. Without this check a
    # server could offer a genuine but old (vulnerable) release under a newer version number.
    o_res = run_hardened_git(
        repo_root,
        ["cat-file", "tag", f"refs/tags/{clean_tag}"],
        allow_local_remote=allow_local_remote,
    )
    signed_names = [ln[4:] for ln in o_res.stdout.split("\n\n", 1)[0].splitlines() if ln.startswith("tag ")]
    if o_res.returncode != 0 or signed_names != [clean_tag]:
        return False, "", f"Tag '{clean_tag}' was signed as {', '.join(signed_names)[:120]!r}: refusing a renamed release"

    # Peel tag to commit SHA
    c_res = run_hardened_git(
        repo_root,
        ["rev-parse", f"refs/tags/{clean_tag}^{{commit}}"],
        allow_local_remote=allow_local_remote,
    )
    commit_sha = c_res.stdout.strip().lower()
    if c_res.returncode != 0 or not _GIT_SHA_RE.fullmatch(commit_sha):
        return False, "", f"Failed resolving peeled commit for tag '{clean_tag}'"

    extra_cfg: list[str] = []
    if allowed_signers_file:
        try:
            signers = validate_allowed_signers_file(allowed_signers_file, repo_root=repo_root)
        except ValueError as exc:
            return False, "", str(exc)
        extra_cfg = [
            "gpg.format=ssh",
            f"gpg.ssh.allowedSignersFile={signers}",
        ]

    v_res = run_hardened_git(
        repo_root,
        ["verify-tag", clean_tag],
        extra_config=extra_cfg,
        allow_local_remote=allow_local_remote,
    )
    if v_res.returncode != 0:
        err = (v_res.stderr or v_res.stdout or "tag signature verification failed").strip()[:400]
        return False, "", f"Signature verification failed for '{clean_tag}': {err}"

    # Confirm tag object points directly to the verified commit SHA
    peel2 = run_hardened_git(
        repo_root,
        ["rev-list", "-n", "1", f"refs/tags/{clean_tag}"],
        allow_local_remote=allow_local_remote,
    )
    if peel2.returncode != 0 or peel2.stdout.strip().lower() != commit_sha:
        return False, "", f"Peeled commit mismatch for tag '{clean_tag}'"

    return True, commit_sha, (v_res.stderr or v_res.stdout or "verified").strip()[:240]


# ---------------------------------------------------------------------------
# Zero-Trust Canary Auto-Update Engine
# ---------------------------------------------------------------------------

class AutoUpdateEngine:
    """Orchestrates zero-trust signed-tag canary updates, snapshots, and rollback."""

    def __init__(
        self,
        controller: Any,
        *,
        config_path: Path,
        repo_root: Path | None = None,
        state_dir: Path | None = None,
        home_dir: Path | None = None,
        allow_local_remote: bool = False,
        worker_call_fn: Callable[[NodeConfig, str, str, dict[str, Any] | None, float], tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        self.controller = controller
        self.config_path = Path(config_path).resolve()
        self.repo_root = (
            Path(repo_root).resolve()
            if repo_root is not None
            else Path(__file__).resolve().parent.parent
        )
        self.home_dir = (Path(home_dir).resolve() if home_dir is not None else Path.home().resolve())
        self.state_dir = (
            Path(state_dir).resolve()
            if state_dir is not None
            else (self.home_dir / ".phonecluster").resolve()
        )
        self.allow_local_remote = bool(allow_local_remote)
        self._worker_call_fn = worker_call_fn
        self._run_lock = threading.Lock()
        self._strict_opener = build_worker_opener(allow_plaintext=False)

        self.vault = StateVault(
            controller,
            config_path=self.config_path,
            repo_root=self.repo_root,
            state_dir=self.state_dir,
            home_dir=self.home_dir,
            worker_call_fn=self._vault_worker_adapter,
        )

    # ------------------------------------------------------------------
    # State Persistence (`~/.phonecluster/update_state.json`, 0600)
    # ------------------------------------------------------------------

    def _state_path(self) -> Path:
        return self.state_dir / "update_state.json"

    def _default_state(self) -> dict[str, Any]:
        cur_ver = normalize_version_tag(PACKAGE_VERSION) or "v0.1.0"
        return {
            "min_allowed_version": cur_ver,
            "current_version": cur_ver,
            "current_sha": "",
            "blocked_refs": [],
            "last_run": None,
            "history": [],
            "alerts": [],
        }

    def load_state(self) -> dict[str, Any]:
        p = self._state_path()
        base = self._default_state()
        saved: dict[str, Any] = {}
        if p.is_file() and not p.is_symlink():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    saved = raw
                    base.update(raw)
                else:
                    LOG.error("Auto-update state %s is not a JSON object; preserving corrupt flag", p)
                    base["state_corrupt"] = True
            except (OSError, ValueError) as exc:
                LOG.error("Failed reading auto-update state %s (%s); refusing silent downgrade-floor reset", p, exc)
                base["state_corrupt"] = True
        if "current_sha" not in saved:  # starts git, and the dashboard asks for the state often
            base["current_sha"] = self._git_head_sha()
        if not isinstance(base.get("blocked_refs"), list):
            base["blocked_refs"] = []
        if not isinstance(base.get("history"), list):
            base["history"] = []
        if not isinstance(base.get("alerts"), list):
            base["alerts"] = []
        if not base.get("min_allowed_version"):
            base["min_allowed_version"] = normalize_version_tag(PACKAGE_VERSION) or "v0.1.0"
        if not base.get("current_version"):
            base["current_version"] = base["min_allowed_version"]
        return base

    def _save_state(self, state: dict[str, Any]) -> None:
        ensure_secure_dir(self.state_dir)
        state["history"] = list(state.get("history") or [])[-50:]
        state["alerts"] = list(state.get("alerts") or [])[-50:]
        _atomic_write_bytes(
            self._state_path(),
            (json.dumps(state, indent=2) + "\n").encode("utf-8"),
            mode=0o600,
        )

    def _record_alert(self, state: dict[str, Any], kind: str, message: str, *, ref: str = "", node_id: str = "") -> None:
        alerts = list(state.get("alerts") or [])
        alerts.append(
            {
                "ts": int(time.time()),
                "kind": kind,
                "message": message,
                "ref": ref,
                "node_id": node_id,
            }
        )
        state["alerts"] = alerts[-50:]
        alerts_mgr = getattr(self.controller, "alerts", None)
        if alerts_mgr is not None:
            sev = "critical" if kind in {"signature_verification_failed", "downgrade_blocked", "tls_policy_blocked", "canary_rollback", "master_update_failed"} else "warning"
            try:
                alerts_mgr.dispatch(
                    f"autoupdate:{kind}:{ref or node_id or 'cluster'}",
                    f"Auto-Update: {kind.replace('_', ' ').title()}",
                    message,
                    severity=sev,
                    node_id=node_id,
                    metadata={"kind": kind, "ref": ref},
                )
            except Exception:
                pass

    def _git_head_sha(self) -> str:
        try:
            res = run_hardened_git(
                self.repo_root,
                ["rev-parse", "HEAD"],
                timeout_sec=10.0,
                allow_local_remote=self.allow_local_remote,
            )
            sha = res.stdout.strip().lower()
            if res.returncode == 0 and _GIT_SHA_RE.fullmatch(sha):
                return sha
        except (OSError, subprocess.SubprocessError):
            pass
        return ""

    def _au_cfg(self) -> AutoUpdateConfig:
        with self.controller.config_lock:
            return self.controller.config.auto_update

    # ------------------------------------------------------------------
    # Strict Pinned-TLS + HMAC Worker Transport (Zero Plaintext Fallback)
    # ------------------------------------------------------------------

    def _active_endpoint(self, node: NodeConfig) -> tuple[str, int]:
        if hasattr(self.controller, "transport") and self.controller.transport is not None:
            try:
                ctl_host, ctl_port, _plane = self.controller.transport.control_endpoint(node)
                if ctl_host:
                    return str(ctl_host), int(ctl_port)
            except Exception:
                pass
        return node.host, node.worker_port

    def _node_token(self, node: NodeConfig) -> str:
        with self.controller.config_lock:
            return self.controller.config.token_for_node(node)

    def _strict_worker_call(
        self,
        node: NodeConfig,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        timeout_sec: float = 30.0,
    ) -> tuple[int, dict[str, Any]]:
        """Send an HMAC-signed request over STRICT pinned TLS (`require_tls=True`, zero plaintext fallback)."""
        if self._worker_call_fn is not None:
            return self._worker_call_fn(node, method, path, payload, timeout_sec)

        host, port = self._active_endpoint(node)
        raw_body = safe_json_dumps(payload).encode("utf-8") if payload is not None else b""
        headers = build_signed_auth_headers(self._node_token(node), method=method, path=path, body=raw_body,
                                            term=self.controller.config.master_term)
        if payload is not None:
            headers["Content-Type"] = "application/json"

        try:
            req = worker_request(
                node,
                host,
                port,
                path,
                data=(raw_body if method == "POST" else None),
                headers=headers,
                method=method,
                require_tls=True,
            )
            with self._strict_opener.open(req, timeout=timeout_sec) as resp:
                code = int(getattr(resp, "status", 200))
                body_bytes = resp.read(24 * 1024 * 1024)
        except WorkerTLSPolicyError as exc:
            return 495, {"ok": False, "error": f"Pinned TLS policy refused node '{node.id}': {exc}"}
        except urllib.error.HTTPError as exc:
            try:
                err_raw = exc.read(65536).decode("utf-8", errors="replace")
                parsed = json.loads(err_raw) if err_raw else {"error": str(exc)}
                if not isinstance(parsed, dict):
                    parsed = {"error": str(parsed)}
            except Exception:
                parsed = {"error": str(exc)}
            return int(exc.code), parsed
        except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:  # the last: half an answer
            return 599, {"ok": False, "error": f"Worker '{node.id}' unreachable over pinned TLS: {exc}"}

        try:
            parsed_ok = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            if not isinstance(parsed_ok, dict):
                parsed_ok = {"raw": parsed_ok}
        except (ValueError, RecursionError) as exc:
            return 502, {"ok": False, "error": f"Invalid JSON from worker '{node.id}': {exc}"}
        return code, parsed_ok

    def _vault_worker_adapter(
        self,
        node: NodeConfig,
        path: str,
        payload: dict[str, Any],
        timeout_sec: float,
    ) -> tuple[int, dict[str, Any]]:
        return self._strict_worker_call(node, "POST", path, payload=payload, timeout_sec=timeout_sec)

    # ------------------------------------------------------------------
    # Public Read/Config/Unblock Helpers
    # ------------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        """Return full zero-trust auto-update configuration, state, alerts, and snapshots summary."""
        au = self._au_cfg()
        st = self.load_state()
        snapshots = self.vault.list_snapshots()
        with self.controller.config_lock:
            worker_nodes = [
                {
                    "id": n.id,
                    "tier": n.tier,
                    "tls_pinned": bool(n.tls_fingerprint and not n.legacy_http),
                    "backup_dir": n.backup_dir,
                }
                for n in self.controller.config.nodes
                if n.role == "worker"
            ]
        return {
            "config": au.to_dict(),
            "state": st,
            "snapshots_count": len(snapshots),
            "latest_snapshot": snapshots[0] if snapshots else None,
            "workers": worker_nodes,
            "in_maintenance_window": is_within_maintenance_window(au.maintenance_window),
            "repo_root": str(self.repo_root),
            "running": self._run_lock.locked(),
        }

    def update_config(self, updates: dict[str, Any]) -> dict[str, Any]:
        """Validate & persist changes to `cluster.json`'s `auto_update` section (and optional per-node `backup_dir`)."""
        if not isinstance(updates, dict):
            raise ValueError("Configuration update payload must be a JSON object")

        with self.controller.config_lock:
            cur_dict = self.controller.config.auto_update.to_dict()
            node_backup_dirs = updates.get("node_backup_dirs")
            clean_updates = {k: v for k, v in updates.items() if k != "node_backup_dirs"}
            merged = dict(cur_dict)
            merged.update(clean_updates)

            # Validate full AutoUpdateConfig dataclass
            new_au = AutoUpdateConfig.from_dict(merged)

            # Validate storage_node exists in cluster when backup_target == "storage_node"
            if new_au.backup_target == "storage_node":
                if not new_au.backup_storage_node:
                    raise ValueError("backup_target='storage_node' requires selecting a backup_storage_node")
                self.controller.config.get_node(new_au.backup_storage_node)

            # Validate canary_node if specified
            if new_au.canary_node:
                self.controller.config.get_node(new_au.canary_node)

            # Validate Master backup path safety right away
            self.vault.resolve_master_backup_dir(override=new_au.master_backup_dir)

            # Validate allowed_signers_file if provided and non-empty
            if new_au.allowed_signers_file:
                validate_allowed_signers_file(new_au.allowed_signers_file, repo_root=self.repo_root)

            # Validate encrypted vault backup keyfile when at-rest encryption is enabled (or path supplied)
            if new_au.encrypt_backups or new_au.backup_key_file:
                from .state_vault import validate_vault_keyfile

                if new_au.encrypt_backups and not new_au.backup_key_file:
                    raise ValueError(
                        "encrypt_backups=true requires backup_key_file (initialize via `pc auto-update backups init-key <external-path>`)"
                    )
                if new_au.backup_key_file:
                    validate_vault_keyfile(new_au.backup_key_file, repo_root=self.repo_root)

            # Validate optional per-node backup_dir overrides
            if isinstance(node_backup_dirs, dict):
                for nid, raw_bdir in node_backup_dirs.items():
                    node_obj = self.controller.config.get_node(str(nid))
                    val = str(raw_bdir or "").strip()
                    if val:
                        validate_backup_path(
                            val,
                            role="worker",
                            tier=int(node_obj.tier or 0),
                            repo_root=self.repo_root,
                            home_dir=self.home_dir,
                        )
                    node_obj.backup_dir = val

            self.controller.config.auto_update = new_au
            save_config(self.controller.config, self.config_path)
            return new_au.to_dict()

    def unblock_ref(self, ref: str) -> dict[str, Any]:
        """Remove a tag from `blocked_refs` so an operator can manually retry it."""
        clean = str(ref or "").strip()
        st = self.load_state()
        blocked = list(st.get("blocked_refs") or [])
        removed = clean in blocked
        st["blocked_refs"] = [r for r in blocked if r != clean]
        self._save_state(st)
        return {"ok": True, "ref": clean, "removed": removed, "blocked_refs": st["blocked_refs"]}

    # ------------------------------------------------------------------
    # Git Discovery, Master Compile Gate & Worker Rollout Helpers
    # ------------------------------------------------------------------

    def _validate_origin_remote(self, au: AutoUpdateConfig) -> str:
        res = run_hardened_git(
            self.repo_root,
            ["remote", "get-url", "origin"],
            allow_local_remote=self.allow_local_remote,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Cannot read git remote 'origin': {(res.stderr or '').strip()}")
        origin_url = res.stdout.strip()
        if self.allow_local_remote:
            return origin_url
        validate_allowed_remote_url(origin_url)
        allowed = validate_allowed_remote_url(au.allowed_remote_url)
        if _normalize_remote_url(origin_url) != _normalize_remote_url(allowed):
            raise RuntimeError(
                f"Git origin '{origin_url}' does not match allowed_remote_url '{allowed}'"
            )
        return origin_url

    def _fetch_and_pick_target_tag(
        self,
        au: AutoUpdateConfig,
        state: dict[str, Any],
        *,
        trigger: str,
        target_ref: str = "",
        skip_fetch: bool = False,
    ) -> tuple[str | None, str]:
        """Fetch tags from validated origin and pick the candidate target tag.

        Returns `(selected_tag, skip_reason_if_none)`.
        """
        self._validate_origin_remote(au)
        if not skip_fetch:
            f_res = run_hardened_git(
                self.repo_root,
                ["fetch", "--tags", "--prune-tags", "origin"],
                timeout_sec=90.0,
                allow_local_remote=self.allow_local_remote,
            )
            if f_res.returncode != 0:
                raise RuntimeError(f"git fetch --tags failed: {(f_res.stderr or f_res.stdout).strip()[:300]}")

        unattended = trigger in {"timer", "apt"}
        blocked = set(state.get("blocked_refs") or [])
        cur_semver = parse_semver_tag(str(state.get("current_version") or ""))
        floor_semver = parse_semver_tag(str(state.get("min_allowed_version") or ""))
        # The state file does not know about `pc update`: the code that runs may be newer than it says. After an
        # interrupted update it is the other way round, and the running version still has to reach the phones.
        running = None if state.get("in_progress") else parse_semver_tag(normalize_version_tag(PACKAGE_VERSION))
        effective_floor = max((v for v in (cur_semver, floor_semver, running) if v is not None), default=(0, 0, 0))

        if target_ref:
            clean_ref = str(target_ref).strip()
            sv = parse_semver_tag(clean_ref)
            if unattended and sv is None:
                raise ValueError(
                    f"Unattended updates strictly require semver tags vX.Y.Z (rejected {clean_ref!r})"
                )
            if sv is None:
                raise ValueError(f"Target update ref must be a strict semver tag vX.Y.Z (got {clean_ref!r})")
            if clean_ref in blocked and (unattended or trigger == "api"):
                return None, f"Tag '{clean_ref}' is in blocked_refs (use `pc auto-update unblock {clean_ref}` to override)"
            if floor_semver is not None and sv < floor_semver:
                self._record_alert(
                    state,
                    "downgrade_blocked",
                    f"Rejected downgrade attempt to {clean_ref} (< min_allowed_version {state.get('min_allowed_version')})",
                    ref=clean_ref,
                )
                self._save_state(state)
                raise ValueError(
                    f"Anti-downgrade guard blocked '{clean_ref}' (< min_allowed_version '{state.get('min_allowed_version')}')"
                )
            if cur_semver is not None and sv <= cur_semver and unattended:
                return None, f"Already at or above {clean_ref} (current={state.get('current_version')})"
            return clean_ref, ""

        # Discover all local/fetched semver tags and select the highest non-blocked one > effective_floor
        t_res = run_hardened_git(
            self.repo_root,
            ["tag", "--list", "v*"],
            allow_local_remote=self.allow_local_remote,
        )
        if t_res.returncode != 0:
            raise RuntimeError(f"git tag --list failed: {(t_res.stderr or '').strip()}")
        candidates: list[tuple[tuple[int, int, int], str]] = []
        for line in t_res.stdout.splitlines():
            tag = line.strip()
            sv = parse_semver_tag(tag)
            if sv is None:
                continue
            if tag in blocked:
                continue
            if sv > effective_floor:
                candidates.append((sv, tag))
        if not candidates:
            return None, f"Already up to date (current={state.get('current_version')}, floor={state.get('min_allowed_version')})"
        candidates.sort(key=lambda pair: pair[0], reverse=True)
        return candidates[0][1], ""

    def _checkout_master_commit(self, commit_sha: str) -> None:
        """Checkout `commit_sha` cleanly without touching untracked/protected state (NEVER `git clean`)."""
        res = run_hardened_git(
            self.repo_root,
            ["checkout", "--detach", commit_sha],
            timeout_sec=30.0,
            allow_local_remote=self.allow_local_remote,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Master git checkout '{commit_sha[:12]}' failed: {(res.stderr or res.stdout).strip()[:300]}")
        if hasattr(os, "sync"):
            os.sync()  # git leaves the files it wrote in memory: a power cut soon after would leave them empty

    def _repair_checkout(self, head: str, from_sha: str, to_sha: str) -> None:
        """Finish or undo a switch between two versions that stopped halfway, so that the files match `head`.

        Only files that differ between the two versions are touched. Git had already checked that the owner had
        not changed those, or it would have refused to start.
        """
        def git(*args: str) -> subprocess.CompletedProcess[str]:
            return run_hardened_git(
                self.repo_root, ["--literal-pathspecs", *args], allow_local_remote=self.allow_local_remote)

        index = self.repo_root / git("rev-parse", "--git-path", "index").stdout.strip()
        index.with_name("index.lock").unlink(missing_ok=True)
        if git("reset", "--quiet").returncode != 0:
            index.unlink(missing_ok=True)  # damaged as well; git writes a new one
            git("reset", "--quiet")
        diff = git("diff", "--name-only", "--no-renames", "-z", from_sha, to_sha)
        tree = git("ls-tree", "-r", "--name-only", "-z", head)
        if diff.returncode != 0 or tree.returncode != 0:
            raise RuntimeError(f"Cannot repair the interrupted update: {(diff.stderr or tree.stderr).strip()[:300]}")
        wanted = set(tree.stdout.split("\0"))
        changed = [name for name in diff.stdout.split("\0") if name]
        for name in changed:
            if name not in wanted:
                (self.repo_root / name).unlink(missing_ok=True)
        restore = [name for name in changed if name in wanted]
        for start in range(0, len(restore), 200):
            res = git("checkout", "--quiet", head, "--", *restore[start:start + 200])
            if res.returncode != 0:
                raise RuntimeError(f"Cannot repair the interrupted update: {(res.stderr or res.stdout).strip()[:300]}")

    def _return_master_to(self, prev_sha: str, new_sha: str) -> None:
        """Check out the previous version, also when git was stopped (a timeout) while it wrote the new one."""
        try:
            self._checkout_master_commit(prev_sha)
        except RuntimeError:
            head = self._git_head_sha()
            if head not in {prev_sha, new_sha}:
                raise
            self._repair_checkout(head, prev_sha, new_sha)
            self._checkout_master_commit(prev_sha)

    def _interrupted_update(self, state: dict[str, Any]) -> dict[str, Any]:
        """The update that a power cut or crash stopped, after repairing the files; {} when there is none."""
        started = state.get("in_progress")
        if not isinstance(started, dict):
            state.pop("in_progress", None)
            return {}
        from_sha, to_sha = str(started.get("from_sha") or ""), str(started.get("to_sha") or "")
        head = self._git_head_sha()
        if not head:
            return {}
        if not _GIT_SHA_RE.fullmatch(from_sha) or not _GIT_SHA_RE.fullmatch(to_sha) or head not in {from_sha, to_sha}:
            state.pop("in_progress")  # somebody chose another version by hand since then
            return {}
        LOG.warning("The update to %s was interrupted; repairing the files first.", started.get("to_ref"))
        self._repair_checkout(head, from_sha, to_sha)
        return started

    def _run_master_compile_and_import_gate(self) -> tuple[bool, str]:
        """Verify all Python modules compile cleanly and import in a fresh subprocess."""
        targets = [p for p in ("phonecluster", "phonecluster_cli.py") if (self.repo_root / p).exists()]
        if not targets:
            return False, "No phonecluster sources found in repo_root"
        c_res = subprocess.run(
            [sys.executable, "-m", "compileall", "-q", *targets],
            cwd=str(self.repo_root),
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60.0,
        )
        if c_res.returncode != 0:
            return False, f"compileall failed: {(c_res.stderr or c_res.stdout).strip()[:300]}"

        # Fresh subprocess import sanity check against the updated repo_root
        env = os.environ.copy()
        env["PYTHONPATH"] = str(self.repo_root)
        i_res = subprocess.run(
            [
                sys.executable,
                "-c",
                "import phonecluster, phonecluster.config, phonecluster.worker, phonecluster.supervisor, phonecluster.state_vault",
            ],
            cwd=str(self.repo_root),
            env=env,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30.0,
        )
        if i_res.returncode != 0:
            return False, f"import sanity check failed: {(i_res.stderr or i_res.stdout).strip()[:300]}"
        return True, "ok"

    def _probe_worker_baseline(self, node: NodeConfig) -> tuple[bool, dict[str, Any], list[str], str]:
        """Query pinned-TLS `/health` and `/services` on a worker.

        Returns `(online, health_dict, running_profile_names, error_msg)`.
        """
        hc, hresp = self._strict_worker_call(node, "GET", "/health", payload=None, timeout_sec=10.0)
        if hc != 200:
            return False, {}, [], str(hresp.get("error") or f"HTTP {hc}")
        sc, sresp = self._strict_worker_call(node, "GET", "/services", payload=None, timeout_sec=10.0)
        if sc != 200:
            return False, hresp, [], str(sresp.get("error") or f"GET /services HTTP {sc}")
        running = sorted(name for name, status in _service_states(sresp).items() if status == "running")
        return True, hresp, running, ""

    def _probe_baselines(self, nodes: list[NodeConfig]) -> list[tuple[bool, dict[str, Any], list[str], str]]:
        """Ask all workers at the same time, so that each phone that is off does not add its timeout."""
        if len(nodes) < 2:
            return [self._probe_worker_baseline(node) for node in nodes]
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(nodes))) as pool:
            return list(pool.map(self._probe_worker_baseline, nodes))

    def _wait_worker_healthy_and_profiles_intact(
        self,
        node: NodeConfig,
        expected_running: list[str],
        *,
        expected_sha: str,
        verify_profiles: bool,
        timeout_sec: float,
    ) -> tuple[bool, str]:
        """Poll `/health` + `/services` until worker is healthy and all previously running profiles remain running."""
        deadline = time.monotonic() + max(2.0, float(timeout_sec))
        last_err = "timed out waiting for worker health"
        while True:
            hc, hresp = self._strict_worker_call(node, "GET", "/health", payload=None, timeout_sec=6.0)
            if hc == 200:
                got_sha = str(hresp.get("code_sha") or "").lower()
                if expected_sha and got_sha and not got_sha.startswith(expected_sha[:12].lower()):
                    last_err = f"worker reported code_sha={got_sha[:12]} expected {expected_sha[:12]}"
                elif not verify_profiles or not expected_running:
                    return True, "healthy"
                else:
                    sc, sresp = self._strict_worker_call(node, "GET", "/services", payload=None, timeout_sec=6.0)
                    if sc == 200:
                        svcs = _service_states(sresp)
                        missing = [p for p in expected_running if svcs.get(p) != "running"]
                        if not missing:
                            return True, "healthy_and_profiles_intact"
                        last_err = f"profiles not running after update: {', '.join(missing)}"
                    else:
                        last_err = f"GET /services failed (HTTP {sc}): {sresp.get('error', '')}"
            else:
                last_err = f"GET /health failed (HTTP {hc}): {hresp.get('error', '')}"
            if time.monotonic() >= deadline:
                return False, last_err
            time.sleep(0.5)

    def _deploy_manifest_to_worker(self, node: NodeConfig, **kwargs: Any) -> tuple[bool, str]:
        """Update one phone. Any error counts as a failed update: the caller must still be able to roll back."""
        try:
            return self._push_manifest_and_verify(node, **kwargs)
        except Exception as exc:  # noqa: BLE001 - otherwise the Master and some phones would stay on the new code
            LOG.exception("Updating worker '%s' failed", node.id)
            return False, f"{type(exc).__name__}: {exc}"

    def _push_manifest_and_verify(
        self,
        node: NodeConfig,
        *,
        version: str,
        commit_sha: str,
        expected_running: list[str],
        verify_profiles: bool,
        health_timeout_sec: float,
    ) -> tuple[bool, str]:
        """Push signed code-only manifest to `node`, trigger graceful reload, and verify health + profiles."""
        manifest = build_signed_update_manifest(
            self.repo_root,
            version=version,
            commit_sha=commit_sha,
            node_token=self._node_token(node),
        )
        ac, aresp = self._strict_worker_call(node, "POST", "/update/apply", payload=manifest, timeout_sec=90.0)
        if ac != 200 or not aresp.get("applied"):
            return False, f"/update/apply failed (HTTP {ac}): {aresp.get('error', 'unknown error')}"
        rc, rresp = self._strict_worker_call(node, "POST", "/update/reload", payload={}, timeout_sec=30.0)
        if rc != 200 or not rresp.get("reloaded"):
            return False, f"/update/reload failed (HTTP {rc}): {rresp.get('error', 'unknown error')}"
        return self._wait_worker_healthy_and_profiles_intact(
            node,
            expected_running,
            expected_sha=commit_sha,
            verify_profiles=verify_profiles,
            timeout_sec=health_timeout_sec,
        )

    def _rollback_master_and_workers(
        self,
        *,
        prev_sha: str,
        new_sha: str,
        prev_version: str,
        touched_nodes: list[NodeConfig],
        baseline_profiles: dict[str, list[str]],
        snapshot_id: str,
        health_timeout_sec: float,
    ) -> dict[str, Any]:
        """Revert Master checkout + push previous code manifest to all touched workers + restore Vault if needed."""
        rb: dict[str, Any] = {"master_reverted": False, "workers": {}, "vault_restored": False}
        if prev_sha:
            try:
                self._return_master_to(prev_sha, new_sha)
                rb["master_reverted"] = True
            except Exception as exc:
                rb["master_error"] = str(exc)

        need_vault_restore: list[str] = []
        for node in touched_nodes:
            ok_w, detail = self._deploy_manifest_to_worker(
                node,
                version=prev_version or "rollback",
                commit_sha=prev_sha or "0000000",
                expected_running=baseline_profiles.get(node.id, []),
                verify_profiles=True,
                health_timeout_sec=min(float(health_timeout_sec), 15.0),
            )
            rb["workers"][node.id] = {"ok": ok_w, "detail": detail}
            if not ok_w:
                need_vault_restore.append(node.id)

        if snapshot_id and need_vault_restore:
            try:
                v_res = self.vault.restore_snapshot(
                    snapshot_id,
                    source="auto",
                    restore_master=False,
                    restore_workers=True,
                    node_ids=need_vault_restore,
                )
                rb["vault_restored"] = bool(v_res.get("ok"))
                rb["vault_detail"] = v_res
            except Exception as exc:
                rb["vault_error"] = str(exc)
        return rb

    # ------------------------------------------------------------------
    # Main Entrypoints: `run()` and `rollback()`
    # ------------------------------------------------------------------

    def run(
        self,
        *,
        trigger: str = "manual",
        target_ref: str = "",
        dry_run: bool = False,
        force: bool = False,
        skip_fetch: bool = False,
    ) -> dict[str, Any]:
        """Execute a full zero-trust canary update cycle with pre-update backup and automatic rollback."""
        if trigger not in _VALID_TRIGGERS:
            raise ValueError(f"Unsupported update trigger: {trigger!r}")
        if not self._run_lock.acquire(blocking=False):
            return {"ok": False, "status": "busy", "message": "Another auto-update run is already in progress"}

        try:
            with update_operation_lock(self.state_dir, reason=f"auto_update:{trigger}"):
                return self._run_locked(
                    trigger=trigger,
                    target_ref=target_ref,
                    dry_run=dry_run,
                    force=force,
                    skip_fetch=skip_fetch,
                )
        finally:
            self._run_lock.release()

    def _run_locked(
        self,
        *,
        trigger: str = "manual",
        target_ref: str = "",
        dry_run: bool = False,
        force: bool = False,
        skip_fetch: bool = False,
    ) -> dict[str, Any]:
        if True:
            au = self._au_cfg()
            state = self.load_state()
            unattended = trigger in {"timer", "apt"}

            if state.get("state_corrupt") and not force:
                return {
                    "ok": False,
                    "status": "state_corrupt",
                    "message": "update_state.json is unreadable or corrupt; refusing update to protect anti-downgrade floor (pass force=True after inspecting).",
                }

            wan_fo = getattr(self.controller, "wan_failover", None)
            if not dry_run and not force and wan_fo is not None and callable(getattr(wan_fo, "is_auto_update_blocked", None)):
                if wan_fo.is_auto_update_blocked():
                    return {
                        "ok": False,
                        "status": "deferred_cellular_wan_failover",
                        "message": "Auto-update deferred while cellular WAN failover is active to preserve metered data.",
                    }

            if unattended and not au.enabled and not force:
                return {"ok": True, "status": "disabled", "message": "Auto-update is disabled (auto_update.enabled=false)"}

            unfinished = {} if dry_run else self._interrupted_update(state)

            guard = getattr(self.controller, "ups_guard", None)
            power = guard.hold_reason() if guard is not None and unattended and not force else ""
            if power:
                return {"ok": True, "status": "deferred_power", "message": f"Auto-update waits: {power}."}

            if unattended and not force and not is_within_maintenance_window(au.maintenance_window):
                return {
                    "ok": True,
                    "status": "deferred_window",
                    "message": f"Outside maintenance window ({au.maintenance_window})",
                }

            # Step 1: Discover candidate tag (enforcing semver + anti-downgrade + blocked_refs)
            selected_tag, skip_reason = self._fetch_and_pick_target_tag(
                au,
                state,
                trigger=trigger,
                target_ref=target_ref,
                skip_fetch=skip_fetch,
            )
            if selected_tag is None:
                res = {"ok": True, "status": "up_to_date", "message": skip_reason}
                state["last_run"] = {"ts": int(time.time()), "trigger": trigger, **res}
                self._save_state(state)
                return res

            # Step 2: Cryptographic tag & commit signature verification
            if au.require_signed_tags:
                ok_sig, target_sha, sig_detail = verify_git_tag_signature(
                    self.repo_root,
                    selected_tag,
                    allowed_signers_file=au.allowed_signers_file,
                    allow_local_remote=self.allow_local_remote,
                )
                if not ok_sig:
                    self._record_alert(state, "signature_verification_failed", sig_detail, ref=selected_tag)
                    out = {
                        "ok": False,
                        "status": "signature_verification_failed",
                        "to_ref": selected_tag,
                        "message": sig_detail,
                    }
                    state["last_run"] = {"ts": int(time.time()), "trigger": trigger, **out}
                    state["history"].append(state["last_run"])
                    self._save_state(state)
                    return out
            else:
                # Unsigned mode explicitly opted into by operator
                p_res = run_hardened_git(
                    self.repo_root,
                    ["rev-parse", f"refs/tags/{selected_tag}^{{commit}}"],
                    allow_local_remote=self.allow_local_remote,
                )
                target_sha = p_res.stdout.strip().lower()
                if p_res.returncode != 0 or not _GIT_SHA_RE.fullmatch(target_sha):
                    raise RuntimeError(f"Cannot resolve commit SHA for tag '{selected_tag}'")
                sig_detail = "unsigned_allowed_by_config"

            # After an interrupted update HEAD may already be the new version: go back to the one before it.
            prev_sha = str(unfinished.get("from_sha") or "") or self._git_head_sha() or str(state.get("current_sha") or "")
            prev_ver = str(state.get("current_version") or normalize_version_tag(PACKAGE_VERSION))

            # Step 3: Probe online workers over strict pinned TLS + record active profiles
            with self.controller.config_lock:
                worker_nodes = [n for n in self.controller.config.nodes if n.role == "worker"]

            online_workers: list[NodeConfig] = []
            offline_workers: dict[str, str] = {}
            baseline_profiles: dict[str, list[str]] = {}
            active_jobs_total = 0

            for node, (ok_p, health, running_profs, err) in zip(worker_nodes, self._probe_baselines(worker_nodes)):
                if ok_p:
                    online_workers.append(node)
                    baseline_profiles[node.id] = running_profs
                    active_jobs_total += _active_jobs(health)
                else:
                    # Hard-fail immediately if a configured worker violates pinned TLS policy!
                    if "Pinned TLS policy refused" in err:
                        out = {
                            "ok": False,
                            "status": "tls_policy_blocked",
                            "failed_node": node.id,
                            "to_ref": selected_tag,
                            "message": err,
                        }
                        self._record_alert(state, "tls_policy_blocked", err, ref=selected_tag, node_id=node.id)
                        state["last_run"] = {"ts": int(time.time()), "trigger": trigger, **out}
                        state["history"].append(state["last_run"])
                        self._save_state(state)
                        return out
                    offline_workers[node.id] = err

            if au.defer_if_active_jobs and active_jobs_total > 0 and not force:
                out = {
                    "ok": True,
                    "status": "deferred_active_jobs",
                    "to_ref": selected_tag,
                    "active_jobs": active_jobs_total,
                    "message": f"Deferred update to {selected_tag}: {active_jobs_total} active job(s) running on cluster",
                }
                state["last_run"] = {"ts": int(time.time()), "trigger": trigger, **out}
                self._save_state(state)
                return out

            # Choose canary order
            ordered_workers = list(online_workers)
            if au.canary_node:
                canary_matches = [n for n in ordered_workers if n.id == au.canary_node]
                if canary_matches:
                    ordered_workers = canary_matches + [n for n in ordered_workers if n.id != au.canary_node]
            canary_id = ordered_workers[0].id if ordered_workers else ""

            if dry_run:
                return {
                    "ok": True,
                    "status": "dry_run_ready",
                    "from_ref": prev_ver,
                    "to_ref": selected_tag,
                    "target_sha": target_sha,
                    "signature": sig_detail,
                    "canary_node": canary_id,
                    "online_workers": [n.id for n in ordered_workers],
                    "offline_workers": offline_workers,
                    "baseline_profiles": baseline_profiles,
                    "backup_target": au.backup_target,
                }

            # Step 4: Pre-update coordinated Profile Vault snapshot (aborts update if backup fails)
            snapshot_rec = self.vault.create_pre_update_snapshot(
                from_ref=prev_ver,
                to_ref=selected_tag,
                nodes=ordered_workers,
                running_profiles_by_node=baseline_profiles,
                current_version=prev_ver,
            )
            snapshot_id = snapshot_rec["snapshot_id"]

            # Step 5: Master checkout + compile/import sanity gate. Write down first where to go back to.
            state["in_progress"] = {
                "from_ref": prev_ver, "from_sha": prev_sha, "to_ref": selected_tag, "to_sha": target_sha,
                "started_at": int(time.time()),
            }
            self._save_state(state)
            try:
                self._checkout_master_commit(target_sha)
                if getattr(au, "run_checks_before_sync", True):
                    ok_gate, gate_msg = self._run_master_compile_and_import_gate()
                    if not ok_gate:
                        raise RuntimeError(gate_msg)
            except Exception as exc:
                rb_ok = True
                rb_err = ""
                if prev_sha:
                    try:
                        self._return_master_to(prev_sha, target_sha)
                    except Exception as rb_exc:
                        rb_ok = False
                        rb_err = str(rb_exc)
                        LOG.error("Master checkout rollback to %s FAILED: %s", prev_sha, rb_exc)
                blocked = list(state.get("blocked_refs") or [])
                if selected_tag not in blocked:
                    blocked.append(selected_tag)
                state["blocked_refs"] = blocked
                msg = f"Master pre-rollout check failed for {selected_tag}: {exc}"
                if rb_ok:
                    state.pop("in_progress", None)
                else:
                    msg += f" (CRITICAL: Master rollback to {prev_sha[:12]} also failed: {rb_err})"
                self._record_alert(state, "master_update_failed", msg, ref=selected_tag)
                out = {
                    "ok": False,
                    "status": "rolled_back" if rb_ok else "rollback_failed",
                    "from_ref": prev_ver,
                    "to_ref": selected_tag,
                    "snapshot_id": snapshot_id,
                    "failed_node": "master",
                    "rollback_ok": rb_ok,
                    "message": msg,
                }
                state["last_run"] = {"ts": int(time.time()), "trigger": trigger, **out}
                state["history"].append(state["last_run"])
                self._save_state(state)
                return out

            # Step 6: Canary-first sequential worker rollout with profile-integrity verification
            touched_workers: list[NodeConfig] = []
            updated_ids: list[str] = []
            for idx, node in enumerate(ordered_workers):
                phase = "canary" if idx == 0 else "fleet"
                touched_workers.append(node)
                ok_node, detail = self._deploy_manifest_to_worker(
                    node,
                    version=selected_tag,
                    commit_sha=target_sha,
                    expected_running=baseline_profiles.get(node.id, []),
                    verify_profiles=bool(au.verify_profiles_after_update),
                    health_timeout_sec=float(au.health_timeout_sec),
                )
                if not ok_node:
                    msg = f"{phase.capitalize()} worker '{node.id}' failed verification on {selected_tag}: {detail}"
                    rb_info: dict[str, Any] = {}
                    if au.rollback_on_health_failure:
                        rb_info = self._rollback_master_and_workers(
                            prev_sha=prev_sha,
                            new_sha=target_sha,
                            prev_version=prev_ver,
                            touched_nodes=touched_workers,
                            baseline_profiles=baseline_profiles,
                            snapshot_id=snapshot_id,
                            health_timeout_sec=float(au.health_timeout_sec),
                        )
                    master_back = not au.rollback_on_health_failure or bool(rb_info.get("master_reverted"))
                    if master_back:
                        state.pop("in_progress", None)
                    else:
                        msg += (f" (CRITICAL: the Master could not go back to {prev_ver}: "
                                f"{rb_info.get('master_error') or 'its previous version is unknown'})")
                    blocked = list(state.get("blocked_refs") or [])
                    if selected_tag not in blocked:
                        blocked.append(selected_tag)
                    state["blocked_refs"] = blocked
                    self._record_alert(state, "canary_rollback", msg, ref=selected_tag, node_id=node.id)
                    out = {
                        "ok": False,
                        "status": ("rollback_failed" if not master_back else
                                   "rolled_back" if au.rollback_on_health_failure else "failed"),
                        "from_ref": prev_ver,
                        "to_ref": selected_tag,
                        "snapshot_id": snapshot_id,
                        "canary_node": canary_id,
                        "failed_node": node.id,
                        "failed_phase": phase,
                        "rollback": rb_info,
                        "message": msg,
                    }
                    state["last_run"] = {"ts": int(time.time()), "trigger": trigger, **out}
                    state["history"].append(state["last_run"])
                    self._save_state(state)
                    return out
                updated_ids.append(node.id)

            # Step 7: Success — monotonically advance min_allowed_version
            state.pop("in_progress", None)
            state["current_version"] = selected_tag
            state["current_sha"] = target_sha
            new_sv = parse_semver_tag(selected_tag)
            old_floor = parse_semver_tag(str(state.get("min_allowed_version") or ""))
            if new_sv is not None and (old_floor is None or new_sv > old_floor):
                state["min_allowed_version"] = selected_tag

            out = {
                "ok": True,
                "status": "updated",
                "from_ref": prev_ver,
                "to_ref": selected_tag,
                "target_sha": target_sha,
                "snapshot_id": snapshot_id,
                "snapshot_locations": snapshot_rec.get("locations", []),
                "canary_node": canary_id,
                "updated_nodes": updated_ids,
                "offline_workers": offline_workers,
                "preserved_profiles": baseline_profiles,
                "message": f"Updated Master and {len(updated_ids)} worker(s) to {selected_tag}",
            }
            state["last_run"] = {"ts": int(time.time()), "trigger": trigger, **out}
            state["history"].append(state["last_run"])
            self._save_state(state)
            return out

    def rollback(
        self,
        *,
        snapshot_id: str = "",
        to_ref: str = "",
        restore_state: bool = False,
    ) -> dict[str, Any]:
        """Manually roll back code to a previous tag/commit (and optionally restore a Vault snapshot)."""
        if not self._run_lock.acquire(blocking=False):
            return {"ok": False, "status": "busy", "message": "Another auto-update operation is in progress"}
        try:
            with update_operation_lock(self.state_dir, reason="auto_update_rollback"):
                return self._rollback_locked(
                    snapshot_id=snapshot_id,
                    to_ref=to_ref,
                    restore_state=restore_state,
                )
        finally:
            self._run_lock.release()

    def _rollback_locked(
        self,
        *,
        snapshot_id: str = "",
        to_ref: str = "",
        restore_state: bool = False,
    ) -> dict[str, Any]:
        if True:
            au = self._au_cfg()
            state = self.load_state()
            unfinished = self._interrupted_update(state)
            snap_rec: dict[str, Any] | None = None
            if snapshot_id:
                snap_rec = self.vault.get_snapshot(snapshot_id)
                if not to_ref:
                    to_ref = str(snap_rec.get("from_ref") or "")
            if not to_ref:
                to_ref = str(unfinished.get("from_ref") or "")
            if not to_ref:
                # Pick previous ref from last_run or latest snapshot
                lr = state.get("last_run") or {}
                to_ref = str(lr.get("from_ref") or "")
            if not to_ref:
                snaps = self.vault.list_snapshots()
                if snaps:
                    snap_rec = snaps[0]
                    to_ref = str(snap_rec.get("from_ref") or "")
            if not to_ref:
                raise ValueError("Specify --to-ref <tag> or --snapshot <id> to roll back")

            if not _SAFE_REF_RE.fullmatch(to_ref) or ".." in to_ref:
                raise ValueError(f"Invalid rollback ref: {to_ref!r}")
            r_res = run_hardened_git(
                self.repo_root,
                ["rev-parse", f"{to_ref}^{{commit}}"],
                allow_local_remote=self.allow_local_remote,
            )
            target_sha = r_res.stdout.strip().lower()
            if r_res.returncode != 0 or not _GIT_SHA_RE.fullmatch(target_sha):
                raise RuntimeError(f"Cannot resolve rollback ref '{to_ref}' in git repository")

            self._checkout_master_commit(target_sha)
            with self.controller.config_lock:
                worker_nodes = [n for n in self.controller.config.nodes if n.role == "worker"]

            worker_results: dict[str, Any] = {}
            for node in worker_nodes:
                ok_p, _h, running_profs, err = self._probe_worker_baseline(node)
                if not ok_p:
                    worker_results[node.id] = {"ok": False, "detail": f"offline: {err}"}
                    continue
                ok_w, detail = self._deploy_manifest_to_worker(
                    node,
                    version=to_ref,
                    commit_sha=target_sha,
                    expected_running=running_profs,
                    verify_profiles=bool(au.verify_profiles_after_update),
                    health_timeout_sec=float(au.health_timeout_sec),
                )
                worker_results[node.id] = {"ok": ok_w, "detail": detail}

            vault_res = None
            if restore_state and (snapshot_id or snap_rec is not None):
                sid = snapshot_id or str(snap_rec["snapshot_id"])  # type: ignore[index]
                vault_res = self.vault.restore_snapshot(sid, source="auto")

            state.pop("in_progress", None)
            state["current_version"] = to_ref
            state["current_sha"] = target_sha
            vault_ok = True if vault_res is None else bool(vault_res.get("ok"))
            workers_ok = all(v.get("ok") for v in worker_results.values()) if worker_results else True
            out = {
                "ok": workers_ok and vault_ok,
                "status": "rolled_back_manual" if (workers_ok and vault_ok) else "rollback_partial",
                "to_ref": to_ref,
                "target_sha": target_sha,
                "workers": worker_results,
                "vault_restore": vault_res,
            }
            state["last_run"] = {"ts": int(time.time()), "trigger": "manual", **out}
            state["history"].append(state["last_run"])
            self._save_state(state)
            return out
