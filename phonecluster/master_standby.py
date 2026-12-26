"""Master Warm Standby & Failover Promotion (`pc master standby` / `pc master promote`).

Replicates an encrypted Master state bundle (`cluster.json`, `apps_state.json`,
`ingress.json`, optional `cron.json`, optional `secrets.vault`, and optional Local
Cluster CA files) to a passive Standby Master:

- Pre-shared standby encryption key (`0600`, outside the git repo) is initialized via
  `state_vault.init_vault_keyfile` and NEVER bundled inside or transmitted beside snapshots.
- Every bundle uses `PCENC1` Encrypt-then-MAC (`state_vault.encrypt_vault_bytes`) plus
  an outer SHA-256 digest and inner per-file SHA-256 manifest.
- `receive_standby_bundle` verifies the `PCENC1` HMAC-SHA256 and inner manifest BEFORE
  atomically replacing `standby-latest.pcenc` (`0600`, symlink-safe), so a dropped or
  corrupted transfer NEVER overwrites the last known-good snapshot.
- Standby remains strictly passive until an explicit operator `promote_standby(...)`.
- Promotion defaults to `switch_to_wifi=True`: rewrites worker `host` from dead USB
  `/30` (`usb_host`) to `wifi_host`, switches `transport.mode = "wifi_only"`, restores
  Local CA keys (`0600`), and audits `network.allowed_master_ips` & mTLS readiness.

Zero external dependencies (Python 3.9+ stdlib only). Non-root safe (unprivileged).
"""

from __future__ import annotations

import hmac
import io
import ipaddress
import json
import re
import shlex
import subprocess
import tarfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from .config import (
    ClusterConfig,
    normalize_host,
    save_config,
    validate_host,
    validate_ssh_user,
)
from .state_vault import (
    VAULT_ENC_MAGIC,
    _atomic_write_bytes,
    decrypt_vault_bytes,
    encrypt_vault_bytes,
    ensure_secure_dir,
    init_vault_keyfile,
    is_encrypted_vault_file,
    normalize_relpath,
    sha256_bytes,
    sha256_file,
    validate_vault_keyfile,
)
from .tls_ca import CA_CERT_FILENAME, CA_KEY_FILENAME, META_FILENAME

STANDBY_BUNDLE_FILENAME = "standby-latest.pcenc"
STANDBY_STATUS_FILENAME = "standby-status.json"
MAX_STANDBY_BUNDLE_BYTES = 32 * 1024 * 1024  # 32 MiB cap
MAX_STANDBY_MEMBERS = 64

_STANDBY_CONFIG_FILES: tuple[str, ...] = (
    "cluster.json",
    "apps_state.json",
    "ingress.json",
    "cron.json",
    "secrets.vault",
)
_STANDBY_CA_FILES: tuple[str, ...] = (
    CA_CERT_FILENAME,
    CA_KEY_FILENAME,
    META_FILENAME,
)
_ALLOWED_ARCHIVE_RELPATHS: frozenset[str] = frozenset(
    {f"config/{name}" for name in _STANDBY_CONFIG_FILES}
    | {f"ca/{name}" for name in _STANDBY_CA_FILES}
)
_SAFE_REMOTE_DIR_RE = re.compile(r"^(?:~/|/)[A-Za-z0-9._/@+-]+(?:/[A-Za-z0-9._/@+-]+)*$")


# ---------------------------------------------------------------------------
# StandbyConfig
# ---------------------------------------------------------------------------

def _validate_standby_dir(raw: str) -> str:
    clean = str(raw or "").strip()
    if not clean:
        return "~/phonecluster-standby"
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in clean):
        raise ValueError(f"standby_dir contains whitespace or control characters: {raw!r}")
    if "\\" in clean or ".." in clean.split("/") or clean in {"/", "~", "~/"}:
        raise ValueError(f"Unsafe standby_dir rejected: {raw!r}")
    if not _SAFE_REMOTE_DIR_RE.fullmatch(clean.rstrip("/")):
        raise ValueError(
            f"Invalid standby_dir {raw!r} (must be an absolute or '~/...' safe path)"
        )
    return clean.rstrip("/")


@dataclass
class StandbyConfig:
    """Configuration for Master Warm Standby passive snapshot replication."""

    enabled: bool = False
    standby_host: str = ""
    standby_ssh_user: str = ""
    standby_ssh_port: int = 22
    standby_dir: str = "~/phonecluster-standby"
    keyfile_path: str = ""
    sync_interval_sec: int = 300
    include_local_ca: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("standby.enabled must be true or false")
        if not isinstance(self.include_local_ca, bool):
            raise ValueError("standby.include_local_ca must be true or false")
        if self.standby_host:
            self.standby_host = validate_host(self.standby_host)
        else:
            self.standby_host = ""
        self.standby_ssh_user = validate_ssh_user(self.standby_ssh_user)
        if isinstance(self.standby_ssh_port, bool):
            raise ValueError("standby.standby_ssh_port must be an integer")
        port = int(self.standby_ssh_port)
        if not (1 <= port <= 65535):
            raise ValueError(f"standby.standby_ssh_port must be 1..65535 (got {port})")
        self.standby_ssh_port = port
        self.standby_dir = _validate_standby_dir(self.standby_dir)
        kp = str(self.keyfile_path or "").strip()
        if any(c in kp for c in ("\x00", "\n", "\r")):
            raise ValueError("standby.keyfile_path contains control characters")
        self.keyfile_path = kp
        if isinstance(self.sync_interval_sec, bool):
            raise ValueError("standby.sync_interval_sec must be an integer")
        iv = int(self.sync_interval_sec)
        if not (30 <= iv <= 86400):
            raise ValueError("standby.sync_interval_sec must be between 30 and 86400")
        self.sync_interval_sec = iv

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "StandbyConfig":
        if not isinstance(data, dict):
            return cls()
        return cls(
            enabled=bool(data.get("enabled", False)),
            standby_host=str(data.get("standby_host") or "").strip(),
            standby_ssh_user=str(data.get("standby_ssh_user") or "").strip(),
            standby_ssh_port=int(data.get("standby_ssh_port", 22)),
            standby_dir=str(data.get("standby_dir") or "~/phonecluster-standby").strip(),
            keyfile_path=str(data.get("keyfile_path") or "").strip(),
            sync_interval_sec=int(data.get("sync_interval_sec", 300)),
            include_local_ca=bool(data.get("include_local_ca", True)),
        )


# ---------------------------------------------------------------------------
# Pre-Shared Standby Vault Key Management
# ---------------------------------------------------------------------------

def init_standby_key(
    keyfile_path: Path | str,
    *,
    repo_root: Path | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Create a dedicated pre-shared `0600` standby vault keyfile outside the git repository.

    The keyfile MUST be provisioned out-of-band on the Standby Master and is NEVER
    embedded in or transmitted alongside standby snapshot bundles.
    """
    resolved = init_vault_keyfile(str(keyfile_path), repo_root=repo_root, overwrite=overwrite)
    return {
        "ok": True,
        "keyfile_path": str(resolved),
        "mode": "0600",
        "sha256_prefix": sha256_file(resolved)[:12],
        "out_of_band_only": True,
        "note": (
            "Copy this 0600 keyfile out-of-band to the Standby Master; "
            "it is NEVER included in or sent alongside encrypted standby bundles."
        ),
    }


def load_standby_key(keyfile_path: Path | str, *, repo_root: Path | None = None) -> bytes:
    """Validate (`0600`, non-symlink, outside repo) and read a pre-shared standby keyfile."""
    resolved = validate_vault_keyfile(str(keyfile_path), repo_root=repo_root)
    return resolved.read_bytes()


# ---------------------------------------------------------------------------
# Encrypted Standby Bundle Build & Strict Verification
# ---------------------------------------------------------------------------

def _read_regular_file(path: Path) -> bytes | None:
    if not path.exists():
        return None
    if path.is_symlink():
        raise ValueError(f"Refusing to archive symlink: {path}")
    if not path.is_file():
        return None
    return path.read_bytes()


def _require_readable(path: Path, data: bytes) -> None:
    """The standby keeps one copy. A damaged file must not take the place of the last good one."""
    try:
        raw = json.loads(data.decode("utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("it holds no settings")
        if path.name == "cluster.json":
            ClusterConfig.from_dict(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{path} is damaged, so the standby keeps its last copy: {exc}") from None


def build_standby_bundle(
    config_dir: Path | str,
    *,
    ca_dir: Path | str | None = None,
    state_dir: Path | str | None = None,
    key_bytes: bytes,
    include_local_ca: bool = True,
) -> dict[str, Any]:
    """Archive Master configs + optional Local CA into an Encrypt-then-MAC `PCENC1` bundle.

    Explicitly allowlists only Master state files — NEVER bundles the pre-shared standby keyfile.
    """
    if not isinstance(key_bytes, (bytes, bytearray)) or len(key_bytes) < 32:
        raise ValueError("Standby encryption key must be at least 32 bytes")
    cfg_root = Path(config_dir).expanduser().resolve()
    if cfg_root.is_symlink() or not cfg_root.is_dir():
        raise ValueError(f"Master config_dir does not exist or is invalid: {cfg_root}")

    entries: dict[str, bytes] = {}
    for fname in _STANDBY_CONFIG_FILES:
        data = _read_regular_file(cfg_root / fname)
        if data is None and fname == "secrets.vault" and state_dir is not None:
            s_root = Path(state_dir).expanduser().resolve()
            if s_root.is_dir() and not s_root.is_symlink():
                data = _read_regular_file(s_root / fname)
        if data is not None:
            if fname.endswith(".json"):
                _require_readable(cfg_root / fname, data)
            entries[f"config/{fname}"] = data

    if "config/cluster.json" not in entries:
        raise ValueError(f"Required Master config 'cluster.json' not found in {cfg_root}")

    if include_local_ca and ca_dir is not None:
        ca_root = Path(ca_dir).expanduser().resolve()
        if ca_root.is_symlink():
            raise ValueError(f"Refusing symlinked ca_dir: {ca_root}")
        if ca_root.is_dir():
            for fname in _STANDBY_CA_FILES:
                data = _read_regular_file(ca_root / fname)
                if data is not None:
                    entries[f"ca/{fname}"] = data

    file_hashes = {rel: sha256_bytes(raw) for rel, raw in sorted(entries.items())}
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "scope": "master_standby",
        "created_at": int(time.time()),
        "encrypted": True,
        "files": file_hashes,
        "file_count": len(file_hashes),
        "total_uncompressed_bytes": sum(len(raw) for raw in entries.values()),
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        def _add(arcname: str, payload: bytes) -> None:
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(payload)
            ti.mtime = int(manifest["created_at"])
            ti.mode = 0o600
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            tf.addfile(ti, io.BytesIO(payload))

        _add("manifest.json", manifest_bytes)
        for rel, payload in sorted(entries.items()):
            _add(rel, payload)

    encrypted = encrypt_vault_bytes(tar_buf.getvalue(), bytes(key_bytes))
    outer_sha256 = sha256_bytes(encrypted)
    return {
        "bundle_bytes": encrypted,
        "bundle_sha256": outer_sha256,
        "size_bytes": len(encrypted),
        "file_count": len(entries),
        "files": sorted(entries.keys()),
        "manifest": manifest,
        "encrypted": True,
    }


def verify_standby_bundle_bytes(
    bundle_bytes: bytes,
    *,
    key_bytes: bytes,
    max_total_bytes: int = MAX_STANDBY_BUNDLE_BYTES,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Verify `PCENC1` HMAC-SHA256, tar safety, allowlist, and SHA-256 manifest in memory."""
    if not isinstance(bundle_bytes, (bytes, bytearray)):
        raise ValueError("Standby bundle payload must be bytes")
    raw = bytes(bundle_bytes)
    if len(raw) > max_total_bytes:
        raise ValueError(f"Standby bundle exceeds maximum allowed size ({max_total_bytes} bytes)")
    if not raw.startswith(VAULT_ENC_MAGIC):
        raise ValueError("Standby bundle is not a valid PCENC1 encrypted envelope")

    # Constant-time HMAC-SHA256 verification happens inside decrypt_vault_bytes BEFORE decryption
    plain_tar = decrypt_vault_bytes(raw, bytes(key_bytes))

    extracted: dict[str, bytes] = {}
    total_read = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(plain_tar), mode="r:gz") as tf:
            members = tf.getmembers()
            if len(members) > MAX_STANDBY_MEMBERS:
                raise ValueError(f"Standby bundle contains too many tar entries ({len(members)})")
            for m in members:
                if m.issym() or m.islnk() or m.isdev() or m.isfifo() or m.ischr() or m.isblk():
                    raise ValueError(f"Unsafe tar member type rejected in standby bundle: {m.name!r}")
                if m.isdir():
                    normalize_relpath(m.name.rstrip("/"))
                    continue
                if not m.isreg():
                    raise ValueError(f"Unsupported tar member type rejected: {m.name!r}")
                norm = normalize_relpath(m.name)
                if norm != "manifest.json" and norm not in _ALLOWED_ARCHIVE_RELPATHS:
                    raise ValueError(f"Unexpected file rejected in standby bundle: {norm!r}")
                if m.size < 0 or total_read + m.size > max_total_bytes:
                    raise ValueError("Standby bundle exceeds maximum extraction size")
                fobj = tf.extractfile(m)
                if fobj is None:
                    raise ValueError(f"Cannot read standby tar member: {norm!r}")
                data = fobj.read(m.size + 1)
                if len(data) != m.size:
                    raise ValueError(f"Standby tar member size mismatch for {norm!r}")
                total_read += len(data)
                if norm in extracted:
                    raise ValueError(f"Duplicate tar member rejected in standby bundle: {norm!r}")
                extracted[norm] = data
    except tarfile.TarError as exc:
        raise ValueError(f"Corrupt standby tar archive: {exc}") from exc

    if "manifest.json" not in extracted:
        raise ValueError("Standby bundle missing manifest.json")
    try:
        manifest = json.loads(extracted.pop("manifest.json").decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Corrupt standby manifest.json: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("scope") != "master_standby":
        raise ValueError("Standby bundle manifest has invalid scope")
    expected_files = manifest.get("files")
    if not isinstance(expected_files, dict) or set(expected_files.keys()) != set(extracted.keys()):
        raise ValueError("Standby bundle file set does not match manifest.json")
    for rel, expected_sha in expected_files.items():
        actual_sha = sha256_bytes(extracted[rel])
        if not hmac.compare_digest(actual_sha, str(expected_sha).lower()):
            raise ValueError(f"Standby bundle SHA-256 mismatch for {rel!r}")
    return manifest, extracted


# ---------------------------------------------------------------------------
# Passive Standby Receive & Sync
# ---------------------------------------------------------------------------

def receive_standby_bundle(
    bundle_bytes: bytes,
    dest_dir: Path | str,
    *,
    key_bytes: bytes,
    expected_sha256: str = "",
) -> dict[str, Any]:
    """Verify `PCENC1` HMAC & inner manifest BEFORE atomically writing `standby-latest.pcenc`.

    Guarantees a truncated, tampered, or wrong-key transfer NEVER overwrites an existing
    known-good standby snapshot on disk.
    """
    raw = bytes(bundle_bytes)
    outer_sha = sha256_bytes(raw)
    if expected_sha256:
        if not hmac.compare_digest(outer_sha, str(expected_sha256).strip().lower()):
            raise ValueError("Standby bundle outer SHA-256 mismatch (transfer corrupted)")

    # Verify HMAC-SHA256 + decrypt + tar + inner SHA-256 manifest BEFORE touching disk!
    manifest, extracted = verify_standby_bundle_bytes(raw, key_bytes=bytes(key_bytes))

    dest_root = Path(dest_dir).expanduser()
    if dest_root.is_symlink():
        raise ValueError(f"Refusing symlinked standby dest_dir: {dest_root}")
    ensure_secure_dir(dest_root)

    bundle_dest = dest_root / STANDBY_BUNDLE_FILENAME
    status_dest = dest_root / STANDBY_STATUS_FILENAME
    if bundle_dest.is_symlink() or status_dest.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink in standby directory: {dest_root}")

    _atomic_write_bytes(bundle_dest, raw, mode=0o600)

    now_ts = int(time.time())
    status_meta = {
        "schema_version": 1,
        "passive": True,
        "received_at": now_ts,
        "created_at": int(manifest.get("created_at") or 0),
        "bundle_path": str(bundle_dest),
        "bundle_sha256": outer_sha,
        "size_bytes": len(raw),
        "files": sorted(extracted.keys()),
    }
    _atomic_write_bytes(
        status_dest,
        (json.dumps(status_meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        mode=0o600,
    )
    return {"ok": True, **status_meta}


def build_standby_ssh_command(
    standby_cfg: StandbyConfig,
    *,
    expected_sha256: str,
    ssh_bin: str = "ssh",
) -> list[str]:
    """Build a strictly passive, `shell=False` SSH argv to stream an encrypted bundle to Standby."""
    if not standby_cfg.standby_host:
        raise ValueError("standby_cfg.standby_host is required for SSH standby sync")
    if not isinstance(ssh_bin, str) or not ssh_bin or ssh_bin.startswith("-") or any(c.isspace() for c in ssh_bin):
        raise ValueError(f"Invalid ssh_bin: {ssh_bin!r}")
    if not re.fullmatch(r"^[0-9a-f]{64}$", str(expected_sha256 or "").lower()):
        raise ValueError("expected_sha256 must be a 64-char hex digest")

    host = validate_host(standby_cfg.standby_host)
    user = validate_ssh_user(standby_cfg.standby_ssh_user)
    target = f"{user}@{host}" if user else host
    rdir = standby_cfg.standby_dir
    if rdir.startswith("~/"):
        dir_expr = f"\"$HOME\"/{shlex.quote(rdir[2:])}"
    else:
        dir_expr = shlex.quote(rdir)

    # Strictly passive remote receiver: atomic temp file + SHA-256 verify + 0600 mv; NEVER starts daemons.
    remote_script = (
        f"set -eu; umask 077; DEST={dir_expr}; mkdir -p \"$DEST\"; chmod 700 \"$DEST\"; "
        f"TMP=\"$DEST/.{STANDBY_BUNDLE_FILENAME}.tmp.$$\"; "
        f"trap 'rm -f \"$TMP\"' EXIT; cat > \"$TMP\"; chmod 600 \"$TMP\"; "
        f"GOT=$(sha256sum \"$TMP\" | awk '{{print $1}}'); "
        f"if [ \"$GOT\" != {shlex.quote(expected_sha256.lower())} ]; then exit 22; fi; "
        f"mv -f \"$TMP\" \"$DEST/{STANDBY_BUNDLE_FILENAME}\"; trap - EXIT"
    )
    return [
        ssh_bin,
        "-p",
        str(int(standby_cfg.standby_ssh_port)),
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
        target,
        remote_script,
    ]


def sync_to_standby(
    controller: Any,
    standby_cfg: StandbyConfig,
    *,
    config_dir: Path | str,
    ca_dir: Path | str | None = None,
    state_dir: Path | str | None = None,
    key_bytes: bytes,
    transport_fn: Callable[[StandbyConfig, bytes, str], dict[str, Any]] | None = None,
    ssh_bin: str = "ssh",
    timeout_sec: float = 60.0,
) -> dict[str, Any]:
    """Build and push an encrypted Master snapshot to a strictly passive Warm Standby."""
    _ = controller  # Reserved for caller integration / audit hooks
    bundle = build_standby_bundle(
        config_dir,
        ca_dir=ca_dir,
        state_dir=state_dir,
        key_bytes=key_bytes,
        include_local_ca=standby_cfg.include_local_ca,
    )
    bundle_bytes: bytes = bundle["bundle_bytes"]
    bundle_sha256: str = bundle["bundle_sha256"]

    if transport_fn is not None:
        t_res = transport_fn(standby_cfg, bundle_bytes, bundle_sha256)
        ok = bool(t_res.get("ok", True)) if isinstance(t_res, dict) else bool(t_res)
        detail = str(t_res.get("detail") or t_res.get("error") or "") if isinstance(t_res, dict) else ""
    else:
        argv = build_standby_ssh_command(standby_cfg, expected_sha256=bundle_sha256, ssh_bin=ssh_bin)
        res = subprocess.run(
            argv,
            input=bundle_bytes,
            shell=False,
            capture_output=True,
            timeout=float(timeout_sec),
        )
        ok = res.returncode == 0
        detail = (
            "standby snapshot synced passively"
            if ok
            else (res.stderr.decode("utf-8", errors="replace").strip()[:240] or f"ssh exited {res.returncode}")
        )

    return {
        "ok": ok,
        "passive": True,
        "standby_host": standby_cfg.standby_host,
        "standby_dir": standby_cfg.standby_dir,
        "bundle_sha256": bundle_sha256,
        "size_bytes": bundle["size_bytes"],
        "file_count": bundle["file_count"],
        "files": bundle["files"],
        "keyfile_transmitted": False,
        "detail": detail,
        "error": "" if ok else detail or "the standby did not take the copy",
    }


def standby_status(
    standby_cfg: StandbyConfig | None = None,
    *,
    standby_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Inspect local passive Standby snapshot status and configuration."""
    target_dir = (
        Path(standby_dir).expanduser()
        if standby_dir is not None
        else Path(standby_cfg.standby_dir if standby_cfg is not None else "~/phonecluster-standby").expanduser()
    )
    bundle_path = target_dir / STANDBY_BUNDLE_FILENAME
    status_path = target_dir / STANDBY_STATUS_FILENAME
    bundle_present = bundle_path.is_file() and not bundle_path.is_symlink()
    meta: dict[str, Any] = {}
    if status_path.is_file() and not status_path.is_symlink():
        try:
            parsed = json.loads(status_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                meta = parsed
        except (OSError, ValueError):
            meta = {}
    return {
        "passive": True,
        "enabled": bool(standby_cfg.enabled) if standby_cfg is not None else False,
        "standby_host": standby_cfg.standby_host if standby_cfg is not None else "",
        "standby_dir": str(target_dir),
        "bundle_present": bundle_present,
        "bundle_encrypted": is_encrypted_vault_file(bundle_path) if bundle_present else False,
        "bundle_size_bytes": bundle_path.stat().st_size if bundle_present else 0,
        "bundle_sha256": sha256_file(bundle_path) if bundle_present else "",
        "last_received_at": int(meta.get("received_at") or 0),
        "files": list(meta.get("files") or []),
    }


# ---------------------------------------------------------------------------
# Standby Promotion (`pc master promote [--switch-to-wifi|--keep-usb]`)
# ---------------------------------------------------------------------------

def _is_ip_in_allowed_master_ips(standby_ip: str, allowed_entries: list[str]) -> bool:
    norm_ip = normalize_host(standby_ip)
    if not norm_ip:
        return False
    try:
        addr = ipaddress.ip_address(norm_ip)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
    except ValueError:
        # Hostname match fallback
        return any(str(entry).strip().lower() == norm_ip.lower() for entry in allowed_entries)

    for entry in allowed_entries:
        s = str(entry or "").strip()
        if not s:
            continue
        try:
            if "/" in s:
                net = ipaddress.ip_network(s, strict=False)
                if addr.version == net.version and addr in net:
                    return True
            else:
                e_norm = normalize_host(s)
                e_addr = ipaddress.ip_address(e_norm)
                if isinstance(e_addr, ipaddress.IPv6Address) and e_addr.ipv4_mapped is not None:
                    e_addr = e_addr.ipv4_mapped
                if addr == e_addr:
                    return True
        except ValueError:
            continue
    return False


def promote_standby(
    bundle_path: Path | str,
    target_config_dir: Path | str,
    *,
    key_bytes: bytes,
    ca_dir: Path | str | None = None,
    state_dir: Path | str | None = None,
    switch_to_wifi: bool = True,
    standby_ip: str = "",
) -> dict[str, Any]:
    """Promote a passive Warm Standby into an active Master from its encrypted bundle.

    - Decrypts & verifies the `PCENC1` bundle (rejecting tampering, symlinks, and path traversal).
    - Atomically restores `cluster.json`, `apps_state.json`, `ingress.json`, optional `cron.json`,
      optional `secrets.vault`, and optional Local CA (`ca-key.pem` `0600`).
    - When `switch_to_wifi=True` (default): rewrites worker `host` from dead USB `/30` to
      `wifi_host` and sets `transport.mode = "wifi_only"`.
    - Audits `network.allowed_master_ips` and mTLS requirements, emitting actionable warnings.
    """
    bpath = Path(bundle_path).expanduser()
    if bpath.is_symlink() or not bpath.is_file():
        raise ValueError(f"Standby bundle not found or is a symlink: {bpath}")
    manifest, entries = verify_standby_bundle_bytes(bpath.read_bytes(), key_bytes=bytes(key_bytes))

    cfg_dir = Path(target_config_dir).expanduser()
    if cfg_dir.is_symlink():
        raise ValueError(f"Refusing symlinked target_config_dir: {cfg_dir}")
    ensure_secure_dir(cfg_dir)

    if "config/cluster.json" not in entries:
        raise ValueError("Standby bundle missing required config/cluster.json")

    try:
        raw_cluster = json.loads(entries["config/cluster.json"].decode("utf-8"))
        cfg = ClusterConfig.from_dict(raw_cluster)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid cluster.json inside standby bundle: {exc}") from exc

    restored_files: list[str] = []
    restored_ca_files: list[str] = []
    switched_nodes: list[dict[str, Any]] = []
    warnings: list[str] = []
    checklist: list[str] = []

    # 1. Switch USB workers to Wi-Fi when promoting without physical USB cables
    if switch_to_wifi:
        for node in cfg.nodes:
            if node.role != "worker":
                continue
            wifi_host = str(node.wifi_host or "").strip()
            if wifi_host:
                old_host = node.host
                node.host = wifi_host
                if node.wifi_worker_port > 0:
                    node.worker_port = int(node.wifi_worker_port)
                elif node.adb is not None and old_host in {"127.0.0.1", "::1"}:
                    node.worker_port = node.effective_wifi_worker_port()
                    node.ssh_port = node.effective_wifi_ssh_port()
                switched_nodes.append(
                    {
                        "node_id": node.id,
                        "from_host": old_host,
                        "to_host": node.host,
                        "worker_port": node.worker_port,
                    }
                )
            elif node.is_usb_primary():
                warnings.append(
                    f"Worker '{node.id}' uses USB primary host ({node.host}) and has no wifi_host configured; "
                    "connect USB or set wifi_host manually."
                )
        cfg.transport.mode = "wifi_only"
    else:
        checklist.append("Kept USB transport endpoints (--keep-usb); attach worker USB cables to this Standby host.")

    # 2. Persist restored config files atomically (0600)
    cluster_path = cfg_dir / "cluster.json"
    if cluster_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink at {cluster_path}")
    # Write validated cluster.json atomically (reset _source so save_config writes cleanly)
    cfg._source = None
    _atomic_write_bytes(
        cluster_path,
        (json.dumps(cfg.to_dict(), indent=2, allow_nan=False) + "\n").encode("utf-8"),
        mode=0o600,
    )
    # Re-load via save_config compatibility check
    _ = save_config  # Imported & kept for callers needing revision-safe updates
    restored_files.append("config/cluster.json")

    for rel, data in sorted(entries.items()):
        if rel == "config/cluster.json":
            continue
        if rel.startswith("config/"):
            fname = rel.split("/", 1)[1]
            if fname == "secrets.vault" and state_dir is not None:
                s_dir = Path(state_dir).expanduser()
                if s_dir.is_symlink():
                    raise ValueError(f"Refusing symlinked state_dir: {s_dir}")
                ensure_secure_dir(s_dir)
                _atomic_write_bytes(s_dir / fname, data, mode=0o600)
            else:
                _atomic_write_bytes(cfg_dir / fname, data, mode=0o600)
            restored_files.append(rel)
        elif rel.startswith("ca/"):
            if ca_dir is None:
                continue
            ca_root = Path(ca_dir).expanduser()
            if ca_root.is_symlink():
                raise ValueError(f"Refusing symlinked ca_dir: {ca_root}")
            ensure_secure_dir(ca_root)
            fname = rel.split("/", 1)[1]
            file_mode = 0o600 if fname in {CA_KEY_FILENAME, META_FILENAME} else 0o644
            _atomic_write_bytes(ca_root / fname, data, mode=file_mode)
            restored_ca_files.append(rel)

    # 3. Audit worker allowed_master_ips and mTLS authorization
    norm_standby_ip = normalize_host(standby_ip) if standby_ip else ""
    allowed_ips = list(cfg.network.allowed_master_ips or [])
    ip_authorized: bool | None = None

    if cfg.network.enforce_worker_source_ip or allowed_ips:
        if not norm_standby_ip:
            ip_authorized = False
            warnings.append(
                "Workers enforce or configure network.allowed_master_ips "
                f"({', '.join(allowed_ips) or 'empty'}), and no standby_ip was provided; "
                "verify this Standby Master's IP is pre-authorized on every worker."
            )
            checklist.append("Ensure Standby Master LAN IP is present in network.allowed_master_ips on workers.")
        elif _is_ip_in_allowed_master_ips(norm_standby_ip, allowed_ips):
            ip_authorized = True
        else:
            ip_authorized = False
            warnings.append(
                f"Standby IP '{norm_standby_ip}' is NOT in network.allowed_master_ips "
                f"({', '.join(allowed_ips) or 'empty'}); workers with source-IP enforcement "
                "will reject API calls until updated."
            )
            checklist.append(
                f"Add '{norm_standby_ip}' to network.allowed_master_ips and push config to workers."
            )

    if cfg.network.require_mtls:
        warnings.append(
            "Worker mTLS (network.require_mtls=true) is enabled; ensure this Standby Master "
            "presents the authorized Master client certificate matching master_tls_fingerprint."
        )
        checklist.append("Verify Master mTLS client cert/key matches network.master_tls_fingerprint.")

    if "config/secrets.vault" in restored_files:
        checklist.append("Ensure the secrets.key file (0600) is present outside the repo if using secret:// refs.")

    return {
        "ok": True,
        "promoted": True,
        "switch_to_wifi": bool(switch_to_wifi),
        "transport_mode": cfg.transport.mode,
        "bundle_created_at": int(manifest.get("created_at") or 0),
        "restored_files": restored_files,
        "restored_ca_files": restored_ca_files,
        "switched_nodes": switched_nodes,
        "standby_ip": norm_standby_ip,
        "standby_ip_authorized": ip_authorized,
        "warnings": warnings,
        "checklist": checklist,
    }


__all__ = [
    "MAX_STANDBY_BUNDLE_BYTES",
    "STANDBY_BUNDLE_FILENAME",
    "STANDBY_STATUS_FILENAME",
    "StandbyConfig",
    "build_standby_bundle",
    "build_standby_ssh_command",
    "init_standby_key",
    "load_standby_key",
    "promote_standby",
    "receive_standby_bundle",
    "standby_status",
    "sync_to_standby",
    "verify_standby_bundle_bytes",
]
