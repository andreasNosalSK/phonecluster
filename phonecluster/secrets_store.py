"""Encrypted App Secret Store & Snap-Docker-Safe Secret Injection (`pc secrets`).

Provides operator-managed application secrets referenced via `secret://<name>`
(distinct from `phonecluster.appsecrets`'s deterministic `{{secret:<label>}}`
placeholders, which are left completely untouched):

- Encrypted at rest in `<state_dir>/secrets.vault` (`0600`) using `state_vault`'s
  `PCENC1` Encrypt-then-MAC envelope with an external `0600` keyfile outside the git repo.
- Master-only resolution: `apps_state.json`, `services.json`, `GET /api/apps`, and
  `pc stack export` store ONLY `secret://<name>` references, never plaintext values.
- Tier 3 Snap Docker safe injection: bare `-e KEY` flags + subprocess `env=`
  (ZERO `=VALUE` in `argv` and ZERO `--env-file /run/...` files blocked by Snap AppArmor).
- Tier 2 ephemeral `tmpfs` injection under `$XDG_RUNTIME_DIR/phonecluster/secrets/<app>.env`
  (`0600`, symlink-refusing) with deterministic post-reboot `needs_secret_hydration`
  reconciliation over pinned TLS.
- Secret rotation explicitly recreates affected Tier 3 containers (never `docker restart`).

Zero external dependencies (Python 3.9+ stdlib only). Non-root safe (unprivileged).
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any, Callable

from .config import ENV_KEY_RE, exclusive_file_lock, validate_app_name
from .state_vault import (
    _atomic_write_bytes,
    _default_repo_root,
    _is_same_or_under,
    decrypt_vault_bytes,
    encrypt_vault_bytes,
    ensure_secure_dir,
    init_vault_keyfile,
    is_encrypted_vault_file,
    sha256_bytes,
    validate_vault_keyfile,
)

SECRET_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SECRET_REF_PREFIX = "secret://"
SECRET_REF_RE = re.compile(r"^secret://([A-Za-z0-9._-]{1,64})$")

DEFAULT_SECRETS_VAULT_FILENAME = "secrets.vault"
DEFAULT_SECRETS_KEY_PATH = Path("~/.local/share/phonecluster/secrets.key")
MAX_SECRET_VALUE_BYTES = 64 * 1024
MAX_SECRETS_COUNT = 512
MAX_METADATA_KEYS = 16


# ---------------------------------------------------------------------------
# Validation & Reference Helpers
# ---------------------------------------------------------------------------

def validate_secret_name(name: str) -> str:
    """Validate an operator secret name (`^[A-Za-z0-9._-]{1,64}$`, rejecting traversal)."""
    if not isinstance(name, str):
        raise ValueError("Secret name must be a string")
    clean = name.strip()
    if not clean or not SECRET_NAME_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid secret name {name!r} (must match ^[A-Za-z0-9._-]{{1,64}}$)"
        )
    if clean in {".", ".."} or ".." in clean:
        raise ValueError(f"Invalid secret name {name!r}: '..' is not allowed")
    return clean


def parse_secret_ref(value: Any) -> str | None:
    """Return the validated `<name>` if `value` is a `secret://<name>` ref, else `None`.

    Leaves `{{secret:<label>}}` placeholders untouched for `phonecluster.appsecrets`.
    """
    if not isinstance(value, str):
        return None
    m = SECRET_REF_RE.fullmatch(value)
    if not m:
        return None
    try:
        return validate_secret_name(m.group(1))
    except ValueError:
        return None


def is_secret_ref(value: Any) -> bool:
    """Return True iff `value` is a valid `secret://<name>` reference."""
    return parse_secret_ref(value) is not None


def extract_secret_refs(env_map: Mapping[str, Any] | None) -> dict[str, str]:
    """Return `{env_key: secret_name}` for all entries whose value is `secret://<name>`."""
    if not isinstance(env_map, Mapping):
        return {}
    refs: dict[str, str] = {}
    for raw_k, raw_v in env_map.items():
        sec_name = parse_secret_ref(raw_v)
        if sec_name is not None:
            refs[str(raw_k)] = sec_name
    return refs


def _validate_secret_value(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("Secret value must be a string")
    if not value:
        raise ValueError("Secret value cannot be empty")
    if "\x00" in value:
        raise ValueError("Secret value cannot contain NUL bytes")
    if len(value.encode("utf-8")) > MAX_SECRET_VALUE_BYTES:
        raise ValueError(f"Secret value exceeds maximum size ({MAX_SECRET_VALUE_BYTES} bytes)")
    return value


def _validate_metadata(metadata: Mapping[str, Any] | None) -> dict[str, Any]:
    if metadata is None:
        return {}
    if not isinstance(metadata, Mapping):
        raise ValueError("Secret metadata must be a mapping")
    if len(metadata) > MAX_METADATA_KEYS:
        raise ValueError(f"Secret metadata supports at most {MAX_METADATA_KEYS} keys")
    clean: dict[str, Any] = {}
    for k, v in metadata.items():
        ks = str(k or "").strip()
        if not ks or len(ks) > 64 or any(c in ks for c in ("\x00", "\n", "\r")):
            raise ValueError(f"Invalid metadata key: {k!r}")
        if v is None or isinstance(v, (bool, int, float)):
            clean[ks] = v
        elif isinstance(v, str):
            if "\x00" in v or len(v) > 512:
                raise ValueError(f"Invalid metadata value for key {ks!r}")
            clean[ks] = v
        else:
            raise ValueError(f"Unsupported metadata value type for key {ks!r}")
    return clean


def _secret_metadata_view(name: str, entry: Mapping[str, Any]) -> dict[str, Any]:
    """Build a strictly non-secret metadata view (NEVER includes plaintext `value`)."""
    return {
        "name": name,
        "version": int(entry.get("version") or 1),
        "created_at": int(entry.get("created_at") or 0),
        "updated_at": int(entry.get("updated_at") or 0),
        "sha256_prefix": str(entry.get("sha256_prefix") or ""),
        "metadata": dict(entry.get("metadata") or {}),
    }


def redact_env_map(
    env_map: Mapping[str, Any] | None,
    referenced_names: Mapping[str, str] | Collection[str] | None = None,
    *,
    secret_key_refs: Mapping[str, str] | None = None,
    plaintext_lookup: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a persistence/API-safe env map preserving `secret://<name>` references.

    Guarantees resolved secret values NEVER leak into `apps_state.json`, `services.json`,
    `GET /api/apps`, or `pc stack export`. Leaves `{{secret:<label>}}` untouched.
    """
    if not isinstance(env_map, Mapping):
        return {}
    key_to_ref: dict[str, str] = {}
    if isinstance(referenced_names, Mapping):
        for k, sec in referenced_names.items():
            key_to_ref[str(k)] = validate_secret_name(str(sec))
    if isinstance(secret_key_refs, Mapping):
        for k, sec in secret_key_refs.items():
            key_to_ref[str(k)] = validate_secret_name(str(sec))

    val_to_name: dict[str, str] = {}
    if isinstance(plaintext_lookup, Mapping):
        for sec_name, plain_val in plaintext_lookup.items():
            if isinstance(plain_val, str) and plain_val:
                val_to_name[plain_val] = str(sec_name)

    out: dict[str, str] = {}
    for raw_k, raw_v in env_map.items():
        k = str(raw_k)
        v = "" if raw_v is None else str(raw_v)
        if parse_secret_ref(v) is not None:
            out[k] = v
            continue
        if k in key_to_ref:
            out[k] = f"{SECRET_REF_PREFIX}{key_to_ref[k]}"
            continue
        if v and v in val_to_name:
            out[k] = f"{SECRET_REF_PREFIX}{val_to_name[v]}"
            continue
        out[k] = v
    return out


# ---------------------------------------------------------------------------
# Encrypted App Secrets Store (Master-only)
# ---------------------------------------------------------------------------

class EncryptedSecretsStore:
    """Master-side encrypted secret store backed by `PCENC1` `<state_dir>/secrets.vault`."""

    def __init__(
        self,
        state_dir: Path | str,
        *,
        key_path: Path | str | None = None,
        auto_init_key: bool = False,
        repo_root: Path | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._state_dir = Path(state_dir).expanduser().resolve()
        self._repo_root = (
            Path(repo_root).expanduser().resolve()
            if repo_root is not None
            else _default_repo_root()
        )
        self._auto_init_key = bool(auto_init_key)
        self._now_fn = now_fn or time.time

        if key_path is not None and str(key_path).strip():
            self._key_path = Path(key_path).expanduser()
        else:
            # Default keyfile outside the git repository
            candidate = self._state_dir / "secrets.key"
            if _is_same_or_under(candidate, self._repo_root):
                self._key_path = DEFAULT_SECRETS_KEY_PATH.expanduser()
            else:
                self._key_path = candidate

    @property
    def state_dir(self) -> Path:
        return self._state_dir

    @property
    def vault_path(self) -> Path:
        return self._state_dir / DEFAULT_SECRETS_VAULT_FILENAME

    @property
    def key_path(self) -> Path:
        return self._key_path

    def _lock_path(self) -> Path:
        ensure_secure_dir(self._state_dir)
        return self._state_dir / f".{DEFAULT_SECRETS_VAULT_FILENAME}.lock"

    def _load_key_bytes(self, *, allow_init: bool = False) -> bytes:
        kp = self._key_path
        if not kp.exists() and (allow_init and self._auto_init_key):
            init_vault_keyfile(str(kp), repo_root=self._repo_root, overwrite=False)
        resolved = validate_vault_keyfile(str(kp), repo_root=self._repo_root)
        return resolved.read_bytes()

    def _read_vault_locked(self, *, allow_init_key: bool = False) -> dict[str, Any]:
        vp = self.vault_path
        if vp.is_symlink():
            raise ValueError(f"Refusing symlinked secrets vault: {vp}")
        if not vp.exists():
            return {"schema_version": 1, "secrets": {}}
        if not is_encrypted_vault_file(vp):
            raise ValueError(f"Secrets vault '{vp}' is not a valid PCENC1 encrypted file")
        key_bytes = self._load_key_bytes(allow_init=allow_init_key)
        plain = decrypt_vault_bytes(vp.read_bytes(), key_bytes)
        try:
            data = json.loads(plain.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Corrupted secrets vault payload: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("secrets"), dict):
            raise ValueError("Malformed secrets vault structure")
        return data

    def _write_vault_locked(self, data: dict[str, Any]) -> None:
        ensure_secure_dir(self._state_dir)
        key_bytes = self._load_key_bytes(allow_init=True)
        raw_json = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
        encrypted = encrypt_vault_bytes(raw_json, key_bytes)
        _atomic_write_bytes(self.vault_path, encrypted, mode=0o600)

    def set_secret(
        self,
        name: str,
        value: str,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Store or update a secret in the encrypted vault. Returns metadata ONLY (never plaintext)."""
        clean_name = validate_secret_name(name)
        clean_val = _validate_secret_value(value)
        clean_meta = _validate_metadata(metadata)
        now_ts = int(self._now_fn())
        sha_prefix = sha256_bytes(clean_val.encode("utf-8"))[:12]

        with exclusive_file_lock(self._lock_path()):
            vault = self._read_vault_locked(allow_init_key=True)
            secrets_map = vault["secrets"]
            existing = secrets_map.get(clean_name)
            if existing is None and len(secrets_map) >= MAX_SECRETS_COUNT:
                raise ValueError(f"Secrets store limit reached ({MAX_SECRETS_COUNT} secrets)")
            if isinstance(existing, dict):
                version = int(existing.get("version") or 0) + 1
                created_at = int(existing.get("created_at") or now_ts)
                merged_meta = dict(existing.get("metadata") or {})
                merged_meta.update(clean_meta)
            else:
                version = 1
                created_at = now_ts
                merged_meta = clean_meta

            entry = {
                "value": clean_val,
                "version": version,
                "created_at": created_at,
                "updated_at": now_ts,
                "sha256_prefix": sha_prefix,
                "metadata": merged_meta,
            }
            secrets_map[clean_name] = entry
            self._write_vault_locked(vault)
            return _secret_metadata_view(clean_name, entry)

    def list_secrets(self) -> list[dict[str, Any]]:
        """List all stored secrets as metadata dicts ONLY (never plaintext values)."""
        with exclusive_file_lock(self._lock_path()):
            vault = self._read_vault_locked(allow_init_key=False)
            secrets_map = vault["secrets"]
            return [
                _secret_metadata_view(name, entry)
                for name, entry in sorted(secrets_map.items())
                if isinstance(entry, Mapping)
            ]

    def delete_secret(self, name: str) -> bool:
        """Delete a secret by name. Returns True if it existed and was removed."""
        clean_name = validate_secret_name(name)
        with exclusive_file_lock(self._lock_path()):
            if not self.vault_path.exists():
                return False
            vault = self._read_vault_locked(allow_init_key=False)
            secrets_map = vault["secrets"]
            if clean_name not in secrets_map:
                return False
            del secrets_map[clean_name]
            self._write_vault_locked(vault)
            return True

    def get_secret(self, name: str) -> str:
        """Internal Master-only secret resolution for deploy, hydration, or rotation."""
        clean_name = validate_secret_name(name)
        with exclusive_file_lock(self._lock_path()):
            vault = self._read_vault_locked(allow_init_key=False)
            entry = vault["secrets"].get(clean_name)
            if not isinstance(entry, Mapping) or "value" not in entry:
                raise KeyError(f"Secret '{clean_name}' not found")
            return str(entry["value"])

    def resolve_env_secrets(
        self,
        env_map: Mapping[str, Any] | None,
    ) -> tuple[dict[str, str], list[str]]:
        """Resolve ONLY `secret://<name>` values into a fresh transient dict.

        Returns `(resolved_env, sorted_referenced_secret_names)`.
        Leaves `{{secret:<label>}}` placeholders untouched for `phonecluster.appsecrets`.
        """
        if not isinstance(env_map, Mapping):
            return {}, []
        refs = extract_secret_refs(env_map)
        resolved = {str(k): ("" if v is None else str(v)) for k, v in env_map.items()}
        if not refs:
            return resolved, []

        needed_names = sorted(set(refs.values()))
        with exclusive_file_lock(self._lock_path()):
            vault = self._read_vault_locked(allow_init_key=False)
            secrets_map = vault["secrets"]
            values_by_name: dict[str, str] = {}
            for sec_name in needed_names:
                entry = secrets_map.get(sec_name)
                if not isinstance(entry, Mapping) or "value" not in entry:
                    raise KeyError(f"Secret '{sec_name}' not found in secrets store")
                values_by_name[sec_name] = str(entry["value"])

        for env_key, sec_name in refs.items():
            resolved[env_key] = values_by_name[sec_name]
        return resolved, needed_names

    def redact_env_map(
        self,
        env_map: Mapping[str, Any] | None,
        referenced_names: Mapping[str, str] | Collection[str] | None = None,
        *,
        secret_key_refs: Mapping[str, str] | None = None,
    ) -> dict[str, str]:
        """Preserve `secret://<name>` references and strip any plaintext values matching stored secrets."""
        plaintext_lookup: dict[str, str] = {}
        if referenced_names is not None and not isinstance(referenced_names, Mapping):
            names = [validate_secret_name(str(n)) for n in referenced_names]
            if names and self.vault_path.exists():
                with exclusive_file_lock(self._lock_path()):
                    vault = self._read_vault_locked(allow_init_key=False)
                    secrets_map = vault["secrets"]
                    for sec_name in names:
                        entry = secrets_map.get(sec_name)
                        if isinstance(entry, Mapping) and "value" in entry:
                            plaintext_lookup[sec_name] = str(entry["value"])
        return redact_env_map(
            env_map,
            referenced_names=referenced_names,
            secret_key_refs=secret_key_refs,
            plaintext_lookup=plaintext_lookup,
        )

    def _find_affected_apps(
        self,
        secret_name: str,
        apps_state: Mapping[str, Any],
    ) -> list[tuple[str, dict[str, Any], dict[str, str]]]:
        """Return `[(app_name, record, env_with_refs), ...]` for apps referencing `secret_name`."""
        target_ref = f"{SECRET_REF_PREFIX}{secret_name}"
        affected: list[tuple[str, dict[str, Any], dict[str, str]]] = []
        for app_name, rec in sorted(apps_state.items()):
            if not isinstance(rec, Mapping):
                continue
            env_map: dict[str, str] = {}
            for key in ("env", "env_overrides"):
                raw_env = rec.get(key)
                if isinstance(raw_env, Mapping):
                    for ek, ev in raw_env.items():
                        env_map[str(ek)] = "" if ev is None else str(ev)

            refs_in_env = extract_secret_refs(env_map)
            declared_refs = rec.get("secret_refs")
            has_ref = secret_name in refs_in_env.values() or target_ref in env_map.values()
            if isinstance(declared_refs, Mapping):
                for ek, sn in declared_refs.items():
                    if str(sn) == secret_name:
                        has_ref = True
                        env_map.setdefault(str(ek), target_ref)
            elif isinstance(declared_refs, (list, tuple, set)):
                if secret_name in [str(x) for x in declared_refs]:
                    has_ref = True

            if has_ref:
                affected.append((str(app_name), dict(rec), env_map))
        return affected

    def rotate_secret(
        self,
        name: str,
        new_value: str,
        *,
        controller: Any = None,
        apps_state: Mapping[str, Any] | None = None,
        config_path: Path | str | None = None,
        recreate_fn: Callable[[str, dict[str, Any], dict[str, str]], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Rotate a secret and recreate affected Tier 3 containers (or hydrate+restart Tier 2/1)."""
        clean_name = validate_secret_name(name)
        meta = self.set_secret(clean_name, new_value)

        state_map: Mapping[str, Any]
        if apps_state is not None:
            state_map = apps_state
        elif controller is not None and hasattr(controller, "apps"):
            state_map = controller.apps.load_apps_state(config_path=config_path)
        else:
            state_map = {}

        affected = self._find_affected_apps(clean_name, state_map)
        results: list[dict[str, Any]] = []
        recreated: list[str] = []
        all_ok = True

        for app_name, rec, ref_env in affected:
            resolved_env, _used_refs = self.resolve_env_secrets(ref_env)
            adapter = str(rec.get("adapter") or "")
            tier = int(rec.get("tier") or (3 if adapter == "tier3_docker" else 2))
            is_tier3 = adapter == "tier3_docker" or tier == 3
            expected_action = "recreate" if is_tier3 else "hydrate_and_restart"
            node_id = str(rec.get("node_id") or "")

            try:
                if recreate_fn is not None:
                    cb_res = recreate_fn(app_name, rec, resolved_env)
                    ok = bool(cb_res.get("ok", True)) if isinstance(cb_res, Mapping) else bool(cb_res)
                    detail = str(cb_res.get("detail") or cb_res.get("error") or "") if isinstance(cb_res, Mapping) else ""
                    action_used = str(cb_res.get("action") or expected_action) if isinstance(cb_res, Mapping) else expected_action
                elif controller is not None and node_id:
                    with controller.config_lock:
                        node = controller.config.get_node(node_id)
                    ref_keys = extract_secret_refs(ref_env)
                    secret_payload_env = (
                        {ek: resolved_env[ek] for ek in ref_keys if ek in resolved_env}
                        if ref_keys
                        else resolved_env
                    )
                    if is_tier3:
                        # Explicitly RECREATE the container with the rotated secret (never `docker restart`, which keeps old env!)
                        code, resp = controller.apps._worker_request(
                            node,
                            "POST",
                            f"/services/{app_name}/action",
                            payload={"action": "recreate", "env": secret_payload_env},
                            timeout_sec=120.0,
                        )
                    else:
                        code, resp = controller.apps._worker_request(
                            node,
                            "POST",
                            f"/services/{app_name}/hydrate-secrets",
                            payload={"env": secret_payload_env, "recreate": True, "restart": True},
                            timeout_sec=60.0,
                        )
                    ok = code == 200 and bool(resp.get("ok", True))
                    detail = str(resp.get("error") or resp.get("detail") or f"HTTP {code}")
                    action_used = expected_action
                else:
                    ok = False
                    detail = "No controller or recreate_fn provided to apply rotation"
                    action_used = expected_action
            except Exception as exc:
                ok = False
                detail = str(exc)
                action_used = expected_action

            if ok:
                recreated.append(app_name)
            else:
                all_ok = False
            results.append(
                {
                    "app": app_name,
                    "node_id": node_id,
                    "adapter": adapter,
                    "action": action_used,
                    "ok": ok,
                    "detail": detail,
                }
            )

        return {
            "ok": all_ok,
            "secret": meta,
            "affected_apps": [a[0] for a in affected],
            "recreated_apps": recreated,
            "results": results,
        }


# ---------------------------------------------------------------------------
# Snap-Docker-Safe & Argv-Safe Secret Injection Helpers
# ---------------------------------------------------------------------------

def build_tier3_docker_secret_flags(
    secret_env: Mapping[str, str],
    base_env: Mapping[str, str] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Build Snap-Docker-safe bare `-e KEY` flags + subprocess `env=` dictionary.

    Security invariants:
    - NEVER puts `KEY=VALUE` into `argv` (invisible to `ps` / `/proc/<pid>/cmdline`).
    - NEVER creates `--env-file /run/...` paths blocked by Snap Docker AppArmor confinement.
    """
    if not isinstance(secret_env, Mapping):
        raise ValueError("secret_env must be a mapping")
    flags: list[str] = []
    merged_env: dict[str, str] = dict(base_env) if base_env is not None else dict(os.environ)
    for raw_k in sorted(secret_env.keys()):
        k = str(raw_k)
        if not ENV_KEY_RE.fullmatch(k):
            raise ValueError(f"Invalid environment variable name: {k!r}")
        raw_v = secret_env[raw_k]
        if not isinstance(raw_v, str):
            raise ValueError(f"Secret env value for '{k}' must be a string")
        if "\x00" in raw_v:
            raise ValueError(f"Secret env value for '{k}' cannot contain NUL bytes")
        flags.extend(["-e", k])
        merged_env[k] = raw_v
    return flags, merged_env


def _is_path_on_tmpfs(path: Path, *, proc_mounts: Path = Path("/proc/mounts")) -> bool:
    """Best-effort check whether `path` resides on a tmpfs/ramfs mount via `/proc/mounts`."""
    try:
        resolved = str(path.resolve())
        mounts_text = proc_mounts.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    best_mp = ""
    best_fstype = ""
    for line in mounts_text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        mp, fstype = parts[1], parts[2]
        if resolved == mp or resolved.startswith(mp.rstrip("/") + "/"):
            if len(mp) > len(best_mp):
                best_mp = mp
                best_fstype = fstype
    return best_fstype in {"tmpfs", "ramfs"}


def _resolve_tier2_secrets_dir(runtime_dir: Path | str | None = None) -> Path:
    """Resolve the ephemeral `0700` Tier 2 secrets directory, refusing symlinks."""
    if runtime_dir is not None:
        base = Path(runtime_dir).expanduser()
        if base.is_symlink():
            raise ValueError(f"Refusing symlinked runtime_dir: {base}")
        secrets_dir = base / "phonecluster" / "secrets"
    else:
        xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        base_candidate: Path | None = None
        if xdg:
            p = Path(xdg)
            if p.is_absolute() and p.is_dir() and not p.is_symlink():
                base_candidate = p
        if base_candidate is None and hasattr(os, "getuid"):
            run_user = Path(f"/run/user/{os.getuid()}")
            if run_user.is_dir() and not run_user.is_symlink() and _is_path_on_tmpfs(run_user):
                base_candidate = run_user
        if base_candidate is None:
            raise RuntimeError(
                "No verified tmpfs $XDG_RUNTIME_DIR or /run/user/<uid> available for Tier 2 ephemeral secrets"
            )
        secrets_dir = base_candidate / "phonecluster" / "secrets"

    for part_path in (secrets_dir.parent, secrets_dir):
        if part_path.is_symlink():
            raise ValueError(f"Refusing symlink in ephemeral secrets path: {part_path}")
    return secrets_dir


def tier2_ephemeral_secret_env_path(
    app_name: str,
    *,
    runtime_dir: Path | str | None = None,
) -> Path:
    """Return the ephemeral `0600` `.env` path for a Tier 2 app."""
    clean_app = validate_app_name(app_name)
    return _resolve_tier2_secrets_dir(runtime_dir=runtime_dir) / f"{clean_app}.env"


def write_tier2_ephemeral_secret_env(
    app_name: str,
    secret_env: Mapping[str, str],
    *,
    runtime_dir: Path | str | None = None,
) -> Path:
    """Write an ephemeral `0600` secret env file under `$XDG_RUNTIME_DIR/phonecluster/secrets/<app>.env`.

    Refuses symlinks on both directory components and the target file.
    """
    clean_app = validate_app_name(app_name)
    if not isinstance(secret_env, Mapping):
        raise ValueError("secret_env must be a mapping")
    secrets_dir = _resolve_tier2_secrets_dir(runtime_dir=runtime_dir)
    ensure_secure_dir(secrets_dir.parent)
    ensure_secure_dir(secrets_dir)

    target = secrets_dir / f"{clean_app}.env"
    if target.is_symlink():
        raise ValueError(f"Refusing to write ephemeral secrets over symlink: {target}")

    lines: list[str] = []
    for raw_k in sorted(secret_env.keys()):
        k = str(raw_k)
        if not ENV_KEY_RE.fullmatch(k):
            raise ValueError(f"Invalid environment variable name: {k!r}")
        raw_v = secret_env[raw_k]
        if not isinstance(raw_v, str):
            raise ValueError(f"Secret env value for '{k}' must be a string")
        if any(c in raw_v for c in ("\x00", "\n", "\r")):
            raise ValueError(f"Tier 2 ephemeral env value for '{k}' cannot contain NUL or newline characters")
        lines.append(f"{k}={raw_v}\n")

    payload = "".join(lines).encode("utf-8")
    _atomic_write_bytes(target, payload, mode=0o600)
    return target


def cleanup_tier2_ephemeral_secret_env(
    app_name: str,
    *,
    runtime_dir: Path | str | None = None,
) -> bool:
    """Remove an ephemeral Tier 2 secret env file if present (refuses symlinks)."""
    clean_app = validate_app_name(app_name)
    secrets_dir = _resolve_tier2_secrets_dir(runtime_dir=runtime_dir)
    target = secrets_dir / f"{clean_app}.env"
    if target.is_symlink():
        raise ValueError(f"Refusing to unlink symlink at ephemeral secret path: {target}")
    if not target.exists():
        return False
    target.unlink()
    return True


# ---------------------------------------------------------------------------
# Deterministic Post-Reboot Secret Hydration Hooks (Worker + Master)
# ---------------------------------------------------------------------------

def _service_declares_secrets(svc: Mapping[str, Any]) -> bool:
    refs = svc.get("secret_refs")
    if isinstance(refs, Mapping) and bool(refs):
        return True
    if isinstance(refs, (list, tuple, set)) and any(str(x).strip() for x in refs):
        return True
    if extract_secret_refs(svc.get("env")):
        return True
    manifest = svc.get("manifest")
    if isinstance(manifest, Mapping) and extract_secret_refs(manifest.get("env_defaults")):
        return True
    return False


def collect_worker_needs_secret_hydration(
    services: list[dict[str, Any]],
    *,
    runtime_dir: Path | str | None = None,
) -> list[str]:
    """Worker `/health` collector listing apps needing Master secret re-hydration after reboot.

    Returns a sorted, deduplicated list of managed app names that either:
    - explicitly set `needs_secret_hydration=True`, OR
    - declare `secret_refs` / `secret://` env entries and have a missing ephemeral `tmpfs`
      secret file (Tier 2/1) or are not running after reboot (Tier 3).
    """
    needed: set[str] = set()
    secrets_dir: Path | None = None
    try:
        secrets_dir = _resolve_tier2_secrets_dir(runtime_dir=runtime_dir)
    except (RuntimeError, ValueError):
        secrets_dir = None

    for svc in services or []:
        if not isinstance(svc, Mapping):
            continue
        raw_name = str(svc.get("name") or "").strip()
        if not raw_name:
            continue
        if str(svc.get("desired_state") or "running").strip().lower() == "stopped":
            continue
        if bool(svc.get("needs_secret_hydration", False)):
            needed.add(raw_name)
            continue
        if not _service_declares_secrets(svc):
            continue

        adapter = str(svc.get("adapter") or "tier2_debian").strip()
        status = str(svc.get("status") or "").strip().lower()
        if adapter == "tier3_docker":
            if status != "running":
                needed.add(raw_name)
            continue

        # Tier 2 / Tier 1: verify ephemeral tmpfs secret file exists and is a regular file
        if secrets_dir is None:
            needed.add(raw_name)
            continue
        try:
            clean_name = validate_app_name(raw_name)
        except ValueError:
            continue
        env_path = secrets_dir / f"{clean_name}.env"
        try:
            st = env_path.lstat()
            if not stat.S_ISREG(st.st_mode):
                needed.add(raw_name)
        except OSError:
            needed.add(raw_name)

    return sorted(needed)


def reconcile_secret_hydration(
    controller: Any,
    snapshots: list[Any],
    store: EncryptedSecretsStore,
    *,
    apps_state: Mapping[str, Any] | None = None,
    config_path: Path | str | None = None,
    hydrate_fn: Callable[[Any, str, dict[str, str], dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Master reconciler: re-pushes resolved secrets over pinned TLS for rebooted workers."""
    if apps_state is not None:
        state_map: Mapping[str, Any] = apps_state
    elif controller is not None and hasattr(controller, "apps"):
        state_map = controller.apps.load_apps_state(config_path=config_path)
    else:
        state_map = {}

    hydrated: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    checked_nodes = 0

    for snap in snapshots or []:
        if not getattr(snap, "online", False):
            continue
        checked_nodes += 1
        health = getattr(snap, "health", None)
        if not isinstance(health, Mapping):
            continue
        pending = health.get("needs_secret_hydration")
        if not isinstance(pending, list) or not pending:
            continue
        node = getattr(snap, "node", None)
        node_id = str(getattr(node, "id", "") or health.get("node_id") or "")

        for raw_app in pending:
            app_name = str(raw_app or "").strip()
            if not app_name:
                continue
            rec = state_map.get(app_name)
            if not isinstance(rec, Mapping):
                skipped.append({"node_id": node_id, "app": app_name, "reason": "not_in_apps_state"})
                continue
            if not node_id or rec.get("node_id") != node_id:  # the phone wrote this list: it may ask for its own apps only
                skipped.append({"node_id": node_id, "app": app_name, "reason": "app_runs_on_another_node"})
                continue

            env_map: dict[str, str] = {}
            for key in ("env", "env_overrides"):
                raw_env = rec.get(key)
                if isinstance(raw_env, Mapping):
                    for ek, ev in raw_env.items():
                        env_map[str(ek)] = "" if ev is None else str(ev)
            declared_refs = rec.get("secret_refs")
            if isinstance(declared_refs, Mapping):
                for ek, sn in declared_refs.items():
                    env_map.setdefault(str(ek), f"{SECRET_REF_PREFIX}{sn}")

            try:
                resolved_env, used_refs = store.resolve_env_secrets(env_map)
            except (KeyError, ValueError, OSError) as exc:
                failed.append({"node_id": node_id, "app": app_name, "error": str(exc)})
                continue

            if not used_refs:
                skipped.append({"node_id": node_id, "app": app_name, "reason": "no_secret_refs"})
                continue

            try:
                if hydrate_fn is not None:
                    cb_res = hydrate_fn(node, app_name, resolved_env, dict(rec))
                    ok = bool(cb_res.get("ok", True)) if isinstance(cb_res, Mapping) else bool(cb_res)
                    detail = str(cb_res.get("detail") or cb_res.get("error") or "") if isinstance(cb_res, Mapping) else ""
                elif controller is not None and node is not None:
                    code, resp = controller.apps._worker_request(
                        node,
                        "POST",
                        f"/services/{app_name}/hydrate-secrets",
                        payload={"env": resolved_env, "start": True},
                        timeout_sec=60.0,
                    )
                    ok = code == 200 and bool(resp.get("ok", True))
                    detail = str(resp.get("error") or resp.get("detail") or f"HTTP {code}")
                else:
                    ok = False
                    detail = "No controller or hydrate_fn available"
            except Exception as exc:
                ok = False
                detail = str(exc)

            entry = {
                "node_id": node_id,
                "app": app_name,
                "secret_refs": used_refs,
                "detail": detail,
            }
            if ok:
                hydrated.append(entry)
            else:
                failed.append(entry)

    return {
        "ok": len(failed) == 0,
        "checked_nodes": checked_nodes,
        "hydrated": hydrated,
        "failed": failed,
        "skipped": skipped,
    }


__all__ = [
    "DEFAULT_SECRETS_KEY_PATH",
    "DEFAULT_SECRETS_VAULT_FILENAME",
    "EncryptedSecretsStore",
    "SECRET_NAME_RE",
    "SECRET_REF_PREFIX",
    "SECRET_REF_RE",
    "build_tier3_docker_secret_flags",
    "cleanup_tier2_ephemeral_secret_env",
    "collect_worker_needs_secret_hydration",
    "extract_secret_refs",
    "is_secret_ref",
    "parse_secret_ref",
    "reconcile_secret_hydration",
    "redact_env_map",
    "tier2_ephemeral_secret_env_path",
    "validate_secret_name",
    "write_tier2_ephemeral_secret_env",
]
