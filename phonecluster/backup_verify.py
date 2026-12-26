"""Backup Integrity Verification & Off-Site Sync (`pc backup verify` / `pc backup sync`).

Verifies `.tar.gz`/`.tgz`/`.tar` AND `PCENC1` encrypted vault archives:
- SHA-256 verification (expected digest and embedded `manifest.json` file hashes)
- Strict tar member validation (blocks absolute paths, `..`, symlinks, hardlinks, devices/FIFOs)
- Bounded extraction of `.db`/`.sqlite`/`.sqlite3` files into a private `0700` temp dir for
  Python stdlib `sqlite3` `PRAGMA integrity_check`
- Off-site sync via `rclone` or `sftp` with strict `shell=False` argv construction,
  `0600` config/key file validation, secrets ONLY via `env=` or `0600` files (never `argv`),
  and automatic secret redaction from previews and outputs.

Zero pip dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import hmac
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tarfile
import tempfile
import zlib
from pathlib import Path
from typing import Any, Callable

from .log_stream import redact_log_line
from .state_vault import (
    VAULT_ENC_MAGIC,
    UntrustedTar,
    decrypt_vault_bytes,
    is_encrypted_vault_file,
    sha256_bytes,
    sha256_file,
)

MAX_VERIFY_EXTRACT_BYTES = 256 * 1024 * 1024  # 256 MiB total cap
MAX_SQLITE_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB per SQLite DB cap
MAX_TAR_MEMBERS = 5000
_SQLITE_SUFFIXES: tuple[str, ...] = (".db", ".sqlite", ".sqlite3")
_ARCHIVE_SUFFIXES: tuple[str, ...] = (".tar.gz.pcenc", ".tar.gz", ".tgz", ".tar")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RCLONE_DEST_RE = re.compile(r"^[A-Za-z0-9._-]+:[A-Za-z0-9._/@+-]*$")
_SFTP_DEST_RE = re.compile(r"^([A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+(:[A-Za-z0-9._/@+-]*)?$")
VALID_SYNC_BACKENDS = frozenset({"rclone", "sftp"})


def _validate_tar_member_path(raw_name: str, *, is_dir: bool = False) -> str:
    """Validate a tar member path and reject absolute, backslash, NUL, or `..` traversal paths."""
    name = str(raw_name or "")
    if is_dir and name.endswith("/"):
        name = name.rstrip("/")
    if not name:
        if is_dir:
            return ""
        raise ValueError("Empty tar member name rejected")
    if "\x00" in name or "\n" in name or "\r" in name:
        raise ValueError(f"Control character in tar member path rejected: {raw_name!r}")
    if name.startswith("/") or "\\" in name or ":" in name.split("/", 1)[0]:
        raise ValueError(f"Absolute or unsafe tar member path rejected: {raw_name!r}")
    parts = name.split("/")
    cleaned_parts: list[str] = []
    for idx, part in enumerate(parts):
        if part == "..":
            raise ValueError(f"Path traversal ('..') in tar member rejected: {raw_name!r}")
        if part == ".":
            if idx == 0 and len(parts) > 1:
                continue
            if is_dir and len(parts) == 1:
                return ""
            raise ValueError(f"Unsafe relative segment '.' in tar member rejected: {raw_name!r}")
        if part == "":
            raise ValueError(f"Empty path segment in tar member rejected: {raw_name!r}")
        cleaned_parts.append(part)
    return "/".join(cleaned_parts)


def _check_sqlite_integrity(db_path: Path) -> tuple[bool, list[str]]:
    """Run `PRAGMA integrity_check` on `db_path` and ensure the connection is closed."""
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(str(db_path))
        cur = conn.execute("PRAGMA integrity_check")
        rows = [str(r[0]) for r in cur.fetchall()]
        cur.close()
        ok = rows == ["ok"]
        return ok, rows
    except sqlite3.DatabaseError as exc:
        return False, [f"sqlite error: {exc}"]
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def verify_backup_archive(
    archive_path: Path | str,
    *,
    expected_sha256: str | None = None,
    key_bytes: bytes | None = None,
    max_total_bytes: int = MAX_VERIFY_EXTRACT_BYTES,
    max_sqlite_bytes: int = MAX_SQLITE_FILE_BYTES,
) -> dict[str, Any]:
    """Verify archive checksum, tar safety, manifest hashes, and SQLite `PRAGMA integrity_check`."""
    path = Path(archive_path)
    errors: list[str] = []
    path_errors: list[str] = []
    sqlite_errors: list[str] = []
    sqlite_checked: list[str] = []
    sqlite_details: list[dict[str, Any]] = []
    manifest_verified: bool | None = None

    if path.is_symlink() or not path.is_file():
        msg = f"Archive does not exist, is not a regular file, or is a symlink: {path}"
        return {
            "ok": False,
            "archive_path": str(path),
            "sha256": "",
            "encrypted": False,
            "file_count": 0,
            "manifest_verified": None,
            "sqlite_checked": [],
            "sqlite_details": [],
            "sqlite_errors": [],
            "path_errors": [msg],
            "errors": [msg],
        }

    actual_sha = sha256_file(path)
    if expected_sha256 is not None:
        clean_exp = str(expected_sha256).strip().lower()
        if not _SHA256_HEX_RE.fullmatch(clean_exp):
            errors.append(f"Invalid expected_sha256 format: {expected_sha256!r}")
        elif not hmac.compare_digest(actual_sha.lower(), clean_exp):
            errors.append(f"Archive SHA-256 mismatch: expected {clean_exp}, got {actual_sha}")

    raw_bytes = path.read_bytes()
    encrypted = is_encrypted_vault_file(path) or path.name.endswith(".pcenc") or raw_bytes.startswith(VAULT_ENC_MAGIC)
    plain_bytes = raw_bytes
    if encrypted:
        if key_bytes is None:
            errors.append(f"Encrypted archive '{path.name}' requires key_bytes for verification")
            return {
                "ok": False,
                "archive_path": str(path),
                "sha256": actual_sha,
                "encrypted": True,
                "file_count": 0,
                "manifest_verified": False,
                "sqlite_checked": [],
                "sqlite_details": [],
                "sqlite_errors": [],
                "path_errors": [],
                "errors": errors,
            }
        try:
            plain_bytes = decrypt_vault_bytes(raw_bytes, key_bytes)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
            errors.append(f"Decryption/HMAC verification failed: {exc}")
            return {
                "ok": False,
                "archive_path": str(path),
                "sha256": actual_sha,
                "encrypted": True,
                "file_count": 0,
                "manifest_verified": False,
                "sqlite_checked": [],
                "sqlite_details": [],
                "sqlite_errors": [],
                "path_errors": [],
                "errors": errors,
            }

    file_hashes: dict[str, str] = {}
    sqlite_blobs: list[tuple[str, bytes]] = []
    manifest_raw: bytes | None = None
    total_read = 0

    try:
        with UntrustedTar(plain_bytes, max_total_bytes=max_total_bytes) as tf:
            for count, m in enumerate(tf, start=1):
                if count > MAX_TAR_MEMBERS:
                    errors.append(f"Archive has too many members (more than {MAX_TAR_MEMBERS})")
                    break
                if m.issym() or m.islnk() or m.isdev() or m.isfifo() or m.ischr() or m.isblk():
                    msg = f"Unsafe tar member type (symlink/hardlink/device/FIFO) rejected: {m.name!r}"
                    path_errors.append(msg)
                    errors.append(msg)
                    continue
                if m.isdir():
                    try:
                        _validate_tar_member_path(m.name, is_dir=True)
                    except ValueError as exc:
                        path_errors.append(str(exc))
                        errors.append(str(exc))
                    continue
                if not m.isreg() or m.issparse():
                    msg = f"Unsupported tar member type rejected: {m.name!r}"
                    path_errors.append(msg)
                    errors.append(msg)
                    continue
                try:
                    norm = _validate_tar_member_path(m.name, is_dir=False)
                except ValueError as exc:
                    path_errors.append(str(exc))
                    errors.append(str(exc))
                    continue

                if m.size < 0 or total_read + m.size > max_total_bytes:
                    errors.append(f"Archive exceeds maximum allowed extraction size ({max_total_bytes} bytes)")
                    break
                if norm in file_hashes or (norm == "manifest.json" and manifest_raw is not None):
                    msg = f"Duplicate tar member rejected: {norm!r}"
                    path_errors.append(msg)
                    errors.append(msg)
                    continue

                fobj = tf.extractfile(m)
                if fobj is None:
                    errors.append(f"Unable to read regular tar member: {norm!r}")
                    continue
                try:
                    data = fobj.read(m.size + 1)
                finally:
                    fobj.close()
                if len(data) != m.size:
                    errors.append(f"Member size mismatch for {norm!r}")
                    continue
                total_read += len(data)

                if norm == "manifest.json":
                    manifest_raw = data
                else:
                    file_hashes[norm] = sha256_bytes(data)
                    if norm.lower().endswith(_SQLITE_SUFFIXES):
                        if len(data) > max_sqlite_bytes:
                            s_err = f"SQLite file {norm!r} exceeds size cap ({len(data)} > {max_sqlite_bytes})"
                            sqlite_errors.append(s_err)
                            errors.append(s_err)
                        else:
                            sqlite_blobs.append((norm, data))
    except (tarfile.TarError, EOFError, OSError, ValueError, zlib.error) as exc:
        errors.append(f"Archive read/decompression failed: {exc}")

    # Verify embedded manifest.json if present
    if manifest_raw is not None:
        try:
            manifest = json.loads(manifest_raw.decode("utf-8"))
            if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
                raise ValueError("manifest.json missing valid 'files' map")
            exp_files = manifest["files"]
            missing = sorted(set(exp_files.keys()) - set(file_hashes.keys()))
            extra = sorted(set(file_hashes.keys()) - set(exp_files.keys()))
            if missing:
                errors.append(f"Manifest missing archived files: {', '.join(missing[:10])}")
            if extra:
                errors.append(f"Archive contains files unlisted in manifest: {', '.join(extra[:10])}")
            hash_bad = False
            for rel, exp_hash in exp_files.items():
                got_hash = file_hashes.get(rel)
                if got_hash is not None and not hmac.compare_digest(got_hash.lower(), str(exp_hash).lower()):
                    errors.append(f"Manifest SHA-256 mismatch for {rel!r}")
                    hash_bad = True
            manifest_verified = not (missing or extra or hash_bad)
        except (ValueError, RecursionError) as exc:
            manifest_verified = False
            errors.append(f"Invalid manifest.json: {exc}")

    # Extract ONLY bounded SQLite databases into a private 0700 TemporaryDirectory
    if sqlite_blobs:
        with tempfile.TemporaryDirectory(prefix="pc-backup-verify-") as tmp_root:
            try:
                os.chmod(tmp_root, 0o700)
            except OSError:
                pass
            for idx, (rel_path, blob) in enumerate(sqlite_blobs):
                tmp_db = Path(tmp_root) / f"db_{idx}.sqlite"
                tmp_db.write_bytes(blob)
                try:
                    os.chmod(str(tmp_db), 0o600)
                except OSError:
                    pass
                db_ok, messages = _check_sqlite_integrity(tmp_db)
                sqlite_checked.append(rel_path)
                sqlite_details.append({"path": rel_path, "ok": db_ok, "result": messages})
                if not db_ok:
                    err_msg = f"SQLite integrity_check failed for {rel_path}: {'; '.join(messages)}"
                    sqlite_errors.append(err_msg)
                    errors.append(err_msg)

    ok = len(errors) == 0 and len(path_errors) == 0 and len(sqlite_errors) == 0
    return {
        "ok": ok,
        "archive_path": str(path),
        "sha256": actual_sha,
        "encrypted": encrypted,
        "file_count": len(file_hashes),
        "manifest_verified": manifest_verified,
        "sqlite_checked": sqlite_checked,
        "sqlite_details": sqlite_details,
        "sqlite_errors": sqlite_errors,
        "path_errors": path_errors,
        "errors": errors,
    }


def _is_backup_archive_name(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(suf) for suf in _ARCHIVE_SUFFIXES)


def verify_vault_backups(
    vault_dir: Path | str,
    *,
    key_bytes: bytes | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    """Verify backup archives under `vault_dir` (newest-first, up to `limit`)."""
    base = Path(vault_dir).expanduser()
    if base.is_symlink() or not base.is_dir():
        raise ValueError(f"Vault directory does not exist, is not a directory, or is a symlink: {base}")
    max_n = max(1, int(limit))
    candidates = [
        p
        for p in base.iterdir()
        if not p.is_symlink() and p.is_file() and _is_backup_archive_name(p.name)
    ]
    candidates.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
    selected = candidates[:max_n]

    results = [verify_backup_archive(arc, key_bytes=key_bytes) for arc in selected]
    passed = sum(1 for r in results if r["ok"])
    failed = len(results) - passed
    errors = [f"{Path(r['archive_path']).name}: {err}" for r in results for err in r["errors"]]
    if not results:
        errors.append(f"There is no backup in {base}. Is its drive mounted?")
    return {
        "ok": not errors and failed == 0,
        "errors": errors,
        "vault_dir": str(base),
        "checked_count": len(results),
        "passed_count": passed,
        "failed_count": failed,
        "results": results,
    }


def _validate_private_config_file(config_file: Path) -> Path:
    if config_file.is_symlink() or not config_file.is_file():
        raise ValueError(f"Sync config/key file must be an existing regular non-symlink file: {config_file}")
    st = config_file.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Sync config/key file must be a regular file: {config_file}")
    if os.name != "nt" and (st.st_mode & 0o077):
        raise ValueError(
            f"Sync config/key file '{config_file}' permissions ({oct(st.st_mode & 0o777)}) are too open; must be 0600 or stricter"
        )
    return config_file.resolve()


def _validate_sync_destination(backend: str, destination: str) -> str:
    if not isinstance(destination, str) or not destination:
        raise ValueError("Sync destination must be a non-empty string")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in destination):
        raise ValueError(f"Sync destination contains whitespace or control characters: {destination!r}")
    if destination.startswith("-"):
        raise ValueError(f"Sync destination cannot start with '-': {destination!r}")
    if ".." in re.split(r"[:/]", destination):
        raise ValueError(f"Sync destination cannot contain '..' traversal: {destination!r}")
    if backend == "rclone":
        if not _RCLONE_DEST_RE.fullmatch(destination):
            raise ValueError(f"Invalid rclone destination {destination!r} (expected remote:path)")
    else:
        if not _SFTP_DEST_RE.fullmatch(destination):
            raise ValueError(f"Invalid sftp destination {destination!r} (expected [user@]host[:remote_path])")
        host_part = destination.split("@", 1)[-1].split(":", 1)[0]
        if not host_part or host_part.startswith("-"):
            raise ValueError(f"Invalid sftp host in destination {destination!r}")
    return destination


def _redact_text(text: str, secrets_values: list[str]) -> str:
    out = redact_log_line(text)
    for sec in secrets_values:
        if sec:
            out = out.replace(sec, "[REDACTED]")
    return out


def sync_backups_offsite(
    source_dir: Path | str,
    *,
    backend: str,
    destination: str,
    config_file: Path | str | None = None,
    env_secrets: dict[str, str] | None = None,
    dry_run: bool = False,
    timeout_sec: float = 300.0,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Sync backup archives off-site using `rclone` or `sftp` (`shell=False`, zero secrets on argv)."""
    clean_backend = str(backend or "").strip().lower()
    if clean_backend not in VALID_SYNC_BACKENDS:
        raise ValueError(f"Unsupported sync backend {backend!r} (expected 'rclone' or 'sftp')")

    src = Path(source_dir).expanduser()
    if src.is_symlink() or not src.is_dir():
        raise ValueError(f"source_dir must be an existing non-symlink directory: {src}")
    src_resolved = src.resolve()

    clean_dest = _validate_sync_destination(clean_backend, destination)

    safe_cfg: Path | None = None
    if config_file is not None:
        safe_cfg = _validate_private_config_file(Path(config_file).expanduser())

    clean_secrets: dict[str, str] = {}
    if env_secrets:
        for k, v in env_secrets.items():
            ks = str(k)
            if not _ENV_KEY_RE.fullmatch(ks):
                raise ValueError(f"Invalid environment variable name in env_secrets: {ks!r}")
            vs = str(v)
            if "\x00" in vs:
                raise ValueError(f"NUL byte rejected in env_secrets[{ks!r}]")
            clean_secrets[ks] = vs
    secret_vals = [v for v in clean_secrets.values() if v]

    exec_env = dict(os.environ)
    exec_env.update(clean_secrets)

    stdin_data: str | None = None
    files_planned: list[str] = []

    if clean_backend == "rclone":
        bin_path = shutil.which("rclone") or "rclone"
        argv: list[str] = [bin_path, "sync"]
        if safe_cfg is not None:
            argv.extend(["--config", str(safe_cfg)])
        if dry_run:
            argv.append("--dry-run")
        argv.extend([str(src_resolved), clean_dest])
    else:
        bin_path = shutil.which("sftp") or "sftp"
        argv = [bin_path, "-b", "-", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]
        if safe_cfg is not None:
            argv.extend(["-i", str(safe_cfg)])
        if ":" in clean_dest:
            sftp_target, remote_dir = clean_dest.split(":", 1)
        else:
            sftp_target, remote_dir = clean_dest, ""
        argv.append(sftp_target)

        batch_lines: list[str] = []
        if remote_dir:
            batch_lines.append(f'cd "{remote_dir}"')
        archives = sorted(
            [
                p
                for p in src_resolved.iterdir()
                if not p.is_symlink() and p.is_file() and _is_backup_archive_name(p.name)
            ],
            key=lambda p: p.name,
        )
        files_planned = [p.name for p in archives]
        if dry_run:
            batch_lines.append("pwd")
        else:
            for arc in archives:
                arc_s = str(arc)
                if any(c in arc_s for c in ('"', "\n", "\r", "\x00")):
                    raise ValueError(f"Unsafe characters in archive path for sftp batch: {arc_s!r}")
                batch_lines.append(f'put "{arc_s}"')
        stdin_data = "\n".join(batch_lines) + "\n"

    # Belt-and-suspenders invariant: verify no env secret ever leaked into argv
    for sec in secret_vals:
        if any(sec in arg for arg in argv):
            raise RuntimeError("Refusing to execute sync command: secret value detected in argv")

    run_fn = runner if runner is not None else subprocess.run
    found = files_planned if clean_backend == "sftp" else any(files for _dir, _dirs, files in os.walk(src_resolved))
    if not found:  # `rclone sync` makes the other side the same, so it would delete every copy there
        return {
            "ok": False,
            "backend": clean_backend,
            "destination": clean_dest,
            "dry_run": bool(dry_run),
            "returncode": -1,
            "command_preview": [],
            "files_planned": [],
            "stdout": "",
            "stderr": "",
            "error": f"There is no backup in {src_resolved}, so nothing was changed. Is its drive mounted?",
        }
    preview = [_redact_text(a, secret_vals) for a in argv]

    try:
        res = run_fn(
            argv,
            input=stdin_data,
            shell=False,
            capture_output=True,
            text=True,
            env=exec_env,
            timeout=max(1.0, float(timeout_sec)),
        )
        rc = int(getattr(res, "returncode", 1))
        stdout = _redact_text(str(getattr(res, "stdout", "") or ""), secret_vals)
        stderr = _redact_text(str(getattr(res, "stderr", "") or ""), secret_vals)
        return {
            "ok": rc == 0,
            "backend": clean_backend,
            "destination": clean_dest,
            "dry_run": bool(dry_run),
            "returncode": rc,
            "command_preview": preview,
            "files_planned": files_planned,
            "stdout": stdout,
            "stderr": stderr,
            "error": "" if rc == 0 else (stderr.strip() or f"{clean_backend} exited with code {rc}"),
        }
    except (OSError, subprocess.SubprocessError) as exc:
        err = _redact_text(str(exc), secret_vals)
        return {
            "ok": False,
            "backend": clean_backend,
            "destination": clean_dest,
            "dry_run": bool(dry_run),
            "returncode": -1,
            "command_preview": preview,
            "files_planned": files_planned,
            "stdout": "",
            "stderr": "",
            "error": err,
        }
