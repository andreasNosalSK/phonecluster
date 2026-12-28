"""Persistent Profile Vault, Code-vs-State Boundary & Configurable Safe Backup Storage.

Guarantees that PhoneCluster updates, syncs, and rollbacks NEVER delete or overwrite
active user profiles (`homestack`, `minecraft-paper`, `apps/custom/`, persistent data
volumes, `services.json`, `thermal.json`, TLS keys, or Bearer tokens), while safely
backing up Master + Worker profiles to the user's chosen destination:
- `both` (default): Master backup dir + each Worker's local backup dir
- `master`: centralized in Master's `master_backup_dir`
- `worker`: stored locally on each Worker phone (+ lightweight Master config backup)
- `storage_node`: streamed to a designated cluster storage node

Zero pip dependencies — Python 3.9+ stdlib only.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import gzip
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None  # type: ignore[assignment]

from . import leftovers
from .config import (
    DEFAULT_MASTER_BACKUP_DIR,
    DEFAULT_WORKER_BACKUP_DIR,
    VALID_BACKUP_TARGETS,
    NodeConfig,
    exclusive_file_lock,
    validate_app_name,
    validate_node_id,
)

# ---------------------------------------------------------------------------
# Strict Code-vs-State Boundary
# ---------------------------------------------------------------------------

_CODE_ALLOWLIST_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^phonecluster/[A-Za-z0-9_]+\.py$"),
    re.compile(r"^phonecluster_cli\.py$"),
    re.compile(r"^scripts/[A-Za-z0-9._-]+\.sh$"),
    re.compile(r"^scripts/apps/[A-Za-z0-9._-]+\.(?:py|sh|js)$"),
    re.compile(r"^scripts/sensors/[A-Za-z0-9._-]+\.(?:py|sh)$"),
    # Root USB recovery helper: shipped in the .deb so it runs from the root-owned /opt/phonecluster
    re.compile(r"^scripts/phonecluster-usb-recover\.py$"),
    re.compile(r"^apps/[a-z0-9][a-z0-9_-]{0,47}\.json$"),
)

# Protected paths that updates, syncs, and rollbacks MUST NEVER delete, truncate, or overwrite.
PROTECTED_MASTER_PATHS: tuple[str, ...] = (
    "config/cluster.json",
    "config/apps_state.json",
    "config/ingress.json",
    "apps/custom/",
    ".phonecluster/",
    "allowed_signers",
)

PROTECTED_WORKER_PATHS: tuple[str, ...] = (
    "~/.phonecluster/services.json",
    "~/.phonecluster/thermal.json",
    "~/.phonecluster/logs/",
    "~/.phonecluster/tls/",
    "~/.phonecluster/backups/",
    "apps/custom/",
    "~/phonecluster/docker-data/",
    "/srv/phonecluster/",
)

_PROTECTED_REL_PREFIXES: tuple[str, ...] = (
    "config/",
    "apps/custom/",
    ".phonecluster/",
    "docker-data/",
    "backups/",
    "logs/",
    "tls/",
    ".git/",
)

_PROTECTED_REL_NAMES = frozenset(
    {
        "cluster.json",
        "apps_state.json",
        "ingress.json",
        "services.json",
        "thermal.json",
        "update_state.json",
        "allowed_signers",
    }
)

_SYSTEM_BLOCKED_DIRS: tuple[Path, ...] = (
    Path("/"),
    Path("/etc"),
    Path("/usr"),
    Path("/bin"),
    Path("/sbin"),
    Path("/lib"),
    Path("/lib64"),
    Path("/boot"),
    Path("/root"),
    Path("/proc"),
    Path("/sys"),
    Path("/dev"),
    Path("/run"),
    Path("/var/lib/systemd"),
    Path("/system"),
    Path("/vendor"),
    Path("/apex"),
    Path("/product"),
)

_SNAPSHOT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,95}$")
MAX_REMOTE_ARCHIVE_BYTES = 16 * 1024 * 1024  # 16 MiB transfer cap per HTTP snapshot call
# A base64 archive in a JSON reply is ~4/3 the size, plus the manifest and other fields.
BACKUP_REPLY_MAX_BYTES = MAX_REMOTE_ARCHIVE_BYTES * 4 // 3 + 4 * 1024 * 1024
# A backup dated further ahead than this was made while the clock was wrong. Less can also mean that the clock is
# behind right now, after a Pi was off for a while and has not asked the network for the time yet.
WRONG_CLOCK_SEC = 30 * 86400
MAX_CODE_FILE_BYTES = 4 * 1024 * 1024  # 4 MiB max single code file

VAULT_ENC_MAGIC = b"PCENC1\x00\x01"
_VAULT_ENC_SALT_LEN = 16
_VAULT_ENC_IV_LEN = 16
_VAULT_ENC_MAC_LEN = 32
_VAULT_ENC_PBKDF2_ITERS = 200_000
_OPENSSL_BLOCK = 64 * 1024  # what a pipe holds
_OPENSSL_TIMEOUT_SEC = 60.0


def validate_vault_keyfile(raw_path: str, *, repo_root: Path | None = None) -> Path:
    """Validate an external backup encryption keyfile (outside repo, non-symlink, mode 0600 or stricter)."""
    raw = str(raw_path or "").strip()
    if not raw or any(c in raw for c in ("\x00", "\n", "\r")):
        raise ValueError("auto_update.backup_key_file is empty or contains invalid characters")
    p = Path(raw).expanduser()
    if not p.is_absolute():
        raise ValueError(f"backup_key_file must be an absolute path: {raw!r}")
    if p.is_symlink():
        raise ValueError(f"backup_key_file cannot be a symlink: {p}")
    for anc in p.parents:
        if anc != Path("/") and anc.is_symlink():
            raise ValueError(f"backup_key_file cannot traverse symlinked directory: {anc}")
    resolved = p.resolve()
    repo_p = Path(os.path.realpath(str(repo_root if repo_root is not None else _default_repo_root())))
    if _is_same_or_under(resolved, repo_p):
        raise ValueError(f"backup_key_file ('{resolved}') MUST live outside the PhoneCluster git repository ('{repo_p}')")
    if not resolved.is_file():
        raise ValueError(f"backup_key_file does not exist or is not a regular file: {resolved}")
    st = resolved.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"backup_key_file must be a regular file: {resolved}")
    if os.name != "nt" and (st.st_mode & 0o077):
        raise ValueError(
            f"backup_key_file ('{resolved}') permissions are too open ({oct(st.st_mode & 0o777)}); must be 0600 or stricter"
        )
    if st.st_size < 32:
        raise ValueError(f"backup_key_file ('{resolved}') must contain at least 32 bytes of key material")
    return resolved


def init_vault_keyfile(raw_path: str, *, repo_root: Path | None = None, overwrite: bool = False,
                       key_bytes: bytes | None = None) -> Path:
    """Create a 32-byte random backup encryption keyfile with strict `0600` permissions outside the repo.

    `key_bytes` writes a key that already exists instead, such as one typed in on a replacement Master.
    """
    if key_bytes is not None and len(key_bytes) < 32:
        raise ValueError("A backup key must have at least 32 bytes")
    raw = str(raw_path or "").strip()
    if not raw or any(c in raw for c in ("\x00", "\n", "\r")):
        raise ValueError("Keyfile path must be non-empty and free of control characters")
    p = Path(raw).expanduser()
    if not p.is_absolute():
        raise ValueError(f"Keyfile path must be absolute: {raw!r}")
    if p.is_symlink():
        raise ValueError(f"Refusing to write keyfile over symlink: {p}")
    resolved = Path(os.path.realpath(str(p.parent))) / p.name
    repo_p = Path(os.path.realpath(str(repo_root if repo_root is not None else _default_repo_root())))
    if _is_same_or_under(resolved, repo_p):
        raise ValueError(f"Backup keyfile MUST live outside the PhoneCluster git repository ('{repo_p}')")
    etc_pc = Path(os.path.realpath("/etc")) / "phonecluster"
    for sys_dir in _SYSTEM_BLOCKED_DIRS:
        if sys_dir == Path("/"):
            continue
        if sys_dir == Path("/etc") and _is_same_or_under(resolved, etc_pc):
            continue
        if _is_same_or_under(resolved, sys_dir):
            raise ValueError(f"Backup keyfile cannot reside in system directory '{sys_dir}'")
    if resolved.exists() and not overwrite:
        raise FileExistsError(f"Backup keyfile already exists at {resolved} (pass overwrite=True to replace)")
    ensure_secure_dir(resolved.parent)
    _atomic_write_bytes(resolved, key_bytes if key_bytes is not None else secrets.token_bytes(32), mode=0o600)
    return resolved


# The Master reads the same secrets vault again and again, and half a second of a Pi's processor time each time is a lot.
# Only keys are remembered, and only in memory: whoever can read that can read the keyfile. Every read still checks the HMAC.
# Each archive has its own salt. There is room for the newest one of every app, which is checked every night.
@functools.lru_cache(maxsize=64)
def _derive_vault_keys(key_bytes: bytes, salt: bytes) -> tuple[bytes, bytes]:
    derived = hashlib.pbkdf2_hmac("sha256", key_bytes, salt, _VAULT_ENC_PBKDF2_ITERS, dklen=64)
    return derived[:32], derived[32:]


def _run_openssl_enc_fd(
    data: Any,
    out: Callable[[bytes], Any],
    *,
    enc_key: bytes,
    salt: bytes,
    iv: bytes,
    decrypt: bool,
) -> None:
    """Invoke `openssl enc -aes-256-cbc` passing the derived key via an anonymous pipe FD (NEVER on argv).

    The result goes to `out` piece by piece. It counts only once this returns.

    With `-S`, OpenSSL 1.1 (Debian 11) writes the salt in front of the encrypted data and wants it back there, and
    OpenSSL 3 does neither. Without `-S` every version reads it from there, so an archive opens on both.
    """
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise RuntimeError("openssl binary is required for encrypted Profile Vault backups")
    argv = [
        openssl_bin,
        "enc",
        *(["-d"] if decrypt else []),
        "-aes-256-cbc",
        "-pbkdf2",
        "-iter",
        "1",
        *([] if decrypt else ["-S", salt[:8].hex()]),
        "-iv",
        iv.hex(),
        "-bufsize",
        str(_OPENSSL_BLOCK),
    ]
    parts = [data]
    if decrypt:
        salt_header = b"Salted__" + salt[:8]
        if data[:len(salt_header)] != salt_header:
            parts.insert(0, salt_header)
    r_fd, w_fd = os.pipe()
    try:
        try:
            os.write(w_fd, enc_key.hex().encode("ascii") + b"\n")
        finally:
            os.close(w_fd)
        proc = subprocess.Popen(
            [*argv, "-pass", f"fd:{r_fd}"],
            bufsize=0,
            shell=False,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(r_fd,),
        )
    finally:
        os.close(r_fd)

    # `subprocess.run` hands over 4 KB at a time and keeps several copies, which costs a Pi more than the encryption.
    def feed() -> None:
        with contextlib.suppress(OSError), proc.stdin:  # if openssl gave up, its exit code says so
            for part in parts:
                rest = memoryview(part)
                while rest:
                    rest = rest[proc.stdin.write(rest):]

    timed_out = threading.Event()

    def stop() -> None:
        timed_out.set()
        proc.kill()

    feeder = threading.Thread(target=feed, name="vault-openssl", daemon=True)
    timer = threading.Timer(_OPENSSL_TIMEOUT_SEC, stop)
    timer.daemon = True
    try:
        timer.start()
        feeder.start()
        while True:
            chunk = proc.stdout.read(_OPENSSL_BLOCK)
            if not chunk:
                break
            out(chunk)
        err = proc.stderr.read(4096).decode("utf-8", errors="replace").strip()[:200]
        proc.wait()
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if feeder.ident is not None:
            feeder.join()
        proc.stdout.close()
        proc.stderr.close()
    if timed_out.is_set():
        raise subprocess.TimeoutExpired(argv, _OPENSSL_TIMEOUT_SEC)
    if proc.returncode != 0:
        raise ValueError(f"openssl {'decryption' if decrypt else 'encryption'} failed: {err}")


def encrypt_vault_bytes(plaintext: bytes, key_bytes: bytes) -> bytes:
    """Encrypt-then-MAC `.tar.gz` bytes into an authenticated `.tar.gz.pcenc` envelope."""
    if not isinstance(key_bytes, (bytes, bytearray)) or len(key_bytes) < 32:
        raise ValueError("Vault encryption key must be at least 32 bytes")
    salt = secrets.token_bytes(_VAULT_ENC_SALT_LEN)
    iv = secrets.token_bytes(_VAULT_ENC_IV_LEN)
    enc_key, mac_key = _derive_vault_keys(bytes(key_bytes), salt)
    head = VAULT_ENC_MAGIC + salt + iv
    mac = hmac.new(mac_key, head, hashlib.sha256)
    envelope = io.BytesIO()
    envelope.write(head + bytes(_VAULT_ENC_MAC_LEN))  # room for the MAC, which is known last

    def take(chunk: bytes) -> None:
        mac.update(chunk)
        envelope.write(chunk)

    _run_openssl_enc_fd(plaintext, take, enc_key=enc_key, salt=salt, iv=iv, decrypt=False)
    envelope.seek(len(head))
    envelope.write(mac.digest())
    return envelope.getvalue()


def decrypt_vault_bytes(envelope: bytes, key_bytes: bytes) -> bytes:
    """Verify HMAC-SHA256 in constant time BEFORE decrypting an authenticated `.tar.gz.pcenc` envelope."""
    min_len = len(VAULT_ENC_MAGIC) + _VAULT_ENC_SALT_LEN + _VAULT_ENC_IV_LEN + _VAULT_ENC_MAC_LEN + 16
    if not isinstance(envelope, (bytes, bytearray)) or len(envelope) < min_len:
        raise ValueError("Encrypted backup archive is truncated or malformed")
    raw = bytes(envelope)  # no copy if it is `bytes` already
    if not raw.startswith(VAULT_ENC_MAGIC):
        raise ValueError("Encrypted backup archive has unrecognized magic header")
    off = len(VAULT_ENC_MAGIC)
    salt = raw[off : off + _VAULT_ENC_SALT_LEN]
    off += _VAULT_ENC_SALT_LEN
    iv = raw[off : off + _VAULT_ENC_IV_LEN]
    off += _VAULT_ENC_IV_LEN
    tag = raw[off : off + _VAULT_ENC_MAC_LEN]
    off += _VAULT_ENC_MAC_LEN
    ciphertext = memoryview(raw)[off:]

    enc_key, mac_key = _derive_vault_keys(bytes(key_bytes), salt)
    mac = hmac.new(mac_key, VAULT_ENC_MAGIC + salt + iv, hashlib.sha256)
    mac.update(ciphertext)
    if not hmac.compare_digest(tag, mac.digest()):
        raise ValueError("Encrypted backup HMAC verification failed (tampered archive or wrong key)")
    plain = io.BytesIO()
    _run_openssl_enc_fd(ciphertext, plain.write, enc_key=enc_key, salt=salt, iv=iv, decrypt=True)
    return plain.getvalue()


def is_encrypted_vault_file(path: Path) -> bool:
    """Return True if `path` starts with the `PCENC1` authenticated encryption envelope header."""
    try:
        with path.open("rb") as fh:
            return fh.read(len(VAULT_ENC_MAGIC)) == VAULT_ENC_MAGIC
    except OSError:
        return False


def normalize_relpath(raw: str, *, exact: bool = False) -> str:
    """Normalize a repository-relative POSIX path and reject traversal/absolute/NUL paths.

    `exact` keeps spaces and line ends around it, which the file names of an app may have.
    """
    s = str(raw or "") if exact else str(raw or "").strip()
    if not s or "\x00" in s or "\\" in s or s.startswith("/"):
        raise ValueError(f"Unsafe relative path: {raw!r}")
    parts = s.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        raise ValueError(f"Path traversal or empty segment rejected: {raw!r}")
    return "/".join(parts)


def is_protected_relpath(rel_path: str) -> bool:
    """Return True if `rel_path` belongs to protected user/runtime state that code sync must never touch."""
    try:
        norm = normalize_relpath(rel_path)
    except ValueError:
        return True
    low = norm.lower()
    if any(low.startswith(pref) for pref in _PROTECTED_REL_PREFIXES):
        return True
    base = norm.rsplit("/", 1)[-1].lower()
    if base in _PROTECTED_REL_NAMES or base.endswith((".key", ".pem", ".crt")):
        return True
    return False


def is_code_only_relpath(rel_path: str) -> bool:
    """Strict allowlist check: True ONLY for PhoneCluster code & built-in catalog files (never custom/state)."""
    try:
        norm = normalize_relpath(rel_path)
    except ValueError:
        return False
    if is_protected_relpath(norm):
        return False
    return any(pat.fullmatch(norm) for pat in _CODE_ALLOWLIST_PATTERNS)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def collect_code_only_files(repo_root: Path) -> dict[str, Path]:
    """Return sorted `{rel_path: abs_path}` strictly matching the code-only sync allowlist (no symlinks)."""
    root = repo_root.resolve()
    found: dict[str, Path] = {}
    scan_specs: tuple[tuple[Path, str], ...] = (
        (root / "phonecluster", "phonecluster"),
        (root / "scripts", "scripts"),
        (root / "scripts" / "apps", "scripts/apps"),
        (root / "scripts" / "sensors", "scripts/sensors"),
        (root / "apps", "apps"),
    )
    cli_p = root / "phonecluster_cli.py"
    if cli_p.is_file() and not cli_p.is_symlink():
        found["phonecluster_cli.py"] = cli_p

    for directory, prefix in scan_specs:
        if not directory.is_dir() or directory.is_symlink():
            continue
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or not entry.is_file():
                continue
            rel = f"{prefix}/{entry.name}"
            if is_code_only_relpath(rel):
                # Double-check resolution stays strictly inside repo_root
                try:
                    entry.resolve().relative_to(root)
                except ValueError:
                    continue
                found[rel] = entry
    return dict(sorted(found.items()))


# ---------------------------------------------------------------------------
# Strict Backup Path Validation & Probing
# ---------------------------------------------------------------------------

def _is_under_strict_subdir(target: Path, prefix: Path) -> bool:
    """Return True iff `target` is strictly INSIDE `prefix` (not equal to `prefix` itself)."""
    try:
        rel = target.relative_to(prefix)
    except ValueError:
        return False
    return bool(rel.parts)


def _is_same_or_under(target: Path, prefix: Path) -> bool:
    try:
        target.relative_to(prefix)
        return True
    except ValueError:
        return False


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def validate_backup_path(
    raw_path: str,
    *,
    role: str = "master",
    tier: int | None = None,
    repo_root: Path | None = None,
    home_dir: Path | None = None,
    extra_allowed_roots: list[str] | tuple[str, ...] | None = None,
) -> Path:
    """Validate and normalize a backup directory path.

    Hard-blocks relative paths, `..`, null bytes, symlinks escaping safe roots,
    system directories, and any overlap with the PhoneCluster git repository.
    """
    if not isinstance(raw_path, str):
        raise ValueError("Backup path must be a string")
    raw = raw_path.strip()
    if not raw or any(c in raw for c in ("\x00", "\n", "\r")):
        raise ValueError("Backup path must be non-empty and free of control characters")
    if role not in {"master", "worker"}:
        raise ValueError(f"Invalid backup role: {role!r}")

    # Reject relative paths and any raw `..` traversal components BEFORE expanding/resolving
    if not (raw.startswith("/") or raw == "~" or raw.startswith("~/")):
        raise ValueError(f"Backup path must be absolute or start with '~/' (got {raw!r})")
    if "\\" in raw:
        raise ValueError(f"Backslashes are not allowed in backup path: {raw!r}")
    raw_parts = raw.split("/")
    if ".." in raw_parts:
        raise ValueError(f"Path traversal ('..') is not allowed in backup path: {raw!r}")

    home_p = (home_dir if home_dir is not None else Path.home()).resolve()
    if raw == "~":
        raise ValueError("Backup path must be a subdirectory under $HOME, not $HOME itself")
    expanded = (home_p / raw[2:]) if raw.startswith("~/") else Path(raw)

    # Check symlink components along existing ancestors BEFORE resolving
    # (allows system symlinks like /var/run -> /run only if final target is still inside safe roots)
    resolved = Path(os.path.realpath(str(expanded)))

    # 1. Hard-block system directories (always block /root even if resolved under /root)
    for sys_dir in _SYSTEM_BLOCKED_DIRS:
        if sys_dir == Path("/"):
            if resolved == sys_dir:
                raise ValueError("Backup path cannot be root directory '/'")
        elif _is_same_or_under(resolved, sys_dir):
            # Allow /var/backups/phonecluster/... explicitly even though /var/lib/systemd is blocked
            raise ValueError(f"Backup path cannot reside inside system directory '{sys_dir}': {resolved}")

    # 2. Hard-block overlap with PhoneCluster git repository or its config/ directory
    repo_p = Path(os.path.realpath(str(repo_root if repo_root is not None else _default_repo_root())))
    if _is_same_or_under(resolved, repo_p) or _is_same_or_under(repo_p, resolved):
        raise ValueError(
            f"Backup path '{resolved}' cannot be inside or enclose the PhoneCluster repository '{repo_p}'"
        )

    # 3. Build approved safe root prefixes for this role & tier
    safe_roots: list[Path] = [home_p]
    if role == "master":
        safe_roots.extend(
            [
                Path("/mnt"),
                Path("/media"),
                Path("/srv/phonecluster"),
                Path("/var/backups/phonecluster"),
            ]
        )
    else:
        # Tier 3 Ubuntu Touch workers MUST remain strictly under $HOME (read-only rootfs & Snap safe)
        if tier != 3:
            safe_roots.extend(
                [
                    Path("/srv/phonecluster"),
                    Path("/sdcard/phonecluster-backups"),
                    Path("/mnt"),
                ]
            )

    if extra_allowed_roots and not (role == "worker" and tier == 3):
        for extra in extra_allowed_roots:
            es = str(extra or "").strip()
            if not es or ".." in es.split("/") or not es.startswith("/"):
                continue
            ep = Path(os.path.realpath(es))
            if ep != Path("/") and not any(_is_same_or_under(ep, sd) for sd in _SYSTEM_BLOCKED_DIRS if sd != Path("/")):
                safe_roots.append(ep)

    # Enforce that resolved path is strictly a subdirectory inside an approved prefix
    # (for /srv/phonecluster and /var/backups/phonecluster and /sdcard/phonecluster-backups, exact match is also safe)
    dedicated_exact = {
        Path("/srv/phonecluster"),
        Path("/var/backups/phonecluster"),
        Path("/sdcard/phonecluster-backups"),
    }
    in_approved = False
    for root_p in safe_roots:
        rp = Path(os.path.realpath(str(root_p)))
        if root_p in dedicated_exact and resolved == rp:
            in_approved = True
            break
        if _is_under_strict_subdir(resolved, rp):
            in_approved = True
            break

    if not in_approved:
        if role == "worker" and tier == 3:
            raise ValueError(
                f"Tier 3 Ubuntu Touch worker backup path must reside strictly under $HOME ({home_p}): {resolved}"
            )
        raise ValueError(
            f"Backup path '{resolved}' is outside approved storage prefixes for {role}"
        )

    # 4. Reject any symlink component inside the existing path that points outside approved safe roots or into repo
    cur = Path("/")
    for part in expanded.parts[1:]:
        cur = cur / part
        if cur.is_symlink():
            link_target = Path(os.path.realpath(str(cur)))
            if _is_same_or_under(link_target, repo_p):
                raise ValueError(f"Symlink '{cur}' resolves inside PhoneCluster repository (blocked)")
            if not any(_is_same_or_under(link_target, Path(os.path.realpath(str(r)))) for r in safe_roots):
                raise ValueError(f"Symlink '{cur}' escapes approved backup prefixes -> {link_target}")

    return resolved


def ensure_secure_dir(path: Path) -> Path:
    """Create directory if needed and tighten permissions to `0700`."""
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(path), 0o700)
    except OSError:
        pass
    return path


def _nearest_existing_dir(path: Path) -> Path:
    cur = path
    while not cur.exists() and cur != cur.parent:
        cur = cur.parent
    return cur


def check_disk_space(path: Path, min_free_mb: int = 256) -> tuple[bool, int, int]:
    """Return `(ok, free_mb, total_mb)` for `path` (or its nearest existing ancestor)."""
    probe_dir = _nearest_existing_dir(path)
    usage = shutil.disk_usage(str(probe_dir))
    free_mb = int(usage.free // (1024 * 1024))
    total_mb = int(usage.total // (1024 * 1024))
    return free_mb >= int(min_free_mb), free_mb, total_mb


def probe_backup_location(
    raw_path: str,
    *,
    role: str = "master",
    tier: int | None = None,
    min_free_mb: int = 256,
    repo_root: Path | None = None,
    home_dir: Path | None = None,
    extra_allowed_roots: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Read-only probe validating a backup path, writability, and free disk space."""
    try:
        resolved = validate_backup_path(
            raw_path,
            role=role,
            tier=tier,
            repo_root=repo_root,
            home_dir=home_dir,
            extra_allowed_roots=extra_allowed_roots,
        )
    except ValueError as exc:
        return {
            "valid": False,
            "path": raw_path,
            "resolved_path": "",
            "writable": False,
            "free_mb": 0,
            "total_mb": 0,
            "warning": "",
            "error": str(exc),
        }

    existing_parent = _nearest_existing_dir(resolved)
    writable = bool(existing_parent.is_dir() and os.access(str(existing_parent), os.W_OK | os.X_OK))
    try:
        ok_space, free_mb, total_mb = check_disk_space(resolved, min_free_mb=min_free_mb)
    except OSError as exc:
        return {
            "valid": True,
            "path": raw_path,
            "resolved_path": str(resolved),
            "writable": False,
            "free_mb": 0,
            "total_mb": 0,
            "warning": "",
            "error": f"Cannot inspect disk usage at {existing_parent}: {exc}",
        }

    warnings: list[str] = []
    if not writable:
        warnings.append(f"Directory (or nearest ancestor {existing_parent}) is not writable by current user.")
    if not ok_space:
        warnings.append(f"Low free disk space: {free_mb} MB available < {min_free_mb} MB minimum.")
    if not resolved.exists():
        warnings.append("Directory does not exist yet (will be created with mode 0700 on first snapshot).")

    return {
        "valid": True,
        "path": raw_path,
        "resolved_path": str(resolved),
        "writable": writable,
        "free_mb": free_mb,
        "total_mb": total_mb,
        "min_free_mb": int(min_free_mb),
        "space_ok": ok_space,
        "warning": " ".join(warnings),
        "error": "",
    }


# ---------------------------------------------------------------------------
# Secure Archive Creation, Verification & Atomic Restore
# ---------------------------------------------------------------------------

def validate_snapshot_id(snapshot_id: str) -> str:
    clean = str(snapshot_id or "").strip()
    if not _SNAPSHOT_ID_RE.fullmatch(clean) or ".." in clean or "/" in clean or "\\" in clean:
        raise ValueError(f"Invalid snapshot_id: {snapshot_id!r}")
    return clean


def generate_snapshot_id(from_ref: str = "", to_ref: str = "") -> str:
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    safe_from = re.sub(r"[^A-Za-z0-9._-]+", "_", str(from_ref or "cur"))[:24].strip("_") or "cur"
    safe_to = re.sub(r"[^A-Za-z0-9._-]+", "_", str(to_ref or "upd"))[:24].strip("_") or "upd"
    return f"snap-{ts}-{safe_from}-to-{safe_to}"


def content_fingerprint(manifest_files: dict[str, str], app: str) -> str:
    """Hash of the app's own files only (other apps' and node-wide files change independently)."""
    prefix = f"appdata/{app}/"
    mine = {k: v for k, v in sorted(manifest_files.items()) if k.startswith(prefix)}
    return hashlib.sha256(json.dumps(mine, sort_keys=True).encode("utf-8")).hexdigest()


class _ArchiveTooLarge(Exception):
    """Not a ValueError: a collector must not take it for a problem with one of the app's folders."""


class _SnapshotWriter:
    """Takes files one at a time (`writer[path] = data`), hashes them and packs them into a `.tar.gz`.

    Only the compressed archive stays in memory. With `pack=False` the files are just hashed.
    Python's default level 9 costs a phone much more CPU than 6 for about 1 % less data.
    """

    def __init__(self, *, pack: bool = True, level: int = 6, give_up_bytes: int | None = None) -> None:
        self.hashes: dict[str, str] = {}
        self.kept: dict[str, bytes] = {}  # the settings of each app, which are small
        self.refused: ValueError | None = None  # a collector may swallow the error
        self._total = 0
        self._level = level
        self._give_up_bytes = give_up_bytes
        self._buf = io.BytesIO()
        self._gz = gzip.GzipFile(fileobj=self._buf, mode="wb", compresslevel=level) if pack else None
        self._tar = tarfile.open(fileobj=self._gz, mode="w") if pack else None

    @staticmethod
    def _member(name: str, data: bytes) -> tarfile.TarInfo:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mtime = int(time.time())
        info.mode = 0o600
        return info

    def __setitem__(self, rel: str, data: bytes) -> None:
        try:
            name = normalize_relpath(rel, exact=True)
            if name == "manifest.json":
                raise ValueError("Archive entry cannot overwrite manifest.json")
            if name in self.hashes:
                raise ValueError(f"Duplicate archive entry: {name!r}")
        except ValueError as exc:
            self.refused = exc
            raise
        self.hashes[name] = sha256_bytes(data)
        self._total += len(data)
        if name.endswith("/meta.json") and name.count("/") == 2:
            self.kept[name] = data
        if self._tar is not None:
            self._tar.addfile(self._member(name, data), io.BytesIO(data))
            if self._give_up_bytes is not None and self._buf.tell() > self._give_up_bytes:
                raise _ArchiveTooLarge

    def update(self, entries: dict[str, bytes]) -> None:
        for rel, data in sorted(entries.items()):
            self[rel] = data

    def manifest(self, meta: dict[str, Any], *, encrypted: bool = False) -> dict[str, Any]:
        """`meta` plus the SHA-256 of every file."""
        return {
            **meta,
            "schema_version": 1,
            "encrypted": encrypted,
            "files": dict(sorted(self.hashes.items())),
            "file_count": len(self.hashes),
            "total_uncompressed_bytes": self._total,
        }

    def finish(self, manifest: dict[str, Any]) -> bytes:
        """The archive, `manifest` first. A gzip file may have several parts, so it can be compressed last."""
        assert self._tar is not None and self._gz is not None
        self._tar.close()
        self._gz.close()
        data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        head = self._member("manifest.json", data).tobuf() + data + bytes(-len(data) % tarfile.BLOCKSIZE)
        with self._buf.getbuffer() as packed:
            archive = b"".join((gzip.compress(head, self._level), packed))
        self._buf.close()  # frees the memory
        return archive

    def close(self) -> None:
        """Drop an archive that was not finished."""
        if self._gz is not None:
            self._gz.close()


def _build_tar_gz(
    entries: dict[str, bytes],
    manifest: dict[str, Any],
    *,
    encrypted: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Build a snapshot archive in memory. Returns `(tar_gz_bytes, full_manifest)`."""
    writer = _SnapshotWriter()
    writer.update(entries)
    full_manifest = writer.manifest(manifest, encrypted=encrypted)
    return writer.finish(full_manifest), full_manifest


def _write_tar_gz_atomically(
    dest_file: Path,
    entries: dict[str, bytes],
    manifest: dict[str, Any],
    *,
    key_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Create a mode `0600` `.tar.gz` (or Encrypt-then-MAC `.tar.gz.pcenc` when `key_bytes` set)."""
    final_bytes, full_manifest = _build_tar_gz(entries, manifest, encrypted=key_bytes is not None)
    if key_bytes is not None:
        final_bytes = encrypt_vault_bytes(final_bytes, key_bytes)
    return _store_archive(dest_file, final_bytes, full_manifest)


def _store_archive(dest_file: Path, data: bytes, manifest: dict[str, Any]) -> dict[str, Any]:
    ensure_secure_dir(dest_file.parent)
    _atomic_write_bytes(dest_file, data, mode=0o600)
    return {
        "archive_path": str(dest_file),
        "archive_sha256": sha256_file(dest_file),
        "size_bytes": dest_file.stat().st_size,
        "encrypted": bool(manifest["encrypted"]),
        "manifest": manifest,
    }


MAX_SNAPSHOT_EXTRACT_BYTES = 512 * 1024 * 1024
MAX_SNAPSHOT_MEMBERS = 5000
_MAX_TAR_HEADER_BYTES = 256 * 1024  # for one member. A long path needs about 6 KB
_MAX_KEPT_JSON_BYTES = 16 * 1024 * 1024  # manifest.json and the settings of an app


class UntrustedTar:
    """Reads a tar archive that anyone may have made, member by member (`with UntrustedTar(raw) as tar: for m in tar`).

    `tarfile` reads the headers in front of a member into memory whatever size they claim, and a few hundred KB of
    gzip can hold gigabytes of them. Here such an archive is a ValueError, and so is one that jumps back or never ends.
    """

    def __init__(self, raw: bytes, *, max_total_bytes: int) -> None:
        self._fh: Any = gzip.GzipFile(fileobj=io.BytesIO(raw)) if raw[:2] == b"\x1f\x8b" else io.BytesIO(raw)
        self._limit = max_total_bytes + 64 * 1024 * 1024  # headers and padding of all members
        self._header_left: int | None = _MAX_TAR_HEADER_BYTES
        try:
            self._tar = tarfile.open(fileobj=self, mode="r:")  # type: ignore[call-overload]
        except gzip.BadGzipFile as exc:
            raise tarfile.ReadError("not a gzip file") from exc
        except RecursionError:
            raise ValueError("The archive has too many headers in front of a file") from None

    def __enter__(self) -> "UntrustedTar":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._tar.close()
        self._fh.close()

    def __iter__(self) -> Iterator[tarfile.TarInfo]:
        while True:
            self._header_left = _MAX_TAR_HEADER_BYTES
            try:
                member = self._tar.next()
            except RecursionError:
                raise ValueError("The archive has too many headers in front of a file") from None
            self._header_left = None
            if member is None:
                return
            yield member

    def extractfile(self, member: tarfile.TarInfo) -> Any:
        return self._tar.extractfile(member)

    # What `tarfile` calls:

    def tell(self) -> int:
        return self._fh.tell()

    def seek(self, pos: int, whence: int = 0) -> int:
        if whence != 0 or pos < self._fh.tell() or pos > self._limit:
            raise ValueError("The archive has impossible sizes")
        return self._fh.seek(pos)

    def read(self, size: int = -1) -> bytes:
        if self._header_left is not None:
            if size < 0 or size > self._header_left:
                raise ValueError("The archive has too large headers in front of a file")
            self._header_left -= size
        return self._fh.read(size)


def read_and_verify_snapshot_archive(
    archive_path: Path,
    *,
    max_total_bytes: int = MAX_SNAPSHOT_EXTRACT_BYTES,
    key_bytes: bytes | None = None,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Inspect and SHA-256-verify a vault `.tar.gz` or Encrypt-then-MAC `.tar.gz.pcenc` before extraction.

    Hard-rejects absolute paths, `..` traversal, symlinks, hardlinks, device nodes,
    unexpected members, size bombs, HMAC tampering, and SHA-256 mismatches.
    """
    if not archive_path.is_file() or archive_path.is_symlink():
        raise ValueError(f"Snapshot archive not found or is a symlink: {archive_path}")
    raw_bytes = archive_path.read_bytes()
    manifest, extracted, _plain = read_and_verify_snapshot_bytes(
        raw_bytes,
        max_total_bytes=max_total_bytes,
        key_bytes=key_bytes,
        archive_name=archive_path.name,
    )
    return manifest, extracted


def _atomic_write_bytes(dest: Path, data: bytes, *, mode: int = 0o600) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink at {dest}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(dest))
        try:
            os.chmod(str(dest), mode)
        except OSError:
            pass
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _collect_dir_files(base_dir: Path, arc_prefix: str, *, max_bytes: int) -> tuple[dict[str, bytes], int, bool]:
    """Collect regular non-symlink files under `base_dir` up to `max_bytes`. Returns (entries, used_bytes, truncated)."""
    entries: dict[str, bytes] = {}
    used = 0
    truncated = False
    if not base_dir.is_dir() or base_dir.is_symlink():
        return entries, 0, False
    root_real = base_dir.resolve()
    for p in sorted(base_dir.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        try:
            rel = p.resolve().relative_to(root_real).as_posix()
        except ValueError:
            continue
        sz = p.stat().st_size
        if used + sz > max_bytes:
            truncated = True
            continue
        try:
            data = p.read_bytes()
        except OSError:
            continue
        entries[f"{arc_prefix}/{rel}"] = data
        used += len(data)
    return entries, used, truncated


# ---------------------------------------------------------------------------
# Master & Worker Snapshot Builders + Retention Pruning
# ---------------------------------------------------------------------------

def scan_snapshot_bytes(
    plain_tar: bytes,
    *,
    keep: Callable[[str], bool] | None = None,
    open_file: Callable[[str], BinaryIO | None] | None = None,
    max_total_bytes: int = MAX_SNAPSHOT_EXTRACT_BYTES,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Verify every member of an unencrypted snapshot archive, holding only a block of it in memory.

    Returns `(manifest, files)` with the contents of the files that `keep` accepts. `open_file` may
    return a writable file for a member, which receives its contents and is closed. What was written
    counts only once this returns: an error means that the archive is not to be trusted.
    """
    kept: dict[str, bytes] = {}
    hashes: dict[str, str] = {}
    total_read = 0
    if plain_tar[:2] != b"\x1f\x8b":
        raise tarfile.ReadError("not a gzip file")
    with UntrustedTar(plain_tar, max_total_bytes=max_total_bytes) as tf:
        # Reading members in order decompresses the archive once. Listing them first would do it twice.
        for count, m in enumerate(tf, start=1):
            if count > MAX_SNAPSHOT_MEMBERS:
                raise ValueError(f"Snapshot archive has too many entries (more than {MAX_SNAPSHOT_MEMBERS})")
            # Strict member type defense: reject symlinks, hardlinks, FIFOs, devices
            if m.issym() or m.islnk() or m.isdev() or m.isfifo() or m.ischr() or m.isblk():
                raise ValueError(f"Unsafe tar member type rejected: {m.name!r}")
            if m.isdir():
                normalize_relpath(m.name.rstrip("/"), exact=True)
                continue
            if not m.isreg() or m.issparse():
                raise ValueError(f"Unsupported tar member type rejected: {m.name!r}")
            norm = normalize_relpath(m.name, exact=True)
            if m.size < 0 or total_read + m.size > max_total_bytes:
                raise ValueError("Snapshot archive exceeds maximum allowed extraction size")
            if m.size > _MAX_KEPT_JSON_BYTES and (
                    norm == "manifest.json" or (norm.endswith("/meta.json") and norm.count("/") == 2)):
                raise ValueError(f"{norm!r} in the snapshot archive is too large")
            if norm in hashes:
                raise ValueError(f"Duplicate tar member rejected: {norm!r}")
            fobj = tf.extractfile(m)
            if fobj is None:
                raise ValueError(f"Cannot read tar member: {norm!r}")
            if norm == "manifest.json" or (keep is not None and keep(norm)):
                data = fobj.read(m.size + 1)
                size = len(data)
                hashes[norm] = sha256_bytes(data)
                kept[norm] = data
            else:
                digest = hashlib.sha256()
                size = 0
                out = open_file(norm) if open_file is not None else None
                with out if out is not None else contextlib.nullcontext():
                    while True:
                        chunk = fobj.read(256 * 1024)
                        if not chunk:
                            break
                        digest.update(chunk)
                        size += len(chunk)
                        if out is not None:
                            out.write(chunk)
                hashes[norm] = digest.hexdigest()
            if size != m.size:
                raise ValueError(f"Tar member size mismatch for {norm!r}")
            total_read += size

    if "manifest.json" not in kept:
        raise ValueError("Snapshot archive missing manifest.json")
    try:
        manifest = json.loads(kept.pop("manifest.json").decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Corrupt manifest.json in snapshot archive: {exc}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise ValueError("Malformed manifest.json in snapshot archive")

    del hashes["manifest.json"]
    expected_files: dict[str, str] = manifest["files"]
    if set(expected_files) != set(hashes):
        raise ValueError("Snapshot archive file list does not match manifest.json")
    for rel, expected_sha in expected_files.items():
        if hashes[rel] != str(expected_sha).lower():
            raise ValueError(f"Snapshot SHA-256 mismatch for {rel!r} (possible corruption or tampering)")
    return manifest, kept


def plain_snapshot_bytes(raw_bytes: bytes, *, key_bytes: bytes | None, archive_name: str) -> bytes:
    """The `.tar.gz` inside a snapshot archive, decrypted (after its HMAC check) if necessary."""
    if raw_bytes.startswith(VAULT_ENC_MAGIC) or archive_name.endswith(".pcenc"):
        if key_bytes is None:
            raise ValueError(f"Snapshot archive '{archive_name}' is encrypted; backup_key_file is required")
        return decrypt_vault_bytes(raw_bytes, key_bytes)
    return raw_bytes


def read_and_verify_snapshot_bytes(
    raw_bytes: bytes,
    *,
    max_total_bytes: int = MAX_SNAPSHOT_EXTRACT_BYTES,
    key_bytes: bytes | None = None,
    archive_name: str = "snapshot.tar.gz",
) -> tuple[dict[str, Any], dict[str, bytes], bytes]:
    """Verify an in-memory snapshot archive (plaintext or encrypted) once, returning `(manifest, entries, plain_tar_bytes)`."""
    plain_tar = plain_snapshot_bytes(raw_bytes, key_bytes=key_bytes, archive_name=archive_name)
    manifest, entries = scan_snapshot_bytes(plain_tar, keep=lambda _rel: True, max_total_bytes=max_total_bytes)
    return manifest, entries, plain_tar


_SNAPSHOT_TIME_RE = re.compile(r"snap-\d{8}T\d{6}Z(?=-)")


def _archive_stem_and_group(filename: str) -> tuple[str, str]:
    """Return `(full_stem, logical_snapshot_id)` for a `snap-*.tar.gz[.pcenc]` archive filename."""
    if filename.endswith(".tar.gz.pcenc"):
        stem = filename[: -len(".tar.gz.pcenc")]
    elif filename.endswith(".tar.gz"):
        stem = filename[: -len(".tar.gz")]
    else:
        stem = filename
    # Only one snapshot runs at a time, so its second names it. A phone's name may have dashes, like the versions.
    made = _SNAPSHOT_TIME_RE.match(stem)
    if made:
        return stem, made.group()
    # Strip trailing `-master` or `-<node_id>` so all archives from one cluster snapshot group together.
    if "-" in stem:
        prefix, suffix = stem.rsplit("-", 1)
        if suffix == "master" or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._]{0,39}", suffix):
            if prefix.startswith("snap-"):
                return stem, prefix
    return stem, stem


def prune_old_snapshots(
    backup_dir: Path,
    *,
    keep_backups: int = 7,
    protected_refs: set[str] | None = None,
    protected_snapshot_ids: set[str] | None = None,
) -> list[str]:
    """Prune old `.tar.gz`/`.tar.gz.pcenc` snapshots by logical snapshot ID beyond `keep_backups`."""
    if not backup_dir.is_dir():
        return []
    keep = max(1, int(keep_backups))
    prot_refs = {str(r).strip() for r in (protected_refs or set()) if str(r).strip()}
    prot_ids = {str(s).strip() for s in (protected_snapshot_ids or set()) if str(s).strip()}
    prot_groups = set(prot_ids)
    for pid in prot_ids:
        _st, grp = _archive_stem_and_group(pid)
        prot_groups.add(grp)

    archives = [
        p
        for pattern in ("snap-*.tar.gz", "snap-*.tar.gz.pcenc")
        for p in backup_dir.glob(pattern)
        if p.is_file() and not p.is_symlink()
    ]
    groups: dict[str, list[Path]] = {}
    for arc in archives:
        _stem, grp_id = _archive_stem_and_group(arc.name)
        groups.setdefault(grp_id, []).append(arc)

    latest = time.time() + WRONG_CLOCK_SEC

    def made(files: list[Path]) -> float:
        at = max(p.stat().st_mtime for p in files)
        return at if at <= latest else 0.0  # else it would stay the newest for years

    ordered_groups = sorted(
        groups.items(),
        key=lambda kv: (made(kv[1]), kv[0]),
        reverse=True,
    )
    removed: list[str] = []
    kept = 0
    for grp_id, files in ordered_groups:
        stems = {_archive_stem_and_group(f.name)[0] for f in files}
        if kept < keep:
            kept += 1
            continue
        is_protected = (grp_id in prot_groups) or bool(stems & prot_ids)
        if not is_protected and prot_refs:
            for arc in files:
                if arc.name.endswith(".pcenc"):
                    continue
                try:
                    with tarfile.open(str(arc), mode="r:gz") as tf:
                        m_info = tf.next()  # written first, so the rest need not be decompressed
                        if m_info is None or m_info.name != "manifest.json":
                            m_info = tf.getmember("manifest.json")
                        mf = tf.extractfile(m_info)
                        if mf is not None:
                            meta = json.loads(mf.read(65536).decode("utf-8"))
                            if str(meta.get("from_ref") or "") in prot_refs or str(meta.get("to_ref") or "") in prot_refs:
                                is_protected = True
                                break
                except Exception:
                    pass
        if is_protected:
            # Never delete protected/rollback snapshots even beyond `keep_backups`
            continue
        for arc in sorted(files, key=lambda p: p.name):
            try:
                arc.unlink()
                removed.append(arc.name)
            except OSError:
                pass
    return removed


def private_master_files(config_path: Path, state_dir: Path, home_dir: Path) -> dict[str, Path]:
    """What else a replacement Master needs, by the name in the archive. Most of it is secret: only for encrypted copies.

    Left out on purpose: the owner's private SSH key (the phones accept the new Master's own key instead), what a local
    worker runs, and state that only describes this machine or this moment.
    """
    from .ssh_host_keys import KNOWN_HOSTS_NAME
    from .tls_ca import CA_CERT_FILENAME, CA_KEY_FILENAME, META_FILENAME, resolve_ca_dir
    from .workertls import CERT_FILENAME, KEY_FILENAME, MASTER_CLIENT_CERT_FILENAME, MASTER_CLIENT_KEY_FILENAME

    cfg_dir, ca_dir = config_path.parent, resolve_ca_dir()
    with contextlib.suppress(ValueError):
        ca_dir = home_dir / ca_dir.relative_to(Path.home())
    files = {f"config/{n}": cfg_dir / n for n in (
        "cron.json", "failover_state.json", "app_upgrades.json", KNOWN_HOSTS_NAME)}
    files.update({f"state/{n}": state_dir / n for n in (
        "secrets.vault", "secrets.key", "remote_access.json", "serial_bridges.json")})
    files.update({f"identity/{n}": state_dir / "tls" / n for n in (
        CERT_FILENAME, KEY_FILENAME, MASTER_CLIENT_CERT_FILENAME, MASTER_CLIENT_KEY_FILENAME)})
    files.update({f"ca/{n}": ca_dir / n for n in (CA_CERT_FILENAME, CA_KEY_FILENAME, META_FILENAME)})
    files["ssh/known_hosts"] = home_dir / ".ssh" / "known_hosts"
    files["signers/allowed_signers"] = home_dir / ".config" / "phonecluster" / "allowed_signers"
    return files


def create_master_state_snapshot(
    *,
    snapshot_id: str,
    backup_dir: Path,
    config_path: Path,
    repo_root: Path,
    state_dir: Path,
    from_ref: str = "",
    to_ref: str = "",
    running_profiles: list[str] | None = None,
    min_free_disk_mb: int = 256,
    keep_backups: int = 7,
    current_version: str = "",
    key_bytes: bytes | None = None,
    skip_prune: bool = False,
    private_home: Path | None = None,
) -> dict[str, Any]:
    """Archive Master configs, custom profiles, ingress/app state, and update state into `backup_dir`.

    `private_home` adds `private_master_files`, so that a new machine can become this Master.
    """
    if private_home is not None and key_bytes is None:
        raise ValueError("Secrets and private keys are only copied encrypted")
    clean_id = validate_snapshot_id(snapshot_id)
    leftovers.sweep(backup_dir, leftovers.HALF_BACKUP)  # first: it may be what fills the disk
    ok_space, free_mb, _total_mb = check_disk_space(backup_dir, min_free_mb=min_free_disk_mb)
    if not ok_space:
        raise OSError(
            f"Insufficient free disk space on Master backup directory '{backup_dir}': "
            f"{free_mb} MB available < {min_free_disk_mb} MB required."
        )

    entries: dict[str, bytes] = {}
    if config_path.is_file() and not config_path.is_symlink():
        entries["config/cluster.json"] = config_path.read_bytes()
    cfg_dir = config_path.parent
    for extra_cfg in ("apps_state.json", "ingress.json"):
        p = cfg_dir / extra_cfg
        if p.is_file() and not p.is_symlink():
            entries[f"config/{extra_cfg}"] = p.read_bytes()

    custom_dir = repo_root / "apps" / "custom"
    custom_entries, _, _ = _collect_dir_files(custom_dir, "apps/custom", max_bytes=16 * 1024 * 1024)
    entries.update(custom_entries)

    upd_state = state_dir / "update_state.json"
    if upd_state.is_file() and not upd_state.is_symlink():
        entries["state/update_state.json"] = upd_state.read_bytes()

    # Record Master worker public certificate (never exports private keys from Master)
    from .workertls import CERT_FILENAME

    for cert_name in (CERT_FILENAME, "worker.crt"):
        tls_cert = state_dir / "tls" / cert_name
        if tls_cert.is_file() and not tls_cert.is_symlink():
            entries[f"tls/{cert_name}"] = tls_cert.read_bytes()
            break

    if private_home is not None:
        for rel, path in private_master_files(config_path, state_dir, private_home).items():
            if path.is_file() and not path.is_symlink():
                entries[rel] = path.read_bytes()

    ext = ".tar.gz.pcenc" if key_bytes is not None else ".tar.gz"
    archive_file = backup_dir / f"{clean_id}-master{ext}"
    meta = _write_tar_gz_atomically(
        archive_file,
        entries,
        manifest={
            "snapshot_id": clean_id,
            "scope": "master",
            "created_at": int(time.time()),
            "from_ref": from_ref,
            "to_ref": to_ref,
            "running_profiles": sorted(set(running_profiles or [])),
            "private": private_home is not None,
        },
        key_bytes=key_bytes,
    )
    pruned = (
        []
        if skip_prune
        else prune_old_snapshots(
            backup_dir,
            keep_backups=keep_backups,
            protected_refs={current_version} if current_version else None,
            protected_snapshot_ids={f"{clean_id}-master"},
        )
    )
    meta["pruned"] = pruned
    return meta


def restore_master_state_snapshot(
    archive_path: Path,
    *,
    config_path: Path,
    repo_root: Path,
    state_dir: Path,
    key_bytes: bytes | None = None,
    private_home: Path | None = None,
    skip_config: bool = False,
) -> dict[str, Any]:
    """Verify SHA-256 manifest (and HMAC when encrypted) and atomically restore Master configs and `apps/custom/`.

    `private_home` also restores `private_master_files`. `skip_config` leaves cluster.json to the caller.
    """
    manifest, entries = read_and_verify_snapshot_archive(archive_path, key_bytes=key_bytes)
    restored: list[str] = []
    cfg_dir = config_path.parent
    custom_root = (repo_root / "apps" / "custom").resolve()
    private = private_master_files(config_path, state_dir, private_home) if private_home is not None else {}

    for rel, data in sorted(entries.items()):
        if rel == "config/cluster.json":
            if not skip_config:
                _atomic_write_bytes(config_path, data, mode=0o600)
                restored.append(rel)
        elif rel in private:
            path = private[rel]
            if rel == "ssh/known_hosts" and path.is_file() and not path.is_symlink():
                have = path.read_bytes()
                new = [line for line in data.splitlines() if line not in have.splitlines()]
                data = have + (b"" if have.endswith(b"\n") or not have else b"\n") + b"".join(ln + b"\n" for ln in new)
            ensure_secure_dir(path.parent)
            _atomic_write_bytes(path, data, mode=0o600)
            restored.append(rel)
        elif rel in {"config/apps_state.json", "config/ingress.json"}:
            _atomic_write_bytes(cfg_dir / rel.split("/", 1)[1], data, mode=0o600)
            restored.append(rel)
        elif rel.startswith("apps/custom/"):
            sub = rel[len("apps/custom/") :]
            target = (custom_root / sub).resolve()
            try:
                target.relative_to(custom_root)
            except ValueError as exc:
                raise ValueError(f"Custom profile restore escapes apps/custom: {rel}") from exc
            _atomic_write_bytes(target, data, mode=0o600)
            restored.append(rel)
        elif rel == "state/update_state.json":
            _atomic_write_bytes(state_dir / "update_state.json", data, mode=0o600)
            restored.append(rel)

    return {
        "restored": True,
        "snapshot_id": manifest.get("snapshot_id", ""),
        "files_restored": restored,
    }


def create_worker_state_snapshot(
    *,
    snapshot_id: str,
    node_id: str,
    supervisor: Any,
    backup_dir: Path | None,
    from_ref: str = "",
    to_ref: str = "",
    backup_app_data: bool = True,
    max_app_backup_mb: int = 256,
    min_free_disk_mb: int = 256,
    keep_backups: int = 7,
    store_local: bool = True,
    return_archive_b64: bool = False,
    app_filter: str = "",
    known_fingerprint: str = "",
) -> dict[str, Any]:
    """Create a worker-side running-profile & app-data backup archive.

    Captures `~/.phonecluster/services.json`, `~/.phonecluster/thermal.json`, active profile
    manifests, and (when `backup_app_data=True`) bounded persistent config/data for each active app.

    `known_fingerprint` is the `content_fingerprint` of the archive the Master already holds for
    `app_filter`. When every file, read and hashed as always, still gives that fingerprint and nothing
    was left out, the reply says `unchanged` and carries the manifest without packing the archive.
    """
    clean_id = validate_snapshot_id(snapshot_id)
    archive_file: Path | None = None
    if store_local:
        if backup_dir is None:
            raise ValueError("backup_dir is required when store_local=True")
        leftovers.sweep(backup_dir, leftovers.HALF_BACKUP)
        ok_space, free_mb, _ = check_disk_space(backup_dir, min_free_mb=min_free_disk_mb)
        if not ok_space:
            raise OSError(
                f"Insufficient free disk space on worker '{node_id}' backup dir '{backup_dir}': "
                f"{free_mb} MB < {min_free_disk_mb} MB required."
            )
        archive_file = backup_dir / f"{clean_id}-{node_id}.tar.gz"

    active_services = supervisor.list_services()
    running_profiles = sorted(
        str(s.get("name"))
        for s in active_services
        if isinstance(s, dict) and s.get("name") and (not app_filter or s.get("name") == app_filter)
    )

    def collect(writer: _SnapshotWriter) -> dict[str, Any]:
        """Read every file into `writer` and return the manifest that belongs to exactly these contents."""
        for name, path in (("worker/services.json", supervisor.services_file), ("worker/thermal.json", supervisor.thermal_file)):
            if path.is_file() and not path.is_symlink():
                writer[name] = path.read_bytes()
        warnings: list[str] = []
        app_collection: dict[str, dict[str, Any]] = {}
        if backup_app_data and hasattr(supervisor, "collect_app_backup_entries"):
            per_app_cap = max(1, int(max_app_backup_mb)) * 1024 * 1024
            # A collector that can hand over each file at once need not hold the whole app in memory.
            direct = {"into": writer} if getattr(supervisor, "collects_into", False) is True else {}
            for svc_name in running_profiles:
                report: dict[str, Any] = {}
                app_entries, truncated, app_warn = supervisor.collect_app_backup_entries(
                    svc_name, max_bytes=per_app_cap, report=report, **direct
                )
                if not direct:
                    writer.update(app_entries)
                del app_entries
                if writer.refused is not None:
                    raise writer.refused
                if truncated or app_warn or f"appdata/{svc_name}/meta.json" not in writer.hashes:
                    report["complete"] = False
                app_collection[svc_name] = report
                if truncated:
                    warnings.append(f"App '{svc_name}' persistent data exceeded {max_app_backup_mb} MB cap (partially archived).")
                if app_warn:
                    warnings.append(app_warn)
        return writer.manifest({
            "snapshot_id": clean_id,
            "scope": "worker",
            "node_id": node_id,
            "created_at": int(time.time()),
            "from_ref": from_ref,
            "to_ref": to_ref,
            "running_profiles": running_profiles,
            "backup_app_data": bool(backup_app_data),
            "app_collection": app_collection,
            "warnings": warnings,
        })

    if archive_file is not None:
        with contextlib.closing(_SnapshotWriter()) as writer:
            manifest = collect(writer)
            raw_bytes = writer.finish(manifest)
        result = _store_archive(archive_file, raw_bytes, manifest)
        result["pruned"] = prune_old_snapshots(
            archive_file.parent,
            keep_backups=keep_backups,
            protected_snapshot_ids={f"{clean_id}-{node_id}"},
        )
        result["stored_local"] = True
        warnings = manifest["warnings"]
        if return_archive_b64:
            if len(raw_bytes) <= MAX_REMOTE_ARCHIVE_BYTES:
                result["archive_b64"] = base64.b64encode(raw_bytes).decode("ascii")
            else:
                warnings.append(
                    f"Archive ({len(raw_bytes)} bytes) exceeds HTTP transfer limit ({MAX_REMOTE_ARCHIVE_BYTES} bytes); kept locally on worker."
                )
        result["warnings"] = warnings
        return result

    # Not storing locally on worker: the archive goes to the Master without touching the phone's flash
    if known_fingerprint and app_filter:
        seen = _SnapshotWriter(pack=False)
        manifest = collect(seen)
        meta = seen.kept.get(f"appdata/{app_filter}/meta.json")
        if (meta is not None and not manifest["warnings"]
                and manifest["app_collection"].get(app_filter, {}).get("complete") is True
                and content_fingerprint(manifest["files"], app_filter) == known_fingerprint):
            return {
                "archive_path": "",
                "encrypted": False,
                "manifest": manifest,
                "stored_local": False,
                "unchanged": True,
                "app_meta_b64": base64.b64encode(meta).decode("ascii"),
                "warnings": manifest["warnings"],
            }

    def too_large(size: str) -> ValueError:
        return ValueError(
            f"Worker snapshot for '{node_id}' ({size} bytes) exceeds {MAX_REMOTE_ARCHIVE_BYTES} byte transfer limit; "
            "lower auto_update.max_app_backup_mb or use backup_target='worker'/'both'."
        )

    # Level 9 may still squeeze an archive below the limit, but not one that is a quarter too large.
    give_up = MAX_REMOTE_ARCHIVE_BYTES + MAX_REMOTE_ARCHIVE_BYTES // 4
    for level in (6, 9):
        with contextlib.closing(_SnapshotWriter(level=level, give_up_bytes=give_up)) as writer:
            try:
                manifest = collect(writer)
            except _ArchiveTooLarge:
                raise too_large(f"more than {give_up}") from None
            raw_bytes = writer.finish(manifest)
        if len(raw_bytes) <= MAX_REMOTE_ARCHIVE_BYTES:
            break
    else:
        raise too_large(str(len(raw_bytes)))
    return {
        "archive_path": "",
        "archive_sha256": sha256_bytes(raw_bytes),
        "size_bytes": len(raw_bytes),
        "encrypted": False,
        "manifest": manifest,
        "stored_local": False,
        "archive_b64": base64.b64encode(raw_bytes).decode("ascii"),
        "warnings": manifest["warnings"],
    }


def restore_worker_state_snapshot(
    archive_path: Path,
    *,
    supervisor: Any,
    restore_app_data: bool = True,
) -> dict[str, Any]:
    """Verify SHA-256 manifest and safely restore worker `services.json`, `thermal.json`, and app data."""
    manifest, entries = read_and_verify_snapshot_archive(archive_path)
    restored: list[str] = []

    if "worker/services.json" in entries:
        _atomic_write_bytes(supervisor.services_file, entries["worker/services.json"], mode=0o600)
        restored.append("worker/services.json")
    if "worker/thermal.json" in entries:
        _atomic_write_bytes(supervisor.thermal_file, entries["worker/thermal.json"], mode=0o600)
        restored.append("worker/thermal.json")

    if restore_app_data and hasattr(supervisor, "restore_app_backup_entries"):
        app_files = {k: v for k, v in entries.items() if k.startswith("appdata/")}
        if app_files:
            restored.extend(supervisor.restore_app_backup_entries(app_files))

    if hasattr(supervisor, "reconcile_from_disk"):
        supervisor.reconcile_from_disk()

    return {
        "restored": True,
        "snapshot_id": manifest.get("snapshot_id", ""),
        "running_profiles": manifest.get("running_profiles", []),
        "files_restored": restored,
    }


# ---------------------------------------------------------------------------
# Master Vault Index & Multi-Target Orchestrator (`both` / `master` / `worker` / `storage_node`)
# ---------------------------------------------------------------------------

class StateVault:
    """Master-side Profile Vault managing snapshots across Master, Workers, Both, or a Storage Node."""

    def __init__(
        self,
        controller: Any,
        *,
        config_path: Path,
        repo_root: Path | None = None,
        state_dir: Path | None = None,
        home_dir: Path | None = None,
        worker_call_fn: Callable[[Any, str, dict[str, Any], float], tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        self.controller = controller
        self.config_path = Path(config_path).resolve()
        self.repo_root = (repo_root if repo_root is not None else _default_repo_root()).resolve()
        self.home_dir = (home_dir if home_dir is not None else Path.home()).resolve()
        self.state_dir = (state_dir if state_dir is not None else (self.home_dir / ".phonecluster")).resolve()
        self._worker_call_fn = worker_call_fn

    def _index_path(self) -> Path:
        return self.state_dir / "snapshots_index.json"

    def _load_index(self, *, strict: bool = False) -> list[dict[str, Any]]:
        p = self._index_path()
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(raw, list):
                raise ValueError("it holds no list")
            return [item for item in raw if isinstance(item, dict)]
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            if strict:
                raise ValueError(f"The list of snapshots cannot be read, so no new one is made: {p} ({exc}). Restore that "
                                 "file, or move it away to start a new list") from None
            return []

    def _save_index(self, records: list[dict[str, Any]]) -> None:
        ensure_secure_dir(self.state_dir)
        data = (json.dumps(records[-200:], indent=2) + "\n").encode("utf-8")
        _atomic_write_bytes(self._index_path(), data, mode=0o600)

    def _au_cfg(self) -> Any:
        with self.controller.config_lock:
            return self.controller.config.auto_update

    def _load_encryption_key_bytes(self, *, require_if_configured: bool = False) -> bytes | None:
        au = self._au_cfg()
        if not bool(getattr(au, "encrypt_backups", False)) and not require_if_configured:
            return None
        raw_kf = str(getattr(au, "backup_key_file", "") or "").strip()
        if not raw_kf:
            if bool(getattr(au, "encrypt_backups", False)) or require_if_configured:
                raise ValueError(
                    "Encrypted backups require auto_update.backup_key_file pointing to an external 0600 keyfile "
                    "(create one with `pc auto-update backups init-key <external-path>`)."
                )
            return None
        kf = validate_vault_keyfile(raw_kf, repo_root=self.repo_root)
        return kf.read_bytes()

    def resolve_master_backup_dir(self, override: str | None = None) -> Path:
        au = self._au_cfg()
        raw = override if override is not None else au.master_backup_dir
        return validate_backup_path(
            raw or DEFAULT_MASTER_BACKUP_DIR,
            role="master",
            repo_root=self.repo_root,
            home_dir=self.home_dir,
            extra_allowed_roots=au.extra_backup_roots,
        )

    def resolve_worker_backup_dir_str(self, node: Any) -> str:
        au = self._au_cfg()
        return (getattr(node, "backup_dir", "") or "").strip() or au.worker_backup_dir or DEFAULT_WORKER_BACKUP_DIR

    def _call_worker(
        self,
        node: Any,
        path: str,
        payload: dict[str, Any],
        timeout_sec: float = 90.0,
    ) -> tuple[int, dict[str, Any]]:
        if self._worker_call_fn is not None:
            return self._worker_call_fn(node, path, payload, timeout_sec)
        # Default: send through AppManager's authenticated pinned-TLS transport. Archive replies are
        # base64 JSON, so allow up to the transfer cap (plus encoding overhead) instead of 1 MiB.
        return self.controller.apps._worker_request(
            node, "POST", path, payload=payload, timeout_sec=timeout_sec,
            max_response_bytes=BACKUP_REPLY_MAX_BYTES,
        )

    def probe_location(
        self,
        raw_path: str,
        *,
        role: str = "master",
        node_id: str = "",
    ) -> dict[str, Any]:
        """Probe Master or a specific Worker's backup path for validity, writability & free space."""
        au = self._au_cfg()
        if role == "master" or not node_id:
            return probe_backup_location(
                raw_path,
                role="master",
                min_free_mb=au.min_free_disk_mb,
                repo_root=self.repo_root,
                home_dir=self.home_dir,
                extra_allowed_roots=au.extra_backup_roots,
            )
        with self.controller.config_lock:
            node = self.controller.config.get_node(validate_node_id(node_id))
        code, resp = self._call_worker(
            node,
            "/backup/probe",
            {"path": raw_path, "min_free_mb": au.min_free_disk_mb, "tier": int(node.tier or 0)},
            timeout_sec=10.0,
        )
        if code != 200:
            return {
                "valid": False,
                "path": raw_path,
                "resolved_path": "",
                "writable": False,
                "free_mb": 0,
                "total_mb": 0,
                "warning": "",
                "error": resp.get("error") or f"Worker '{node.id}' probe failed (HTTP {code})",
            }
        return resp

    def create_pre_update_snapshot(
        self,
        *,
        from_ref: str = "",
        to_ref: str = "",
        nodes: list[Any] | None = None,
        running_profiles_by_node: dict[str, list[str]] | None = None,
        current_version: str = "",
        app_filter: str = "",
    ) -> dict[str, Any]:
        """Create coordinated pre-update snapshot across Master and Workers per `backup_target`."""
        with update_operation_lock(self.state_dir, reason="vault_snapshot"):
            unrecorded: list[Path] = []
            try:
                return self._create_pre_update_snapshot_locked(
                    unrecorded,
                    from_ref=from_ref,
                    to_ref=to_ref,
                    nodes=nodes,
                    running_profiles_by_node=running_profiles_by_node,
                    current_version=current_version,
                    app_filter=app_filter,
                )
            except BaseException:
                # Half a snapshot is in no list. Left behind, it would take the place of a whole one.
                for path in unrecorded:
                    with contextlib.suppress(OSError):
                        path.unlink()
                raise

    def _create_pre_update_snapshot_locked(
        self,
        unrecorded: list[Path],
        *,
        from_ref: str = "",
        to_ref: str = "",
        nodes: list[Any] | None = None,
        running_profiles_by_node: dict[str, list[str]] | None = None,
        current_version: str = "",
        app_filter: str = "",
    ) -> dict[str, Any]:
        au = self._au_cfg()
        target_mode = au.backup_target
        if target_mode not in VALID_BACKUP_TARGETS:
            raise ValueError(f"Unsupported backup_target: {target_mode!r}")

        self._load_index(strict=True)  # a new list would forget the old snapshots
        snap_id = generate_snapshot_id(from_ref, to_ref)
        master_dir = self.resolve_master_backup_dir()

        with self.controller.config_lock:
            all_nodes = list(self.controller.config.nodes)
            storage_node_obj = None
            if target_mode == "storage_node":
                if not au.backup_storage_node:
                    raise ValueError("backup_target='storage_node' requires auto_update.backup_storage_node")
                storage_node_obj = self.controller.config.get_node(au.backup_storage_node)

        target_nodes = list(nodes) if nodes is not None else [n for n in all_nodes if n.role == "worker"]

        # 1. Pre-flight disk space check on Master (always stores Master-only configs locally)
        ok_m_space, m_free, _ = check_disk_space(master_dir, min_free_mb=au.min_free_disk_mb)
        if not ok_m_space:
            raise OSError(
                f"Master backup path '{master_dir}' has only {m_free} MB free (< {au.min_free_disk_mb} MB minimum)."
            )

        all_running_profiles: list[str] = []
        if running_profiles_by_node:
            for plist in running_profiles_by_node.values():
                all_running_profiles.extend(plist)

        enc_key_bytes = self._load_encryption_key_bytes()
        ext = ".tar.gz.pcenc" if enc_key_bytes is not None else ".tar.gz"

        # 2. Create Master state snapshot
        master_meta = create_master_state_snapshot(
            snapshot_id=snap_id,
            backup_dir=master_dir,
            config_path=self.config_path,
            repo_root=self.repo_root,
            state_dir=self.state_dir,
            from_ref=from_ref,
            to_ref=to_ref,
            running_profiles=all_running_profiles,
            min_free_disk_mb=au.min_free_disk_mb,
            keep_backups=au.keep_backups,
            current_version=current_version,
            key_bytes=enc_key_bytes,
            skip_prune=True,
        )
        unrecorded.append(Path(master_meta["archive_path"]))
        locations: list[str] = [f"master:{master_meta['archive_path']}"]
        worker_results: dict[str, dict[str, Any]] = {}
        warnings: list[str] = []

        # For a storage phone, the archives wait here until every phone has delivered. It deletes its oldest snapshot
        # with each one it receives, so half snapshots would cost it the whole ones.
        to_storage: list[tuple[str, Path, list[str]]] = [("Master", Path(master_meta["archive_path"]), [])]

        # 3. Capture Worker snapshots according to `backup_target`
        # When encryption is enabled, NEVER leave an unencrypted plaintext `.tar.gz` on the worker's disk:
        # fetch plaintext tar over pinned TLS, encrypt on Master using Master's keyfile, and ship `.pcenc`
        # back to worker / storage_node via `/backup/receive`.
        want_worker_copy = target_mode in {"both", "worker"}
        worker_store_plain = want_worker_copy and (enc_key_bytes is None)
        fetch_to_master = (enc_key_bytes is not None) or (target_mode in {"both", "master", "storage_node"})

        for node in target_nodes:
            w_bdir = self.resolve_worker_backup_dir_str(node)
            code, wresp = self._call_worker(
                node,
                "/backup/snapshot",
                {
                    "snapshot_id": snap_id,
                    "from_ref": from_ref,
                    "to_ref": to_ref,
                    "backup_dir": w_bdir,
                    "backup_app_data": bool(au.backup_app_data),
                    "max_app_backup_mb": int(au.max_app_backup_mb),
                    "min_free_disk_mb": int(au.min_free_disk_mb),
                    "keep_backups": int(au.keep_backups),
                    "store_local": worker_store_plain,
                    "return_archive_b64": fetch_to_master,
                    "tier": int(node.tier or 0),
                    "app_filter": app_filter,
                },
                timeout_sec=120.0,
            )
            if code != 200 or not wresp.get("ok"):
                err = wresp.get("error") or f"HTTP {code}"
                raise RuntimeError(f"Pre-update backup failed on worker '{node.id}': {err}")

            w_profiles = list((wresp.get("manifest") or {}).get("running_profiles") or [])
            for p in w_profiles:
                if p not in all_running_profiles:
                    all_running_profiles.append(p)
            for w in wresp.get("warnings") or []:
                warnings.append(f"{node.id}: {w}")

            node_locs: list[str] = []
            recorded_size = int(wresp.get("size_bytes") or 0)
            recorded_sha = str(wresp.get("archive_sha256") or "")

            if worker_store_plain and wresp.get("archive_path"):
                loc = f"worker:{node.id}:{wresp['archive_path']}"
                locations.append(loc)
                node_locs.append(loc)

            arc_b64 = wresp.get("archive_b64")
            if arc_b64:
                raw_arc = base64.b64decode(arc_b64)
                if enc_key_bytes is not None:
                    raw_arc = encrypt_vault_bytes(raw_arc, enc_key_bytes)
                    recorded_size = len(raw_arc)
                    recorded_sha = sha256_bytes(raw_arc)
                send_b64 = base64.b64encode(raw_arc).decode("ascii") if enc_key_bytes is not None else arc_b64

                if target_mode in {"both", "master"}:
                    dest_arc = master_dir / f"{snap_id}-{node.id}{ext}"
                    _atomic_write_bytes(dest_arc, raw_arc, mode=0o600)
                    unrecorded.append(dest_arc)
                    loc = f"master:{dest_arc}"
                    locations.append(loc)
                    node_locs.append(loc)

                if want_worker_copy and enc_key_bytes is not None:
                    wc, wrecv = self._call_worker(
                        node,
                        "/backup/receive",
                        {
                            "snapshot_id": snap_id,
                            "filename": f"{snap_id}-{node.id}{ext}",
                            "archive_b64": send_b64,
                            "backup_dir": w_bdir,
                            "min_free_disk_mb": au.min_free_disk_mb,
                            "keep_backups": au.keep_backups,
                            "tier": int(node.tier or 0),
                        },
                        timeout_sec=60.0,
                    )
                    if wc != 200 or not wrecv.get("stored"):
                        raise RuntimeError(
                            f"Worker '{node.id}' failed storing encrypted local snapshot: {wrecv.get('error', f'HTTP {wc}')}"
                        )
                    loc = f"worker:{node.id}:{wrecv.get('archive_path', '')}"
                    locations.append(loc)
                    node_locs.append(loc)

                if storage_node_obj is not None:
                    waiting = master_dir / f"{snap_id}-{node.id}{ext}"
                    unrecorded.append(waiting)
                    _atomic_write_bytes(waiting, raw_arc, mode=0o600)
                    to_storage.append((f"'{node.id}'", waiting, node_locs))

            worker_results[node.id] = {
                "ok": True,
                "running_profiles": w_profiles,
                "size_bytes": recorded_size,
                "archive_sha256": recorded_sha,
                "encrypted": enc_key_bytes is not None,
                "locations": node_locs,
            }

        if storage_node_obj is not None:
            still_needed = sorted(self._last_of_each(self._load_index(strict=True)))
            for owner, path, locs in to_storage:
                sc, sresp = self._call_worker(
                    storage_node_obj,
                    "/backup/receive",
                    {
                        "snapshot_id": snap_id,
                        "filename": path.name,
                        "archive_b64": base64.b64encode(path.read_bytes()).decode("ascii"),
                        "protected_snapshot_ids": still_needed,
                        "backup_dir": self.resolve_worker_backup_dir_str(storage_node_obj),
                        "min_free_disk_mb": au.min_free_disk_mb,
                        "keep_backups": au.keep_backups,
                        "tier": int(storage_node_obj.tier or 0),
                    },
                    timeout_sec=60.0,
                )
                if sc != 200 or not sresp.get("stored"):
                    raise RuntimeError(
                        f"Storage node '{storage_node_obj.id}' failed storing {owner} snapshot: {sresp.get('error', f'HTTP {sc}')}"
                    )
                loc = f"storage_node:{storage_node_obj.id}:{sresp.get('archive_path', '')}"
                locations.append(loc)
                locs.append(loc)
            for _owner, path, _locs in to_storage[1:]:
                path.unlink()

        record = {
            "snapshot_id": snap_id,
            "created_at": int(time.time()),
            "from_ref": from_ref,
            "to_ref": to_ref,
            "backup_target": target_mode,
            "running_profiles": sorted(set(all_running_profiles)),
            "locations": locations,
            "master": {
                "archive_path": master_meta["archive_path"],
                "archive_sha256": master_meta["archive_sha256"],
                "size_bytes": master_meta["size_bytes"],
            },
            "workers": worker_results,
            "warnings": warnings,
            "app_filter": app_filter,
        }
        idx = self._load_index(strict=True)
        idx.append(record)
        self._save_index(idx)
        unrecorded.clear()

        # Prune Master backup directory ONCE, after all workers finish and the snapshot is recorded, so current multi-node snapshot
        # is never self-pruned and encrypted rollback baselines are protected via snapshots_index.
        prot_ids: set[str] = {snap_id}
        if current_version:
            for prev_rec in idx:
                if str(prev_rec.get("from_ref") or "") == current_version or str(prev_rec.get("to_ref") or "") == current_version:
                    psid = str(prev_rec.get("snapshot_id") or "").strip()
                    if psid:
                        prot_ids.add(psid)
        prot_ids |= self._last_of_each(idx)
        prune_old_snapshots(
            master_dir,
            keep_backups=au.keep_backups,
            protected_refs={current_version} if current_version else None,
            protected_snapshot_ids=prot_ids,
        )
        return record

    def _last_of_each(self, idx: list[dict[str, Any]]) -> set[str]:
        """The newest snapshot of every phone and every deployed app. Phones that were off, or snapshots of a single
        app, must not cost the others their only one."""
        with self.controller.config_lock:
            wanted = {("phone", n.id) for n in self.controller.config.nodes if n.role == "worker"}
        wanted |= {("app", app) for app in self.controller.apps.load_apps_state(config_path=self.config_path)}
        keep: set[str] = set()
        for rec in reversed(idx):
            one_app = rec.get("app_filter") or (rec.get("from_ref") == "manual-backup" and rec.get("to_ref") != "all-profiles")
            found: set[tuple[str, str]] = set()
            for nid, worker in (rec.get("workers") or {}).items():
                found |= {("app", str(app)) for app in worker.get("running_profiles") or []}
                if not one_app:
                    found.add(("phone", nid))
            if found & wanted:
                keep.add(str(rec.get("snapshot_id") or ""))
                wanted -= found
        return keep

    def list_snapshots(self) -> list[dict[str, Any]]:
        """List recorded snapshots newest-first."""
        return list(reversed(self._load_index()))

    def get_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        clean_id = validate_snapshot_id(snapshot_id)
        for item in self._load_index():
            if item.get("snapshot_id") == clean_id:
                return item
        raise KeyError(f"Snapshot '{clean_id}' not found in vault index")

    def restore_snapshot(
        self,
        snapshot_id: str,
        *,
        source: str = "auto",
        restore_master: bool = True,
        restore_workers: bool = True,
        node_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Restore Master and/or Worker profile state from a verified snapshot."""
        with update_operation_lock(self.state_dir, reason="vault_restore"):
            return self._restore_snapshot_locked(
                snapshot_id,
                source=source,
                restore_master=restore_master,
                restore_workers=restore_workers,
                node_ids=node_ids,
            )

    def _restore_snapshot_locked(
        self,
        snapshot_id: str,
        *,
        source: str = "auto",
        restore_master: bool = True,
        restore_workers: bool = True,
        node_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        if source not in {"auto", "master", "worker"}:
            raise ValueError("source must be 'auto', 'master', or 'worker'")
        rec = self.get_snapshot(snapshot_id)
        out: dict[str, Any] = {
            "snapshot_id": rec["snapshot_id"],
            "source": source,
            "master": None,
            "workers": {},
            "ok": True,
        }

        if restore_master:
            m_arc_str = str((rec.get("master") or {}).get("archive_path") or "")
            m_arc_p = Path(m_arc_str) if m_arc_str else None
            if m_arc_p is not None and m_arc_p.is_file():
                k_bytes = (
                    self._load_encryption_key_bytes(require_if_configured=True)
                    if (is_encrypted_vault_file(m_arc_p) or m_arc_p.name.endswith(".pcenc"))
                    else None
                )
                out["master"] = restore_master_state_snapshot(
                    m_arc_p,
                    config_path=self.config_path,
                    repo_root=self.repo_root,
                    state_dir=self.state_dir,
                    key_bytes=k_bytes,
                )
            else:
                out["master"] = {"restored": False, "error": f"Master snapshot archive missing: {m_arc_str}"}
                out["ok"] = False

        if restore_workers:
            wanted = set(node_ids) if node_ids else set((rec.get("workers") or {}).keys())
            with self.controller.config_lock:
                node_map = {n.id: n for n in self.controller.config.nodes}
            for nid in sorted(wanted):
                node = node_map.get(nid)
                if node is None:
                    out["workers"][nid] = {"restored": False, "error": f"Node '{nid}' not in cluster.json"}
                    out["ok"] = False
                    continue
                w_meta = (rec.get("workers") or {}).get(nid) or {}
                locs = list(w_meta.get("locations") or [])
                master_copy = ""
                worker_copy = ""
                storage_copy: tuple[str, str] | None = None
                for loc in locs:
                    if loc.startswith("master:"):
                        master_copy = loc[len("master:") :]
                    elif loc.startswith(f"worker:{nid}:"):
                        worker_copy = loc[len(f"worker:{nid}:") :]
                    elif loc.startswith("storage_node:"):
                        rest = loc[len("storage_node:") :]
                        if ":" in rest:
                            snid, spath = rest.split(":", 1)
                            storage_copy = (snid, spath)

                payload: dict[str, Any] = {
                    "snapshot_id": rec["snapshot_id"],
                    "restore_app_data": True,
                }

                want_sha = str(w_meta.get("archive_sha256") or "").lower()

                def _prepare_bytes_for_restore(raw_bytes: bytes, arc_name: str) -> str:
                    # An archive proves only that it is whole. The phone that stored it could hand out another one.
                    if want_sha and sha256_bytes(raw_bytes) != want_sha:
                        raise ValueError(f"The archive {arc_name} is not the one that was stored for '{nid}'")
                    needs_key = raw_bytes.startswith(VAULT_ENC_MAGIC) or arc_name.endswith(".pcenc")
                    wk_bytes = self._load_encryption_key_bytes(require_if_configured=True) if needs_key else None
                    plain_tar = plain_snapshot_bytes(raw_bytes, key_bytes=wk_bytes, archive_name=arc_name)
                    scan_snapshot_bytes(plain_tar)
                    return base64.b64encode(plain_tar).decode("ascii")

                def _fetch_remote_for_restore(src_node: NodeConfig, remote_path: str) -> tuple[bool, str]:
                    fc, fresp = self._call_worker(
                        src_node,
                        "/backup/fetch",
                        {"archive_path": remote_path, "tier": int(src_node.tier or 0)},
                        timeout_sec=120.0,
                    )
                    if fc != 200 or not fresp.get("ok") or not fresp.get("archive_b64"):
                        return False, str(fresp.get("error") or f"HTTP {fc}")
                    try:
                        raw_remote = base64.b64decode(str(fresp["archive_b64"]), validate=True)
                        return True, _prepare_bytes_for_restore(raw_remote, Path(remote_path).name)
                    except (ValueError, tarfile.TarError, EOFError) as exc:
                        return False, str(exc)

                if source == "worker" or (source == "auto" and worker_copy and not master_copy and storage_copy is None):
                    if not worker_copy:
                        out["workers"][nid] = {"restored": False, "error": "No worker-local snapshot path recorded"}
                        out["ok"] = False
                        continue
                    if worker_copy.endswith(".pcenc"):
                        ok_f, b64_or_err = _fetch_remote_for_restore(node, worker_copy)
                        if not ok_f:
                            out["workers"][nid] = {"restored": False, "error": f"Failed fetching encrypted worker snapshot: {b64_or_err}"}
                            out["ok"] = False
                            continue
                        payload["archive_b64"] = b64_or_err
                    else:
                        payload["archive_path"] = worker_copy
                else:
                    if master_copy and Path(master_copy).is_file():
                        mc_p = Path(master_copy)
                        try:
                            payload["archive_b64"] = _prepare_bytes_for_restore(mc_p.read_bytes(), mc_p.name)
                        except (ValueError, tarfile.TarError, EOFError, OSError) as exc:
                            out["workers"][nid] = {"restored": False, "error": str(exc)}
                            out["ok"] = False
                            continue
                    elif storage_copy is not None:
                        snid, spath = storage_copy
                        s_node = node_map.get(snid)
                        if s_node is None:
                            out["workers"][nid] = {"restored": False, "error": f"Storage node '{snid}' not in cluster.json"}
                            out["ok"] = False
                            continue
                        ok_f, b64_or_err = _fetch_remote_for_restore(s_node, spath)
                        if not ok_f:
                            out["workers"][nid] = {"restored": False, "error": f"Failed fetching snapshot from storage_node '{snid}': {b64_or_err}"}
                            out["ok"] = False
                            continue
                        payload["archive_b64"] = b64_or_err
                    elif worker_copy:
                        if worker_copy.endswith(".pcenc"):
                            ok_f, b64_or_err = _fetch_remote_for_restore(node, worker_copy)
                            if not ok_f:
                                out["workers"][nid] = {"restored": False, "error": f"Failed fetching encrypted worker snapshot: {b64_or_err}"}
                                out["ok"] = False
                                continue
                            payload["archive_b64"] = b64_or_err
                        else:
                            payload["archive_path"] = worker_copy
                    else:
                        out["workers"][nid] = {"restored": False, "error": "No readable snapshot archive available"}
                        out["ok"] = False
                        continue

                code, resp = self._call_worker(node, "/backup/restore", payload, timeout_sec=120.0)
                if code == 200 and resp.get("restored"):
                    out["workers"][nid] = resp
                else:
                    out["workers"][nid] = {"restored": False, "error": resp.get("error") or f"HTTP {code}"}
                    out["ok"] = False

        return out


# ---------------------------------------------------------------------------
# HMAC-Signed Code-Only Worker Update Manifests & Atomic Staging Swap
# ---------------------------------------------------------------------------

UPDATE_MANIFEST_MAX_SKEW_SEC = 300.0
MAX_UPDATE_MANIFEST_FILES = 512
MAX_UPDATE_MANIFEST_TOTAL_BYTES = 18 * 1024 * 1024
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9._-]{8,128}$")
_ARCHIVE_FILENAME_RE = re.compile(r"^snap-[A-Za-z0-9._-]{4,140}\.tar\.gz(?:\.pcenc)?$")


def _canonical_update_signature_bytes(
    *,
    version: str,
    commit_sha: str,
    timestamp: int,
    nonce: str,
    file_hashes: dict[str, str],
) -> bytes:
    """Compute canonical JSON signing input covering version, commit, anti-replay fields, and every file hash."""
    doc = {
        "version": str(version),
        "commit_sha": str(commit_sha).lower(),
        "timestamp": int(timestamp),
        "nonce": str(nonce),
        "files": {k: str(file_hashes[k]).lower() for k in sorted(file_hashes.keys())},
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _sign_update_manifest_bytes(node_token: str, canonical_bytes: bytes) -> str:
    return hmac.new(node_token.encode("utf-8"), canonical_bytes, hashlib.sha256).hexdigest()


def build_signed_update_manifest(
    repo_root: Path,
    *,
    version: str,
    commit_sha: str,
    node_token: str,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Build an HMAC-SHA256-signed code-only update manifest for atomic worker deployment."""
    root = Path(repo_root).resolve()
    clean_sha = str(commit_sha or "").strip().lower()
    if not _HEX_SHA_RE.fullmatch(clean_sha):
        raise ValueError(f"Invalid commit_sha for update manifest: {commit_sha!r}")
    clean_ver = str(version or "").strip()
    if not clean_ver or len(clean_ver) > 64 or any(c in clean_ver for c in "\x00\r\n"):
        raise ValueError(f"Invalid version string for update manifest: {version!r}")
    if not node_token:
        raise ValueError("node_token is required to sign update manifest")

    ts = int(time.time() if timestamp is None else timestamp)
    nc = str(nonce or secrets.token_hex(16))
    if not _NONCE_RE.fullmatch(nc):
        raise ValueError(f"Invalid nonce: {nc!r}")

    # Workers never read the app catalog (the Master sends each profile with its deployment, and `pc sync` leaves
    # it out too). Its hundreds of files alone would exceed the limit that workers in the field enforce.
    code_files = {rel: path for rel, path in collect_code_only_files(root).items() if not rel.startswith("apps/")}
    if len(code_files) > MAX_UPDATE_MANIFEST_FILES:
        raise ValueError(f"Too many code files ({len(code_files)} > {MAX_UPDATE_MANIFEST_FILES})")

    files_payload: dict[str, dict[str, Any]] = {}
    file_hashes: dict[str, str] = {}
    total_bytes = 0
    for rel, file_path in sorted(code_files.items()):
        raw = file_path.read_bytes()
        total_bytes += len(raw)
        if total_bytes > MAX_UPDATE_MANIFEST_TOTAL_BYTES:
            raise ValueError("Code-only manifest exceeds maximum total byte budget")
        digest = sha256_bytes(raw)
        file_hashes[rel] = digest
        is_exec = rel in {"phonecluster_cli.py", "scripts/phonecluster-usb-recover.py"} or rel.endswith(".sh")
        files_payload[rel] = {
            "sha256": digest,
            "mode": 0o755 if is_exec else 0o644,
            "content_b64": base64.b64encode(raw).decode("ascii"),
        }

    canonical = _canonical_update_signature_bytes(
        version=clean_ver,
        commit_sha=clean_sha,
        timestamp=ts,
        nonce=nc,
        file_hashes=file_hashes,
    )
    signature = _sign_update_manifest_bytes(node_token, canonical)
    return {
        "version": clean_ver,
        "commit_sha": clean_sha,
        "timestamp": ts,
        "nonce": nc,
        "signature": signature,
        "files": files_payload,
    }


def _assert_no_symlink_components(root: Path, relpath: str) -> Path:
    """Resolve `root / relpath` while rejecting any symlink along parent or target components."""
    root_real = root.resolve()
    cur = root_real
    parts = normalize_relpath(relpath).split("/")
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing to traverse or overwrite symlink: {cur}")
    target = cur.resolve()
    try:
        target.relative_to(root_real)
    except ValueError as exc:
        raise ValueError(f"Target path escapes repository root: {relpath}") from exc
    return target


def _holds(path: Path, sha256: str, mode: int) -> bool:
    """Whether `path` is a regular file with exactly these contents and permissions."""
    try:
        st = path.lstat()
        return stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == mode and sha256_file(path) == sha256
    except OSError:
        return False


def verify_and_apply_update_manifest(
    payload: dict[str, Any],
    *,
    node_token: str,
    repo_root: Path,
    state_dir: Path,
    replay_cache: Any,
    now: float | None = None,
) -> dict[str, Any]:
    """Verify HMAC signature, anti-replay nonce, code-only allowlist & SHA-256, stage, and atomically swap.

    Strictly preserves ALL protected state (`config/`, `apps/custom/`, `services.json`, `thermal.json`,
    `logs/`, `docker-data/`, `/srv/phonecluster/`, TLS keys, and backup vaults).
    """
    if not isinstance(payload, dict):
        raise ValueError("Update payload must be a JSON object")
    if not node_token:
        raise ValueError("Worker auth token is not configured")

    version = str(payload.get("version") or "").strip()
    commit_sha = str(payload.get("commit_sha") or "").strip().lower()
    raw_ts = payload.get("timestamp")
    nonce = str(payload.get("nonce") or "").strip()
    signature = str(payload.get("signature") or "").strip().lower()
    raw_files = payload.get("files")

    if not version or len(version) > 64 or any(c in version for c in "\x00\r\n"):
        raise ValueError("Invalid update manifest version")
    if not _HEX_SHA_RE.fullmatch(commit_sha):
        raise ValueError("Invalid update manifest commit_sha")
    if isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)) or not math.isfinite(float(raw_ts)):
        raise ValueError("Invalid update manifest timestamp")
    ts = int(raw_ts)
    cur_now = float(time.time() if now is None else now)
    if abs(cur_now - float(ts)) > UPDATE_MANIFEST_MAX_SKEW_SEC:
        raise ValueError(f"Update manifest timestamp outside +/-{int(UPDATE_MANIFEST_MAX_SKEW_SEC)}s window")
    if not _NONCE_RE.fullmatch(nonce):
        raise ValueError("Invalid update manifest nonce")
    if not _SHA256_HEX_RE.fullmatch(signature):
        raise ValueError("Invalid update manifest signature format")
    if not isinstance(raw_files, dict) or not raw_files:
        raise ValueError("Update manifest must include a non-empty 'files' object")
    if len(raw_files) > MAX_UPDATE_MANIFEST_FILES:
        raise ValueError(f"Update manifest exceeds maximum file count ({MAX_UPDATE_MANIFEST_FILES})")

    # Step 1: Validate every path against the strict code-only allowlist BEFORE decoding or touching disk
    file_hashes: dict[str, str] = {}
    decoded_files: dict[str, tuple[bytes, int, str]] = {}
    total_bytes = 0
    for raw_rel, entry in sorted(raw_files.items()):
        if not isinstance(raw_rel, str) or not isinstance(entry, dict):
            raise ValueError("Malformed entry in update manifest 'files'")
        rel = normalize_relpath(raw_rel)
        if is_protected_relpath(rel) or not is_code_only_relpath(rel):
            raise ValueError(f"Update manifest rejected non-code or protected path: {rel!r}")
        exp_sha = str(entry.get("sha256") or "").strip().lower()
        if not _SHA256_HEX_RE.fullmatch(exp_sha):
            raise ValueError(f"Invalid SHA-256 digest for '{rel}'")
        file_hashes[rel] = exp_sha

    # Step 2: Verify HMAC signature BEFORE touching replay cache or decoding base64 blobs
    canonical = _canonical_update_signature_bytes(
        version=version,
        commit_sha=commit_sha,
        timestamp=ts,
        nonce=nonce,
        file_hashes=file_hashes,
    )
    expected_sig = _sign_update_manifest_bytes(node_token, canonical)
    if not hmac.compare_digest(signature, expected_sig):
        raise PermissionError("Update manifest HMAC signature verification failed")

    # Step 3: Anti-replay check
    if replay_cache is not None:
        if not replay_cache.check_and_record(f"upd:{nonce}"):
            raise PermissionError("Replayed update manifest nonce rejected")

    # Step 4: Decode & verify every file's exact SHA-256
    for rel, exp_sha in sorted(file_hashes.items()):
        entry = raw_files[rel]
        b64 = entry.get("content_b64")
        if not isinstance(b64, str):
            raise ValueError(f"Missing content_b64 for '{rel}'")
        try:
            raw_bytes = base64.b64decode(b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 payload for '{rel}': {exc}") from exc
        if len(raw_bytes) > MAX_CODE_FILE_BYTES:
            raise ValueError(f"File '{rel}' exceeds max code file size ({MAX_CODE_FILE_BYTES} bytes)")
        total_bytes += len(raw_bytes)
        if total_bytes > MAX_UPDATE_MANIFEST_TOTAL_BYTES:
            raise ValueError("Update manifest total decoded payload exceeds limit")
        actual_sha = sha256_bytes(raw_bytes)
        if actual_sha != exp_sha:
            raise ValueError(f"SHA-256 mismatch for '{rel}' in update manifest")
        raw_mode = entry.get("mode", 0o644)
        mode = 0o755 if (isinstance(raw_mode, int) and (raw_mode & 0o111) and (rel.endswith(".sh") or rel == "phonecluster_cli.py")) else 0o644
        decoded_files[rel] = (raw_bytes, mode, exp_sha)

    # Step 5: Stage all files under ~/.phonecluster/staging/<sha>/ & verify on disk
    root = Path(repo_root).resolve()
    sdir = Path(state_dir).resolve()
    ensure_secure_dir(sdir)
    staging_root = sdir / "staging"
    ensure_secure_dir(staging_root)
    stage_dir = staging_root / f"{commit_sha[:16]}-{secrets.token_hex(4)}"
    ensure_secure_dir(stage_dir)

    prev_backup_dir = sdir / "backups" / "prev-code"
    ensure_secure_dir(prev_backup_dir)

    try:
        # Verify destination paths contain no symlinks BEFORE mutating anything
        dest_map = {rel: _assert_no_symlink_components(root, rel) for rel in sorted(decoded_files)}

        # Most files are the same in the next version. Writing them again would only wear the phone's flash.
        in_place = {rel for rel, (_raw, mode, exp_sha) in decoded_files.items() if _holds(dest_map[rel], exp_sha, mode)}

        staged_paths: dict[str, tuple[Path, int]] = {}
        for rel, (raw_bytes, mode, exp_sha) in sorted(decoded_files.items()):
            if rel in in_place:
                continue
            staged = stage_dir / rel
            staged.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write_bytes(staged, raw_bytes, mode=mode)
            if sha256_file(staged) != exp_sha:
                raise OSError(f"Staged file integrity check failed for '{rel}'")
            staged_paths[rel] = (staged, mode)

        # Backup previous code files into ~/.phonecluster/backups/prev-code/
        for rel, dest in sorted(dest_map.items()):
            if dest.is_file() and not dest.is_symlink():
                bak = prev_backup_dir / rel
                if rel in in_place and _holds(bak, decoded_files[rel][2], 0o600):
                    continue
                bak.parent.mkdir(parents=True, exist_ok=True)
                _atomic_write_bytes(bak, dest.read_bytes(), mode=0o600)

        # Atomic per-file swap into repo_root (across filesystems safely via temp-in-dest-dir + os.replace)
        for rel, (staged, mode) in sorted(staged_paths.items()):
            dest = dest_map[rel]
            dest.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write_bytes(dest, staged.read_bytes(), mode=mode)
        applied = sorted(decoded_files)

        meta = {
            "version": version,
            "commit_sha": commit_sha,
            "applied_at": int(time.time()),
            "files_applied": len(applied),
        }
        _atomic_write_bytes(
            sdir / "worker_code_version.json",
            (json.dumps(meta, indent=2) + "\n").encode("utf-8"),
            mode=0o600,
        )
        return {
            "ok": True,
            "applied": True,
            "version": version,
            "commit_sha": commit_sha,
            "files_applied": applied,
        }
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)


def store_received_backup_archive(
    *,
    filename: str,
    archive_b64: str,
    backup_dir: Path,
    min_free_disk_mb: int = 256,
    keep_backups: int = 7,
    protected_snapshot_ids: Any = None,
) -> dict[str, Any]:
    """Verify an incoming snapshot archive (for `storage_node`) and store it atomically with `0600`."""
    clean_name = str(filename or "").strip()
    if not _ARCHIVE_FILENAME_RE.fullmatch(clean_name) or "/" in clean_name or "\\" in clean_name or ".." in clean_name:
        raise ValueError(f"Unsafe backup archive filename: {filename!r}")
    if not isinstance(archive_b64, str) or not archive_b64:
        raise ValueError("Missing archive_b64 payload")
    try:
        raw = base64.b64decode(archive_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid base64 archive payload: {exc}") from exc
    kept_ids = protected_snapshot_ids or []
    if not isinstance(kept_ids, list) or len(kept_ids) > 1000 or not all(isinstance(i, str) for i in kept_ids):
        raise ValueError("protected_snapshot_ids must be a list of at most 1000 names")
    if len(raw) > MAX_REMOTE_ARCHIVE_BYTES:
        raise ValueError(f"Received archive exceeds max transfer limit ({MAX_REMOTE_ARCHIVE_BYTES} bytes)")

    leftovers.sweep(backup_dir, leftovers.HALF_BACKUP)
    ok_space, free_mb, _ = check_disk_space(backup_dir, min_free_mb=min_free_disk_mb)
    if not ok_space:
        raise OSError(f"Insufficient free disk space in '{backup_dir}': {free_mb} MB < {min_free_disk_mb} MB required")

    ensure_secure_dir(backup_dir)
    snap_id_found = ""
    if clean_name.endswith(".pcenc"):
        min_len = len(VAULT_ENC_MAGIC) + _VAULT_ENC_SALT_LEN + _VAULT_ENC_IV_LEN + _VAULT_ENC_MAC_LEN + 16
        if not raw.startswith(VAULT_ENC_MAGIC) or len(raw) < min_len:
            raise ValueError("Invalid encrypted backup envelope header or truncated payload")
        snap_id_found = clean_name[: -len(".tar.gz.pcenc")]
    else:
        manifest, _files = scan_snapshot_bytes(raw)
        snap_id_found = str(manifest.get("snapshot_id", ""))

    dest = backup_dir / clean_name
    _atomic_write_bytes(dest, raw, mode=0o600)
    prot_stem, prot_grp = _archive_stem_and_group(clean_name)
    pruned = prune_old_snapshots(
        backup_dir,
        keep_backups=keep_backups,
        protected_snapshot_ids={prot_stem, prot_grp, *kept_ids},
    )
    return {
        "stored": True,
        "archive_path": str(dest),
        "archive_sha256": sha256_bytes(raw),
        "size_bytes": len(raw),
        "encrypted": clean_name.endswith(".pcenc"),
        "snapshot_id": snap_id_found,
        "pruned": pruned,
    }


# ---------------------------------------------------------------------------
# Cross-Process Advisory Update / Backup Lock (`.phonecluster/update.lock`)
# ---------------------------------------------------------------------------

# Only the thread already doing an update may enter its own nested vault operation.
_UPDATE_OWNER = threading.local()


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def is_update_lock_held(state_dir: Path) -> tuple[bool, dict[str, Any]]:
    """Return `(held, info)` for `<state_dir>/update.lock` (used by USB Watchdog to defer resets)."""
    lock_path = Path(state_dir).resolve() / "update.lock"
    if not lock_path.exists() or lock_path.is_symlink():
        return False, {}
    meta: dict[str, Any] = {}
    try:
        raw = lock_path.read_text(encoding="utf-8", errors="ignore").strip()
        if raw.startswith("{"):
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                meta = parsed
        elif raw:
            meta = {"reason": raw[:120]}
    except PermissionError:
        # Windows can refuse a read over the byte locked by the active writer.
        return True, {"reason": "update_lock_unreadable"}
    except (OSError, ValueError):
        pass

    # Check POSIX flock first if available
    if _fcntl is not None:
        fd: int | None = None
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(lock_path), flags)
            try:
                _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                _fcntl.flock(fd, _fcntl.LOCK_UN)
            except BlockingIOError:
                return True, meta or {"reason": "active_flock"}
        except OSError:
            return False, {}
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    # If file exists without flock (e.g. external script/test), trust it unless it records a dead PID
    raw_pid = meta.get("pid")
    if isinstance(raw_pid, int) and not isinstance(raw_pid, bool):
        if not _pid_alive(raw_pid):
            return False, {"stale_pid": raw_pid}
        return True, meta
    try:
        age = time.time() - lock_path.stat().st_mtime
        if age <= 3600.0:
            return True, meta or {"reason": "lock_file_present"}
    except OSError:
        return False, {}
    return False, {}


@contextlib.contextmanager
def update_operation_lock(state_dir: Path, reason: str = "auto_update") -> Iterator[Path]:
    """Serialize updates and vault operations per state directory; allow same-thread nesting."""
    sdir = Path(state_dir).resolve()
    lock_path = sdir / "update.lock"
    if getattr(_UPDATE_OWNER, "pid", None) != os.getpid():
        _UPDATE_OWNER.pid = os.getpid()
        _UPDATE_OWNER.paths = set()
    owned = _UPDATE_OWNER.paths
    if lock_path in owned:
        yield lock_path
        return

    ensure_secure_dir(sdir)
    # Keep one stable inode for waiters. The public marker still exists only during an operation.
    with exclusive_file_lock(sdir / ".update.guard"):
        with contextlib.ExitStack() as cleanup:
            with exclusive_file_lock(lock_path) as marker:
                # Close the marker before unlinking it (also required on Windows), while holding the guard.
                cleanup.callback(lock_path.unlink, missing_ok=True)
                meta = {"pid": os.getpid(), "reason": str(reason or "auto_update")[:80], "started_at": int(time.time())}
                marker.seek(0)
                marker.truncate()
                marker.write((json.dumps(meta) + "\n").encode("utf-8"))
                marker.flush()
                owned.add(lock_path)
                try:
                    yield lock_path
                finally:
                    owned.remove(lock_path)
