"""Encrypted copies of the app backups outside this Master (`pc backup offsite`).

`app_backups.py` keeps every app's archives on the Master. This module copies them to a drive, an SFTP
server or S3-compatible storage (`offsite_targets.py`), so that they survive the Master's SD card.

```json
"backups": {
  "offsite": {
    "enabled": true,
    "type": "s3",                      // "local_dir" | "sftp" | "s3"
    "retention": 7,                    // copies kept per app
    "include_settings": true,          // also copy this Master itself, for `pc master restore`
    "endpoint": "https://s3.eu-central-003.backblazeb2.com", "region": "eu-central-003",
    "bucket": "my-backups", "prefix": "phonecluster", "path_style": true,
    "access_key_id": "...", "secret_access_key": "secret://backup-offsite-s3"
    // local_dir: "path"      sftp: "host", "port", "user", "path", "key_file"
  }
}
```

Design notes:
- Nothing leaves unencrypted. Archives that are not encrypted yet are wrapped in memory with the backup key.
  The key itself is never sent. Whoever loses it with the Master loses the copies too, so the status and the
  attention list ask for it to be saved elsewhere until `pc backup offsite key` has recorded that.
- A name says which app, when, and an ID: `pcbackup1.<app>.<snapshot id>.<tag>.pcenc`. The tag is a keyed hash
  over app, snapshot and installation. A replacement Master with the key and the old `apps_state.json` can so
  prove that a copy belongs to the installation it knows, and nobody else learns anything from it.
- Order: upload, read back and compare, record in `backup_status.json`, and only then delete older copies.
  Only names recorded there are ever deleted. A lost or unreadable index therefore deletes nothing.
- An upload can take an hour. It holds no lock that a backup, deploy or failover needs. The index is read again
  before the copy is recorded, because the archive may have been replaced or failed its check meanwhile.
- The Master's own settings go along: configuration, app list, secrets, certificate authority, schedules. They are
  what `pc master restore` (`master_recovery.py`) builds a new Master from. Changes are copied within minutes, and of
  each day the last copy is kept.
- One archive at a time is in memory (at most 16 MiB each, see `MAX_REMOTE_ARCHIVE_BYTES`).

Python 3.9+ standard library only.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .app_backups import (
    _DATA_BUCKETS,
    _files_into,
    _parse_retention,
    _scan_complete_archive,
    _usable_id,
    verify_archive_by_restore,
)
from .config import (
    ClusterConfig,
    exclusive_file_lock,
    is_loopback_or_unspecified_host,
    normalize_host,
    save_config,
    validate_app_name,
)
from .offsite_targets import (
    MAX_OBJECT_BYTES,
    OBJECT_PREFIX,
    LocalDirTarget,
    S3Target,
    SftpTarget,
    TargetError,
    mount_problem,
    same_disk,
    validate_access_key_id,
    validate_bucket,
    validate_region,
    validate_remote_path,
    validate_s3_endpoint,
)
from .secrets_store import EncryptedSecretsStore, parse_secret_ref
from .ssh_helper import validate_ssh_host, validate_ssh_port, validate_ssh_user
from .state_vault import (
    VAULT_ENC_MAGIC,
    WRONG_CLOCK_SEC,
    _atomic_write_bytes,
    _derive_vault_keys,
    _pid_alive,
    content_fingerprint,
    create_master_state_snapshot,
    decrypt_vault_bytes,
    encrypt_vault_bytes,
    ensure_secure_dir,
    generate_snapshot_id,
    private_master_files,
    restore_master_state_snapshot,
    scan_snapshot_bytes,
    sha256_bytes,
    validate_backup_path,
)

LOG = logging.getLogger(__name__)

STATE_FILENAME = "backup_offsite.json"
S3_SECRET_NAME = "backup-offsite-s3"
NEW_KEY_COMMAND = "pc auto-update backups init-key ~/.phonecluster/backup.key --enable-encryption"
STALE_AFTER_SEC = 24 * 3600
SETTINGS_EVERY_SEC = 600.0  # changed settings are copied at most this often
_EVAL_SEC = 60.0
_RETRY_FIRST_SEC = 300.0
_RETRY_MAX_SEC = 4 * 3600.0
_MAX_TYPED_KEY_BYTES = 128
_TYPES = {
    "local_dir": {"path"},
    "sftp": {"host", "port", "user", "path", "key_file"},
    "s3": {"endpoint", "region", "bucket", "prefix", "path_style", "allow_http", "access_key_id", "secret_access_key"},
}
_COMMON = {"enabled", "type", "retention", "include_settings"}
_NAME_RE = re.compile(
    r"^" + OBJECT_PREFIX + r"\.(?P<app>[a-z0-9][a-z0-9_-]{0,47})\.(?P<id>[A-Za-z0-9][A-Za-z0-9_-]{2,95})"
    r"\.(?P<tag>[0-9a-f]{32})\.pcenc$")
_SETTINGS_RE = re.compile(
    r"^" + OBJECT_PREFIX + r"_settings\.(?P<id>[A-Za-z0-9][A-Za-z0-9_-]{2,95})\.(?P<tag>[0-9a-f]{32})\.pcenc$")
_ID_TIME_RE = re.compile(r"^snap-(\d{8}T\d{6}Z)-")
_PLAIN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,95}$")

NOT_SET_UP = "Offsite copies are not set up. Start with: pc backup offsite config --help"
BUSY = "Copies are being made already. Try again when that is done"


class OffsiteError(RuntimeError):
    """Something the owner has to settle first. The text says what to do."""


# What can go wrong with a disk, a server, a key or an archive, as opposed to a bug here.
_EXPECTED = (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError)


def _text(exc: BaseException) -> str:
    return str(exc.args[0]) if isinstance(exc, KeyError) and exc.args else str(exc)


# ---------------------------------------------------------------------------
# Settings (cluster.json "backups.offsite")
# ---------------------------------------------------------------------------

def _flag(data: dict[str, Any], key: str, default: bool) -> bool:
    val = data.get(key, default)
    if not isinstance(val, bool):
        raise ValueError(f"backups.offsite.{key} must be true or false")
    return val


@dataclass(frozen=True)
class OffsitePolicy:
    configured: bool = False
    enabled: bool = False
    type: str = ""
    retention: int = 7
    include_settings: bool = True
    path: str = ""
    host: str = ""
    port: int = 22
    user: str = ""
    key_file: str = ""
    endpoint: str = ""
    region: str = ""
    bucket: str = ""
    prefix: str = ""
    path_style: bool = True
    allow_http: bool = False
    access_key_id: str = ""
    secret_access_key: str = ""  # always a secret:// reference

    @classmethod
    def from_dict(cls, raw: Any) -> "OffsitePolicy":
        """Parse and validate `backups.offsite`. Raises ValueError with a plain message without any values of secrets."""
        if raw is None or raw == {}:
            return cls()
        if not isinstance(raw, dict):
            raise ValueError("backups.offsite must be an object")
        kind = str(raw.get("type") or "")
        if kind not in _TYPES:
            raise ValueError(f"backups.offsite.type must be one of {', '.join(sorted(_TYPES))}")
        unknown = sorted(str(k) for k in set(raw) - _COMMON - _TYPES[kind])
        if unknown:  # also catches a secret under a mistyped name
            raise ValueError(f"backups.offsite has settings that do not belong to '{kind}': {', '.join(unknown)}")
        fields: dict[str, Any] = {
            "configured": True, "enabled": _flag(raw, "enabled", True), "type": kind,
            "retention": _parse_retention(raw.get("retention", 7), "backups.offsite.retention"),
            "include_settings": _flag(raw, "include_settings", True),
        }
        if kind == "local_dir":
            path = str(raw.get("path") or "").strip()
            if not path.startswith("/") or ".." in path.split("/"):
                raise ValueError("backups.offsite.path must be the full path of a folder on the drive")
            fields["path"] = path.rstrip("/")
        elif kind == "sftp":
            fields.update(
                host=validate_ssh_host(raw.get("host") or ""), user=validate_ssh_user(raw.get("user") or ""),
                port=validate_ssh_port(raw.get("port", 22)), key_file=str(raw.get("key_file") or "").strip(),
                path=validate_remote_path(raw.get("path") or "", "backups.offsite.path"))
        else:
            allow_http = _flag(raw, "allow_http", False)
            validate_s3_endpoint(raw.get("endpoint"), allow_http=allow_http)
            secret = raw.get("secret_access_key")
            if parse_secret_ref(secret) is None:
                raise ValueError("backups.offsite.secret_access_key must refer to a stored secret, such as "
                                 f"secret://{S3_SECRET_NAME}. Never put the secret itself into cluster.json")
            fields.update(
                endpoint=str(raw["endpoint"]).strip().rstrip("/"), allow_http=allow_http,
                region=validate_region(raw.get("region")), bucket=validate_bucket(raw.get("bucket")),
                prefix=validate_remote_path(raw.get("prefix", "phonecluster"), "backups.offsite.prefix").strip("/"),
                path_style=_flag(raw, "path_style", True),
                access_key_id=validate_access_key_id(raw.get("access_key_id")), secret_access_key=secret)
        return cls(**fields)

    @property
    def label(self) -> str:
        if self.type == "sftp":
            return (f"{self.user}@" if self.user else "") + self.host + (f":{self.path}" if self.path else "")
        if self.type == "s3":
            return f"{self.bucket} at {self.endpoint.split('://', 1)[-1]}"
        return self.path

    @property
    def target_id(self) -> str:
        """Names the place. Copies recorded for another place do not count for this one."""
        where = [self.type, self.path, self.host, self.port, self.user, self.endpoint, self.bucket, self.prefix]
        return sha256_bytes(json.dumps(where).encode("utf-8"))[:16]


# ---------------------------------------------------------------------------
# The backup key: names, and a form that can be written down
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=2)
def _naming_key(key_bytes: bytes) -> bytes:
    # Slow on purpose, like the encryption: a name must not be a quick way to try out weak keys.
    return _derive_vault_keys(key_bytes, b"pc-offsite-names")[1]


def _tag(key_bytes: bytes, *parts: str) -> str:
    return hmac.new(_naming_key(key_bytes), "\0".join(parts).encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def key_id(key_bytes: bytes) -> str:
    """Tells two backup keys apart without giving anything about them away."""
    return _tag(key_bytes, "key-id")[:16]


def _key_checksum(key_bytes: bytes) -> bytes:
    return hashlib.sha256(b"phonecluster-backup-key" + key_bytes).digest()[:3]


def key_to_text(key_bytes: bytes) -> str:
    """The key in groups of four letters and digits, with a checksum against typing mistakes."""
    if len(key_bytes) > _MAX_TYPED_KEY_BYTES:
        raise OffsiteError("This key file is too long to write down. Copy the file itself to a USB stick or a password "
                           "manager, then run: pc backup offsite key --saved")
    text = base64.b32encode(key_bytes + _key_checksum(key_bytes)).decode("ascii").rstrip("=")
    return " ".join(text[i:i + 4] for i in range(0, len(text), 4))


def key_from_text(text: str) -> bytes:
    clean = re.sub(r"[\s-]+", "", str(text or "")).upper().translate(str.maketrans("018", "OIB"))
    wrong = ValueError("This is not the complete key, or it has a typing mistake. Check each group of four")
    if not clean or len(clean) > 2 * _MAX_TYPED_KEY_BYTES or not re.fullmatch(r"[A-Z2-7]+", clean):
        raise wrong
    try:
        raw = base64.b32decode(clean + "=" * (-len(clean) % 8))
    except ValueError:
        raise wrong from None
    key, check = raw[:-3], raw[-3:]
    if len(key) < 32 or not hmac.compare_digest(check, _key_checksum(key)):
        raise wrong
    return key


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _id_time(snapshot_id: str) -> int | None:
    m = _ID_TIME_RE.match(snapshot_id)
    if not m:
        return None
    with contextlib.suppress(ValueError):
        return int(datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).timestamp())
    return None


def _wanted_ids(rows: Iterable[dict[str, Any]], retention: int, now: float = float("inf")) -> set[str]:
    """The snapshots worth keeping: the newest ones, and always the newest that passed its restore test.

    Earlier installations of the app keep one copy each, like on the Master: it may be all that is left of that data.
    """
    def made(row: dict[str, Any]) -> int:
        at = int(row.get("created_at") or 0)
        return at if at <= now + WRONG_CLOCK_SEC else 0  # else it would stay the newest for years

    by_id: dict[str, dict[str, Any]] = {}
    for row in rows:
        by_id.setdefault(str(row.get("snapshot_id")), row)
    good = sorted((r for r in by_id.values() if r.get("verified_ok") is not False),
                  key=lambda r: (made(r), str(r["snapshot_id"])))
    current = good[-1].get("installation_id") if good else None
    earlier: dict[Any, dict[str, Any]] = {}
    for r in good:
        identity = r.get("installation_id")
        if identity != current and (r.get("verified_ok") is True or earlier.get(identity, {}).get("verified_ok") is not True):
            earlier[identity] = r
    good = [r for r in good if r.get("installation_id") == current]
    tested = [r for r in good if r.get("verified_ok") is True]
    return {str(r["snapshot_id"]) for r in [*earlier.values(), *good[-retention:], *tested[-1:]]}


def _boot_id() -> str:
    """After a power cut the process ID of an interrupted run may belong to another program."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except OSError:
        return ""


def _without_run_times(cron: bytes) -> bytes:
    """The jobs themselves. When each last ran changes all the time."""
    try:
        data = json.loads(cron)
        for job in data["jobs"]:
            for key in [k for k in job if k.startswith("last_")]:
                del job[key]
        return json.dumps(data, sort_keys=True).encode("utf-8")
    except (ValueError, KeyError, TypeError, AttributeError):
        return cron


class _SameAs:
    """Takes what is read back and compares it with what was sent, without keeping it."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0
        self._same = True

    def write(self, chunk: bytes) -> None:
        end = self._pos + len(chunk)
        self._same = self._same and self._data[self._pos:end] == chunk
        self._pos = end

    def complete(self) -> bool:
        return self._same and self._pos == len(self._data)


class OffsiteManager:
    """Copies app backups to another place and gets them back. `target_factory`, `mount_check` and
    `sftp_runner` are for tests; `run_async=False` makes `push_async` and `tick` wait for the copies."""

    def __init__(self, controller: Any, *, config_path: Path | str | None = None,
                 now_fn: Callable[[], float] | None = None, secrets_store: Any = None,
                 target_factory: Callable[[OffsitePolicy], Any] | None = None,
                 mount_check: Callable[[Path, Path], str] = mount_problem,
                 sftp_runner: Callable[..., Any] | None = None, run_async: bool = True) -> None:
        self.controller = controller
        self._config_path = Path(config_path) if config_path is not None else None
        self._now = now_fn or time.time
        self._secrets = secrets_store
        self._target_factory = target_factory
        self._mount_check = mount_check
        self._sftp_runner = sftp_runner
        self._run_async = run_async
        self._run_lock = threading.Lock()
        self._start_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._next_eval = 0.0
        self._next_try = 0.0
        self._idle: Any = None  # what the files looked like when there was nothing left to copy
        self._logged_error = ""

    # -- plumbing ---------------------------------------------------------

    @property
    def backups(self) -> Any:
        return self.controller.app_backups

    def config_path(self) -> Path:
        return self._config_path if self._config_path is not None else self.backups.config_path()

    def state_path(self) -> Path:
        return self.config_path().parent / STATE_FILENAME

    def _raw(self) -> Any:
        with self.controller.config_lock:
            return dict(getattr(self.controller.config, "backups", {}) or {}).get("offsite")

    def policy(self) -> OffsitePolicy:
        return OffsitePolicy.from_dict(self._raw())

    def _key(self) -> bytes:
        """The backup key, whether or not the backups on the Master itself are encrypted."""
        vault = self.backups._vault()
        if not str(getattr(vault._au_cfg(), "backup_key_file", "") or "").strip():
            raise OffsiteError(f"There is no backup key, and copies only leave encrypted. Create one with: {NEW_KEY_COMMAND}")
        return vault._load_encryption_key_bytes(require_if_configured=True)

    def _load_state(self, *, strict: bool = False) -> dict[str, Any]:
        path = self.state_path()
        try:
            if path.is_symlink():
                raise ValueError("it is a symlink")
            state = json.loads(path.read_text(encoding="utf-8"))
            if (not isinstance(state, dict) or state.get("schema_version") != 1
                    or not isinstance(state.get("settings_copies", []), list)
                    or any(not isinstance(c, dict) for c in state.get("settings_copies", []))):
                raise ValueError("unknown contents")
            return state
        except FileNotFoundError:
            return {"schema_version": 1}
        except (OSError, ValueError) as exc:
            message = f"Offsite copies are paused: {path} cannot be read ({exc}). Move that file away to start a new one"
            if strict:
                raise OffsiteError(message) from None
            return {"schema_version": 1, "state_error": message}

    def _edit_state(self, change: Callable[[dict[str, Any]], None]) -> None:
        path = self.state_path()
        with exclusive_file_lock(path.with_name(f".{path.name}.lock")):
            state = self._load_state(strict=True)
            change(state)
            _atomic_write_bytes(path, (json.dumps(state, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)

    def open_target(self, pol: OffsitePolicy, *, s3_secret: str = "", reading: bool = False) -> Any:
        """`reading` is for getting copies back: any folder will do then, also one on the Master's own card."""
        if self._target_factory is not None:
            return self._target_factory(pol)
        if reading and pol.type == "local_dir":
            return LocalDirTarget(Path(pol.path), own_dir=self.config_path().parent, mount_check=lambda *_a: "")
        if pol.type == "local_dir":
            vault = self.backups._vault()
            path = validate_backup_path(pol.path, role="master", repo_root=vault.repo_root, home_dir=vault.home_dir,
                                        extra_allowed_roots=vault._au_cfg().extra_backup_roots)
            return LocalDirTarget(path, own_dir=self.backups.target_dir(), mount_check=self._mount_check)
        if pol.type == "sftp":
            return SftpTarget(host=pol.host, user=pol.user, port=pol.port, path=pol.path, key_file=pol.key_file,
                              runner=self._sftp_runner)
        name = str(parse_secret_ref(pol.secret_access_key))
        try:
            secret = s3_secret or self._secret_store().get_secret(name)
        except (KeyError, ValueError, OSError):
            raise OffsiteError(f"The secret access key (secret://{name}) is not stored on this Master. "
                               "Enter it again with: pc backup offsite config --type s3") from None
        return S3Target(endpoint=pol.endpoint, bucket=pol.bucket, access_key_id=pol.access_key_id,
                        secret_access_key=secret, region=pol.region, prefix=pol.prefix, path_style=pol.path_style,
                        allow_http=pol.allow_http, now_fn=self._now)

    def _secret_store(self) -> Any:
        if self._secrets is None:
            self._secrets = EncryptedSecretsStore(Path.home() / ".phonecluster", auto_init_key=True)
        return self._secrets

    def configure(self, changes: dict[str, Any], *, s3_secret: str = "") -> OffsitePolicy:
        """Change `backups.offsite` in cluster.json. `s3_secret` goes to the encrypted secret store instead."""
        with self.controller.config_lock:
            cfg = self.controller.config
            old = self._raw()
            old = dict(old) if isinstance(old, dict) else {}
            kind = changes.get("type") or old.get("type")
            merged = {k: v for k, v in {**old, **changes}.items() if k in _COMMON | _TYPES.get(str(kind), set())}
            if kind == "s3" and (s3_secret or not merged.get("secret_access_key")):
                merged["secret_access_key"] = f"secret://{S3_SECRET_NAME}"
            pol = OffsitePolicy.from_dict(merged)
            if pol.type == "local_dir":
                self.open_target(pol)  # is this folder allowed at all?
            if s3_secret:
                self._secret_store().set_secret(S3_SECRET_NAME, s3_secret)
            before = cfg.backups
            cfg.backups = {**(before or {}), "offsite": merged}
            try:
                save_config(cfg, self.config_path())
            except BaseException:
                cfg.backups = before
                raise
        self._idle, self._next_try, self._next_eval = None, 0.0, 0.0
        return pol

    def _ready(self) -> tuple[OffsitePolicy, bytes, Any]:
        pol = self.policy()
        if not pol.configured:
            raise OffsiteError(NOT_SET_UP)
        return pol, self._key(), self.open_target(pol)

    @contextlib.contextmanager
    def _only_run(self) -> Iterator[bool]:
        """Whether this is the only run, here and in other processes. Never waits."""
        import fcntl

        if not self._run_lock.acquire(blocking=False):
            yield False
            return
        try:
            fd = os.open(self._lock_path(), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "r+") as lock:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    alone = True
                except OSError:
                    alone = False
                if alone:
                    lock.truncate(0)
                    lock.write(f"{os.getpid()} {_boot_id()}")
                    lock.flush()
                try:
                    yield alone
                finally:
                    if alone:
                        lock.seek(0)
                        lock.truncate(0)
        finally:
            self._run_lock.release()

    def _lock_path(self) -> Path:
        return self.config_path().parent / ".backup_offsite.run.lock"

    def _running(self) -> bool:
        if self._run_lock.locked():
            return True
        try:
            pid, _, boot = self._lock_path().read_text(encoding="ascii").partition(" ")
            return boot == _boot_id() and _pid_alive(int(pid))
        except (OSError, ValueError):
            return False

    def _hold(self) -> str:
        guard = getattr(self.controller, "ups_guard", None)
        return str(guard.hold_reason() or "") if guard is not None else ""

    @staticmethod
    def _copies(entry: dict[str, Any], target_id: str) -> list[dict[str, Any]]:
        """The recorded copies of an app at one place."""
        return [c for c in entry.get("offsite_copies") or [] if isinstance(c, dict) and c.get("target") == target_id]

    @staticmethod
    def _eligible(entry: dict[str, Any]) -> list[dict[str, Any]]:
        """Complete archives that did not fail a check."""
        return [a for a in entry.get("archives") or []
                if _PLAIN_ID_RE.fullmatch(str(a.get("snapshot_id") or "")) and a.get("installation_id")
                and _usable_id(entry, a["snapshot_id"])]

    def _todo(self, entry: dict[str, Any], pol: OffsitePolicy, kid: str) -> list[dict[str, Any]]:
        """Archives that still need a copy, newest first."""
        archives, copies = self._eligible(entry), self._copies(entry, pol.target_id)
        wanted = _wanted_ids(archives + copies, pol.retention, float(self._now()))
        done = {c.get("snapshot_id") for c in copies if c.get("key_id") == kid}
        return [a for a in reversed(archives) if a["snapshot_id"] in wanted and a["snapshot_id"] not in done]

    # -- status -----------------------------------------------------------

    def status(self) -> dict[str, Any]:
        """What the dashboard and the attention list show. Reads local files only, and holds no secrets."""
        with self.controller.config_lock:
            roles = [n.role for n in self.controller.config.nodes]
        phones = roles.count("worker") if "master" in roles else 0  # a phone's own config names no Master
        out: dict[str, Any] = {
            "configured": False, "enabled": False, "target": {"type": "", "label": ""}, "key_saved": False,
            "policy_error": "", "last_push_at": None, "last_error": "", "running": False, "apps": {},
            "settings": {"phones": phones, "included": False, "copies": 0, "last_copy_at": None, "stale": False, "same_disk": False},
        }
        raw = self._raw()
        if not raw:
            return out
        now = float(self._now())
        out["configured"] = True
        try:
            pol = self.policy()
        except ValueError as exc:
            out["policy_error"] = str(exc)
            return out
        state = self._load_state()
        index = self.backups.store().load()
        out.update(enabled=pol.enabled, target={"type": pol.type, "label": pol.label}, running=self._running(),
                   last_push_at=state.get("last_push_at"), last_error=str(state.get("last_error") or ""),
                   policy_error=state.get("state_error", "") or index.get("state_error", ""))
        kid = ""
        try:
            kid = key_id(self._key())
            out["key_saved"] = (state.get("key_saved") or {}).get("key_id") == kid
        except _EXPECTED as exc:
            out["policy_error"] = out["policy_error"] or _text(exc)
        out["settings"].update(self._settings_status(pol, kid, state, now))
        deployed = self.backups.deployed_apps()
        for app, entry in sorted(index["apps"].items()):
            copies = self._copies(entry, pol.target_id)
            if not copies and app not in deployed:
                continue
            newest = (self._eligible(entry) or [{}])[-1]
            waiting = bool(kid) and any(a is newest for a in self._todo(entry, pol, kid))
            since = min(float(newest.get("created_at") or now), float(state.get("failing_since") or now))
            out["apps"][app] = {
                "last_synced_at": max((int(c.get("synced_at") or 0) for c in copies), default=0) or None,
                "copies": len(copies),
                "stale": bool(pol.enabled and app in deployed and waiting and now - since > STALE_AFTER_SEC),
            }
        return out

    def _settings_status(self, pol: OffsitePolicy, kid: str, state: dict[str, Any], now: float) -> dict[str, Any]:
        copies = [c for c in state.get("settings_copies") or [] if c.get("target") == pol.target_id and c.get("key_id") == kid]
        last = max((int(c.get("synced_at") or 0) for c in copies), default=0)
        stale = False
        if pol.include_settings and kid:
            changed = 0.0
            for path in self._settings_files().values():
                with contextlib.suppress(OSError):
                    changed = max(changed, path.stat().st_mtime)
            if last < changed < now - STALE_AFTER_SEC:  # else there is no need to read all files
                with contextlib.suppress(OSError):
                    stale = bool(self._settings_missing(pol, kid, state))
        same = False
        if pol.type == "local_dir":
            same = same_disk(Path(pol.path), self.config_path().parent)
        return {"included": pol.include_settings, "copies": len(copies), "last_copy_at": last or None, "stale": stale,
                "same_disk": same}

    # -- the key ----------------------------------------------------------

    def key_text(self) -> str:
        """The backup key, to be written down. Only for the owner's terminal: never log or return this elsewhere."""
        return key_to_text(self._key())

    def mark_key_saved(self) -> None:
        kid = key_id(self._key())
        self._edit_state(lambda s: s.update(key_saved={"key_id": kid, "at": int(self._now())}))

    # -- test -------------------------------------------------------------

    def test(self) -> dict[str, Any]:
        """Store, read back and delete a tiny file."""
        steps: list[dict[str, Any]] = []
        name = f"{OBJECT_PREFIX}_test.{secrets.token_hex(8)}"
        data = b"PhoneCluster offsite test " + secrets.token_hex(16).encode("ascii")
        stored = False
        try:
            _pol, _key, target = self._ready()
            steps.append({"name": "Settings and backup key", "ok": True, "detail": ""})

            def step(title: str, fn: Callable[[], Any]) -> None:
                try:
                    fn()
                except Exception as exc:
                    steps.append({"name": title, "ok": False, "detail": _text(exc)})
                    raise
                steps.append({"name": title, "ok": True, "detail": ""})

            step("Connect", lambda: (target.prepare(), target.list()))
            stored = True
            step("Write a test file", lambda: target.put(name, data))
            step("Read it back", lambda: self._check_stored(target, name, data))
            stored = False
            step("Delete it", lambda: target.delete(name))
            return {"ok": True, "steps": steps, "error": ""}
        except _EXPECTED as exc:
            if stored:
                with contextlib.suppress(*_EXPECTED):
                    target.delete(name)
            if not steps:
                steps.append({"name": "Settings and backup key", "ok": False, "detail": _text(exc)})
            return {"ok": False, "steps": steps, "error": _text(exc)}

    # -- push -------------------------------------------------------------

    def push(self, app: str | None = None) -> dict[str, Any]:
        """Copy whatever is missing offsite, for one app or for all. Problems are in the result, not raised."""
        return self._push(app, background=False)

    def push_async(self, app: str | None = None) -> dict[str, Any]:
        return {"started": self._start(lambda: self._push(app, background=False))}

    def _start(self, job: Callable[[], Any]) -> bool:
        with self._start_lock:
            if self._run_lock.locked() or (self._thread is not None and self._thread.is_alive()):
                return False
            if not self._run_async:
                job()
                return True
            self._thread = threading.Thread(target=self._guarded, args=(job,), name="backup-offsite", daemon=True)
            self._thread.start()
            return True

    @staticmethod
    def _guarded(job: Callable[[], Any]) -> None:
        try:
            job()
        except Exception:
            LOG.exception("Copying backups offsite crashed")

    def _push(self, app: str | None, *, background: bool) -> dict[str, Any]:
        with contextlib.ExitStack() as stack:
            try:
                alone = stack.enter_context(self._only_run())
            except OSError as exc:
                return {"ok": False, "results": [], "error": f"Cannot start copying: {exc}"}
            if not alone:
                return {"ok": False, "results": [], "error": BUSY}
            results: list[dict[str, Any]] = []
            error, held = "", False
            try:
                self._load_state(strict=True)
                pol, key, target = self._ready()
                index = self.backups.store().load(strict=True)  # unreadable: change nothing anywhere
                if app:
                    apps = [validate_app_name(app)]
                    if not self._eligible(index["apps"].get(apps[0]) or {}):
                        raise OffsiteError(f"'{apps[0]}' has no complete backup to copy. Run: pc backup run {apps[0]}")
                else:
                    apps = sorted(a for a, entry in index["apps"].items() if self._eligible(entry))
                target.prepare()
                present = target.list()
                self._forget_missing(index["apps"], pol, present)
                recorded = self._index_reader()
                for name in apps:
                    held = self._push_app(name, pol, key, target, results, recorded, background=background) or held
                    if held:
                        break
                if pol.include_settings and not held:
                    self._push_settings(pol, key, target, present)
            except _EXPECTED as exc:
                error = _text(exc)
            error = error or next((f"{r['app']}: {r['error']}" for r in results if not r["ok"]), "")
            error = self._finish(error, held=held)
            return {"ok": not error, "results": results, "error": error}

    def _finish(self, error: str, *, held: bool) -> str:
        now = float(self._now())
        failures = 0

        def change(state: dict[str, Any]) -> None:
            nonlocal failures
            if error:
                failures = int(state.get("failures") or 0) + 1
                state.update(failures=failures, last_error=error[:500])
                state.setdefault("failing_since", int(now))
            else:
                state.update(last_push_at=int(now), last_error="", failures=0)
                state.pop("failing_since", None)

        if held and not error:
            return ""
        try:
            self._edit_state(change)
        except _EXPECTED as exc:
            error = error or _text(exc)
        if error:
            failures = max(1, failures)
            self._next_try = now + min(_RETRY_FIRST_SEC * 2 ** min(failures - 1, 10), _RETRY_MAX_SEC)
            if failures == 3:
                self.backups._alert("backup:offsite:failed", "Offsite backup copies are failing",
                                    f"{error} Check with `pc backup offsite test`.")
        else:
            self._next_try = 0.0
        return error

    def _forget_missing(self, apps: dict[str, Any], pol: OffsitePolicy, present: dict[str, int]) -> None:
        """Copies that are gone from the target, or cut short, are copied again."""
        def gone(entry: dict[str, Any]) -> set[str]:
            return {str(c.get("name")) for c in self._copies(entry, pol.target_id)
                    if present.get(str(c.get("name"))) != c.get("size_bytes")}

        for app, entry in apps.items():
            lost = gone(entry)
            have = {c.get("snapshot_id") for c in self._copies(entry, pol.target_id) if c.get("name") not in lost}
            marked = any("offsite_synced_at" in a and a.get("snapshot_id") not in have for a in entry.get("archives") or [])
            if lost or marked:
                self.backups.store().update_app(app, lambda e, lost=lost: self._drop_copies(e, pol.target_id, lost))

    def _drop_copies(self, entry: dict[str, Any], target_id: str, names: set[str]) -> None:
        entry["offsite_copies"] = [c for c in entry.get("offsite_copies") or []
                                   if c.get("target") != target_id or c.get("name") not in names]
        have = {c.get("snapshot_id") for c in self._copies(entry, target_id)}
        for arc in entry.get("archives") or []:
            if arc.get("snapshot_id") not in have:
                arc.pop("offsite_synced_at", None)
                arc.pop("offsite_sha256", None)

    def _index_reader(self) -> Callable[[str], dict[str, Any]]:
        """Gives an app's entry in the index as it is now, only to be looked at. A run asks for every app, and the
        index of many apps is large, so it is read again only when the file was replaced. It is never changed in place."""
        store = self.backups.store()
        seen: Any = None
        apps: dict[str, Any] = {}

        def entry(app: str) -> dict[str, Any]:
            nonlocal seen, apps
            try:
                st = os.lstat(store.path)
                now = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
            except OSError:
                now = None
            if now is None or now != seen:
                apps, seen = store.load(strict=True)["apps"], now
            return apps.get(app) or {}

        return entry

    def _push_app(self, app: str, pol: OffsitePolicy, key: bytes, target: Any, results: list[dict[str, Any]],
                  recorded: Callable[[str], dict[str, Any]], *, background: bool) -> bool:
        """Copy one app's missing archives. Returns True if a power cut stopped it. A target error ends the run."""
        entry = recorded(app)
        todo = self._todo(entry, pol, key_id(key))
        if not todo:
            newest = self._eligible(entry)[-1:]
            results.append({"app": app, "snapshot_id": newest[0]["snapshot_id"] if newest else "", "ok": True,
                            "skipped": True, "error": ""})
        for arc in todo:
            if background and self._hold():
                return True
            row = {"app": app, "snapshot_id": arc["snapshot_id"], "ok": False, "skipped": False, "error": ""}
            results.append(row)
            try:
                row["error"] = self._push_one(app, arc, pol, key, target)
                row["ok"] = not row["error"]
            except TargetError as exc:
                row["error"] = str(exc)
                raise
            except _EXPECTED as exc:
                row["error"] = _text(exc)
        self._prune(app, pol, key_id(key), target, recorded)
        return False

    def _sealed(self, app: str, arc: dict[str, Any], key: bytes) -> tuple[bytes, str]:
        """The archive as it may leave the house: intact, complete, of this app, and encrypted with today's key.
        Also its SHA-256."""
        path = Path(str(arc.get("path") or ""))
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"The backup file is missing: {path}")
        if path.stat().st_size > MAX_OBJECT_BYTES:
            raise ValueError(f"The backup file is larger than expected: {path}")
        data = path.read_bytes()
        sha = sha256_bytes(data)
        if sha != str(arc.get("sha256") or "").lower():
            raise ValueError(f"The backup file changed since it was written. Make a new one: pc backup run {app}")
        sealed = data.startswith(VAULT_ENC_MAGIC)
        if sealed:
            try:
                plain = decrypt_vault_bytes(data, key)
            except ValueError:
                raise ValueError("This backup was encrypted with another key, so the key you saved would not open it. "
                                 f"Run: pc backup verify {app}, then: pc backup run {app}") from None
        else:
            plain = data
        manifest, _kept = _scan_complete_archive(plain, app)
        if manifest.get("snapshot_id") != arc["snapshot_id"]:
            raise ValueError("The backup file does not match its record")
        if not sealed:
            data = encrypt_vault_bytes(plain, key)
            sha = sha256_bytes(data)
        return data, sha

    def _check_stored(self, target: Any, name: str, data: bytes) -> None:
        stored = _SameAs(data)
        target.fetch(name, stored)
        self._require_same(stored)

    @staticmethod
    def _require_same(stored: _SameAs) -> None:
        if not stored.complete():
            raise TargetError("The stored copy differs from what was sent. It does not count as a backup")

    def _store(self, target: Any, name: str, data: bytes) -> None:
        """Upload and read back. A copy that is not right is taken away again: nothing has recorded it."""
        at_once = getattr(target, "put_and_fetch", None)
        if at_once is None:
            target.put(name, data)
        try:
            if at_once is None:
                self._check_stored(target, name, data)
            else:
                stored = _SameAs(data)
                at_once(name, data, stored)
                self._require_same(stored)
        except TargetError:
            with contextlib.suppress(*_EXPECTED):
                target.delete(name)
            raise

    def _push_one(self, app: str, arc: dict[str, Any], pol: OffsitePolicy, key: bytes, target: Any) -> str:
        """Upload, check and record one archive. Returns what is wrong with it, or ''."""
        data, sha = self._sealed(app, arc, key)
        name = f"{OBJECT_PREFIX}.{app}.{arc['snapshot_id']}.{_tag(key, app, arc['snapshot_id'], arc['installation_id'])}.pcenc"
        self._store(target, name, data)
        copy = {"name": name, "target": pol.target_id, "key_id": key_id(key), "snapshot_id": arc["snapshot_id"],
                "installation_id": arc["installation_id"], "created_at": arc.get("created_at"), "size_bytes": len(data), "synced_at": int(self._now()),
                "verified_ok": arc.get("verified_ok")}
        failed_meanwhile = False

        def record(entry: dict[str, Any]) -> None:
            nonlocal failed_meanwhile
            for cand in entry.get("archives") or []:
                if cand.get("snapshot_id") == arc["snapshot_id"] and cand.get("sha256") == arc.get("sha256"):
                    copy["verified_ok"] = cand.get("verified_ok")
                    cand.update(offsite_synced_at=copy["synced_at"], offsite_sha256=sha)
            failed_meanwhile = copy["verified_ok"] is False
            entry["offsite_copies"] = [c for c in entry.get("offsite_copies") or [] if c.get("name") != name] + [copy]

        self.backups.store().update_app(app, record)
        return "This backup failed its restore test while it was being copied" if failed_meanwhile else ""

    def _prune(self, app: str, pol: OffsitePolicy, kid: str, target: Any,
               recorded: Callable[[str], dict[str, Any]]) -> None:
        """Delete copies beyond the retention. Works from what is recorded, so a newer copy is always safe first."""
        entry = recorded(app)
        checked = {a.get("snapshot_id"): a.get("verified_ok") for a in entry.get("archives") or []}
        origin = {a.get("snapshot_id"): a.get("installation_id") for a in entry.get("archives") or []}

        def outdated(c: dict[str, Any]) -> bool:
            result = checked.get(c.get("snapshot_id"))
            return (result is not None and c.get("verified_ok") is not result) or bool(
                not c.get("installation_id") and origin.get(c.get("snapshot_id")))  # recorded by an older version

        def refresh(entry: dict[str, Any]) -> None:
            for c in entry.get("offsite_copies") or []:
                if outdated(c):
                    c["installation_id"] = c.get("installation_id") or origin.get(c["snapshot_id"])
                    if checked.get(c["snapshot_id"]) is not None:
                        c["verified_ok"] = checked[c["snapshot_id"]]

        if any(outdated(c) for c in entry.get("offsite_copies") or []):
            entry = self.backups.store().update_app(app, refresh)
        copies = self._copies(entry, pol.target_id)
        wanted = _wanted_ids(copies, pol.retention, float(self._now()))
        current = {c.get("snapshot_id") for c in copies if c.get("key_id") == kid}
        if not wanted:
            return  # nothing but failed ones: better than nothing
        deleted: set[str] = set()
        for c in copies:
            name = str(c.get("name"))
            replaced = c.get("key_id") != kid and c.get("snapshot_id") in current  # the same archive under an older key
            match = _NAME_RE.fullmatch(name)
            if (c.get("snapshot_id") in wanted and not replaced) or match is None or match["app"] != app:
                continue
            try:
                target.delete(name)
                deleted.add(name)
            except TargetError as exc:  # it stays recorded and is tried again next time
                LOG.warning("Could not delete the old offsite copy %s: %s", name, exc)
        if deleted:
            self.backups.store().update_app(app, lambda e: self._drop_copies(e, pol.target_id, deleted))

    # -- the Master's own settings ------------------------------------------

    def _settings_files(self) -> dict[str, Path]:
        """What makes a new copy worthwhile. The state of failover and upgrades changes by itself and only goes along."""
        folder, vault = self.config_path().parent, self.backups._vault()
        files = {"cluster.json": self.config_path(), "apps_state.json": folder / "apps_state.json",
                 "ingress.json": folder / "ingress.json"}
        files.update(private_master_files(self.config_path(), vault.state_dir, vault.home_dir))
        return {name: path for name, path in files.items()
                if name not in ("config/failover_state.json", "config/app_upgrades.json")}

    def _settings_digest(self) -> str:
        """Changes when the settings do. Custom profiles count by size and time."""
        sha = hashlib.sha256()
        for name, path in self._settings_files().items():
            sha.update(name.encode("ascii") + b"\0")
            if path.is_file() and not path.is_symlink():
                data = path.read_bytes()
                sha.update(hashlib.sha256(_without_run_times(data) if name == "config/cron.json" else data).digest())
        custom = self.backups._vault().repo_root / "apps" / "custom"
        for path in sorted(custom.rglob("*")) if custom.is_dir() else []:
            if path.is_file() and not path.is_symlink():
                st = path.stat()
                sha.update(f"{path.relative_to(custom)}\0{st.st_size}\0{st.st_mtime_ns}\0".encode("utf-8"))
        return sha.hexdigest()

    def _settings_missing(self, pol: OffsitePolicy, kid: str, state: dict[str, Any],
                          present: dict[str, int] | None = None) -> str:
        """The digest of settings that are not stored offsite yet, or ''."""
        digest = self._settings_digest()
        for c in state.get("settings_copies") or []:
            if (c.get("digest"), c.get("target"), c.get("key_id")) == (digest, pol.target_id, kid) and (
                    present is None or present.get(str(c.get("name"))) == c.get("size_bytes")):
                return ""
        return digest

    def _push_settings(self, pol: OffsitePolicy, key: bytes, target: Any, present: dict[str, int]) -> None:
        digest = self._settings_missing(pol, key_id(key), self._load_state(strict=True), present)
        if digest:
            vault = self.backups._vault()
            snap_id = f"{generate_snapshot_id('offsite', 'settings')}-{secrets.token_hex(4)}"
            with tempfile.TemporaryDirectory(prefix="pc-offsite-") as td:
                meta = create_master_state_snapshot(
                    snapshot_id=snap_id, backup_dir=Path(td), config_path=self.config_path(), repo_root=vault.repo_root,
                    state_dir=vault.state_dir, min_free_disk_mb=1, key_bytes=key, skip_prune=True,
                    private_home=vault.home_dir)
                data = Path(meta["archive_path"]).read_bytes()
            if len(data) > MAX_OBJECT_BYTES:
                raise OffsiteError("The settings and custom profiles together are too large to copy")
            name = f"{OBJECT_PREFIX}_settings.{snap_id}.{_tag(key, 'settings', snap_id)}.pcenc"
            self._store(target, name, data)
            copy = {"name": name, "target": pol.target_id, "key_id": key_id(key), "digest": digest,
                    "snapshot_id": snap_id, "size_bytes": len(data), "synced_at": int(self._now())}
            self._edit_state(lambda s: s.setdefault("settings_copies", []).append(copy))
        mine = [c for c in self._load_state(strict=True).get("settings_copies") or [] if c.get("target") == pol.target_id]
        mine.sort(key=lambda c: int(c.get("synced_at") or 0))
        last_of_day = {int(c.get("synced_at") or 0) // 86400: c.get("name") for c in mine}
        # The last one of each day, and always two: a drive can damage one.
        keep = {last_of_day[day] for day in sorted(last_of_day)[-pol.retention:]} | {c.get("name") for c in mine[-2:]}
        for old in mine:
            name = str(old.get("name"))
            if name in keep or not _SETTINGS_RE.fullmatch(name):
                continue
            try:
                target.delete(name)
            except TargetError as exc:
                LOG.warning("Could not delete the old offsite copy %s: %s", name, exc)
                continue
            self._edit_state(lambda s, name=name: s.update(
                settings_copies=[c for c in s.get("settings_copies") or [] if c.get("name") != name]))

    # -- daemon -----------------------------------------------------------

    def tick(self) -> bool:
        """Called after each health poll of the running Master. Starts a copy run in the background if one is due."""
        now = float(self._now())
        # A longer wait than any set here means that the clock was set back.
        if 0 < self._next_eval - now <= _EVAL_SEC or not self._raw():
            return False
        self._next_eval = now + _EVAL_SEC
        try:
            pol = self.policy()
        except ValueError as exc:
            if str(exc) != self._logged_error:
                self._logged_error = str(exc)
                LOG.warning("Offsite copies are paused: %s", exc)
            return False
        self._logged_error = ""
        if not pol.enabled or 0 < self._next_try - now <= _RETRY_MAX_SEC or self._hold():
            return False
        busy = getattr(self.backups, "_thread", None)
        if busy is not None and busy.is_alive():
            return False  # first let the backups finish, with their restore test
        looks = self._looks(pol, now)
        if looks == self._idle:
            return False
        return self._start(lambda: self._push_if_needed(pol, looks))

    def _looks(self, pol: OffsitePolicy, now: float) -> Any:
        """Cheap to compare. Once an hour it differs anyway, so that nothing is overlooked for long."""
        def stamp(path: Path) -> Any:
            try:
                st = path.stat()
                return st.st_mtime_ns, st.st_size
            except OSError:
                return None

        return (pol, int(now // 3600), stamp(self.backups.store().path),
                [stamp(path) for path in self._settings_files().values()] if pol.include_settings else None)

    def _push_if_needed(self, pol: OffsitePolicy, looks: Any) -> None:
        try:
            kid = key_id(self._key())
            state = self._load_state(strict=True)
            index = self.backups.store().load(strict=True)["apps"]
        except _EXPECTED as exc:  # the status already says so
            LOG.debug("Offsite copies are waiting: %s", _text(exc))
            return
        due = any(self._todo(entry, pol, kid) for entry in index.values())
        if not due and pol.include_settings and self._settings_missing(pol, kid, state):
            last = max((int(c.get("synced_at") or 0) for c in state.get("settings_copies") or []
                        if c.get("target") == pol.target_id), default=0)
            due = not 0 <= float(self._now()) - last < SETTINGS_EVERY_SEC
            if not due:
                return
        if due:
            self._push(None, background=True)
        else:
            self._idle = looks

    # -- getting copies back ----------------------------------------------

    def list_remote(self, app: str | None = None) -> dict[str, Any]:
        """What is stored, newest first. Needs only the settings of the target, not the index of this Master."""
        try:
            want = validate_app_name(app) if app else None
            pol = self.policy()
            if not pol.configured:
                raise OffsiteError(NOT_SET_UP)
            copies, settings = [], []
            for name, size in self.open_target(pol).list().items():
                m = _NAME_RE.fullmatch(name)
                s = _SETTINGS_RE.fullmatch(name)
                row = {"snapshot_id": (m or s)["id"], "created_at": _id_time((m or s)["id"]), "size_bytes": size} \
                    if m or s else {}
                if m and want in (None, m["app"]):
                    copies.append({"app": m["app"], **row})
                elif s and not want:
                    settings.append(row)
        except _EXPECTED as exc:
            return {"ok": False, "copies": [], "settings": [], "error": _text(exc)}
        for rows in (copies, settings):
            rows.sort(key=lambda r: (r["created_at"] or 0, r["snapshot_id"]), reverse=True)
        return {"ok": True, "copies": copies, "settings": settings, "error": ""}

    def _fetch_plain(self, target: Any, name: str, key: bytes) -> tuple[bytes, bytes]:
        sink = io.BytesIO()
        target.fetch(name, sink)
        sealed = sink.getvalue()
        try:
            return sealed, decrypt_vault_bytes(sealed, key)
        except ValueError:
            raise OffsiteError("This copy is damaged, or it was made with another backup key. Enter the key of the Master "
                               "that made it: pc backup offsite key --enter <file>") from None

    def pull(self, app: str, snapshot_id: str, *, extract_to: Path | str | None = None) -> dict[str, Any]:
        """Fetch one copy, check it like any backup, and put it where `pc failover restore` finds it.

        That needs proof that the copy belongs to the app as this Master knows it. Without it the copy is only
        saved, or unpacked into the empty folder `extract_to` for restoring by hand.
        """
        out: dict[str, Any] = {"ok": False, "app": str(app), "snapshot_id": str(snapshot_id), "path": "",
                               "restorable": False, "extracted_to": "", "error": ""}
        try:
            clean = validate_app_name(app)
            pol, key, target = self._ready()
            names = [n for n in target.list() for m in [_NAME_RE.fullmatch(n)]
                     if m and m["app"] == clean and m["id"] == snapshot_id]
            if not names:
                raise OffsiteError(f"There is no copy '{snapshot_id}' of '{clean}'. See: pc backup offsite list {clean}")
            installation = str((self.backups.deployed_apps().get(clean) or {}).get("installation_id") or "")
            known = [n for n in names if installation and n.split(".")[-2] == _tag(key, clean, snapshot_id, installation)]
            name = (known or names)[0]
            sealed, plain = self._fetch_plain(target, name, key)
            try:
                manifest, kept = _scan_complete_archive(plain, clean)
            except ValueError as exc:
                raise OffsiteError(f"The stored file is not a complete backup of '{clean}': {exc}") from None
            if manifest.get("snapshot_id") != snapshot_id:
                raise OffsiteError("The stored file holds another backup than its name says. It was not used")
            check = verify_archive_by_restore(plain, clean, stateful=self.backups._is_stateful(clean),
                                              expect_files=self.backups.app_policy(clean).expect_files)
            if extract_to is not None:
                out["extracted_to"] = str(self._extract(plain, clean, Path(extract_to)))
            else:
                meta = json.loads(kept[f"appdata/{clean}/meta.json"])
                out["path"] = str(self._land(clean, sealed, plain, manifest, meta, check, installation if known else "",
                                             {"name": name, "target": pol.target_id, "key_id": key_id(key)}))
                out["restorable"] = bool(known)
            out["ok"] = True
        except _EXPECTED as exc:
            out["error"] = _text(exc)
        return out

    @staticmethod
    def _extract(plain: bytes, app: str, dest: Path) -> Path:
        dest = dest.expanduser()
        if dest.is_symlink() or (dest.exists() and (not dest.is_dir() or any(dest.iterdir()))):
            raise OffsiteError(f"{dest} is not an empty folder. Choose a new one")
        ensure_secure_dir(dest)
        try:
            _scan_complete_archive(plain, app, open_file=_files_into(dest.resolve(), f"appdata/{app}/"))
        except BaseException:
            shutil.rmtree(dest, ignore_errors=True)
            raise
        return dest

    def _land(self, app: str, sealed: bytes, plain: bytes, manifest: dict[str, Any], meta: dict[str, Any],
              check: dict[str, Any], installation: str, copy: dict[str, Any]) -> Path:
        """Write the archive next to the other backups, and into the index if its installation is proven."""
        mgr = self.backups
        encrypted = mgr._key_bytes() is not None  # the restore paths read encrypted files only with this setting on
        data = sealed if encrypted else plain
        snap_id, node_id = str(manifest["snapshot_id"]), str(manifest.get("node_id") or "")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", node_id) or not _PLAIN_ID_RE.fullmatch(snap_id):
            raise OffsiteError("The backup names an invalid phone or snapshot")
        folder = mgr.target_dir() / app
        dest = folder / f"{snap_id}-{node_id}{'.tar.gz.pcenc' if encrypted else '.tar.gz'}"
        now = int(self._now())
        created = _id_time(snap_id) or int(manifest.get("created_at") or now)
        files = manifest["files"]
        with mgr.controller.apps._app_operation(app, self.config_path()):
            record = mgr.deployed_apps().get(app) or {}
            if installation and record.get("installation_id") != installation:
                raise OffsiteError(f"'{app}' was changed on this Master meanwhile. Try again")
            mgr.store().load(strict=True)
            ensure_secure_dir(folder)
            _atomic_write_bytes(dest, data, mode=0o600)
            if not installation:
                return dest
            arc = {
                "snapshot_id": snap_id, "path": str(dest), "sha256": sha256_bytes(data), "size_bytes": len(data),
                "created_at": created, "node_id": node_id, "installation_id": installation,
                "adapter": str(meta.get("adapter") or ""),
                "tier": record.get("tier") if record.get("adapter") == meta.get("adapter") else None,
                "encrypted": encrypted, "file_count": len(files), "data_files": sum(
                    1 for k in files if k.startswith(tuple(f"appdata/{app}/{b}" for b in _DATA_BUCKETS))),
                "fingerprint": content_fingerprint(files, app), "warnings": [], "complete": True, "verified_ok": True,
                "offsite_synced_at": now, "offsite_sha256": sha256_bytes(sealed),
            }

            def add(entry: dict[str, Any]) -> None:
                archives = [a for a in entry.get("archives") or [] if a.get("snapshot_id") != snap_id] + [arc]
                entry["archives"] = sorted(archives, key=lambda a: int(a.get("created_at") or 0))
                entry.setdefault("first_seen_at", now)
                entry.setdefault("node_id", node_id)
                entry["offsite_copies"] = [c for c in entry.get("offsite_copies") or [] if c.get("name") != copy["name"]] + [{
                    **copy, "snapshot_id": snap_id, "created_at": created, "size_bytes": len(sealed), "synced_at": now,
                    "verified_ok": True}]
                # The newest good backup is what a restore uses without being told which.
                best = next((a for a in archives if a.get("snapshot_id") == entry.get("last_verified_ok_snapshot_id")
                             and _usable_id(entry, a.get("snapshot_id"))), None)
                if best is None or int(best.get("created_at") or 0) <= created:
                    entry.update(last_verified_ok_snapshot_id=snap_id, last_verified_ok_at=now,
                                 last_verified_files=int(check.get("files_restored") or 0))
                if entry["archives"][-1] is arc:
                    entry.update(last_snapshot_id=snap_id, last_size_bytes=len(data), last_verify_at=now, last_verify_ok=True,
                                 last_verified_snapshot_id=snap_id, last_verify_error="")
                    entry["last_success_at"] = max(int(entry.get("last_success_at") or 0), created)
                elif entry.get("last_verified_snapshot_id") == snap_id:
                    entry.update(last_verify_ok=True, last_verify_error="")

            mgr.store().update_app(app, add)
        return dest

    def fetch_settings(self, snapshot_id: str = "", *, source: tuple[bytes, Any] | None = None) -> dict[str, Any]:
        """Fetch and check the newest (or named) copy of a Master's settings without changing anything here.

        `source` is a key and an open target, for a Master that has neither in its own settings. A damaged copy is
        passed over for the next older one, which `skipped` counts.
        """
        out: dict[str, Any] = {"ok": False, "snapshot_id": "", "created_at": None, "phones": 0, "apps": 0, "error": "",
                               "skipped": 0}
        try:
            key, target = source or self._ready()[1:]
            names = sorted(((_id_time(m["id"]) or 0, m["id"], n) for n in target.list()
                            for m in [_SETTINGS_RE.fullmatch(n)] if m and snapshot_id in ("", m["id"])), reverse=True)
            if not names:
                raise OffsiteError("There is no copy of a Master's settings here. They are stored with the app backups "
                                   "unless that was turned off (pc backup offsite config --include-settings on)")
            # The storage chooses the names. Only the tag proves that a Master stored this as its settings, not as an app.
            names = [n for n in names if hmac.compare_digest(n[2].split(".")[-2], _tag(key, "settings", n[1]))]
            if not names:
                raise OffsiteError("The copies of the settings here were made with another backup key. Enter the key of the "
                                   "Master that made them")
            for at, (created, snap_id, name) in enumerate(names):
                try:
                    out.update(self._read_settings(target, name, snap_id, key))
                except _EXPECTED as exc:
                    LOG.info("The settings copy %s cannot be used: %s", snap_id, _text(exc))
                    if at == len(names) - 1:
                        raise OffsiteError(f"No copy of the settings here can be used. {_text(exc)}. "
                                           "If you keep copies in another place too, try that one") from None
                    continue
                out.update(ok=True, snapshot_id=snap_id, created_at=created or None, skipped=at, _key=key)
                break
        except _EXPECTED as exc:
            out["error"] = _text(exc)
        return out

    @staticmethod
    def _read_settings(target: Any, name: str, snap_id: str, key: bytes) -> dict[str, Any]:
        sink = io.BytesIO()
        target.fetch(name, sink)
        sealed = sink.getvalue()
        try:
            plain = decrypt_vault_bytes(sealed, key)
        except ValueError:
            raise OffsiteError("The stored file is damaged") from None
        manifest, files = scan_snapshot_bytes(plain, keep=lambda rel: rel.startswith("config/"))
        if manifest.get("scope") != "master" or manifest.get("snapshot_id") != snap_id or "config/cluster.json" not in files:
            raise OffsiteError("The stored file is not a copy of a Master's settings")
        cfg = ClusterConfig.from_dict(json.loads(files["config/cluster.json"].decode("utf-8")))
        apps = json.loads(files.get("config/apps_state.json", b"{}"))
        apps = apps.get("apps", apps) if isinstance(apps, dict) else {}
        return {"phones": sum(n.role == "worker" for n in cfg.nodes), "apps": len(apps), "complete": bool(manifest.get("private")),
                "_config": cfg, "_sealed": sealed}

    def apply_settings(self, fetched: dict[str, Any], *, place: dict[str, Any] | None = None, key_file: str = "",
                       address: str = "", s3_secret: str = "") -> dict[str, Any]:
        """Replace this Master's settings by those from `fetch_settings`, and keep the old files beside them.

        cluster.json comes last and in one step, so an interrupted restore can simply be repeated. `place` is where
        copies are from now on (default: as on this Master, or else as in the copy), `address` the new Master's own.
        """
        config_path = self.config_path()
        vault = self.backups._vault()
        with self.controller.config_lock:
            current = self.controller.config
            place = place or self._raw()
            key_file = key_file or current.auto_update.backup_key_file
        aside = config_path.parent / f"before-settings-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(self._now()))}"
        ensure_secure_dir(aside)
        for name, old in {**self._settings_files(), "failover_state.json": config_path.parent / "failover_state.json"}.items():
            if old.is_file() and not old.is_symlink():
                _atomic_write_bytes(aside / name.replace("/", "-"), old.read_bytes(), mode=0o600)
        with tempfile.TemporaryDirectory(prefix="pc-offsite-") as td:
            archive = Path(td) / "settings.tar.gz.pcenc"
            _atomic_write_bytes(archive, fetched["_sealed"], mode=0o600)
            done = restore_master_state_snapshot(
                archive, config_path=config_path, repo_root=vault.repo_root, state_dir=vault.state_dir,
                key_bytes=fetched["_key"], private_home=vault.home_dir, skip_config=True)
        if s3_secret:
            self._secret_store().set_secret(S3_SECRET_NAME, s3_secret)
        cfg: ClusterConfig = fetched["_config"]
        before = cfg.backups.get("offsite")
        before = before if isinstance(before, dict) else {}
        if place:
            habits = {k: before[k] for k in ("enabled", "retention", "include_settings") if k in before}
            merged = {**(before if before.get("type") == place.get("type") else {}), **place, **habits}
            cfg.backups = {**cfg.backups, "offsite": merged}
        cfg.auto_update.backup_key_file = key_file
        if cfg.auto_update.allowed_signers_file and "signers/allowed_signers" in done["files_restored"]:
            cfg.auto_update.allowed_signers_file = str(vault.home_dir / ".config" / "phonecluster" / "allowed_signers")
        old_address = _move_master(cfg, address) if address else ""
        cfg.master_term = max(int(self._now()), cfg.master_term + 1, current.master_term + 1)
        cfg._source = current._source
        save_config(cfg, config_path)
        return {"files": [*done["files_restored"], "config/cluster.json"], "previous": str(aside), "old_address": old_address,
                "config": cfg}

    def adopt_copies(self) -> int:
        """Record the copies that the old Master stored, so that they count and are cleared away in time like new ones."""
        pol, key, target = self._ready()
        present, kid, now = target.list(), key_id(key), int(self._now())
        found = 0
        for app, record in self.backups.deployed_apps().items():
            installation = str(record.get("installation_id") or "")
            rows = [{"name": n, "target": pol.target_id, "key_id": kid, "snapshot_id": m["id"],
                     "installation_id": installation, "created_at": _id_time(m["id"]),
                     "size_bytes": size, "synced_at": _id_time(m["id"]) or now, "verified_ok": None}
                    for n, size in present.items() for m in [_NAME_RE.fullmatch(n)]
                    if m and m["app"] == app and installation and m["tag"] == _tag(key, app, m["id"], installation)]

            def add(entry: dict[str, Any], rows: list[dict[str, Any]] = rows) -> None:
                known = {c.get("name") for c in entry.get("offsite_copies") or []}
                entry["offsite_copies"] = [*(entry.get("offsite_copies") or []), *(r for r in rows if r["name"] not in known)]

            if rows:
                self.backups.store().update_app(app, add)
                found += len(rows)
        settings = [{"name": n, "target": pol.target_id, "key_id": kid, "digest": "", "snapshot_id": m["id"], "size_bytes": size,
                     "synced_at": _id_time(m["id"]) or 0} for n, size in present.items() for m in [_SETTINGS_RE.fullmatch(n)]
                    if m and m["tag"] == _tag(key, "settings", m["id"])]
        settings.sort(key=lambda c: c["synced_at"])

        def add_settings(state: dict[str, Any]) -> None:
            known = {c.get("name") for c in state.get("settings_copies") or []}
            state["settings_copies"] = [*(c for c in settings if c["name"] not in known), *(state.get("settings_copies") or [])]

        self._edit_state(add_settings)
        return found


def _move_master(cfg: ClusterConfig, address: str) -> str:
    """Put the Master's new address wherever the old one is. Returns the old one, or '' if nothing changed."""
    node = next((n for n in cfg.nodes if n.role == "master"), None)
    if node is None or is_loopback_or_unspecified_host(node.host) or normalize_host(node.host) == normalize_host(address):
        return ""
    old = {h for h in node.all_hosts() if not is_loopback_or_unspecified_host(h)}
    before = node.host
    node.host, node.usb_host = address, ""
    node.wifi_host = address if node.wifi_host else ""
    cfg.network.allowed_master_ips = list(dict.fromkeys(
        address if normalize_host(ip) in old else ip for ip in cfg.network.allowed_master_ips))
    for route in cfg.hostname_routes:
        if normalize_host(str(route.get("target_host") or "")) in old:
            route["target_host"] = address
    cfg.custom_services = {
        name: re.sub(r"(?<=://)" + re.escape(before) + r"(?=[:/]|$)", lambda _m: f"[{address}]" if ":" in address else address, url)
        for name, url in cfg.custom_services.items()}
    return before


__all__ = [
    "NEW_KEY_COMMAND",
    "OffsiteError",
    "OffsiteManager",
    "OffsitePolicy",
    "S3_SECRET_NAME",
    "key_from_text",
    "key_id",
    "key_to_text",
]
