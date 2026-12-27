"""Scheduled, verified app backups (`pc backup status | run | verify`).

The Master daemon (the dashboard process) backs up each deployed app's persistent data on a
schedule set in `cluster.json` under `"backups"`, checks every new archive by restoring it into a
throwaway directory, and records the results in `config/backup_status.json`.

```json
"backups": {
  "enabled": true,
  "schedule": "daily",          // "hourly" | "daily" | "weekly" | "off"
  "at": "02:30",                // local time (minute past the hour for "hourly")
  "weekday": "sun",             // for "weekly"
  "retention": 7,               // archives kept per app
  "verify": "daily",            // how often the newest archive is re-checked ("off" = only new ones)
  "include": "stateful",        // "stateful" (apps with data) | "all"
  "stale_after_hours": 0,       // 0 = twice the schedule interval plus an hour
  "container_test": false,      // also start each checked backup in a throwaway, offline container
  "container_test_settle_sec": 20,
  "apps": {"homeassistant": {"schedule": "hourly", "retention": 24,
                             "expect_files": ["docker-data/configuration.yaml"]},
           "scratchpad": {"enabled": false}}
}
```

Design notes:
- Archives always land on the Master (`<master_backup_dir>/apps/<app>/`, or `backups.target_dir`).
  A backup kept only on the phone it protects is useless when that phone dies, and failover
  restores read from here. `backup_offsite.py` keeps encrypted, checked copies somewhere else.
- SD-card friendly: the worker builds the archive in memory and streams it over pinned TLS, the
  Master writes it once (atomically, mode 0600), skips the write entirely when the app's files are
  unchanged since the last archive, and rewrites the status file only when something changed.
- For the same reason the Master names the fingerprint of the archive it holds. A phone that still
  has exactly those files, all read and hashed again, may answer "unchanged" instead of packing and
  sending them. The Master accepts that only for a complete collection of the same deployment whose
  archive is still intact on its disk; in any other case it asks for a full backup.
- Encryption follows `auto_update.encrypt_backups` / `backup_key_file` (Encrypt-then-MAC).
- Every timing decision takes `now` from an injectable clock, so tests never sleep.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import base64
import contextlib
import fnmatch
import gzip
import hashlib
import json
import logging
import os
import secrets
import subprocess
import tarfile
import tempfile
import threading
import time
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, tzinfo
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, Callable

from . import leftovers
from .config import exclusive_file_lock, validate_app_name
from .state_vault import (
    _atomic_write_bytes,
    content_fingerprint,
    decrypt_vault_bytes,
    encrypt_vault_bytes,
    ensure_secure_dir,
    generate_snapshot_id,
    scan_snapshot_bytes,
    sha256_bytes,
    sha256_file,
    validate_backup_path,
)

LOG = logging.getLogger(__name__)

SCHEDULE_INTERVALS: dict[str, int] = {"hourly": 3600, "daily": 86400, "weekly": 7 * 86400}
VALID_SCHEDULES = frozenset(SCHEDULE_INTERVALS) | {"off"}
VALID_INCLUDE = frozenset({"stateful", "all"})
_WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
MAX_RETENTION = 365
MAX_HISTORY = 20
STATUS_FILENAME = "backup_status.json"
_DATA_BUCKETS = ("docker-data/", "service-home/")


# ---------------------------------------------------------------------------
# Policy (parsed from cluster.json "backups")
# ---------------------------------------------------------------------------

def _parse_hhmm(raw: Any) -> int:
    text = str(raw if raw is not None else "02:30").strip()
    parts = text.split(":")
    if len(parts) != 2 or not all(p.isdigit() for p in parts):
        raise ValueError(f"backups.at must look like HH:MM (got {text!r})")
    hh, mm = int(parts[0]), int(parts[1])
    if not (0 <= hh <= 23 and 0 <= mm <= 59):
        raise ValueError(f"backups.at must be a time between 00:00 and 23:59 (got {text!r})")
    return hh * 60 + mm


def _parse_schedule(raw: Any, where: str) -> str:
    val = str(raw or "daily").strip().lower()
    if val not in VALID_SCHEDULES:
        raise ValueError(f"{where} must be one of {', '.join(sorted(VALID_SCHEDULES))} (got {val!r})")
    return val


def _parse_retention(raw: Any, where: str) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"{where} must be a whole number")
    try:
        val = int(raw)
    except (TypeError, ValueError):
        raise ValueError(f"{where} must be a whole number (got {raw!r})") from None
    if not (1 <= val <= MAX_RETENTION):
        raise ValueError(f"{where} must be between 1 and {MAX_RETENTION} (got {val})")
    return val


@dataclass(frozen=True)
class AppBackupPolicy:
    """Effective policy for one app after merging per-app overrides."""

    app: str
    enabled: bool
    schedule: str
    at_minute: int
    weekday: int
    retention: int
    verify_interval_sec: int  # 0 = verify only archives that were never checked
    stale_after_sec: int
    expect_files: tuple[str, ...] = ()
    container_test: bool = False
    container_settle_sec: int = 20

    @property
    def interval_sec(self) -> int:
        return SCHEDULE_INTERVALS.get(self.schedule, 0)


@dataclass
class BackupPolicy:
    enabled: bool = False
    schedule: str = "daily"
    at_minute: int = 2 * 60 + 30
    weekday: int = 6
    retention: int = 7
    verify: str = "daily"
    include: str = "stateful"
    stale_after_hours: float = 0.0
    retry_after_min: int = 30
    target_dir: str = ""
    container_test: bool = False
    container_test_settle_sec: int = 20
    container_test_pull: bool = True
    apps: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "BackupPolicy":
        """Parse and validate `cluster.json` `"backups"`. Raises ValueError with a plain message."""
        data = dict(raw or {})
        weekday_raw = str(data.get("weekday", "sun")).strip().lower()[:3]
        if weekday_raw not in _WEEKDAYS:
            raise ValueError(f"backups.weekday must be one of {', '.join(_WEEKDAYS)} (got {data.get('weekday')!r})")
        verify = str(data.get("verify", "daily") or "daily").strip().lower()
        if verify not in VALID_SCHEDULES:
            raise ValueError(f"backups.verify must be one of {', '.join(sorted(VALID_SCHEDULES))} (got {verify!r})")
        include = str(data.get("include", "stateful") or "stateful").strip().lower()
        if include not in VALID_INCLUDE:
            raise ValueError(f"backups.include must be 'stateful' or 'all' (got {include!r})")
        try:
            stale_h = float(data.get("stale_after_hours", 0) or 0)
            retry_min = int(data.get("retry_after_min", 30) or 30)
        except (TypeError, ValueError):
            raise ValueError("backups.stale_after_hours and backups.retry_after_min must be numbers") from None
        try:
            settle = int(data.get("container_test_settle_sec", 20) or 20)
        except (TypeError, ValueError):
            raise ValueError("backups.container_test_settle_sec must be a whole number of seconds") from None
        if not (5 <= settle <= 600):
            raise ValueError(f"backups.container_test_settle_sec must be between 5 and 600 (got {settle})")
        if stale_h < 0 or retry_min < 1:
            raise ValueError("backups.stale_after_hours must be >= 0 and backups.retry_after_min >= 1")
        apps_raw = data.get("apps") or {}
        if not isinstance(apps_raw, dict):
            raise ValueError("backups.apps must be an object of app name -> settings")
        apps: dict[str, dict[str, Any]] = {}
        for name, over in apps_raw.items():
            clean = validate_app_name(str(name))
            if not isinstance(over, dict):
                raise ValueError(f"backups.apps.{clean} must be an object")
            apps[clean] = dict(over)
        pol = cls(
            enabled=bool(data.get("enabled", False)),
            schedule=_parse_schedule(data.get("schedule", "daily"), "backups.schedule"),
            at_minute=_parse_hhmm(data.get("at", "02:30")),
            weekday=_WEEKDAYS.index(weekday_raw),
            retention=_parse_retention(data.get("retention", 7), "backups.retention"),
            verify=verify,
            include=include,
            stale_after_hours=stale_h,
            retry_after_min=retry_min,
            target_dir=str(data.get("target_dir") or "").strip(),
            container_test=bool(data.get("container_test", False)),
            container_test_settle_sec=settle,
            container_test_pull=bool(data.get("container_test_pull", True)),
            apps=apps,
        )
        for name in apps:
            pol.for_app(name, stateful=True)  # validate overrides eagerly
        return pol

    def for_app(self, app: str, *, stateful: bool) -> AppBackupPolicy:
        over = self.apps.get(app, {})
        where = f"backups.apps.{app}"
        schedule = _parse_schedule(over.get("schedule", self.schedule), f"{where}.schedule")
        at_minute = _parse_hhmm(over["at"]) if "at" in over else self.at_minute
        retention = _parse_retention(over.get("retention", self.retention), f"{where}.retention")
        if "enabled" in over:
            enabled = bool(over["enabled"])
        else:
            enabled = stateful or self.include == "all"
        enabled = enabled and self.enabled and schedule != "off"
        expect = over.get("expect_files") or []
        if not isinstance(expect, list) or not all(isinstance(e, str) and e.strip() for e in expect):
            raise ValueError(f"{where}.expect_files must be a list of file patterns")
        for pat in expect:
            if pat.startswith("/") or ".." in PurePosixPath(pat).parts:
                raise ValueError(f"{where}.expect_files entries must be relative paths inside the app's data ({pat!r})")
        verify = str(over.get("verify", self.verify)).strip().lower()
        if verify not in VALID_SCHEDULES:
            raise ValueError(f"{where}.verify must be one of {', '.join(sorted(VALID_SCHEDULES))}")
        interval = SCHEDULE_INTERVALS.get(schedule, 0)
        stale_h = float(over.get("stale_after_hours", self.stale_after_hours) or 0)
        stale_sec = int(stale_h * 3600) if stale_h > 0 else (2 * interval + 3600 if interval else 0)
        return AppBackupPolicy(
            app=app, enabled=enabled, schedule=schedule, at_minute=at_minute, weekday=self.weekday,
            retention=retention, verify_interval_sec=SCHEDULE_INTERVALS.get(verify, 0),
            stale_after_sec=stale_sec, expect_files=tuple(e.strip() for e in expect),
            container_test=bool(over.get("container_test", self.container_test)),
            container_settle_sec=self.container_test_settle_sec,
        )


def last_slot(now: float, pol: AppBackupPolicy, tz: tzinfo | None = None) -> float:
    """Return the most recent scheduled start time at or before `now` (0 when unscheduled)."""
    if pol.schedule not in SCHEDULE_INTERVALS:
        return 0.0
    cur = datetime.fromtimestamp(now, tz=tz) if tz is not None else datetime.fromtimestamp(now)
    if pol.schedule == "hourly":
        slot = cur.replace(minute=pol.at_minute % 60, second=0, microsecond=0)
        if slot > cur:
            slot -= timedelta(hours=1)
        return slot.timestamp()
    slot = cur.replace(hour=pol.at_minute // 60, minute=pol.at_minute % 60, second=0, microsecond=0)
    if slot > cur:
        slot -= timedelta(days=1)
    if pol.schedule == "weekly":
        slot -= timedelta(days=(slot.weekday() - pol.weekday) % 7)
    return slot.timestamp()


def _known_time(ts: Any, now: float) -> float:
    """A recorded time, or 0 if it lies ahead: the clock was wrong then, so nobody knows when it was."""
    val = float(ts or 0)
    return val if val <= now + 86400 else 0.0


def backup_due(entry: dict[str, Any], pol: AppBackupPolicy, now: float, *,
               retry_after_sec: int, tz: tzinfo | None = None) -> bool:
    """True when the app's newest scheduled slot has no successful backup yet (with retry back-off)."""
    if not pol.enabled:
        return False
    slot = last_slot(now, pol, tz)
    if slot <= 0:
        return False
    last_ok = _known_time(entry.get("last_success_at"), now)
    last_try = float(entry.get("last_attempt_at") or 0)
    if last_ok >= slot:
        return False
    if last_try >= slot:
        return not 0 <= now - last_try < retry_after_sec
    return True


def verify_due(entry: dict[str, Any], pol: AppBackupPolicy, now: float) -> bool:
    """True when the newest archive was never checked, or its last check is older than the interval."""
    archives = entry.get("archives") or []
    if not archives:
        return False
    newest = archives[-1]
    if entry.get("last_verified_snapshot_id") != newest.get("snapshot_id"):
        return True
    if pol.verify_interval_sec <= 0:
        return False
    return not 0 <= now - float(entry.get("last_verify_at") or 0) < pol.verify_interval_sec


def _require_complete(manifest: dict[str, Any], app: str, warnings: Any = None) -> None:
    """Only positive evidence from the collector can qualify a single-app backup."""
    issues = manifest.get("warnings") or warnings
    if issues:
        detail = str(issues[0])[:240] if isinstance(issues, list) else "invalid worker warnings"
        raise ValueError(f"Incomplete backup of '{app}'. {detail}")
    reports = manifest.get("app_collection")
    report = reports.get(app) if isinstance(reports, dict) else None
    if not isinstance(report, dict):
        raise ValueError(f"No collection report for '{app}'. Update the worker and make a fresh backup")
    if (report.get("complete") is not True or report.get("reasons") != {}
            or any(type(report.get(k)) is not int or report[k] != 0
                   for k in ("omitted_files", "skipped_directories"))):
        raise ValueError(f"Incomplete backup of '{app}'. Check file access and the app backup size limit")


def _read_complete_archive(raw: bytes, app: str) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Everything in a complete archive of `app`. Large apps need a lot of memory: see `_scan_complete_archive`."""
    return _scan_complete_archive(raw, app, keep=lambda _rel: True)


def _scan_complete_archive(
    raw: bytes, app: str, *, keep: Callable[[str], bool] | None = None,
    open_file: Callable[[str], BinaryIO | None] | None = None,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Check every file in an archive of `app`. Returns the manifest and, by default, only the app's settings."""
    meta = f"appdata/{app}/meta.json"
    try:
        manifest, files = scan_snapshot_bytes(raw, keep=keep or (lambda rel: rel == meta), open_file=open_file)
    except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile) as exc:
        raise ValueError(f"Cannot read the backup archive for '{app}'") from exc
    _require_complete(manifest, app)
    return manifest, files


def _collection_confirmed(arc: dict[str, Any]) -> bool:
    # Legacy workers silently skipped unreadable files, even without warnings.
    return arc.get("complete") is True and not arc.get("warnings")


def _archive_intact(arc: dict[str, Any]) -> bool:
    """Check the stored bytes before reusing a matching source fingerprint."""
    path = Path(str(arc.get("path") or ""))
    try:
        return (not path.is_symlink() and path.is_file() and path.stat().st_size == arc.get("size_bytes")
                and sha256_file(path) == arc.get("sha256"))
    except OSError:
        return False


def _reusable_archive(entry: dict[str, Any], *, installation_id: Any, node_id: str, encrypted: bool) -> dict[str, Any] | None:
    """The newest archive, if it still stands for this app as long as the app's files are the same."""
    newest = (list(entry.get("archives") or []) or [None])[-1]
    if (newest is not None and _usable_id(entry, newest.get("snapshot_id"))
            and newest.get("installation_id") == installation_id and newest.get("node_id") == node_id
            and bool(newest.get("encrypted")) == encrypted):
        return newest
    return None


def _check_deployment(meta_json: bytes, rec: dict[str, Any], app: str, node_id: str) -> None:
    if rec.get("deployment_id"):
        meta = json.loads(meta_json)
        service = meta.get("manifest") if isinstance(meta, dict) else None
        if not isinstance(service, dict) or service.get("_deployment_id") != rec["deployment_id"]:
            raise ValueError(f"The deployment of '{app}' on {node_id} differs from the Master record")


def same_installation(arc: dict[str, Any], record: dict[str, Any]) -> bool:
    identity = record.get("installation_id")
    return bool(isinstance(identity, str) and identity and arc.get("installation_id") == identity)


def _old_copies(entry: dict[str, Any], record: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Archives of a removed app or of an earlier installation of a deployed one."""
    archives = list(entry.get("archives") or [])
    if record is None:
        return archives
    # A record from before installations had an ID gets one with its next backup. Until then nothing counts as old.
    return [a for a in archives if not same_installation(a, record)] if record.get("installation_id") else []


def _schedule_entry(entry: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    """An old installation cannot satisfy today's backup slot or delay the first attempt."""
    archives = entry.get("archives") or []
    if not archives or same_installation(archives[-1], record):
        return entry
    active = {"first_seen_at": record.get("updated_at"), "node_id": record.get("node_id")}
    if record.get("installation_id") and entry.get("attempt_installation_id") == record["installation_id"]:
        for key in ("last_attempt_at", "last_error", "consecutive_failures"):
            active[key] = entry.get(key)
    return active


def usable_verified_archive(entry: dict[str, Any], record: dict[str, Any]) -> dict[str, Any] | None:
    """The archive a restore may use: the last verified one, if its ID is still usable."""
    return verified_snapshot(entry, record, entry.get("last_verified_ok_snapshot_id"))


def verified_snapshot(entry: dict[str, Any], record: dict[str, Any], snapshot_id: str | None) -> dict[str, Any] | None:
    """An explicit selection needs its own successful check, even after a later backup passes."""
    if not _usable_id(entry, snapshot_id):
        return None
    arc = next(a for a in entry["archives"] if a.get("snapshot_id") == snapshot_id)
    if not same_installation(arc, record):
        return None
    # First-kit archives only carried the ID of the most recent successful verification.
    checked = arc.get("verified_ok", snapshot_id == entry.get("last_verified_ok_snapshot_id"))
    # A copy sent offsite in the meantime does not make it another backup: plans compare this record.
    return {k: v for k, v in arc.items() if not k.startswith("offsite_")} if checked is True else None


def _usable_id(entry: dict[str, Any], snapshot_id: str | None) -> bool:
    """Older status files can retain a failed ID or reuse an ID within a second."""
    if not snapshot_id:
        return False
    if entry.get("last_verify_ok") is False and snapshot_id == entry.get("last_verified_snapshot_id"):
        return False
    matches = [a for a in entry.get("archives") or [] if a.get("snapshot_id") == snapshot_id]
    return (len(matches) == 1 and _collection_confirmed(matches[0])
            and matches[0].get("verified_ok") is not False)


def _discard_invalid_verification(entry: dict[str, Any], damaged: str | None = None) -> None:
    # Clear stale references before pruning or recording another verification.
    good = entry.get("last_verified_ok_snapshot_id")
    if good == damaged or not _usable_id(entry, good):
        for key in ("last_verified_ok_snapshot_id", "last_verified_ok_at", "last_verified_files"):
            entry.pop(key, None)


def _fmt_age(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds}s"
    if seconds < 90 * 60:
        return f"{seconds // 60} min"
    if seconds < 48 * 3600:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} days"


def _fmt_size(n: int) -> str:
    size = float(max(0, int(n)))
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


# ---------------------------------------------------------------------------
# Status store (config/backup_status.json), written only on change
# ---------------------------------------------------------------------------

class BackupStatusStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def load(self, *, strict: bool = False) -> dict[str, Any]:
        with self._lock:
            try:
                if self.path.is_symlink():
                    raise ValueError(f"Refusing symlink at {self.path}")
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if (not isinstance(raw, dict) or raw.get("schema_version", 1) != 1
                        or not isinstance(raw.get("apps"), dict)):
                    raise ValueError("Invalid backup index")
                for entry in raw["apps"].values():
                    if (not isinstance(entry, dict) or not isinstance(entry.get("archives", []), list)
                            or any(not isinstance(arc, dict) for arc in entry.get("archives", []))):
                        raise ValueError("Invalid archive list in backup index")
            except FileNotFoundError:
                return {"schema_version": 1, "apps": {}}
            except (OSError, ValueError) as exc:
                if strict:
                    raise ValueError(f"Cannot update unreadable backup index {self.path}: {exc}") from exc
                return {"schema_version": 1, "apps": {}, "state_error": f"Unreadable backup index {self.path}: {exc}"}
            return raw

    def save(self, data: dict[str, Any]) -> bool:
        # Not indented: every backup and every check writes the whole index to the SD card, and an older Python needs
        # three times as long to indent it. To read it: python3 -m json.tool config/backup_status.json
        payload = (json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        with self._lock:
            try:
                if self.path.read_bytes() == payload:
                    return False
            except OSError:
                pass
            _atomic_write_bytes(self.path, payload, mode=0o600)
            return True

    def update_app(self, app: str, fn: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
        lock_path = self.path.with_name(f".{self.path.name}.lock")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, exclusive_file_lock(lock_path):
            data = self.load(strict=True)
            entry = data["apps"].setdefault(app, {})
            fn(entry)
            self.save(data)
            return dict(entry)


# ---------------------------------------------------------------------------
# Manager: run, verify, restore, schedule
# ---------------------------------------------------------------------------

class AppBackupManager:
    """Runs scheduled app backups and verifications for the Master.

    `worker_call_fn(node, path, payload, timeout_sec) -> (status, json)` and `now_fn` are
    injectable for tests; by default calls go over the pinned-TLS, per-node-token transport.
    """

    def __init__(
        self,
        controller: Any,
        *,
        config_path: Path | str | None = None,
        now_fn: Callable[[], float] | None = None,
        worker_call_fn: Callable[[Any, str, dict[str, Any], float], tuple[int, dict[str, Any]]] | None = None,
        tz: tzinfo | None = None,
        run_async: bool = True,
    ) -> None:
        self.controller = controller
        self._config_path = Path(config_path) if config_path is not None else None
        self._now = now_fn or time.time
        self._worker_call_fn = worker_call_fn
        self._tz = tz
        self._run_async = run_async
        self._job_lock = threading.Lock()  # one backup/verify at a time: gentle on CPU, network and SD
        self._thread: threading.Thread | None = None
        self._last_policy_error = ""
        self._stale_alerted: set[str] = set()
        self._store: BackupStatusStore | None = None
        from .restore_container_test import run_container_restore_test

        self.container_test_fn: Callable[..., dict[str, Any]] = run_container_restore_test  # replaceable in tests
        self.eval_interval_sec = 60.0  # schedules are minute-grained; avoid re-reading state every poll
        self._next_eval = 0.0

    # -- plumbing ---------------------------------------------------------

    def config_path(self) -> Path:
        if self._config_path is not None:
            return self._config_path
        from .config import DEFAULT_CONFIG_PATH

        src = getattr(self.controller.config, "_source", None)
        return Path(src[0]) if src else DEFAULT_CONFIG_PATH

    def store(self) -> BackupStatusStore:
        path = self.config_path().parent / STATUS_FILENAME
        if self._store is None or self._store.path != path:
            self._store = BackupStatusStore(path)
        return self._store

    def policy(self) -> BackupPolicy:
        with self.controller.config_lock:
            raw = dict(getattr(self.controller.config, "backups", {}) or {})
        return BackupPolicy.from_dict(raw)

    def _vault(self) -> Any:
        return self.controller.apps._build_vault(config_path=self.config_path())

    def _call(self, node: Any, path: str, payload: dict[str, Any], timeout_sec: float) -> tuple[int, dict[str, Any]]:
        if self._worker_call_fn is not None:
            return self._worker_call_fn(node, path, payload, timeout_sec)
        from .state_vault import BACKUP_REPLY_MAX_BYTES

        return self.controller.apps._worker_request(
            node, "POST", path, payload=payload, timeout_sec=timeout_sec,
            max_response_bytes=BACKUP_REPLY_MAX_BYTES, max_attempts=1 if path == "/backup/restore-app-new" else 2,
        )

    def _alert(self, key: str, title: str, message: str, severity: str = "warning", node_id: str = "") -> None:
        alerts = getattr(self.controller, "alerts", None)
        if alerts is None:
            return
        try:
            alerts.dispatch(key, title, message, severity=severity, node_id=node_id)
        except Exception as exc:  # alerts must never break backups
            LOG.warning("Backup alert dispatch failed: %s", exc)

    def target_dir(self, pol: BackupPolicy | None = None) -> Path:
        pol = pol or self.policy()
        vault = self._vault()
        if pol.target_dir:
            au = vault._au_cfg()
            base = validate_backup_path(pol.target_dir, role="master", repo_root=vault.repo_root,
                                        home_dir=vault.home_dir, extra_allowed_roots=au.extra_backup_roots)
            return base
        return vault.resolve_master_backup_dir() / "apps"

    def _is_stateful(self, app: str) -> bool:
        try:
            prof = self.controller.apps.catalog.get_profile(app)
        except (KeyError, ValueError, OSError):
            return True  # unknown profile: assume it holds data (the safe side)
        return bool(prof.get("move_requires_restore"))

    def deployed_apps(self) -> dict[str, dict[str, Any]]:
        recs = self.controller.apps.load_apps_state(config_path=self.config_path())
        return {k: v for k, v in recs.items() if isinstance(v, dict) and v.get("node_id")}

    def app_policy(self, app: str, pol: BackupPolicy | None = None) -> AppBackupPolicy:
        pol = pol or self.policy()
        return pol.for_app(app, stateful=self._is_stateful(app))

    def manual_candidates(self) -> list[str]:
        """Apps `pc backup run` covers with no name: deployed apps with data, honouring per-app opt-in/out."""
        pol = self.policy()
        out = []
        for app in sorted(self.deployed_apps()):
            over = pol.apps.get(app, {})
            if "enabled" in over:
                if over["enabled"]:
                    out.append(app)
            elif self._is_stateful(app) or pol.include == "all":
                out.append(app)
        return out

    # -- backup -----------------------------------------------------------

    def run_backup(self, app: str, *, reason: str = "manual") -> dict[str, Any]:
        """Back up one app's persistent data from its worker to the Master. Records the outcome."""
        clean = validate_app_name(app)
        with self._job_lock, self.controller.apps._app_operation(clean, self.config_path()):
            return self._run_backup_locked(clean, reason=reason)

    def _run_backup_locked(self, app: str, *, reason: str) -> dict[str, Any]:
        now = float(self._now())
        store = self.store()
        prev = store.load(strict=True)["apps"].get(app, {})  # Do not start a collection with a damaged index.
        pol = self.policy()
        apol = self.app_policy(app, pol)
        rec = self.deployed_apps().get(app)
        node_id = str((rec or {}).get("node_id") or "")
        result: dict[str, Any] = {"ok": False, "app": app, "node_id": node_id, "reason": reason, "at": int(now)}
        damaged = None
        retired: list[dict[str, Any]] = []
        installation_id = (rec or {}).get("installation_id")
        try:
            if rec is None:
                raise ValueError(f"'{app}' is not deployed (no record in apps_state.json)")
            installation_id = self.controller.apps._ensure_installation_id(app, self.config_path(), rec)
            with self.controller.config_lock:
                node = self.controller.config.get_node(node_id)
            vault = self._vault()
            au = vault._au_cfg()
            # Nobody else writes this app's backups now, so any half one is from a run that was cut short.
            leftovers.sweep(self.target_dir(pol) / app, leftovers.HALF_BACKUP, min_age_sec=None)
            # The timestamp alone can collide between a CLI run and the scheduler,
            # or two quick manual runs. Use the same unique ID in the manifest and on disk.
            snap_id = generate_snapshot_id("scheduled" if reason == "scheduled" else "manual", app)
            snap_id += "-" + secrets.token_hex(8)
            request = {
                "snapshot_id": snap_id, "from_ref": "app-backup", "to_ref": app,
                "backup_app_data": True, "max_app_backup_mb": int(au.max_app_backup_mb),
                "min_free_disk_mb": int(au.min_free_disk_mb), "keep_backups": int(au.keep_backups),
                "store_local": False, "return_archive_b64": True, "tier": int(node.tier or 0),
                "app_filter": app,
            }
            key = vault._load_encryption_key_bytes()
            newest = _reusable_archive(prev, installation_id=installation_id, node_id=node_id, encrypted=key is not None)
            known = str((newest or {}).get("fingerprint") or "")
            # The phone still reads and hashes every file, but need not pack and send what is already here.
            code, resp = self._call(node, "/backup/snapshot",
                                    {**request, "known_fingerprint": known} if known else request, 180.0)
            unchanged = False
            if code == 200 and resp.get("ok") and resp.get("unchanged") is True:
                unchanged = bool(known) and self._confirms_archive(resp, newest or {}, app, rec, node_id, snap_id)
                if not unchanged:  # any doubt, or our copy is damaged: get everything
                    code, resp = self._call(node, "/backup/snapshot", request, 180.0)
            if code != 200 or not resp.get("ok"):
                raise RuntimeError(f"{node_id} could not create the backup: {resp.get('error') or f'HTTP {code}'}")
            manifest = resp.get("manifest") if isinstance(resp.get("manifest"), dict) else {}
            files = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
            if f"appdata/{app}/meta.json" not in files:
                raise RuntimeError(f"{node_id} returned no data for '{app}'. Is it still registered there? Check `pc apps ps`")
            _require_complete(manifest, app, resp.get("warnings"))
            raw, raw_sha, meta_json = b"", "", b""
            if not unchanged:
                raw = base64.b64decode(str(resp.pop("archive_b64", None) or ""), validate=True)
                raw_sha = sha256_bytes(raw)
                sent_sha = str(resp.get("archive_sha256") or "")
                if sent_sha and raw_sha != sent_sha.lower():
                    raise RuntimeError("The archive was damaged in transit (checksum mismatch). It was not saved")
                # Check the embedded report and file hashes before deduplication or retention.
                embedded, kept = _scan_complete_archive(raw, app)
                if embedded != manifest:
                    raise ValueError("The worker's reported manifest differs from the archived manifest")
                meta_json = kept[f"appdata/{app}/meta.json"]
            if manifest.get("node_id") != node_id or manifest.get("snapshot_id") != snap_id:
                raise ValueError("The archive does not match the requested worker and snapshot")
            if not unchanged:  # an unchanged reply passed the same check already
                _check_deployment(meta_json, rec, app, node_id)
            warnings = [str(w) for w in resp.get("warnings") or []]
            fingerprint = content_fingerprint(files, app)
            data_files = sum(1 for k in files if k.startswith(f"appdata/{app}/") and k.split("/", 2)[2].startswith(_DATA_BUCKETS))

            reusable = newest is not None and newest.get("fingerprint") == fingerprint
            if reusable and not unchanged and not _archive_intact(newest):
                damaged = newest.get("snapshot_id")
                reusable = False
            if reusable:
                # Nothing changed: record a successful check without writing another archive.
                result.update(ok=True, unchanged=True, snapshot_id=newest["snapshot_id"],
                              size_bytes=int(newest.get("size_bytes") or 0), path=newest.get("path"),
                              warnings=warnings, data_files=data_files)
            else:
                ext = ".tar.gz.pcenc" if key is not None else ".tar.gz"
                stored = encrypt_vault_bytes(raw, key) if key is not None else raw
                dest_dir = self.target_dir(pol) / app
                ensure_secure_dir(dest_dir)
                dest = dest_dir / f"{snap_id}-{node_id}{ext}"
                _atomic_write_bytes(dest, stored, mode=0o600)
                arc = {
                    "snapshot_id": snap_id, "path": str(dest), "sha256": raw_sha if stored is raw else sha256_bytes(stored),
                    "size_bytes": len(stored), "created_at": int(now), "node_id": node_id,
                    "installation_id": installation_id,
                    "adapter": str(rec.get("adapter") or ""), "tier": rec.get("tier"),
                    "encrypted": key is not None, "file_count": len(files), "data_files": data_files,
                    "fingerprint": fingerprint, "warnings": warnings[:5], "complete": True,
                }
                result.update(ok=True, unchanged=False, snapshot_id=snap_id, size_bytes=len(stored),
                              path=str(dest), warnings=warnings, data_files=data_files, archive=arc)
            if self._is_stateful(app) and data_files == 0:
                result["warnings"] = list(result.get("warnings") or []) + [
                    f"'{app}' keeps data but no data files were found; check its persistent folder on {node_id}"]
        except (KeyError, ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
            result["error"] = str(exc)

        def _apply(entry: dict[str, Any]) -> None:
            _discard_invalid_verification(entry, damaged)
            entry["attempt_installation_id"] = installation_id
            entry["last_attempt_at"] = int(now)
            entry["node_id"] = node_id
            entry.setdefault("first_seen_at", int(now))
            hist = list(entry.get("history") or [])
            hist.append({k: result.get(k) for k in ("at", "ok", "reason", "snapshot_id", "size_bytes", "unchanged", "error")
                         if result.get(k) is not None})
            entry["history"] = hist[-MAX_HISTORY:]
            if result["ok"]:
                entry["last_success_at"] = int(now)
                entry["last_size_bytes"] = int(result.get("size_bytes") or 0)
                entry["last_snapshot_id"] = result.get("snapshot_id")
                entry["last_error"] = ""
                entry["consecutive_failures"] = 0
                entry["last_warnings"] = list(result.get("warnings") or [])[:5]
                if result.get("archive"):
                    archives = list(entry.get("archives") or [])
                    archives.append(result["archive"])
                    entry["archives"] = self._prune(archives, apol.retention, entry.get("last_verified_ok_snapshot_id"))
                    kept = {row.get("path") for row in entry["archives"]}
                    retired.extend(row for row in archives if row.get("path") not in kept)
            else:
                entry["last_error"] = str(result.get("error") or "unknown error")
                entry["consecutive_failures"] = int(entry.get("consecutive_failures") or 0) + 1

        try:
            entry = store.update_app(app, _apply)
        except (OSError, ValueError):
            self._drop_unlisted(app, result.get("archive"))
            raise
        # A failed index replacement must leave every previously indexed file intact.
        # The per-app lock is still held here. An interruption can only leave extra files.
        for victim in retired:
            path = Path(str(victim.get("path") or ""))
            try:
                if path.is_file() and not path.is_symlink() and path.parent == self.target_dir(pol) / app:
                    path.unlink()
            except OSError as exc:
                LOG.warning("Could not delete old backup %s: %s", path, exc)
        if result["ok"]:
            self._stale_alerted.discard(app)
        else:
            sev = "critical" if int(entry.get("consecutive_failures") or 0) >= 3 else "warning"
            self._alert(f"backup:{app}:failed", f"Backup of '{app}' failed",
                        f"The {reason} backup of '{app}' on {node_id or 'an unknown phone'} failed: {result['error']}. "
                        f"Retry with `pc backup run {app}`.", severity=sev, node_id=node_id)
        result.pop("archive", None)
        return result

    def _drop_unlisted(self, app: str, arc: dict[str, Any] | None) -> None:
        """The index could not be written, mostly because the disk is full. A backup that is in no list is never used,
        checked or replaced, and each new try would leave another one."""
        if not arc:
            return
        try:
            rows = self.store().load(strict=True)["apps"].get(app, {}).get("archives") or []
        except ValueError:
            return  # unknown what the list says: keep the file
        if all(row.get("path") != arc["path"] for row in rows):
            with contextlib.suppress(OSError):
                Path(arc["path"]).unlink()

    def sweep_leftovers(self) -> int:
        """Remove half-written backups, also those of apps that are gone and never get another backup."""
        base = self.target_dir()
        freed = leftovers.sweep(self._vault().resolve_master_backup_dir(), leftovers.HALF_BACKUP)
        with contextlib.suppress(OSError):
            for folder in list(base.iterdir()):
                if not folder.is_symlink() and folder.is_dir():
                    freed += leftovers.sweep(folder, leftovers.HALF_BACKUP)
        return freed

    @staticmethod
    def _confirms_archive(resp: dict[str, Any], newest: dict[str, Any], app: str, rec: dict[str, Any],
                          node_id: str, snap_id: str) -> bool:
        """Whether a reply without an archive proves that `newest` holds exactly what the phone has now."""
        try:
            manifest = resp["manifest"]
            files = manifest["files"]
            _require_complete(manifest, app, resp.get("warnings"))
            meta = base64.b64decode(str(resp["app_meta_b64"]), validate=True)
            if sha256_bytes(meta) != files[f"appdata/{app}/meta.json"]:
                return False
            _check_deployment(meta, rec, app, node_id)
            return (manifest.get("node_id") == node_id and manifest.get("snapshot_id") == snap_id
                    and content_fingerprint(files, app) == newest.get("fingerprint") and _archive_intact(newest))
        except (KeyError, TypeError, ValueError, AttributeError):
            return False

    @staticmethod
    def _prune(archives: list[dict[str, Any]], retention: int, keep_snapshot: Any) -> list[dict[str, Any]]:
        """Drop the oldest archives beyond `retention`, never the newest verified-good one.

        Earlier installations of the app (it was removed, or started empty elsewhere) keep one copy each: it may
        be all that is left of that data, and only a person can tell. See `delete_old`.
        """
        current = archives[-1].get("installation_id") if archives else None
        earlier: dict[Any, dict[str, Any]] = {}
        for arc in archives:
            identity = arc.get("installation_id")
            if identity != current and (arc.get("verified_ok") is True or earlier.get(identity, {}).get("verified_ok") is not True):
                earlier[identity] = arc
        keep = [a for a in archives if a.get("installation_id") == current]
        if not keep_snapshot:  # the last good one failed a later check, so the one before it is the last good one now
            keep_snapshot = next((a.get("snapshot_id") for a in reversed(keep) if a.get("verified_ok") is True), None)
        while len(keep) > retention:
            victim_idx = next((i for i, a in enumerate(keep) if a.get("snapshot_id") != keep_snapshot), None)
            if victim_idx is None or victim_idx == len(keep) - 1:
                break
            keep.pop(victim_idx)
        return [a for a in archives if any(a is k for k in (*earlier.values(), *keep))]

    # -- copies of removed apps and earlier installations -------------------

    def old_archives(self, app: str) -> list[dict[str, Any]]:
        """Copies that no backup run replaces any more, because their installation is gone. Oldest first."""
        app = validate_app_name(app)
        records = self.controller.apps.load_apps_state(config_path=self.config_path(), strict=True)
        entry = self.store().load(strict=True)["apps"].get(app) or {}
        return _old_copies(entry, records.get(app))

    def delete_old(self, app: str, snapshot_ids: list[str]) -> dict[str, Any]:
        """Delete exactly these old copies, which the caller has shown to a person. Copies elsewhere are not touched."""
        app = validate_app_name(app)
        with self._job_lock, self.controller.apps._app_operation(app, self.config_path()):
            victims = self.old_archives(app)
            if not victims or sorted(str(a.get("snapshot_id")) for a in victims) != sorted(snapshot_ids):
                raise ValueError(f"The backups of '{app}' changed in the meantime. Nothing was deleted. Look at them again")
            gone = {a.get("path") for a in victims}
            deployed = app in self.deployed_apps()

            def _apply(entry: dict[str, Any]) -> None:
                entry["archives"] = [a for a in entry.get("archives") or [] if a.get("path") not in gone]
                _discard_invalid_verification(entry)

            entry = self.store().update_app(app, _apply)  # first the list: a file too many does less harm than one too few
            folder = self.target_dir() / app
            left: list[str] = []
            for arc in victims:
                path = Path(str(arc.get("path") or ""))
                try:
                    if path.is_symlink() or path.parent != folder:
                        if path.exists():
                            left.append(str(path))
                        continue
                    path.unlink(missing_ok=True)
                except OSError as exc:
                    LOG.warning("Could not delete old backup %s: %s", path, exc)
                    left.append(str(path))
            if not deployed and not entry["archives"]:
                with contextlib.suppress(OSError):
                    folder.rmdir()  # only when it is empty
            return {"ok": True, "app": app, "deleted": len(victims) - len(left), "not_deleted": left,
                    "freed_bytes": sum(int(a.get("size_bytes") or 0) for a in victims if str(a.get("path")) not in left)}

    # -- verification -----------------------------------------------------

    def latest_archive(self, app: str, *, verified_only: bool = False) -> dict[str, Any] | None:
        entry = self.store().load()["apps"].get(app) or {}
        if verified_only:
            return usable_verified_archive(entry, self.deployed_apps().get(app) or {})
        archives = list(entry.get("archives") or [])
        return dict(archives[-1]) if archives else None

    def _key_bytes(self) -> bytes | None:
        return self._vault()._load_encryption_key_bytes()

    def read_archive_plain(self, arc: dict[str, Any]) -> bytes:
        """Read an archive, check its recorded SHA-256 and return the plain tar.gz bytes."""
        path = Path(str(arc.get("path") or ""))
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Backup file is missing: {path}")
        data = path.read_bytes()
        if sha256_bytes(data) != str(arc.get("sha256") or "").lower():
            raise ValueError(f"Backup file {path.name} changed since it was written (checksum mismatch)")
        if arc.get("encrypted"):
            # Also with encryption turned off meanwhile: that only decides how new backups are written.
            key = self._vault()._load_encryption_key_bytes(require_if_configured=True)
            data = decrypt_vault_bytes(data, key)
        return data

    def run_verify(self, app: str, *, reason: str = "manual") -> dict[str, Any]:
        clean = validate_app_name(app)
        with self._job_lock, self.controller.apps._app_operation(clean, self.config_path()):
            return self._run_verify_locked(clean, reason=reason)

    def _run_verify_locked(self, app: str, *, reason: str) -> dict[str, Any]:
        now = float(self._now())
        apol = self.app_policy(app)
        arc = self.latest_archive(app)
        res: dict[str, Any] = {"ok": False, "app": app, "reason": reason, "at": int(now), "checks": []}
        if arc is None:
            res["error"] = f"'{app}' has no backup yet. Run `pc backup run {app}` first"
            return res
        res["snapshot_id"] = arc.get("snapshot_id")
        rec = self.deployed_apps().get(app)
        if rec is None:  # that says nothing about the copy, which may be all that is left of its data
            res["error"] = f"'{app}' is not deployed any more, so its backups are kept as they are and not checked"
            return res
        try:
            if not _collection_confirmed(arc):
                raise ValueError(f"Backup completeness unconfirmed for '{app}'. Make a fresh backup")
            if not same_installation(arc, rec):
                raise ValueError(f"Backup does not match the current installation of '{app}'. Make a fresh backup")
            res.update(verify_archive_by_restore(
                self.read_archive_plain(arc), app, stateful=self._is_stateful(app),
                expect_files=apol.expect_files, container_check=self._container_check(app, apol),
            ))
            res["checks"].insert(0, "checksum matches the one recorded at backup time")
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            res["ok"] = False
            res["error"] = str(exc)
            if str(exc).startswith("Container test:"):
                res["container_test"] = {"result": "failed", "detail": str(exc)[len("Container test: "):]}

        def _apply(entry: dict[str, Any]) -> None:
            for candidate in entry.get("archives") or []:
                if candidate.get("snapshot_id") == arc.get("snapshot_id"):
                    candidate["verified_ok"] = bool(res["ok"])
            _discard_invalid_verification(entry, None if res["ok"] else arc.get("snapshot_id"))
            if res.get("container_test"):
                entry["last_container_test"] = {"at": int(now), "result": res["container_test"].get("result"),
                                                "detail": str(res["container_test"].get("detail") or "")[:500]}
            entry["last_verify_at"] = int(now)
            entry["last_verify_ok"] = bool(res["ok"])
            entry["last_verified_snapshot_id"] = arc.get("snapshot_id")
            entry["last_verify_error"] = "" if res["ok"] else str(res.get("error") or "")
            if res["ok"]:
                entry["last_verified_ok_at"] = int(now)
                entry["last_verified_ok_snapshot_id"] = arc.get("snapshot_id")
                entry["last_verified_files"] = int(res.get("files_restored") or 0)

        self.store().update_app(app, _apply)
        if not res["ok"]:
            self._alert(f"backup:{app}:verify", f"Backup check failed for '{app}'",
                        f"The newest backup of '{app}' ({arc.get('snapshot_id')}) did not pass its restore test: "
                        f"{res.get('error')}. Run `pc backup run {app}` to make a fresh one.", severity="critical")
        return res

    def _container_check(self, app: str, apol: AppBackupPolicy) -> Callable[[Path, dict[str, Any]], dict[str, Any]] | None:
        if not apol.container_test:
            return None
        try:
            profile = self.controller.apps.catalog.get_profile(app)
        except (KeyError, ValueError, OSError):
            return None
        pull = self.policy().container_test_pull
        runner = self.container_test_fn

        def check(root: Path, meta: dict[str, Any]) -> dict[str, Any]:
            return runner(app, profile, root, meta, settle_sec=apol.container_settle_sec, pull=pull)

        return check

    # -- status -----------------------------------------------------------

    def status(self) -> dict[str, Any]:
        now = float(self._now())
        try:
            pol = self.policy()
            pol_err = ""
        except ValueError as exc:
            pol, pol_err = BackupPolicy(), str(exc)
        index = self.store().load()
        pol_err = pol_err or index.get("state_error", "")
        data = index["apps"]
        rows: list[dict[str, Any]] = []
        deployed = self.deployed_apps()
        for app in sorted(set(deployed) | set(data)):
            entry = data.get(app, {})
            archive_count = len(entry.get("archives") or [])
            old = _old_copies(entry, deployed.get(app))
            if app not in deployed and not old:
                continue  # removed, and nothing is left of it
            if app in deployed:
                entry = _schedule_entry(entry, deployed[app])
            try:
                apol = self.app_policy(app, pol)
            except ValueError as exc:
                pol_err = pol_err or str(exc)
                continue
            last_ok = int(_known_time(entry.get("last_success_at"), now))
            usable = usable_verified_archive(entry, deployed.get(app) or {})
            verified_id = usable.get("snapshot_id") if usable else None
            stale = bool(apol.enabled and apol.stale_after_sec and app in deployed
                         and (now - (last_ok or _known_time(entry.get("first_seen_at"), now) or now)) > apol.stale_after_sec)
            if app not in deployed:
                health = "removed"
            elif not apol.enabled:
                health = "off"
            elif entry.get("last_verify_ok") is False or (entry.get("last_error") and not last_ok):
                health = "failing"
            elif stale or (entry.get("last_error") and int(entry.get("consecutive_failures") or 0) > 0):
                health = "stale" if stale else "retrying"
            elif not last_ok:
                health = "pending"
            elif not verified_id or verified_id != entry.get("last_snapshot_id"):
                health = "unverified"
            else:
                health = "ok"
            slot = last_slot(now, apol, self._tz)
            interval = apol.interval_sec
            rows.append({
                "app": app,
                "deployed": app in deployed,
                "node_id": (deployed.get(app) or {}).get("node_id") or entry.get("node_id") or "",
                "enabled": apol.enabled,
                "schedule": apol.schedule,
                "retention": apol.retention,
                "health": health,
                "last_success_at": last_ok or None,
                "last_attempt_at": entry.get("last_attempt_at"),
                "last_size_bytes": entry.get("last_size_bytes"),
                "last_error": entry.get("last_error") or "",
                "last_verify_at": entry.get("last_verify_at"),
                "last_verify_ok": entry.get("last_verify_ok"),
                "last_verified_ok_at": entry.get("last_verified_ok_at") if verified_id else None,
                "usable_verified_at": usable.get("created_at") if usable else None,
                "last_verify_error": entry.get("last_verify_error") or "",
                "container_test": apol.container_test,
                "last_container_test": entry.get("last_container_test"),
                "archives": archive_count,
                # Copies of a removed app or of an earlier installation: `pc backup delete` removes them.
                "old_archives": len(old),
                "old_size_bytes": sum(int(a.get("size_bytes") or 0) for a in old),
                "old_newest_at": max((int(a.get("created_at") or 0) for a in old), default=0) or None,
                "next_due_at": int(slot + interval) if (apol.enabled and slot) else None,
                "stale": stale,
            })
        return {"enabled": pol.enabled, "policy_error": pol_err, "now": int(now), "apps": rows}

    def snapshots(self, app: str) -> dict[str, Any]:
        """The copies kept for one app, newest first, for people: no file paths and no hashes."""
        app = validate_app_name(app)
        index = self.store().load()
        if index.get("state_error"):
            raise ValueError("The list of backups on the Master is unreadable, so it is unknown which backups exist. "
                             "Scheduled backups are paused. Check config/backup_status.json on the Master")
        try:
            rec = self.controller.apps.load_apps_state(config_path=self.config_path(), strict=True).get(app) or {}
        except (OSError, ValueError):
            raise ValueError("The Master's record of installed apps is unreadable, so it is unknown which backups "
                             "belong to this installation. Check config/apps_state.json on the Master") from None
        entry = index["apps"].get(app)
        if entry is None and not rec.get("node_id"):
            raise KeyError(f"No app or backup named '{app}'")
        entry = entry or {}
        rows = []
        for arc in reversed(entry.get("archives") or []):
            sid = arc.get("snapshot_id")
            path = Path(str(arc.get("path") or ""))
            try:
                present = not path.is_symlink() and path.is_file() and path.stat().st_size == arc.get("size_bytes")
            except OSError:
                present = False
            newest_check_failed = entry.get("last_verify_ok") is False and sid == entry.get("last_verified_snapshot_id")
            error = ""
            if not present:
                state = "missing"
            elif not same_installation(arc, rec):
                state = "earlier"  # before "failed": checking such a copy fails for this reason alone
            elif verified_snapshot(entry, rec, sid):
                state = "ready"
            elif arc.get("verified_ok") is False or newest_check_failed:
                state = "failed"
                if newest_check_failed:
                    error = str(entry.get("last_verify_error") or "").replace(str(path), "the backup file")
            else:
                state = "unchecked" if _usable_id(entry, sid) else "unusable"
            rows.append({
                "snapshot_id": sid, "created_at": arc.get("created_at"), "size_bytes": arc.get("size_bytes"),
                "node_id": arc.get("node_id") or "", "encrypted": bool(arc.get("encrypted")),
                "state": state, "verified": state == "ready", "check_error": error,
                "current_installation": same_installation(arc, rec),
                "offsite_synced_at": arc.get("offsite_synced_at"),
            })
        return {"app": app, "now": int(self._now()), "deployed": bool(rec.get("node_id")),
                "node_id": rec.get("node_id") or "", "last_success_at": entry.get("last_success_at"),
                "snapshots": rows}

    # -- daemon tick ------------------------------------------------------

    def tick(self, snapshots: list[Any] | None = None) -> list[tuple[str, str]]:
        """Decide what is due and run it (in a background thread unless `run_async=False`).

        Returns the planned `(kind, app)` jobs. Never blocks the caller on network I/O when async.
        """
        try:
            pol = self.policy()
        except ValueError as exc:
            if str(exc) != self._last_policy_error:
                self._last_policy_error = str(exc)
                LOG.warning("Scheduled backups are paused: %s", exc)
            return []
        self._last_policy_error = ""
        if not pol.enabled:
            return []
        if self._thread is not None and self._thread.is_alive():
            return []
        now = float(self._now())
        if 0 < self._next_eval - now <= self.eval_interval_sec:  # further ahead: the clock was set back
            return []
        self._next_eval = now + self.eval_interval_sec
        guard = getattr(self.controller, "ups_guard", None)
        if guard is not None and guard.hold_reason():
            return []  # saves battery; whatever is due runs once the power is back
        online = {s.node.id for s in (snapshots or []) if getattr(s, "online", False)} if snapshots is not None else None
        index = self.store().load()
        if index.get("state_error"):
            self._alert("backup:index", "Scheduled backups paused", index["state_error"], severity="critical")
            return []
        data = index["apps"]
        jobs: list[tuple[str, str]] = []
        for app, rec in sorted(self.deployed_apps().items()):
            try:
                apol = self.app_policy(app, pol)
            except ValueError:
                continue
            entry = _schedule_entry(data.get(app, {}), rec)
            if not apol.enabled:
                continue
            if not entry:
                self.store().update_app(app, lambda e: e.setdefault("first_seen_at", int(now)))
            node_ok = online is None or rec.get("node_id") in online
            if node_ok and backup_due(entry, apol, now, retry_after_sec=pol.retry_after_min * 60, tz=self._tz):
                jobs.append(("backup", app))
            elif verify_due(entry, apol, now):
                jobs.append(("verify", app))
            self._check_stale(app, entry, apol, now)
        if not jobs:
            return []
        if self._run_async:
            self._thread = threading.Thread(target=self._run_jobs, args=(jobs,), name="app-backups", daemon=True)
            self._thread.start()
        else:
            self._run_jobs(jobs)
        return jobs

    def _run_jobs(self, jobs: list[tuple[str, str]]) -> None:
        for kind, app in jobs:
            try:
                if kind == "backup":
                    res = self.run_backup(app, reason="scheduled")
                    if res.get("ok"):
                        apol = self.app_policy(app)
                        if verify_due(self.store().load()["apps"].get(app, {}), apol, float(self._now())):
                            self.run_verify(app, reason="after backup")
                else:
                    self.run_verify(app, reason="scheduled")
            except Exception:
                LOG.exception("Scheduled %s of '%s' crashed", kind, app)

    def _check_stale(self, app: str, entry: dict[str, Any], apol: AppBackupPolicy, now: float) -> None:
        if not apol.stale_after_sec:
            return
        last = _known_time(entry.get("last_success_at"), now)
        since = last or _known_time(entry.get("first_seen_at"), now) or now
        if now - since <= apol.stale_after_sec:
            self._stale_alerted.discard(app)
            return
        if app in self._stale_alerted:
            return
        self._stale_alerted.add(app)
        when = f"{_fmt_age(now - last)} ago" if last else "at an unknown time" if entry.get("last_success_at") else "never"
        self._alert(f"backup:{app}:stale", f"Backup of '{app}' is out of date",
                    f"The last good backup of '{app}' was {when} (schedule: {apol.schedule}). "
                    f"Last error: {entry.get('last_error') or 'none recorded'}. Check with `pc backup status`.",
                    severity="critical", node_id=str(entry.get("node_id") or ""))

    # -- restore onto another node (used by failover) ---------------------

    def restore_to_node(self, app: str, node: Any, arc: dict[str, Any], *,
                        adapter: str = "", persistent_dir: str = "",
                        before_send: Callable[[], None] | None = None) -> dict[str, Any]:
        """Write the app's data from `arc` onto `node` (before the app is deployed there)."""
        if not _collection_confirmed(arc):
            raise ValueError(f"Backup completeness unconfirmed for '{app}'. Make a fresh backup")
        entry = self.store().load(strict=True)["apps"].get(app) or {}
        current = verified_snapshot(entry, self.deployed_apps().get(app) or {}, arc.get("snapshot_id"))
        if current != arc:
            raise ValueError(f"Backup is no longer verified for this installation of '{app}'. Check the backup again")
        plain = self.read_archive_plain(arc)
        manifest, kept = _scan_complete_archive(plain, app)
        if manifest.get("snapshot_id") != arc["snapshot_id"] or manifest.get("node_id") != arc["node_id"]:
            raise ValueError("The archived snapshot does not match the backup record")
        prefix = f"appdata/{app}/"
        meta = json.loads(kept.get(prefix + "meta.json", b"{}"))
        if not isinstance(meta, dict) or meta.get("name") != app:
            raise ValueError("Invalid app metadata")
        if adapter and (adapter != meta.get("adapter") or
                        (adapter == "tier3_docker" and (persistent_dir or app) != (meta.get("persistent_dir") or app))):
            raise ValueError("The deployment adapter or persistent directory differs from the verified backup")
        paths = [k[len(prefix):] for k in manifest["files"] if k.startswith(prefix)]
        expected = sum(1 for path in paths if path.startswith(_DATA_BUCKETS))
        if expected == 0 or any(not any(fnmatch.fnmatchcase(p, pat) for p in paths)
                                for pat in self.app_policy(app).expect_files):
            raise ValueError("The backup lacks required data files. Verify it against the current policy")
        checksum = sha256_bytes(plain)
        payload = {
            "app": app,
            "archive_b64": base64.b64encode(plain).decode("ascii"),
            "archive_sha256": checksum,
        }
        if before_send is not None:
            before_send()
        code, resp = self._call(node, "/backup/restore-app-new", payload, 180.0)
        if code == 404:
            raise RuntimeError(f"{node.id} cannot stage a new app restore. Update the worker first")
        if code != 200 or resp.get("restored") is not True:
            raise RuntimeError(f"{node.id} could not restore the data: {resp.get('error') or f'HTTP {code}'}")
        if (resp.get("app") != app or resp.get("node_id") != node.id or resp.get("snapshot_id") != arc["snapshot_id"]
                or resp.get("archive_sha256") != checksum or type(resp.get("files_restored")) is not int
                or resp["files_restored"] != expected):
            raise RuntimeError(f"{node.id} did not confirm the entire restore. Inspect the destination before retrying")
        return resp


def _files_into(root: Path, prefix: str) -> Callable[[str], BinaryIO | None]:
    """Opens each archive member below `prefix` as a file below `root`, which must be a resolved path."""
    def create(member: str) -> BinaryIO | None:
        if not member.startswith(prefix):
            return None
        rel = member[len(prefix):]
        parts = PurePosixPath(rel).parts
        if not parts or any(p in {"", ".", ".."} for p in parts) or rel.startswith("/"):
            raise ValueError(f"Unsafe path in backup: {rel!r}")
        dest = root.joinpath(*parts)
        if root not in dest.resolve().parents:
            raise ValueError(f"Unsafe path in backup: {rel!r}")
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        return open(dest, "wb")

    return create


def verify_archive_by_restore(
    plain_tar_gz: bytes,
    app: str,
    *,
    stateful: bool,
    expect_files: tuple[str, ...] = (),
    work_dir: Path | None = None,
    container_check: Callable[[Path, dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Restore the app's files into a private throwaway directory and check them.

    Checks: the archive opens, tar members are safe, every file matches the SHA-256 in the
    manifest, the app's `meta.json` is there and names the app, stateful apps contain data,
    `expect_files` patterns match, every restored file reads back with the right hash, and
    SQLite databases pass `PRAGMA integrity_check`. The live app is never touched.
    """
    from .backup_verify import _check_sqlite_integrity

    checks: list[str] = []
    prefix = f"appdata/{app}/"
    sqlite_checked: list[str] = []
    with tempfile.TemporaryDirectory(prefix="pc-restore-test-", dir=str(work_dir) if work_dir else None) as td:
        root = Path(td).resolve()
        os.chmod(root, 0o700)

        # Files go straight from the archive to the folder: a large app need not fit into memory.
        manifest, _kept = _scan_complete_archive(plain_tar_gz, app, keep=lambda _rel: False, open_file=_files_into(root, prefix))
        checks.append("worker confirmed complete collection without omissions")
        checks.append(f"archive opens and all {len(manifest['files'])} files match the manifest")
        mine = {k[len(prefix):]: str(sha).lower() for k, sha in manifest["files"].items() if k.startswith(prefix)}
        if "meta.json" not in mine:
            raise ValueError(f"The backup has no '{app}' data at all (meta.json missing)")
        try:
            meta = json.loads((root / "meta.json").read_text(encoding="utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ValueError(f"The saved settings of '{app}' (meta.json) are unreadable") from None
        if not isinstance(meta, dict) or meta.get("name") != app:
            raise ValueError(f"meta.json in the backup does not belong to '{app}'")
        checks.append("app settings (meta.json) present and readable")
        data_rel = [r for r in mine if r.startswith(_DATA_BUCKETS)]
        if stateful and not data_rel:
            raise ValueError(f"'{app}' keeps data, but the backup contains no data files")
        missing = [pat for pat in expect_files if not any(fnmatch.fnmatchcase(r, pat) for r in mine)]
        if missing:
            raise ValueError(f"Expected files are missing from the backup: {', '.join(missing)}")
        if expect_files:
            checks.append(f"expected files present ({len(expect_files)} pattern(s))")

        total = 0
        for rel, sha in sorted(mine.items()):
            dest = root.joinpath(*PurePosixPath(rel).parts)
            total += dest.stat().st_size
            if sha256_file(dest) != sha:
                raise ValueError(f"Restored file {rel!r} does not read back correctly")
        # Only now: opening a database merges and deletes the -wal and -shm files of a copy made while in use.
        for rel in sorted(mine):
            dest = root.joinpath(*PurePosixPath(rel).parts)
            if rel.endswith((".db", ".sqlite", ".sqlite3")):
                ok, msgs = _check_sqlite_integrity(dest)
                if not ok:
                    raise ValueError(f"Database {rel!r} is damaged: {'; '.join(msgs)}")
                sqlite_checked.append(rel)
        container: dict[str, Any] | None = None
        if container_check is not None:
            container = container_check(root, meta)
            if container.get("result") == "failed":
                raise ValueError(f"Container test: {container.get('detail')}")
    checks.append(f"restored {len(mine)} files ({_fmt_size(total)}) into a throwaway folder and read them back")
    if sqlite_checked:
        checks.append(f"{len(sqlite_checked)} SQLite database(s) passed integrity_check")
    if container is not None:
        checks.append(("container test: " if container.get("result") == "passed" else "container test skipped: ")
                      + str(container.get("detail") or ""))
    return {
        "container_test": container,
        "ok": True,
        "checks": checks,
        "files_restored": len(mine),
        "data_files": len(data_rel),
        "bytes_restored": total,
        "sqlite_checked": sqlite_checked,
        "source_node": manifest.get("node_id", ""),
        "backup_created_at": manifest.get("created_at"),
    }


def describe_age(ts: Any, now: float) -> str:
    """'3 h ago' / 'never' for CLI and dashboard text."""
    if not ts:
        return "never"
    return f"{_fmt_age(now - float(ts))} ago"


def describe_size(n: Any) -> str:
    return _fmt_size(int(n or 0)) if n else "-"


__all__ = [
    "AppBackupManager",
    "AppBackupPolicy",
    "BackupPolicy",
    "BackupStatusStore",
    "backup_due",
    "content_fingerprint",
    "describe_age",
    "describe_size",
    "last_slot",
    "verify_archive_by_restore",
    "verify_due",
]
