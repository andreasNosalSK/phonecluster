"""Cluster-Wide Thermal-Aware Cron Scheduler (`pc cron`).

Schedules recurring built-in maintenance jobs and CLI-defined cluster tasks onto the
coolest eligible online, non-cordoned, non-overheated node. Schedules are in the Master's local time.

`tick()` only decides what is due. The jobs themselves run in their own threads, so a slow one never holds up
the health checks that call `tick()`. The `pc` command and the dashboard share `cron.json`: every change is
made to a fresh copy of the file while holding its lock.

Strict Security Boundary:
- `BUILTIN_MAINTENANCE_JOBS = frozenset({"backup_verify", "storage_audit",
  "digest_audit", "standby_sync", "health_check"})`.
- Arbitrary shell jobs (`kind="command"`) may ONLY be created or edited via CLI /
  local config (`allow_arbitrary_command=True`, `source="cli"`).
- Web UI helpers (`trigger_builtin_job`, `set_job_paused`) strictly reject creating,
  triggering, pausing, or modifying arbitrary shell commands.

Zero external dependencies (Python 3.9+ stdlib only). Non-root safe (unprivileged).
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import exclusive_file_lock, validate_node_id, validate_pool_name
from .state_vault import _atomic_write_bytes, _pid_alive, ensure_secure_dir

LOG = logging.getLogger("phonecluster.cron")

BUILTIN_MAINTENANCE_JOBS: frozenset[str] = frozenset(
    {
        "backup_verify",
        "storage_audit",
        "digest_audit",
        "standby_sync",
        "health_check",
    }
)
VALID_JOB_KINDS: frozenset[str] = frozenset({"builtin", "command"})
CRON_JOB_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")
MAX_CRON_JOBS = 64
MAX_CRON_HISTORY = 100
DEFAULT_CRON_FILENAME = "cron.json"
MAX_OUTPUT_CHARS = 500  # kept from the end of a job's output
MAX_PARALLEL_RUNS = 4
START_WAIT_SEC = 120.0  # how long a command waits for a free phone when all of them are busy
BUSY_RETRY_SEC = 5.0
SNAPSHOT_MAX_AGE_SEC = 30.0
TRIGGER_WAIT_SEC = 20.0  # a manual start answers after this long, even if the job is still running
# The worker's answers that mean it did not start the job
_NOT_STARTED = frozenset({"node_busy", "node_not_ready", "node_shutting_down"})


# ---------------------------------------------------------------------------
# Pure-Stdlib 5-Field Cron Expression Parser
# ---------------------------------------------------------------------------

def _parse_cron_field(
    field_str: str,
    min_val: int,
    max_val: int,
    field_name: str,
    *,
    allow_sunday_7: bool = False,
) -> tuple[frozenset[int], bool]:
    """Parse one cron field (`*`, `*/N`, `A`, `A-B`, `A-B/N`, comma lists).

    Returns `(allowed_values, is_wildcard)`.
    """
    raw = str(field_str or "").strip()
    if not raw:
        raise ValueError(f"Empty cron {field_name} field")
    is_wildcard = raw == "*"
    values: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token:
            raise ValueError(f"Empty list item in cron {field_name} field: {field_str!r}")
        step = 1
        if "/" in token:
            base, step_s = token.split("/", 1)
            if "/" in step_s or not step_s.isdigit():
                raise ValueError(f"Invalid step in cron {field_name} field: {token!r}")
            step = int(step_s)
            if step <= 0:
                raise ValueError(f"Cron {field_name} step must be >= 1 (got {step})")
        else:
            base = token

        if base == "*":
            start, end = min_val, max_val
        elif "-" in base:
            s_a, s_b = base.split("-", 1)
            if "-" in s_b or not s_a.isdigit() or not s_b.isdigit():
                raise ValueError(f"Invalid range in cron {field_name} field: {token!r}")
            start, end = int(s_a), int(s_b)
            hi_limit = 7 if allow_sunday_7 else max_val
            if start < min_val or end > hi_limit or start > end:
                raise ValueError(
                    f"Cron {field_name} range {start}-{end} out of bounds [{min_val}, {hi_limit}]"
                )
        else:
            if not base.isdigit():
                raise ValueError(f"Invalid value in cron {field_name} field: {token!r}")
            val = int(base)
            hi_limit = 7 if allow_sunday_7 else max_val
            if val < min_val or val > hi_limit:
                raise ValueError(
                    f"Cron {field_name} value {val} out of bounds [{min_val}, {hi_limit}]"
                )
            start = val
            end = max_val if "/" in token else val

        for num in range(start, end + 1, step):
            values.add(0 if (allow_sunday_7 and num == 7) else num)

    if not values:
        raise ValueError(f"Cron {field_name} field matched no values: {field_str!r}")
    return frozenset(values), is_wildcard


@dataclass(frozen=True)
class CronSchedule:
    """Parsed 5-field standard cron expression (`minute hour dom month dow`)."""

    expression: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days_of_month: frozenset[int]
    months: frozenset[int]
    days_of_week: frozenset[int]
    dom_wildcard: bool
    dow_wildcard: bool

    def matches(self, dt: datetime) -> bool:
        """Return True if `dt` (evaluated at minute granularity) matches this schedule."""
        if dt.minute not in self.minutes:
            return False
        if dt.hour not in self.hours:
            return False
        if dt.month not in self.months:
            return False
        # Standard cron DOW: Sunday=0, Monday=1 .. Saturday=6
        cron_dow = (dt.weekday() + 1) % 7
        dom_ok = dt.day in self.days_of_month
        dow_ok = cron_dow in self.days_of_week
        if not self.dom_wildcard and not self.dow_wildcard:
            return dom_ok or dow_ok
        return dom_ok and dow_ok


def parse_cron_expression(expr: str) -> CronSchedule:
    """Validate and parse a standard 5-field cron expression (`minute hour dom month dow`)."""
    if not isinstance(expr, str):
        raise ValueError("Cron expression must be a string")
    if any(ord(c) < 32 or ord(c) == 127 for c in expr):
        raise ValueError(f"Cron expression contains control characters: {expr!r}")
    parts = expr.strip().split()
    if len(parts) != 5:
        raise ValueError(
            f"Cron expression must have exactly 5 fields (minute hour dom month dow), got {len(parts)}: {expr!r}"
        )
    minutes, _ = _parse_cron_field(parts[0], 0, 59, "minute")
    hours, _ = _parse_cron_field(parts[1], 0, 23, "hour")
    dom, dom_wc = _parse_cron_field(parts[2], 1, 31, "day-of-month")
    months, _ = _parse_cron_field(parts[3], 1, 12, "month")
    dow, dow_wc = _parse_cron_field(parts[4], 0, 6, "day-of-week", allow_sunday_7=True)
    return CronSchedule(
        expression=" ".join(parts),
        minutes=minutes,
        hours=hours,
        days_of_month=dom,
        months=months,
        days_of_week=dow,
        dom_wildcard=dom_wc,
        dow_wildcard=dow_wc,
    )


def cron_matches(expr: str, dt: datetime) -> bool:
    """Return True iff `dt` matches the 5-field cron expression `expr`."""
    return parse_cron_expression(expr).matches(dt)


def cron_due(expr: str, now_ts: float, tz: tzinfo | None = None) -> bool:
    """True if `expr` is due in the minute of `now_ts`, in the time zone `tz` (None: the one of this computer).

    When the clock changes, a job for certain hours still runs once a day: a time that is skipped in spring counts
    right after the gap, and only the first of two equal times in autumn counts. Jobs for every hour just go on.
    """
    sched = parse_cron_expression(expr)
    local = datetime.fromtimestamp(now_ts, tz)
    if len(sched.hours) == 24:
        return sched.matches(local)
    if sched.matches(local) and not local.fold:
        return True
    clock, before = local.replace(tzinfo=None, second=0, microsecond=0), datetime.fromtimestamp(now_ts - 60, tz)
    skipped = before.replace(tzinfo=None, second=0, microsecond=0) + timedelta(minutes=1)
    while skipped < clock:
        if sched.matches(skipped):
            return True
        skipped += timedelta(minutes=1)
    return False


def validate_cron_job_id(job_id: str) -> str:
    if not isinstance(job_id, str):
        raise ValueError("Cron job_id must be a string")
    clean = job_id.strip()
    if not CRON_JOB_ID_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid cron job_id {job_id!r} (must match ^[a-z0-9][a-z0-9._-]{{0,47}}$)"
        )
    return clean


def _one_line(text: Any, limit: int = 240) -> str:
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(text or "")).strip()[:limit]


def _clean_output(text: Any) -> str:
    """The end of a command's output without control characters."""
    clean = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", str(text or "")).strip()
    return clean[-MAX_OUTPUT_CHARS:]


# ---------------------------------------------------------------------------
# CronJob Dataclass
# ---------------------------------------------------------------------------

@dataclass
class CronJob:
    """A cluster-wide scheduled maintenance or CLI-configured command job."""

    job_id: str
    schedule: str
    kind: str = "builtin"  # "builtin" | "command"
    builtin_name: str = ""
    command: str = ""
    target_node: str = ""
    tier: int | None = None
    pool: str = ""
    enabled: bool = True
    paused: bool = False
    timeout_sec: float = 300.0
    max_temp_c: float | None = None
    description: str = ""
    last_run_ts: int = 0
    last_run_minute: str = ""
    last_node_id: str = ""
    last_ok: bool | None = None
    last_error: str = ""
    run_count: int = 0
    fail_count: int = 0
    last_returncode: int | None = None
    last_duration_sec: float | None = None
    last_output: str = ""
    # The run that has not reported its result yet: run_id, node_id, since, until, pid (and reported, see `_finish`)
    running: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.job_id = validate_cron_job_id(self.job_id)
        parsed = parse_cron_expression(self.schedule)
        self.schedule = parsed.expression
        if not isinstance(self.kind, str):
            raise ValueError("Cron job kind must be a string")
        self.kind = self.kind.strip().lower()
        if self.kind not in VALID_JOB_KINDS:
            raise ValueError(f"Cron job kind must be one of {sorted(VALID_JOB_KINDS)} (got {self.kind!r})")
        if self.kind == "builtin":
            bname = str(self.builtin_name or self.job_id).strip()
            if bname not in BUILTIN_MAINTENANCE_JOBS:
                raise ValueError(
                    f"Unknown built-in maintenance job {bname!r} "
                    f"(allowed: {', '.join(sorted(BUILTIN_MAINTENANCE_JOBS))})"
                )
            self.builtin_name = bname
            self.command = ""
        else:
            if not isinstance(self.command, str) or not self.command.strip():
                raise ValueError("Cron command job requires a non-empty command string")
            if "\x00" in self.command:
                raise ValueError("Cron command cannot contain NUL bytes")
            self.command = self.command.strip()
            self.builtin_name = ""

        if self.target_node:
            self.target_node = validate_node_id(self.target_node)
        else:
            self.target_node = ""
        if self.tier is not None:
            if isinstance(self.tier, bool) or int(self.tier) not in {1, 2, 3}:
                raise ValueError(f"Cron job tier must be 1, 2, 3, or None (got {self.tier!r})")
            self.tier = int(self.tier)
        if self.pool:
            self.pool = validate_pool_name(self.pool)
        else:
            self.pool = ""
        if not isinstance(self.enabled, bool):
            raise ValueError("Cron job enabled must be a boolean")
        if not isinstance(self.paused, bool):
            raise ValueError("Cron job paused must be a boolean")
        if isinstance(self.timeout_sec, bool) or not isinstance(self.timeout_sec, (int, float)):
            raise ValueError("Cron job timeout_sec must be numeric")
        to_val = float(self.timeout_sec)
        if not math.isfinite(to_val) or not (5.0 <= to_val <= 7200.0):
            raise ValueError("Cron job timeout_sec must be between 5.0 and 7200.0")
        self.timeout_sec = to_val
        if self.max_temp_c is not None:
            if isinstance(self.max_temp_c, bool) or not isinstance(self.max_temp_c, (int, float)):
                raise ValueError("Cron job max_temp_c must be numeric or None")
            mt = float(self.max_temp_c)
            if not math.isfinite(mt) or not (20.0 <= mt <= 85.0):
                raise ValueError("Cron job max_temp_c must be between 20.0 and 85.0")
            self.max_temp_c = round(mt, 1)
        self.description = re.sub(r"[\x00-\x1f\x7f]", " ", str(self.description or "")).strip()[:240]
        self.last_run_ts = max(0, int(self.last_run_ts or 0))
        self.last_run_minute = str(self.last_run_minute or "")[:24]
        self.last_node_id = str(self.last_node_id or "")[:40]
        self.last_error = _one_line(self.last_error)
        self.last_output = _clean_output(self.last_output)
        self.run_count = max(0, int(self.run_count or 0))
        self.fail_count = max(0, int(self.fail_count or 0))

    @property
    def is_whitelisted_builtin(self) -> bool:
        return self.kind == "builtin" and self.builtin_name in BUILTIN_MAINTENANCE_JOBS

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "schedule": self.schedule,
            "kind": self.kind,
            "builtin_name": self.builtin_name,
            "command": self.command,
            "target_node": self.target_node,
            "tier": self.tier,
            "pool": self.pool,
            "enabled": self.enabled,
            "paused": self.paused,
            "timeout_sec": self.timeout_sec,
            "max_temp_c": self.max_temp_c,
            "description": self.description,
            "last_run_ts": self.last_run_ts,
            "last_run_minute": self.last_run_minute,
            "last_node_id": self.last_node_id,
            "last_ok": self.last_ok,
            "last_error": self.last_error,
            "run_count": self.run_count,
            "fail_count": self.fail_count,
            "last_returncode": self.last_returncode,
            "last_duration_sec": self.last_duration_sec,
            "last_output": self.last_output,
            "running": dict(self.running),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CronJob":
        if not isinstance(data, dict):
            raise ValueError("Cron job entry must be a JSON object")
        return cls(
            job_id=str(data.get("job_id") or ""),
            schedule=str(data.get("schedule") or ""),
            kind=str(data.get("kind") or "builtin"),
            builtin_name=str(data.get("builtin_name") or ""),
            command=str(data.get("command") or ""),
            target_node=str(data.get("target_node") or ""),
            tier=data.get("tier"),
            pool=str(data.get("pool") or ""),
            enabled=bool(data.get("enabled", True)),
            paused=bool(data.get("paused", False)),
            timeout_sec=float(data.get("timeout_sec", 300.0)),
            max_temp_c=data.get("max_temp_c"),
            description=str(data.get("description") or ""),
            last_run_ts=int(data.get("last_run_ts") or 0),
            last_run_minute=str(data.get("last_run_minute") or ""),
            last_node_id=str(data.get("last_node_id") or ""),
            last_ok=data.get("last_ok") if isinstance(data.get("last_ok"), bool) else None,
            last_error=str(data.get("last_error") or ""),
            run_count=int(data.get("run_count") or 0),
            fail_count=int(data.get("fail_count") or 0),
            last_returncode=data["last_returncode"] if type(data.get("last_returncode")) is int else None,
            last_duration_sec=(
                float(data["last_duration_sec"]) if type(data.get("last_duration_sec")) in (int, float) else None
            ),
            last_output=str(data.get("last_output") or ""),
            running=_parse_running(data.get("running")),
        )


def _parse_running(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not isinstance(raw.get("run_id"), str):
        return {}
    try:
        return {
            "run_id": raw["run_id"][:128],
            "node_id": str(raw.get("node_id") or "")[:64],
            "since": int(raw.get("since") or 0),
            "until": int(raw.get("until") or 0),
            "pid": int(raw.get("pid") or 0),
            "reported": bool(raw.get("reported")),
        }
    except (TypeError, ValueError, OverflowError):
        return {}


# ---------------------------------------------------------------------------
# Thermal-Aware Coolest Eligible Node Selector
# ---------------------------------------------------------------------------

def _extract_temp_c(health: dict[str, Any]) -> float | None:
    raw = health.get("temp_c")
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) else None


def _tier_pool_mismatch(node: Any, h: dict[str, Any], tier: int | None, pool: str) -> str:
    if tier is not None:
        eff_tier = int(h.get("tier") or getattr(node, "tier", 0) or 0)
        if eff_tier and eff_tier != int(tier):
            return f"tier {eff_tier} != {tier}"
    if pool:
        eff_pool = str(h.get("pool") or getattr(node, "pool", "auto") or "auto").strip().lower()
        if eff_pool != pool.strip().lower():
            return f"pool '{eff_pool}' != '{pool}'"
    return ""


def select_coolest_node(
    snapshots: list[Any],
    *,
    config: Any = None,
    target_node: str = "",
    tier: int | None = None,
    pool: str = "",
    max_temp_c: float | None = None,
    exclude: frozenset[str] | set[str] = frozenset(),
) -> tuple[Any, dict[str, Any]]:
    """Select the coolest eligible online, non-cordoned, non-overheated node.

    Returns `(best_snapshot, selection_info)` or raises `ValueError` if none eligible.
    """
    quarantined: set[str] = set()
    safety = None
    if config is not None:
        gw = getattr(config, "gateway", None)
        if gw is not None:
            quarantined = set(getattr(gw, "quarantined_nodes", []) or [])
        safety = getattr(config, "safety", None)

    candidates: list[tuple[tuple[int, float, int, float, str], Any, float | None]] = []
    rejections: list[str] = []

    for snap in snapshots or []:
        node = getattr(snap, "node", None)
        if node is None:
            continue
        node_id = str(getattr(node, "id", "") or "")
        if target_node and node_id != target_node:
            continue
        if node_id in exclude:
            rejections.append(f"{node_id}: busy")
            continue
        if not getattr(snap, "online", False):
            rejections.append(f"{node_id}: offline")
            continue
        if node_id in quarantined:
            rejections.append(f"{node_id}: quarantined")
            continue
        if bool(getattr(node, "cordoned", False)):
            reason = str(getattr(node, "cordon_reason", "") or "maintenance")
            rejections.append(f"{node_id}: cordoned ({reason})")
            continue

        health = getattr(snap, "health", None)
        h = health if isinstance(health, dict) else {}
        if bool(h.get("overheated", False)):
            rejections.append(f"{node_id}: overheated ({h.get('temp_c')}C)")
            continue

        not_ready = h.get("not_ready_reasons")
        if isinstance(not_ready, list) and not_ready:
            non_busy = [str(r) for r in not_ready if not str(r).startswith("busy")]
            if non_busy:
                rejections.append(f"{node_id}: not ready ({', '.join(non_busy[:3])})")
                continue

        mismatch = _tier_pool_mismatch(node, h, tier, pool)
        if mismatch:
            rejections.append(f"{node_id}: {mismatch}")
            continue

        temp_c = _extract_temp_c(h)
        if temp_c is not None:
            if max_temp_c is not None and temp_c >= float(max_temp_c):
                rejections.append(f"{node_id}: temp {temp_c:.1f}C >= limit {float(max_temp_c):.1f}C")
                continue
            if safety is not None and callable(getattr(node, "effective_thermal_policy", None)):
                pol = node.effective_thermal_policy(safety)
                if temp_c >= float(pol.get("block_temp_c", 40.0)):
                    rejections.append(
                        f"{node_id}: temp {temp_c:.1f}C >= block_temp_c {float(pol['block_temp_c']):.1f}C"
                    )
                    continue

        active_jobs = int(getattr(snap, "active_jobs", h.get("active_jobs", 0)) or 0)
        cpu_pct = float(h.get("cpu_pct") or 0.0)
        # Known cooler temperature always wins over unknown temp; tie-break on load & id
        temp_key = (0, round(temp_c, 2)) if temp_c is not None else (1, 999.0)
        sort_key = (temp_key[0], temp_key[1], active_jobs, round(cpu_pct, 1), node_id)
        candidates.append((sort_key, snap, temp_c))

    if not candidates:
        detail = "; ".join(rejections[:8]) if rejections else "no online nodes"
        raise ValueError(f"No eligible node available for cron execution: {detail}")

    candidates.sort(key=lambda item: item[0])
    _, best_snap, best_temp = candidates[0]
    return best_snap, {
        "node_id": str(best_snap.node.id),
        "temp_c": best_temp,
        "eligible_count": len(candidates),
        "rejections": rejections,
    }


# ---------------------------------------------------------------------------
# ClusterCronScheduler
# ---------------------------------------------------------------------------

@dataclass
class _Run:
    """One start of a job. `job` is a copy, because the shared one may be changed or removed meanwhile."""

    job: CronJob
    run_id: str
    now_ts: float
    minute: str
    trigger: str
    persisted: bool = True
    node_id: str = ""
    temp_c: float | None = None
    previous: dict[str, Any] = field(default_factory=dict)  # an earlier run that never reported


class _StillRunning(Exception):
    """An earlier run of the job is still working on its phone."""


class ClusterCronScheduler:
    """Opt-in thermal-aware cluster cron scheduler backed by `<config_dir>/cron.json`."""

    def __init__(
        self,
        controller: Any = None,
        *,
        config_dir: Path | str | None = None,
        enabled: bool | None = None,
        builtin_handlers: dict[str, Callable[[CronJob, Any], dict[str, Any]]] | None = None,
        now_fn: Callable[[], float] | None = None,
        run_async: bool = True,
        tz: tzinfo | None = None,
    ) -> None:
        self.controller = controller
        self._config_dir = (
            Path(config_dir).expanduser().resolve()
            if config_dir is not None
            else Path("config").resolve()
        )
        self._now_fn = now_fn or time.time
        self._run_async = run_async
        self._tz = tz  # None: the time zone of this computer
        self._builtin_handlers: dict[str, Callable[[CronJob, Any], dict[str, Any]]] = dict(
            builtin_handlers or {}
        )
        self._lock = threading.RLock()
        self._slots = threading.BoundedSemaphore(MAX_PARALLEL_RUNS)
        self._active: dict[str, _Run] = {}  # job id -> the run of it in this process
        self._held: set[str] = set()  # jobs that became due during a power cut
        self._enabled: bool = False
        self._forced_enabled = None if enabled is None else bool(enabled)
        self._jobs: dict[str, CronJob] = {}
        self._invalid_jobs: list[Any] = []  # entries that could not be read; kept in the file for the user to fix
        self._history: list[dict[str, Any]] = []
        self._state_error = ""
        self._disk_sig: Any = None
        self._load_from_disk()
        if self.cron_path.is_symlink():
            raise ValueError(self._state_error)

    @property
    def cron_path(self) -> Path:
        return self._config_dir / DEFAULT_CRON_FILENAME

    @property
    def enabled(self) -> bool:
        with self._lock:
            self._refresh_locked()
            return self._enabled

    # -- cron.json --------------------------------------------------------

    def _lock_path(self) -> Path:
        ensure_secure_dir(self._config_dir)
        return self._config_dir / f".{DEFAULT_CRON_FILENAME}.lock"

    def _disk_signature(self) -> tuple[int, int, int] | None:
        try:
            st = os.lstat(self.cron_path)
        except OSError:
            return None
        return st.st_mtime_ns, st.st_size, st.st_ino

    def _refresh_locked(self) -> None:
        """Read cron.json again if another process replaced it. Costs one `lstat` when nothing changed."""
        if self._disk_sig is False or self._disk_signature() != self._disk_sig:
            self._load_from_disk()

    def _load_from_disk(self) -> None:
        p = self.cron_path
        sig = self._disk_signature()  # taken first, so a change while reading is noticed next time
        error = ""
        raw: Any = {}
        if p.is_symlink():
            error = f"Refusing symlinked cron config: {p}"
        elif sig is not None:
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(raw, dict) or not isinstance(raw.get("jobs") or [], list):
                    raise ValueError("not a list of jobs")
            except (OSError, ValueError) as exc:
                error = f"Scheduled jobs are unreadable, fix or remove {p} ({exc})"
        if error:
            # Keep what was known before, and look again next time
            if error != self._state_error:
                LOG.warning("%s", error)
            self._state_error, self._disk_sig = error, False
            return
        self._state_error, self._disk_sig = "", sig
        self._enabled = bool(raw.get("enabled", False)) if self._forced_enabled is None else self._forced_enabled
        jobs: dict[str, CronJob] = {}
        invalid: list[Any] = []
        for item in raw.get("jobs") or []:
            try:
                job = CronJob.from_dict(item)
                jobs[job.job_id] = job
            except (TypeError, ValueError, OverflowError) as exc:
                LOG.warning("Ignoring an invalid entry in %s: %s", p, exc)
                invalid.append(item)
        self._jobs, self._invalid_jobs = jobs, invalid
        hist = raw.get("history")
        self._history = [h for h in hist if isinstance(h, dict)][-MAX_CRON_HISTORY:] if isinstance(hist, list) else []

    @contextmanager
    def _change(self) -> Iterator[None]:
        """Change the newest state on disk and save it, with other processes locked out meanwhile."""
        with self._lock, exclusive_file_lock(self._lock_path()):
            self._refresh_locked()
            if self._state_error:
                raise ValueError(self._state_error)  # saving now would replace jobs that could not be read
            try:
                yield
                payload = {
                    "schema_version": 1,
                    "enabled": self._enabled,
                    "jobs": [self._jobs[jid].to_dict() for jid in sorted(self._jobs)] + self._invalid_jobs,
                    "history": self._history[-MAX_CRON_HISTORY:],
                }
                raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
                _atomic_write_bytes(self.cron_path, raw, mode=0o600)
            except BaseException:
                self._disk_sig = False  # not saved: go back to what the file says
                raise
            self._disk_sig = self._disk_signature()

    # -- settings ---------------------------------------------------------

    def set_enabled(self, enabled: bool) -> dict[str, Any]:
        with self._change():
            self._forced_enabled = None
            self._enabled = bool(enabled)
        return {"enabled": bool(enabled), "job_count": len(self._jobs)}

    def register_builtin_handler(
        self,
        builtin_name: str,
        handler: Callable[[CronJob, Any], dict[str, Any]],
    ) -> None:
        clean = str(builtin_name or "").strip()
        if clean not in BUILTIN_MAINTENANCE_JOBS:
            raise ValueError(f"Cannot register non-whitelisted built-in handler: {clean!r}")
        with self._lock:
            self._builtin_handlers[clean] = handler

    def add_job(
        self,
        job: CronJob | dict[str, Any],
        *,
        allow_arbitrary_command: bool = False,
        source: str = "api",
    ) -> dict[str, Any]:
        """Add or replace a cron job. Arbitrary shell commands are STRICTLY CLI/local-config only."""
        parsed = job if isinstance(job, CronJob) else CronJob.from_dict(job)
        is_cli = bool(allow_arbitrary_command) and str(source).strip().lower() == "cli"
        if parsed.kind == "command" and not is_cli:
            raise PermissionError(
                "Arbitrary shell cron jobs can only be created via CLI/local config "
                "(blocked from Web API)"
            )
        with self._change():
            existing = self._jobs.get(parsed.job_id)
            if existing is None and len(self._jobs) >= MAX_CRON_JOBS:
                raise ValueError(f"Maximum cron job count reached ({MAX_CRON_JOBS})")
            if existing is not None:
                if existing.kind == "command" and not is_cli:
                    raise PermissionError("Cannot overwrite an arbitrary shell cron job from Web API")
                parsed.running = dict(existing.running)  # the old one may still be at work
            self._drop_invalid(parsed.job_id)
            self._jobs[parsed.job_id] = parsed
            return parsed.to_dict()

    def _drop_invalid(self, job_id: str) -> bool:
        kept = [j for j in self._invalid_jobs if not (isinstance(j, dict) and j.get("job_id") == job_id)]
        dropped = len(kept) != len(self._invalid_jobs)
        self._invalid_jobs = kept
        return dropped

    def update_job(
        self,
        job_id: str,
        updates: dict[str, Any],
        *,
        allow_arbitrary_command: bool = False,
        source: str = "api",
    ) -> dict[str, Any]:
        """Update an existing job. Web API callers cannot create or modify arbitrary command jobs."""
        clean_id = validate_cron_job_id(job_id)
        if not isinstance(updates, dict):
            raise ValueError("updates must be a dict")
        is_cli = bool(allow_arbitrary_command) and str(source).strip().lower() == "cli"
        with self._change():
            existing = self._jobs.get(clean_id)
            if existing is None:
                raise KeyError(f"Cron job '{clean_id}' not found")
            if existing.kind == "command" and not is_cli:
                raise PermissionError(
                    "Arbitrary shell cron jobs can only be modified via CLI/local config"
                )
            if not is_cli and ("command" in updates or updates.get("kind") == "command"):
                raise PermissionError(
                    "Web API cannot set or modify arbitrary shell commands on cron jobs"
                )
            merged = existing.to_dict()
            merged.update(updates)
            merged["job_id"] = clean_id
            updated = CronJob.from_dict(merged)
            self._jobs[clean_id] = updated
            return updated.to_dict()

    def remove_job(
        self,
        job_id: str,
        *,
        allow_arbitrary_command: bool = False,
        source: str = "cli",
    ) -> bool:
        clean_id = validate_cron_job_id(job_id)
        is_cli = bool(allow_arbitrary_command) and str(source).strip().lower() == "cli"
        with self._change():
            existing = self._jobs.get(clean_id)
            if existing is None:
                return is_cli and self._drop_invalid(clean_id)
            if existing.kind == "command" and not is_cli:
                raise PermissionError(
                    "Arbitrary shell cron jobs can only be deleted via CLI/local config"
                )
            del self._jobs[clean_id]
            return True

    def set_job_paused(
        self,
        job_id: str,
        paused: bool,
        *,
        allow_command_jobs: bool = False,
    ) -> dict[str, Any]:
        """Pause or resume a cron job. Web UI (`allow_command_jobs=False`) may only toggle built-ins."""
        clean_id = validate_cron_job_id(job_id)
        with self._change():
            job = self._jobs.get(clean_id)
            if job is None:
                raise KeyError(f"Cron job '{clean_id}' not found")
            if not job.is_whitelisted_builtin and not allow_command_jobs:
                raise PermissionError(
                    f"Web UI may only pause/resume whitelisted built-in maintenance jobs "
                    f"(rejected '{clean_id}' of kind '{job.kind}')"
                )
            job.paused = bool(paused)
            return job.to_dict()

    # -- starting jobs ----------------------------------------------------

    def _running_elsewhere(self, job: CronJob, now_ts: float) -> bool:
        """True while another process on this Master, such as a second dashboard, is running the job."""
        pid = int(job.running.get("pid") or 0)
        return bool(pid) and pid != os.getpid() and now_ts < job.running["until"] and _pid_alive(pid)

    def _begin_locked(self, job: CronJob, now_ts: float, minute_key: str, trigger: str, *,
                      persisted: bool = True, snapshots: list[Any] | None = None) -> _Run:
        run = _Run(job=job, run_id=f"cron-{job.job_id}-{int(now_ts)}", now_ts=now_ts, minute=minute_key,
                   trigger=trigger, persisted=persisted, previous=dict(job.running))
        if job.kind == "command" and snapshots:
            try:
                self._pick(run, snapshots)  # saved with the start, so that a restarted Master knows where to look
            except ValueError:
                pass  # reported by the run itself
        job.last_run_minute = minute_key
        job.running = {
            "run_id": run.run_id, "node_id": run.node_id, "since": int(now_ts),
            "until": int(now_ts + job.timeout_sec + START_WAIT_SEC + 60), "pid": os.getpid(), "reported": False,
        }
        run.job = replace(job)
        self._active[job.job_id] = run
        return run

    def tick(
        self,
        snapshots: list[Any],
        *,
        now: datetime | float | None = None,
        run_fn: Callable[[CronJob, Any], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Start the jobs that are due, each in its own thread, and return without waiting for them.

        `ran` and `failed` hold results only with `run_fn` or `run_async=False`, which run the jobs right here.
        """
        if isinstance(now, datetime):
            dt = now.astimezone(timezone.utc) if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
            now_ts = dt.timestamp()
        else:
            now_ts = float(now) if now is not None else float(self._now_fn())
            dt = datetime.fromtimestamp(now_ts, tz=timezone.utc)
        minute_key = dt.strftime("%Y-%m-%dT%H:%M")
        out: dict[str, Any] = {"enabled": True, "minute": minute_key, "started": [], "ran": [], "failed": [], "skipped": []}

        with self._lock:
            self._refresh_locked()
            lost = [j.job_id for j in self._jobs.values() if self._is_lost(j, now_ts)]
            due: list[str] = []
            if self._enabled:
                self._held &= set(self._jobs)
                for job in (self._jobs[jid] for jid in sorted(self._jobs)):
                    if not job.enabled:
                        reason = "disabled"
                    elif job.paused:
                        reason = "paused"
                    elif job.last_run_minute == minute_key:
                        reason = "already_ran_this_minute"
                    elif job.job_id not in self._held and not cron_due(job.schedule, now_ts, self._tz):
                        continue
                    elif job.job_id in self._active or self._running_elsewhere(job, now_ts):
                        reason = "still_running"
                    else:
                        due.append(job.job_id)
                        continue
                    out["skipped"].append({"job_id": job.job_id, "reason": reason})
            else:
                out["enabled"] = False
        if lost:
            self._settle_lost(lost, now_ts)
        if not due:
            return out
        guard = getattr(self.controller, "ups_guard", None)
        if guard is not None and guard.hold_reason():
            # Saves battery. They run once when the power is back.
            with self._lock:
                self._held.update(due)
            out["skipped"] += [{"job_id": jid, "reason": "power_cut"} for jid in due]
            return out

        runs: list[_Run] = []
        try:
            with self._change():
                for jid in due:
                    job = self._jobs.get(jid)
                    # Asked again: another process may have changed or started it since
                    if (job is not None and job.enabled and not job.paused and job.last_run_minute != minute_key
                            and jid not in self._active and not self._running_elsewhere(job, now_ts)):
                        runs.append(self._begin_locked(job, now_ts, minute_key, "schedule",
                                                       snapshots=None if run_fn else snapshots))
        except BaseException:
            with self._lock:
                for run in runs:
                    self._active.pop(run.job.job_id, None)
            raise
        with self._lock:
            self._held.difference_update(due)
        sampled = time.monotonic()
        for run in runs:
            if run_fn is None and self._run_async:
                out["started"].append(run.job.job_id)
                self._spawn(run, snapshots, sampled)
            else:
                outcome = self._execute(run, snapshots, sampled, run_fn)
                out["ran" if outcome["ok"] else "failed"].append(outcome)
        return out

    def _spawn(self, run: _Run, snapshots: list[Any] | None, sampled: float) -> tuple[threading.Thread, list[dict[str, Any]]]:
        results: list[dict[str, Any]] = []

        def work() -> None:
            try:
                results.append(self._execute(run, snapshots, sampled))
            except Exception:
                LOG.exception("Cron job '%s' crashed", run.job.job_id)

        thread = threading.Thread(target=work, name=f"cron-{run.job.job_id}", daemon=True)
        try:
            thread.start()
        except RuntimeError as exc:  # no more threads
            self._finish(run, {"ok": False, "detail": f"could not start: {exc}"})
        return thread, results

    def trigger_builtin_job(
        self,
        job_id: str,
        snapshots: list[Any] | None = None,
        *,
        run_fn: Callable[[CronJob, Any], dict[str, Any]] | None = None,
        wait_sec: float = TRIGGER_WAIT_SEC,
    ) -> dict[str, Any]:
        """Web-UI-safe manual trigger restricted strictly to whitelisted built-in maintenance jobs.

        Returns the result, or `{"running": True, "ok": None, ...}` if the job takes longer than `wait_sec`.
        """
        clean_id = validate_cron_job_id(job_id)
        now_ts = float(self._now_fn())
        minute_key = datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M")
        with self._change():
            job = self._jobs.get(clean_id)
            persisted = job is not None
            if job is not None and not job.is_whitelisted_builtin:
                raise PermissionError(
                    f"Web UI may only trigger whitelisted built-in maintenance jobs "
                    f"(rejected '{clean_id}' of kind '{job.kind}')"
                )
            if job is None:
                if clean_id not in BUILTIN_MAINTENANCE_JOBS:
                    raise PermissionError(
                        f"Job '{clean_id}' is not a whitelisted built-in maintenance job "
                        f"(allowed: {', '.join(sorted(BUILTIN_MAINTENANCE_JOBS))})"
                    )
                job = CronJob(
                    job_id=clean_id,
                    schedule="* * * * *",
                    kind="builtin",
                    builtin_name=clean_id,
                    description=f"On-demand built-in maintenance job: {clean_id}",
                )
            if clean_id in self._active or self._running_elsewhere(job, now_ts):
                raise ValueError(f"Cron job '{clean_id}' is already running")
            run = self._begin_locked(job, now_ts, minute_key, "manual_builtin", persisted=persisted)

        sampled = time.monotonic()
        if run_fn is not None or not self._run_async:
            return self._execute(run, snapshots, sampled, run_fn)
        thread, results = self._spawn(run, snapshots, sampled)
        if thread.ident is not None:
            thread.join(max(0.0, wait_sec))
        if results:
            return results[0]
        return {
            "job_id": clean_id, "kind": "builtin", "builtin_name": run.job.builtin_name, "trigger": run.trigger,
            "ts": int(now_ts), "ok": None, "running": True,
            "detail": "Still running. The result will be in GET /api/cron and `pc cron`.",
        }

    # -- running a job ----------------------------------------------------

    def _pick(self, run: _Run, snapshots: list[Any], exclude: set[str] | frozenset[str] = frozenset()) -> Any:
        snap, info = select_coolest_node(
            snapshots,
            config=getattr(self.controller, "config", None),
            target_node=run.job.target_node,
            tier=run.job.tier,
            pool=run.job.pool,
            max_temp_c=run.job.max_temp_c,
            exclude=exclude,
        )
        run.node_id, run.temp_c = str(info["node_id"]), info.get("temp_c")
        return snap

    def _poll(self) -> list[Any]:
        poll = getattr(self.controller, "poll_health", None)
        return poll() if callable(poll) else []

    def _execute(
        self,
        run: _Run,
        snapshots: list[Any] | None,
        sampled: float,
        run_fn: Callable[[CronJob, Any], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        job = run.job
        handler = run_fn or (self._builtin_handlers.get(job.builtin_name) if job.kind == "builtin" else None)
        with self._slots:
            try:
                if snapshots is None or time.monotonic() - sampled > SNAPSHOT_MAX_AGE_SEC:
                    snapshots = self._poll()
                if handler is not None:
                    raw = handler(job, self._pick(run, snapshots))
                    res = dict(raw) if isinstance(raw, dict) else {"ok": bool(raw)}
                    res["ok"] = bool(res.get("ok", True))
                elif job.kind == "builtin":
                    res = getattr(self, f"_builtin_{job.builtin_name}")(job, snapshots)
                else:
                    res = self._run_command(run, snapshots)
            except _StillRunning:
                return self._finish(run, None)
            except Exception as exc:
                LOG.debug("Cron job '%s' failed", job.job_id, exc_info=True)
                res = {"ok": False, "error": str(exc) or type(exc).__name__}
            return self._finish(run, res)

    def _record(self, run: _Run, ok: bool | None, detail: str) -> dict[str, Any]:
        return {
            "ts": int(run.now_ts),
            "minute": run.minute,
            "job_id": run.job.job_id,
            "kind": run.job.kind,
            "builtin_name": run.job.builtin_name,
            "trigger": run.trigger,
            "node_id": run.node_id,
            "temp_c": run.temp_c,
            "ok": ok,
            "detail": _one_line(detail),
        }

    def _finish(self, run: _Run, res: dict[str, Any] | None) -> dict[str, Any]:
        """Save the result of a run. `res` None means it did not start, because an earlier run still works."""
        jid = run.job.job_id
        if res is None:
            record = self._record(run, None, "skipped: the previous run is still working")
            LOG.info("Cron job '%s' skipped: its previous run is still working on %s", jid, run.previous.get("node_id"))
        else:
            ok = bool(res["ok"])
            record = self._record(run, ok, str(res.get("error") or res.get("detail") or ("ok" if ok else "failed")))
            if run.job.kind == "command":
                record.update(returncode=res.get("returncode"), duration_sec=res.get("duration_sec"))
        try:
            with self._change():
                job = self._jobs.get(jid) if run.persisted else None  # None also when it was removed meanwhile
                mine = job is not None and job.running.get("run_id") == run.run_id
                if res is None:
                    if mine:
                        job.running = run.previous
                else:
                    if mine:
                        # After a lost connection the command may still be at work: see `_check_previous`
                        job.running = {**job.running, "reported": True} if res.get("unknown") else {}
                        job.last_run_ts, job.last_run_minute = int(run.now_ts), run.minute
                        job.last_node_id = run.node_id
                        job.last_ok = record["ok"]
                        job.last_error = "" if record["ok"] else record["detail"]
                        job.last_returncode = res.get("returncode")
                        job.last_duration_sec = res.get("duration_sec")
                        found = record["detail"] if job.kind == "builtin" and record["ok"] else ""
                        job.last_output = _clean_output(res.get("output") or found)
                        job.run_count += 1
                        job.fail_count += 0 if record["ok"] else 1
                    self._history = [*self._history, record][-MAX_CRON_HISTORY:]
        except (OSError, ValueError) as exc:
            LOG.warning("Could not save the result of cron job '%s' (%s): %s", jid, record["detail"], exc)
        finally:
            with self._lock:
                self._active.pop(jid, None)
        if record["ok"] is False:
            self._dispatch_failure_alert(run.job, run.node_id, record["detail"])
        return {**record, "result": res}

    def _dispatch_failure_alert(self, job: CronJob, node_id: str, error_detail: str) -> None:
        alerts = getattr(self.controller, "alerts", None) if self.controller is not None else None
        if alerts is None or not callable(getattr(alerts, "dispatch", None)):
            return
        try:
            alerts.dispatch(
                f"cron:{job.job_id}:failed",
                f"Cluster cron job '{job.job_id}' failed",
                error_detail,
                severity="warning",
                node_id=node_id,
                metadata={
                    "job_id": job.job_id,
                    "kind": job.kind,
                    "builtin_name": job.builtin_name,
                    "schedule": job.schedule,
                },
            )
        except Exception as exc:
            LOG.warning("Cron alert dispatch failed: %s", exc)

    # A run whose Master was stopped never reports. It counts as failed once it can no longer be at work.

    def _is_lost(self, job: CronJob, now_ts: float) -> bool:
        if not job.running or job.running["reported"] or job.job_id in self._active:
            return False
        pid = job.running["pid"]
        return now_ts >= job.running["until"] or (
            job.kind == "builtin" and (pid == os.getpid() or not _pid_alive(pid))  # those end with their process
        )

    def _settle_lost(self, job_ids: list[str], now_ts: float) -> None:
        settled: list[CronJob] = []
        with self._change():
            for jid in job_ids:
                job = self._jobs.get(jid)
                if job is not None and self._is_lost(job, now_ts):
                    self._count_as_lost(job, job.running)
                    job.running = {}
                    settled.append(replace(job))
        for job in settled:
            self._dispatch_failure_alert(job, job.last_node_id, job.last_error)

    def _count_as_lost(self, job: CronJob, running: dict[str, Any]) -> None:
        since = float(running["since"])
        minute = datetime.fromtimestamp(since, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M")
        run = _Run(job, running["run_id"], since, minute, "schedule", node_id=running["node_id"])
        record = self._record(run, False, "result unknown: the Master stopped while the job was running")
        job.last_ok, job.last_error, job.last_node_id = False, record["detail"], run.node_id
        job.last_run_ts = int(since)
        job.last_returncode, job.last_duration_sec, job.last_output = None, None, ""
        job.run_count += 1
        job.fail_count += 1
        self._history = [*self._history, record][-MAX_CRON_HISTORY:]

    # -- command jobs -----------------------------------------------------

    def _check_previous(self, run: _Run) -> None:
        """Make sure an earlier run without a result (lost connection, restarted Master) is not still at work."""
        prev = run.previous
        if not prev or not prev.get("node_id"):
            return
        try:
            node = self.controller.config.get_node(prev["node_id"])
        except KeyError:
            return
        jobs = self.controller.get_node_jobs(node)
        if any(j.get("job_id") == prev["run_id"] for j in jobs.get("active") or []):
            raise _StillRunning
        if not jobs.get("online") and run.now_ts < prev["until"]:
            raise _StillRunning  # the phone does not answer, and its time limit has not passed yet
        if not prev.get("reported"):
            with self._change():
                job = self._jobs.get(run.job.job_id)
                if job is not None:
                    self._count_as_lost(job, prev)

    def _run_command(self, run: _Run, snapshots: list[Any]) -> dict[str, Any]:
        from .log_stream import redact_log_line
        from .master import JobSpec

        ctrl, job = self.controller, run.job
        if ctrl is None:
            raise RuntimeError("Command jobs need the running Master")
        self._check_previous(run)
        spec = JobSpec(index=0, job_id=run.run_id, command=job.command, timeout_sec=job.timeout_sec)
        give_up = time.monotonic() + START_WAIT_SEC
        saved_node, busy = run.node_id, set()
        while True:
            try:
                self._pick(run, snapshots, exclude=busy)
            except ValueError:
                if not busy:
                    raise
                if time.monotonic() >= give_up:
                    return {"ok": False, "error": f"not started: no free phone within {START_WAIT_SEC:.0f} s"}
                busy.clear()
                time.sleep(BUSY_RETRY_SEC)
                snapshots = self._poll()
                continue
            if run.node_id != saved_node:
                saved_node = run.node_id
                with self._change():
                    shared = self._jobs.get(job.job_id)
                    if shared is not None and shared.running.get("run_id") == run.run_id:
                        shared.running["node_id"] = run.node_id
            outcome = ctrl.run_single(spec, target=run.node_id)[0]
            if outcome.error not in _NOT_STARTED:
                break
            busy.add(run.node_id)

        if outcome.error:
            detail = outcome.error
        elif outcome.timed_out:
            detail = f"stopped at the time limit of {job.timeout_sec:.0f} s"
        elif outcome.cancelled:
            detail = "cancelled"
        else:
            detail = f"exit code {outcome.returncode}"
        text = outcome.stdout if outcome.ok else (outcome.stderr.strip() or outcome.stdout)
        # Redact first and shorten afterwards: a cut line may have lost the name that marks a password
        tail = "\n".join(redact_log_line(line[-4000:]) for line in text.strip().splitlines()[-20:])
        return {
            "ok": outcome.ok, "detail": detail, "output": _clean_output(tail), "unknown": outcome.outcome_unknown,
            "returncode": None if outcome.error else outcome.returncode,
            "duration_sec": None if outcome.error else round(outcome.duration_sec, 1),
        }

    # -- built-in jobs ----------------------------------------------------
    # They run on the Master, so they need no free phone. Each says why it could not do its work.

    def _builtin_health_check(self, job: CronJob, snapshots: list[Any]) -> dict[str, Any]:
        """Every device in service answers and may take work."""
        quarantined = set(getattr(getattr(getattr(self.controller, "config", None), "gateway", None),
                                  "quarantined_nodes", None) or [])
        charge_loop = getattr(self.controller, "charge_loop", None)
        checked, problems = 0, []
        for snap in snapshots:
            node, h = snap.node, snap.health if isinstance(snap.health, dict) else {}
            if ((job.target_node and node.id != job.target_node) or node.cordoned or node.id in quarantined
                    or _tier_pool_mismatch(node, h, job.tier, job.pool)):
                continue
            if not snap.online and charge_loop is not None and charge_loop.is_node_intentionally_off(node.id):
                continue
            checked += 1
            reasons = h.get("not_ready_reasons")
            blocked = [str(r) for r in reasons if not str(r).startswith("busy")] if isinstance(reasons, list) else []
            if not snap.online:
                problems.append(f"{node.id} does not answer")
            elif blocked or h.get("overheated"):
                problems.append(f"{node.id}: {', '.join(blocked[:3]) or 'overheated'}")
        if not checked:
            return {"ok": False, "error": "no device to check: none is in service or matches this job"}
        if problems:
            return {"ok": False, "error": f"{len(problems)} of {checked} need attention: {'; '.join(problems)}"}
        return {"ok": True, "detail": f"{checked} checked, all healthy"}

    def _builtin_backup_verify(self, job: CronJob, _snapshots: list[Any]) -> dict[str, Any]:
        """The restore test of `pc backup verify` for the newest backup of every installed app."""
        backups = getattr(self.controller, "app_backups", None)
        if backups is None:
            raise RuntimeError("backup_verify needs the running Master")
        st = backups.status()
        if st["policy_error"]:
            raise RuntimeError(st["policy_error"])
        apps = [r["app"] for r in st["apps"] if r["deployed"] and r["archives"]]
        if not apps:
            return {"ok": False, "error": "nothing to check: no installed app has a backup yet (pc backup run)"}
        failed = []
        for app in apps:
            try:
                res = backups.run_verify(app, reason="cron")
            except (OSError, ValueError, RuntimeError) as exc:
                res = {"ok": False, "error": str(exc)}
            if not res.get("ok"):
                failed.append(f"{app}: {res.get('error')}")
        if failed:
            return {"ok": False, "error": f"{len(failed)} of {len(apps)} backups failed the check: {'; '.join(failed)}"}
        return {"ok": True, "detail": f"{len(apps)} backups checked, all can be restored"}

    def _builtin_storage_audit(self, job: CronJob, _snapshots: list[Any]) -> dict[str, Any]:
        """`pc storage-audit`: free space, mounts and log size on the Master."""
        from .storage_guard import run_storage_audit

        rep = run_storage_audit(config_path=self._config_dir / "cluster.json")
        notes = " ".join(rep["recommendations"])
        if rep["status"] == "fail":
            return {"ok": False, "error": notes or "storage check failed"}
        return {"ok": True, "detail": f"{rep['free_mb']:.0f} MB free. {notes}".strip()}

    def _builtin_digest_audit(self, job: CronJob, _snapshots: list[Any]) -> dict[str, Any]:
        """`pc apps digests`: which container images in the catalog have a fixed version."""
        from .storage_guard import check_app_image_digests

        rep = check_app_image_digests()
        if rep["parse_errors"]:
            first = rep["parse_errors"][0]
            return {"ok": False, "error": f"{len(rep['parse_errors'])} unreadable profiles, first {first['file']}: {first['error']}"}
        fixed = rep["pinned_digest"] + rep["pinned_version"]
        return {"ok": True, "detail": f"{fixed} of {rep['total_images']} catalog images have a fixed version"}

    def _builtin_standby_sync(self, job: CronJob, _snapshots: list[Any]) -> dict[str, Any]:
        """`pc master standby sync`: send the encrypted Master settings, certificates and secrets to the standby Master."""
        from .master_standby import StandbyConfig, load_standby_key, sync_to_standby
        from .tls_ca import resolve_ca_dir

        if self.controller is None:
            raise RuntimeError("standby_sync needs the running Master")
        cfg = StandbyConfig.from_dict(getattr(self.controller.config, "standby", None))
        if not cfg.enabled or not cfg.standby_host or not cfg.keyfile_path:
            return {"ok": False, "error": "no standby Master is set up: \"standby\" in cluster.json needs "
                                          "enabled, standby_host and keyfile_path"}
        res = sync_to_standby(self.controller, cfg, config_dir=self._config_dir,
                              key_bytes=load_standby_key(Path(cfg.keyfile_path)), timeout_sec=job.timeout_sec,
                              ca_dir=resolve_ca_dir(None), state_dir=Path.home() / ".phonecluster")
        return {"ok": bool(res["ok"]), "detail": f"{cfg.standby_host}: {res['detail']}"}

    # -- status -----------------------------------------------------------

    def status(self, *, history_limit: int = 25) -> dict[str, Any]:
        """Return Web-UI- and CLI-safe scheduler status snapshot."""
        now = float(self._now_fn())
        with self._lock:
            self._refresh_locked()
            jobs = []
            for jid in sorted(self._jobs):
                job = self._jobs[jid]
                run = job.running
                live = jid in self._active or (
                    bool(run) and run["pid"] != os.getpid() and now < run["until"]
                    and (job.kind == "command" or _pid_alive(run["pid"]))
                )
                shown = job.to_dict()
                shown["running"] = {"since": run["since"], "node_id": run["node_id"]} if live and run else None
                jobs.append(shown)
            hist = list(reversed(self._history[-max(1, int(history_limit)) :]))
            return {
                "enabled": self._enabled,
                "config_path": str(self.cron_path),
                "state_error": self._state_error,
                "invalid_jobs": len(self._invalid_jobs),
                "timezone": datetime.fromtimestamp(now, self._tz).astimezone(self._tz).strftime("%Z"),
                "job_count": len(jobs),
                "jobs": jobs,
                "builtin_maintenance_jobs": sorted(BUILTIN_MAINTENANCE_JOBS),
                "history": hist,
            }


__all__ = [
    "BUILTIN_MAINTENANCE_JOBS",
    "CRON_JOB_ID_RE",
    "ClusterCronScheduler",
    "CronJob",
    "CronSchedule",
    "DEFAULT_CRON_FILENAME",
    "VALID_JOB_KINDS",
    "cron_due",
    "cron_matches",
    "parse_cron_expression",
    "select_coolest_node",
    "validate_cron_job_id",
]
