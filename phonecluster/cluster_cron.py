"""Cluster-Wide Thermal-Aware Cron Scheduler (`pc cron`).

Schedules recurring built-in maintenance jobs and CLI-defined cluster tasks onto the
coolest eligible online, non-cordoned, non-overheated node.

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
import math
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import exclusive_file_lock, validate_node_id, validate_pool_name
from .state_vault import _atomic_write_bytes, ensure_secure_dir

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


def validate_cron_job_id(job_id: str) -> str:
    if not isinstance(job_id, str):
        raise ValueError("Cron job_id must be a string")
    clean = job_id.strip()
    if not CRON_JOB_ID_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid cron job_id {job_id!r} (must match ^[a-z0-9][a-z0-9._-]{{0,47}}$)"
        )
    return clean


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
        self.last_error = re.sub(r"[\x00-\x1f\x7f]", " ", str(self.last_error or "")).strip()[:240]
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
        )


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


def select_coolest_node(
    snapshots: list[Any],
    *,
    config: Any = None,
    target_node: str = "",
    tier: int | None = None,
    pool: str = "",
    max_temp_c: float | None = None,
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

        if tier is not None:
            eff_tier = int(h.get("tier") or getattr(node, "tier", 0) or 0)
            if eff_tier and eff_tier != int(tier):
                rejections.append(f"{node_id}: tier {eff_tier} != {tier}")
                continue

        if pool:
            eff_pool = str(h.get("pool") or getattr(node, "pool", "auto") or "auto").strip().lower()
            if eff_pool != pool.strip().lower():
                rejections.append(f"{node_id}: pool '{eff_pool}' != '{pool}'")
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
    ) -> None:
        self.controller = controller
        self._config_dir = (
            Path(config_dir).expanduser().resolve()
            if config_dir is not None
            else Path("config").resolve()
        )
        self._now_fn = now_fn or time.time
        self._builtin_handlers: dict[str, Callable[[CronJob, Any], dict[str, Any]]] = dict(
            builtin_handlers or {}
        )
        self._lock = threading.RLock()
        self._enabled: bool = False
        self._jobs: dict[str, CronJob] = {}
        self._history: list[dict[str, Any]] = []
        self._load_from_disk()
        if enabled is not None:
            self._enabled = bool(enabled)

    @property
    def cron_path(self) -> Path:
        return self._config_dir / DEFAULT_CRON_FILENAME

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._enabled

    def _lock_path(self) -> Path:
        ensure_secure_dir(self._config_dir)
        return self._config_dir / f".{DEFAULT_CRON_FILENAME}.lock"

    def _load_from_disk(self) -> None:
        p = self.cron_path
        if p.is_symlink():
            raise ValueError(f"Refusing symlinked cron config: {p}")
        if not p.is_file():
            return
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict):
            return
        self._enabled = bool(raw.get("enabled", False))
        loaded_jobs: dict[str, CronJob] = {}
        for item in raw.get("jobs") or []:
            try:
                job = CronJob.from_dict(item)
                loaded_jobs[job.job_id] = job
            except ValueError:
                continue
        self._jobs = loaded_jobs
        hist = raw.get("history")
        if isinstance(hist, list):
            self._history = [h for h in hist if isinstance(h, dict)][-MAX_CRON_HISTORY:]

    def _save_to_disk_locked(self) -> None:
        ensure_secure_dir(self._config_dir)
        payload = {
            "schema_version": 1,
            "enabled": self._enabled,
            "jobs": [self._jobs[jid].to_dict() for jid in sorted(self._jobs)],
            "history": self._history[-MAX_CRON_HISTORY:],
        }
        raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        with exclusive_file_lock(self._lock_path()):
            _atomic_write_bytes(self.cron_path, raw, mode=0o600)

    def set_enabled(self, enabled: bool) -> dict[str, Any]:
        with self._lock:
            self._enabled = bool(enabled)
            self._save_to_disk_locked()
            return {"enabled": self._enabled, "job_count": len(self._jobs)}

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
        if parsed.kind == "command":
            if not allow_arbitrary_command or str(source).strip().lower() != "cli":
                raise PermissionError(
                    "Arbitrary shell cron jobs can only be created via CLI/local config "
                    "(blocked from Web API)"
                )
        with self._lock:
            if parsed.job_id not in self._jobs and len(self._jobs) >= MAX_CRON_JOBS:
                raise ValueError(f"Maximum cron job count reached ({MAX_CRON_JOBS})")
            existing = self._jobs.get(parsed.job_id)
            if existing is not None and existing.kind == "command":
                if not allow_arbitrary_command or str(source).strip().lower() != "cli":
                    raise PermissionError(
                        "Cannot overwrite an arbitrary shell cron job from Web API"
                    )
            self._jobs[parsed.job_id] = parsed
            self._save_to_disk_locked()
            return parsed.to_dict()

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
        with self._lock:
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
            self._save_to_disk_locked()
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
        with self._lock:
            existing = self._jobs.get(clean_id)
            if existing is None:
                return False
            if existing.kind == "command" and not is_cli:
                raise PermissionError(
                    "Arbitrary shell cron jobs can only be deleted via CLI/local config"
                )
            del self._jobs[clean_id]
            self._save_to_disk_locked()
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
        with self._lock:
            job = self._jobs.get(clean_id)
            if job is None:
                raise KeyError(f"Cron job '{clean_id}' not found")
            if not job.is_whitelisted_builtin and not allow_command_jobs:
                raise PermissionError(
                    f"Web UI may only pause/resume whitelisted built-in maintenance jobs "
                    f"(rejected '{clean_id}' of kind '{job.kind}')"
                )
            job.paused = bool(paused)
            self._save_to_disk_locked()
            return job.to_dict()

    def trigger_builtin_job(
        self,
        job_id: str,
        snapshots: list[Any] | None = None,
        *,
        run_fn: Callable[[CronJob, Any], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Web-UI-safe manual trigger restricted strictly to whitelisted built-in maintenance jobs."""
        clean_id = validate_cron_job_id(job_id)
        with self._lock:
            existing = self._jobs.get(clean_id)
            if existing is not None:
                if not existing.is_whitelisted_builtin:
                    raise PermissionError(
                        f"Web UI may only trigger whitelisted built-in maintenance jobs "
                        f"(rejected '{clean_id}' of kind '{existing.kind}')"
                    )
                job = existing
                persisted = True
            elif clean_id in BUILTIN_MAINTENANCE_JOBS:
                job = CronJob(
                    job_id=clean_id,
                    schedule="* * * * *",
                    kind="builtin",
                    builtin_name=clean_id,
                    description=f"On-demand built-in maintenance job: {clean_id}",
                )
                persisted = False
            else:
                raise PermissionError(
                    f"Job '{clean_id}' is not a whitelisted built-in maintenance job "
                    f"(allowed: {', '.join(sorted(BUILTIN_MAINTENANCE_JOBS))})"
                )

        snaps = snapshots
        if snaps is None and self.controller is not None and callable(getattr(self.controller, "poll_health", None)):
            snaps = self.controller.poll_health()
        now_ts = float(self._now_fn())
        minute_key = datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M")
        return self._execute_job(
            job,
            snaps or [],
            now_ts=now_ts,
            minute_key=minute_key,
            run_fn=run_fn,
            persist=persisted,
            trigger="manual_builtin",
        )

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
        except Exception:
            pass

    def _execute_job(
        self,
        job: CronJob,
        snapshots: list[Any],
        *,
        now_ts: float,
        minute_key: str,
        run_fn: Callable[[CronJob, Any], dict[str, Any]] | None = None,
        persist: bool = True,
        trigger: str = "schedule",
    ) -> dict[str, Any]:
        cfg = getattr(self.controller, "config", None) if self.controller is not None else None
        selected_snap: Any = None
        selected_node_id = ""
        selected_temp: float | None = None
        ok = False
        detail = ""
        output: Any = None

        try:
            selected_snap, sel_info = select_coolest_node(
                snapshots,
                config=cfg,
                target_node=job.target_node,
                tier=job.tier,
                pool=job.pool,
                max_temp_c=job.max_temp_c,
            )
            selected_node_id = str(sel_info["node_id"])
            selected_temp = sel_info.get("temp_c")

            if run_fn is not None:
                res = run_fn(job, selected_snap)
            elif job.kind == "builtin" and job.builtin_name in self._builtin_handlers:
                res = self._builtin_handlers[job.builtin_name](job, selected_snap)
            elif job.kind == "builtin":
                res = self._run_default_builtin(job, selected_snap)
            else:
                res = self._run_command_job(job, selected_snap)

            if isinstance(res, dict):
                ok = bool(res.get("ok", True))
                detail = str(res.get("error") or res.get("detail") or ("ok" if ok else "failed"))
                output = res
            else:
                ok = bool(res)
                detail = "ok" if ok else "failed"
        except Exception as exc:
            ok = False
            detail = str(exc)

        record = {
            "ts": int(now_ts),
            "minute": minute_key,
            "job_id": job.job_id,
            "kind": job.kind,
            "builtin_name": job.builtin_name,
            "trigger": trigger,
            "node_id": selected_node_id,
            "temp_c": selected_temp,
            "ok": ok,
            "detail": detail[:240],
        }

        with self._lock:
            job.last_run_ts = int(now_ts)
            job.last_run_minute = minute_key
            job.last_node_id = selected_node_id
            job.last_ok = ok
            job.last_error = "" if ok else detail[:240]
            job.run_count += 1
            if not ok:
                job.fail_count += 1
            self._history.append(record)
            self._history = self._history[-MAX_CRON_HISTORY:]
            if persist:
                self._save_to_disk_locked()

        if not ok:
            self._dispatch_failure_alert(job, selected_node_id, detail)

        return {**record, "result": output}

    def _run_default_builtin(self, job: CronJob, snap: Any) -> dict[str, Any]:
        """Default built-in maintenance dispatcher when no custom handler override is registered."""
        bname = job.builtin_name
        node_id = str(getattr(getattr(snap, "node", None), "id", "") or "")
        if bname == "health_check":
            return {
                "ok": bool(getattr(snap, "online", False)),
                "builtin": bname,
                "node_id": node_id,
                "detail": "health_check passed",
            }
        return {
            "ok": True,
            "builtin": bname,
            "node_id": node_id,
            "detail": f"built-in maintenance task '{bname}' dispatched on {node_id}",
        }

    def _run_command_job(self, job: CronJob, snap: Any) -> dict[str, Any]:
        if self.controller is None or not callable(getattr(self.controller, "run_job_on_node", None)):
            return {
                "ok": False,
                "error": "No run_fn or controller.run_job_on_node available to execute command job",
            }
        from .master import JobSpec

        spec = JobSpec(
            index=0,
            job_id=f"cron-{job.job_id}-{int(self._now_fn())}",
            command=job.command,
            timeout_sec=job.timeout_sec,
        )
        res = self.controller.run_job_on_node(snap.node, spec)
        ok = bool(res.get("ok")) if isinstance(res, dict) else bool(getattr(res, "ok", False))
        err = (
            str(res.get("error") or res.get("stderr") or "")
            if isinstance(res, dict)
            else str(getattr(res, "error", "") or "")
        )
        return {"ok": ok, "detail": err or ("ok" if ok else "command failed")}

    def tick(
        self,
        snapshots: list[Any],
        *,
        now: datetime | float | None = None,
        run_fn: Callable[[CronJob, Any], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Run one non-blocking scheduler pass against `snapshots`."""
        if isinstance(now, datetime):
            dt = now.astimezone(timezone.utc) if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
            now_ts = dt.timestamp()
        else:
            now_ts = float(now) if now is not None else float(self._now_fn())
            dt = datetime.fromtimestamp(now_ts, tz=timezone.utc)
        minute_key = dt.strftime("%Y-%m-%dT%H:%M")

        with self._lock:
            if not self._enabled:
                return {
                    "enabled": False,
                    "minute": minute_key,
                    "ran": [],
                    "failed": [],
                    "skipped": [],
                }
            jobs_snapshot = [self._jobs[jid] for jid in sorted(self._jobs)]

        ran: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []

        for job in jobs_snapshot:
            if not job.enabled:
                skipped.append({"job_id": job.job_id, "reason": "disabled"})
                continue
            if job.paused:
                skipped.append({"job_id": job.job_id, "reason": "paused"})
                continue
            if job.last_run_minute == minute_key:
                skipped.append({"job_id": job.job_id, "reason": "already_ran_this_minute"})
                continue
            if not cron_matches(job.schedule, dt):
                continue

            outcome = self._execute_job(
                job,
                snapshots,
                now_ts=now_ts,
                minute_key=minute_key,
                run_fn=run_fn,
                persist=True,
                trigger="schedule",
            )
            if outcome["ok"]:
                ran.append(outcome)
            else:
                failed.append(outcome)

        return {
            "enabled": True,
            "minute": minute_key,
            "ran": ran,
            "failed": failed,
            "skipped": skipped,
        }

    def status(self, *, history_limit: int = 25) -> dict[str, Any]:
        """Return Web-UI- and CLI-safe scheduler status snapshot."""
        with self._lock:
            jobs = [self._jobs[jid].to_dict() for jid in sorted(self._jobs)]
            hist = list(reversed(self._history[-max(1, int(history_limit)) :]))
            return {
                "enabled": self._enabled,
                "config_path": str(self.cron_path),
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
    "cron_matches",
    "parse_cron_expression",
    "select_coolest_node",
    "validate_cron_job_id",
]
