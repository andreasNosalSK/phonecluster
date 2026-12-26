"""Merged cluster log stream & bounded SSE streamer for CLI and Dashboard.

Provides `pc logs --all --follow [--stack <s|app>] [--node <n>] [--level <l>]`
and `/api/logs/recent` + `/api/logs/stream` SSE helpers with:
- Pure Python 3.9+ stdlib (zero pip dependencies)
- Bounded in-memory ring buffer (`collections.deque(maxlen=2000)`, zero MicroSD writes)
- Per-(node, app) collection cursor separated from per-viewer display windows & event IDs
- Globally bounded parallel fan-out (max 1 active fetch per worker node, finite deadlines, deterministic merge)
- Overlapping request coalescing within a sampling interval & stale-completion rejection
- Automatic redaction of bearer tokens, passwords, secrets, and URL credentials
- Strict SSE concurrent-client limiter (`max_clients=4`), bounded frame batching, and immediate shutdown via `stop_event`
"""

from __future__ import annotations

import collections
import concurrent.futures
import datetime
import hashlib
import http
import re
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Generator, Iterator

from .auth import safe_json_dumps

DEFAULT_RING_BUFFER_SIZE = 2000
MAX_SSE_CLIENTS = 4
_MAX_CURSOR_KEYS = 2048  # must stay above the number of services: one without its cursor is shown all over again
_MAX_CURSOR_LINES = 1000
_MAX_FANOUT_WORKERS = 6
_MAX_TARGETS_PER_ROUND = 128  # a poll goes through more services than this in several rounds, to bound memory
_SINGLE_REQUEST_SEC = 300.0  # how long an older worker is asked for one app at a time before trying again
_SERVICE_LIST_SEC = 5.0  # age of the service list while the answers themselves tell which container they are from
_DEFAULT_COLLECT_TAIL = 200
_DEFAULT_POLL_DEADLINE_SEC = 10.0
_SSE_BATCH_MAX_BYTES = 16384
_SSE_BATCH_MAX_EVENTS = 32
_SSE_BATCH_MAX_SEC = 0.05

LEVEL_RANK: dict[str, int] = {
    "debug": 10,
    "info": 20,
    "warn": 30,
    "error": 40,
}

_LEVEL_ALIASES: dict[str, str] = {
    "debug": "debug",
    "dbg": "debug",
    "trace": "debug",
    "info": "info",
    "notice": "info",
    "warn": "warn",
    "warning": "warn",
    "err": "error",
    "error": "error",
    "crit": "error",
    "critical": "error",
    "fatal": "error",
}

_RE_LEVEL_ERROR = re.compile(
    r"(?i)(?:^|[\s\[(|:])(?:error|err|fatal|crit|critical|panic|exception|traceback)(?:$|[\s\])|:,])|\[E\]"
)
_RE_LEVEL_WARN = re.compile(
    r"(?i)(?:^|[\s\[(|:])(?:warn|warning|deprecated)(?:$|[\s\])|:,])|\[W\]"
)
_RE_LEVEL_DEBUG = re.compile(
    r"(?i)(?:^|[\s\[(|:])(?:debug|trace|verbose)(?:$|[\s\])|:,])|\[D\]"
)

_RE_ISO_TS = re.compile(
    r"^\s*\[?(?P<y>\d{4})-(?P<m>\d{2})-(?P<d>\d{2})[T ]"
    r"(?P<H>\d{2}):(?P<M>\d{2}):(?P<S>\d{2})"
    r"(?:[.,](?P<frac>\d{1,6}))?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})?\]?"
)

# Secret redaction rules (applied in order)
_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # URL userinfo credentials: scheme://user:pass@host -> scheme://[REDACTED]@host
    (
        re.compile(
            r"\b([A-Za-z][A-Za-z0-9+.-]{1,20}://)([^/\s:@]+):([^/\s@]+)@"
        ),
        r"\1[REDACTED]@",
    ),
    # Authorization headers / Bearer / Basic tokens
    (
        re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+"),
        r"\1 [REDACTED]",
    ),
    # JSON key/value secrets: "password": "secret"
    (
        re.compile(
            r'(?i)("(?:password|passwd|pwd|secret|token|access_token|refresh_token|'
            r'auth_token|api[_-]?key|apikey|private_key)"\s*:\s*")([^"]*)(")'
        ),
        r"\1[REDACTED]\3",
    ),
    # Key=value or Key: value secrets
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|access_token|refresh_token|"
            r"auth_token|api[_-]?key|apikey|private_key)(\s*[=:]\s*)"
            r"(?:\"[^\"]*\"|'[^']*'|[^\s,&;'\"\\]+)"
        ),
        r"\1\2[REDACTED]",
    ),
)


def normalize_level(level: str | None) -> str | None:
    """Validate and normalize a log level filter (`debug|info|warn|error`)."""
    if level is None:
        return None
    clean = str(level).strip().lower()
    if not clean or clean == "all":
        return None
    mapped = _LEVEL_ALIASES.get(clean)
    if mapped is None:
        raise ValueError(f"Invalid log level {level!r} (expected one of: debug, info, warn, error)")
    return mapped


def classify_log_level(line: str) -> str:
    """Classify a single log line into `debug`, `info`, `warn`, or `error`."""
    text = str(line or "")
    if _RE_LEVEL_ERROR.search(text):
        return "error"
    if _RE_LEVEL_WARN.search(text):
        return "warn"
    if _RE_LEVEL_DEBUG.search(text):
        return "debug"
    return "info"


def redact_log_line(line: str) -> str:
    """Redact bearer tokens, credentials, secrets, and URL userinfo from a log line."""
    text = str(line or "").replace("\x00", "").rstrip("\r\n")
    for pattern, repl in _REDACT_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def _parse_line_timestamp(line: str, fallback_ts: float) -> float:
    """Extract an ISO-8601 prefix timestamp if present, else return `fallback_ts`."""
    m = _RE_ISO_TS.match(line)
    if not m:
        return fallback_ts
    try:
        year = int(m.group("y"))
        month = int(m.group("m"))
        day = int(m.group("d"))
        hour = int(m.group("H"))
        minute = int(m.group("M"))
        second = int(m.group("S"))
        frac = m.group("frac") or ""
        micro = int(frac.ljust(6, "0")[:6]) if frac else 0
        tz_raw = m.group("tz") or "Z"
        if tz_raw == "Z":
            tzinfo: datetime.tzinfo = datetime.timezone.utc
        else:
            tz_clean = tz_raw.replace(":", "")
            sign = 1 if tz_clean[0] == "+" else -1
            tz_h = int(tz_clean[1:3])
            tz_m = int(tz_clean[3:5])
            tzinfo = datetime.timezone(datetime.timedelta(hours=sign * tz_h, minutes=sign * tz_m))
        dt = datetime.datetime(year, month, day, hour, minute, second, micro, tzinfo=tzinfo)
        ts = dt.timestamp()
        # An app can print any time. One outside the years 1 to 9999 in UTC could not be shown, and stopped the whole view.
        return ts if 0 <= ts < 253402300000 else fallback_ts
    except (ValueError, OverflowError):
        return fallback_ts


def _format_iso_utc(ts: float) -> str:
    dt = datetime.datetime.fromtimestamp(float(ts), tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _line_fingerprint(raw_line: str) -> str:
    return hashlib.blake2b(raw_line.encode("utf-8", errors="replace"), digest_size=12).hexdigest()


def _longest_suffix_prefix_overlap(prev_hashes: list[str], curr_hashes: list[str]) -> int:
    """Return max k <= min(len(prev), len(curr)) such that prev[-k:] == curr[:k] in O(n+m)."""
    max_k = min(len(prev_hashes), len(curr_hashes))
    if max_k == 0:
        return 0
    # KMP prefix function over `curr[:max_k] + [None] + prev[-max_k:]`
    seq: list[str | None] = list(curr_hashes[:max_k])
    seq.append(None)
    seq.extend(prev_hashes[-max_k:])
    pi = [0] * len(seq)
    j = 0
    for i in range(1, len(seq)):
        while j > 0 and seq[i] != seq[j]:
            j = pi[j - 1]
        if seq[i] == seq[j]:
            j += 1
            pi[i] = j
    return pi[-1]


def _find_rightmost_sublist(haystack: list[str], needle: list[str]) -> int:
    """Return rightmost start index where `haystack[i:i+len(needle)] == needle`, or -1."""
    n = len(needle)
    h = len(haystack)
    if n == 0 or n > h:
        return -1
    first = needle[0]
    for i in range(h - n, -1, -1):
        if haystack[i] == first and haystack[i : i + n] == needle:
            return i
    return -1


def _dedup_tail_lines(
    prev_hashes: list[str],
    raw_lines: list[str],
    *,
    prev_tail: int = 0,
    curr_tail: int = 0,
) -> tuple[list[str], list[str]]:
    """Return `(new_lines, updated_hashes)` without shrinking the cursor on shorter tails."""
    curr_hashes = [_line_fingerprint(ln) for ln in raw_lines]
    if not curr_hashes:
        return [], prev_hashes
    if not prev_hashes:
        return list(raw_lines), curr_hashes[-_MAX_CURSOR_LINES:]

    overlap = _longest_suffix_prefix_overlap(prev_hashes, curr_hashes)
    if overlap > 0:
        # Append only genuinely new hashes so a smaller tail window never truncates
        # the cursor and causes replay when a larger tail window is fetched next.
        new_hashes = curr_hashes[overlap:]
        if new_hashes:
            updated = (prev_hashes + new_hashes)[-_MAX_CURSOR_LINES:]
        else:
            updated = prev_hashes
        return raw_lines[overlap:], updated

    # When a viewer widens the tail window beyond what previously seeded the cursor,
    # the prior cursor window can sit inside (or at the end of) the wider response.
    if curr_tail > prev_tail > 0 and len(prev_hashes) < len(curr_hashes):
        idx = _find_rightmost_sublist(curr_hashes, prev_hashes)
        if idx != -1:
            after = idx + len(prev_hashes)
            return raw_lines[after:], curr_hashes[-_MAX_CURSOR_LINES:]

    # No overlap (rotation or burst larger than cursor): reset cursor to new window.
    return list(raw_lines), curr_hashes[-_MAX_CURSOR_LINES:]


def format_log_line(entry: dict[str, Any]) -> str:
    """Format a merged log entry for terminal CLI output."""
    ts = str(entry.get("timestamp") or "")
    nid = str(entry.get("node_id") or "?")
    app = str(entry.get("app") or "?")
    lvl = str(entry.get("level") or "info").upper()
    msg = str(entry.get("message") or "")
    return f"[{ts}] [{nid}/{app}] [{lvl}] {msg}"


def format_sse_event(
    data: dict[str, Any],
    *,
    event: str = "log",
    event_id: int | str | None = None,
) -> bytes:
    """Serialize one Server-Sent Events frame as UTF-8 bytes."""
    lines: list[str] = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    if event:
        clean_evt = str(event).replace("\r", "").replace("\n", "")
        lines.append(f"event: {clean_evt}")
    payload = safe_json_dumps(data).replace("\r", "").replace("\n", " ")
    lines.append(f"data: {payload}")
    return ("\n".join(lines) + "\n\n").encode("utf-8")


class SSEClientLimiter:
    """Thread-safe concurrency cap for Dashboard SSE log stream clients."""

    def __init__(self, max_clients: int = MAX_SSE_CLIENTS) -> None:
        self._max_clients = max(1, int(max_clients))
        self._lock = threading.Lock()
        self._active = 0

    @property
    def max_clients(self) -> int:
        return self._max_clients

    @property
    def active_count(self) -> int:
        with self._lock:
            return self._active

    def acquire(self) -> bool:
        with self._lock:
            if self._active >= self._max_clients:
                return False
            self._active += 1
            return True

    def release(self) -> None:
        with self._lock:
            if self._active > 0:
                self._active -= 1


@dataclass
class _ServiceCursor:
    """Per-(node, service) bounded collection cursor, independent of viewer display tails."""

    hashes: list[str] = field(default_factory=list)
    max_tail: int = 0
    last_seq: int = 0
    identity: tuple[Any, ...] = ()
    last_ok_mono: float = 0.0
    answer: str = ""  # fingerprint of the last answer as a whole
    mark: str = ""  # the worker's own mark of that answer; it says "same" instead of sending it again


@dataclass
class _InFlightFetch:
    """Coalescing token for an active fetch of one `(node_id, app_name)`."""

    tail: int
    identity: tuple[Any, ...]
    done: threading.Event = field(default_factory=threading.Event)


@dataclass(frozen=True)
class _Target:
    """One service a poll wants the log of."""

    index: int  # position in the output order
    pair: tuple[str, str]  # (node_id, service name)
    identity: tuple[Any, ...]
    service: dict[str, Any]
    launch_seq: int = 0


@dataclass(frozen=True)
class _Fetched:
    """What the worker answered for a target; `lines` is None when it wrote nothing since `mark`."""

    target: _Target
    identity: tuple[Any, ...]
    lines: list[str] | None
    mark: str = ""


@dataclass
class _InFlightList:
    """Coalescing token for an active service-inventory listing."""

    done: threading.Event = field(default_factory=threading.Event)
    rows: list[dict[str, Any]] = field(default_factory=list)


class ClusterLogStream:
    """Aggregates, filters, deduplicates, and redacts service logs across cluster nodes.

    Stores recent lines strictly in an in-memory bounded ring buffer (zero MicroSD writes).
    Polling is purely demand-driven (zero background threads when no viewers are active).
    """

    def __init__(
        self,
        controller: Any = None,
        *,
        maxlen: int = DEFAULT_RING_BUFFER_SIZE,
        fetch_fn: Callable[..., dict[str, Any]] | None = None,
        list_fn: Callable[..., list[dict[str, Any]]] | None = None,
        now_fn: Callable[[], float] | None = None,
        max_fanout_workers: int = _MAX_FANOUT_WORKERS,
        poll_deadline_sec: float = _DEFAULT_POLL_DEADLINE_SEC,
    ) -> None:
        self.controller = controller
        self._fetch_fn = fetch_fn
        self._list_fn = list_fn
        self._now_fn = now_fn or time.time
        self._max_fanout_workers = max(1, min(16, int(max_fanout_workers)))
        self._poll_deadline_sec = max(0.5, float(poll_deadline_sec))
        self._lock = threading.RLock()
        self._buffer: collections.deque[dict[str, Any]] = collections.deque(maxlen=max(1, int(maxlen)))
        self._cursors: dict[tuple[str, str], _ServiceCursor] = {}
        self._node_locks: dict[str, threading.Lock] = {}
        self._inflight_fetches: dict[tuple[str, str], _InFlightFetch] = {}
        self._inflight_lists: dict[tuple[str | None, Any], _InFlightList] = {}
        self._list_cache: dict[tuple[str | None, Any], tuple[float, list[dict[str, Any]]]] = {}
        self._fetch_launch_seq = 0
        self._asked: dict[tuple[str, str], float] = {}  # when each service was last asked for its log
        self._single_until: dict[str, float] = {}  # phones whose worker only answers for one app at a time
        self._last_config_gen: Any = None
        self._seq = 0

    def _reset_on_config_change_locked(self, config_gen: Any) -> None:
        if self.controller is None:
            return
        if self._last_config_gen is None:
            self._last_config_gen = config_gen
            return
        if config_gen != self._last_config_gen:
            self._buffer.clear()
            self._cursors.clear()
            self._list_cache.clear()
            self._last_config_gen = config_gen

    def _config_generation(self) -> Any:
        ctrl = self.controller
        if ctrl is None:
            return 0
        lock = getattr(ctrl, "config_lock", None)
        cfg = None
        if lock is not None:
            try:
                with lock:
                    cfg = getattr(ctrl, "config", None)
                    if cfg is not None:
                        return (
                            id(cfg),
                            getattr(cfg, "cluster_name", ""),
                            tuple(
                                (n.id, getattr(n, "host", ""), getattr(n, "usb_host", ""), getattr(n, "wifi_host", ""))
                                for n in (getattr(cfg, "nodes", None) or ())
                            ),
                        )
            except Exception:
                return 0
        cfg = getattr(ctrl, "config", None)
        return id(cfg) if cfg is not None else 0

    @staticmethod
    def _service_identity(svc: dict[str, Any] | None, config_gen: Any) -> tuple[Any, ...]:
        if not isinstance(svc, dict):
            return (config_gen, "", "", "", "")
        adapter = str(svc.get("adapter") or "").strip()
        dep_id = str(svc.get("deployment_id") or svc.get("installed_at") or "").strip()
        # For Docker containers, container ID changes on recreate and resets `docker logs`.
        cid = str(svc.get("pid_or_id") or "").strip()[:12] if adapter == "tier3_docker" else ""
        host = str(svc.get("node_host") or "").strip()
        return (config_gen, host, adapter, dep_id, cid)

    def _node_lock(self, node_id: str) -> threading.Lock:
        with self._lock:
            lk = self._node_locks.get(node_id)
            if lk is None:
                if len(self._node_locks) >= _MAX_CURSOR_KEYS:
                    # Drop an unheld lock entry to keep map bounded
                    for k, existing in list(self._node_locks.items()):
                        if not existing.locked():
                            self._node_locks.pop(k, None)
                            break
                lk = threading.Lock()
                self._node_locks[node_id] = lk
            return lk

    def resolve_stack_apps(self, stack_or_app: str | None) -> set[str] | None:
        """Resolve a stack or app name into the set of member app names via `controller.apps.catalog`."""
        if not stack_or_app:
            return None
        clean = str(stack_or_app).strip()
        if not clean:
            return None
        apps_mgr = getattr(self.controller, "apps", None) if self.controller is not None else None
        catalog = getattr(apps_mgr, "catalog", None) if apps_mgr is not None else None
        if catalog is None or not callable(getattr(catalog, "get_profile", None)):
            return {clean}

        resolved: set[str] = set()
        visited: set[str] = set()

        def _expand(name: str) -> None:
            if name in visited:
                return
            visited.add(name)
            try:
                prof = catalog.get_profile(name)
            except (KeyError, ValueError):
                resolved.add(name)
                return
            if isinstance(prof, dict) and prof.get("type") == "stack":
                for step in prof.get("services") or ():
                    if isinstance(step, dict) and step.get("app"):
                        _expand(str(step["app"]).strip())
            else:
                resolved.add(str(prof.get("name") or name) if isinstance(prof, dict) else name)

        _expand(clean)
        return resolved or {clean}

    def _allowed_apps(self, *, stack: str | None = None, app: str | None = None) -> set[str] | None:
        stack_set = self.resolve_stack_apps(stack)
        clean_app = str(app).strip() if app else ""
        if stack_set is not None and clean_app:
            return stack_set & {clean_app}
        if stack_set is not None:
            return stack_set
        if clean_app:
            return {clean_app}
        return None

    def _list_services(
        self,
        node_id: str | None = None,
        *,
        min_interval_sec: float = 0.0,
        deadline_mono: float | None = None,
        config_gen: Any = 0,
    ) -> list[dict[str, Any]]:
        list_callable = self._list_fn
        if list_callable is None and self.controller is not None:
            apps_mgr = getattr(self.controller, "apps", None)
            list_callable = getattr(apps_mgr, "list_deployed", None) if apps_mgr is not None else None
        if not callable(list_callable):
            return []

        cache_key = (node_id, config_gen)
        now_m = time.monotonic()
        wait_token: _InFlightList | None = None
        own_token: _InFlightList | None = None
        with self._lock:
            if min_interval_sec > 0.0:
                cached = self._list_cache.get(cache_key)
                if cached is not None and (now_m - cached[0]) < min_interval_sec:
                    return list(cached[1])
            existing = self._inflight_lists.get(cache_key)
            if existing is not None:
                wait_token = existing
            else:
                own_token = _InFlightList()
                self._inflight_lists[cache_key] = own_token

        if wait_token is not None:
            wait_to = max(0.05, (deadline_mono - time.monotonic()) if deadline_mono is not None else self._poll_deadline_sec)
            if wait_token.done.wait(timeout=wait_to):
                return list(wait_token.rows)
            return []

        assert own_token is not None
        rows_out: list[dict[str, Any]] = []
        try:
            if node_id:
                try:
                    rows = list_callable(node_ids=[node_id])
                except TypeError:
                    rows = list_callable()
            else:
                rows = list_callable()
            rows_out = [r for r in (rows or []) if isinstance(r, dict)]
        except Exception:
            rows_out = []
        finally:
            own_token.rows = rows_out
            with self._lock:
                if len(self._list_cache) >= 64 and cache_key not in self._list_cache:
                    self._list_cache.pop(next(iter(self._list_cache)), None)
                self._list_cache[cache_key] = (time.monotonic(), list(rows_out))
                if self._inflight_lists.get(cache_key) is own_token:
                    self._inflight_lists.pop(cache_key, None)
            own_token.done.set()
        return rows_out

    def _fetch_service_logs(self, app_name: str, node_id: str, tail: int) -> dict[str, Any]:
        fetch_callable = self._fetch_fn
        if fetch_callable is None and self.controller is not None:
            apps_mgr = getattr(self.controller, "apps", None)
            if apps_mgr is not None:
                fetch_callable = getattr(apps_mgr, "get_logs", None) or getattr(apps_mgr, "service_logs", None)
        if not callable(fetch_callable):
            return {"ok": False, "logs": ""}
        try:
            res = fetch_callable(app_name, node_id=node_id, tail=tail)
        except TypeError:
            try:
                res = fetch_callable(app_name, node_id, tail)
            except Exception:
                return {"ok": False, "logs": ""}
        except Exception:
            return {"ok": False, "logs": ""}
        if isinstance(res, dict):
            return res
        if isinstance(res, str):
            return {"ok": True, "logs": res}
        return {"ok": False, "logs": ""}

    @staticmethod
    def _matches_filters(
        entry: dict[str, Any],
        *,
        allowed_apps: set[str] | None,
        node_id: str | None,
        min_level: str | None,
        exact_level: bool = False,
    ) -> bool:
        if node_id and entry.get("node_id") != node_id:
            return False
        if allowed_apps is not None and entry.get("app") not in allowed_apps:
            return False
        if min_level is not None:
            entry_lvl = str(entry.get("level") or "info")
            if exact_level:
                if entry_lvl != min_level:
                    return False
            elif LEVEL_RANK.get(entry_lvl, 20) < LEVEL_RANK[min_level]:
                return False
        return True

    def _claim_fetch(
        self,
        pair: tuple[str, str],
        tail: int,
        identity: tuple[Any, ...],
        *,
        min_interval_sec: float,
        batch_done: threading.Event,
        deferred_waits: list[_InFlightFetch],
    ) -> tuple[int, _InFlightFetch] | None:
        """Reserve one `(node_id, service)` for this poll; None when it was just fetched or another poll is at it.

        The caller must release the token after committing to `_buffer`.
        """
        with self._lock:
            cur = self._cursors.get(pair)
            now_m = time.monotonic()
            if (
                min_interval_sec > 0.0
                and cur is not None
                and cur.identity == identity
                and cur.max_tail >= tail
                and cur.last_ok_mono > 0.0
                and (now_m - cur.last_ok_mono) < min_interval_sec
            ):
                return None

            existing = self._inflight_fetches.get(pair)
            if existing is not None and existing.identity == identity and existing.tail >= tail:
                # Wait only after this poll has committed its own fetches (see _poll_targets): two polls
                # waiting on each other's unfinished batches would otherwise stall until the deadline.
                deferred_waits.append(existing)
                return None
            self._fetch_launch_seq += 1
            own_token = _InFlightFetch(tail=tail, identity=identity, done=batch_done)
            if existing is None:
                self._inflight_fetches[pair] = own_token
            return self._fetch_launch_seq, own_token

    @staticmethod
    def _parse_logs(resp: dict[str, Any]) -> list[str] | None:
        if not resp.get("ok", True):
            return None
        logs_raw = resp.get("logs")
        if isinstance(logs_raw, list):
            return [str(ln) for ln in logs_raw if str(ln).strip()]
        if isinstance(logs_raw, str):
            return [ln for ln in logs_raw.splitlines() if ln.strip()]
        return None

    def _fetch_claimed(self, nid: str, claimed: list[_Target], tail: int, deadline_mono: float) -> Iterator[_Fetched]:
        """Fetch the claimed services of one phone, with one request for all of them if its worker can."""
        apps_mgr = getattr(self.controller, "apps", None) if self._fetch_fn is None and self.controller is not None else None
        send = getattr(apps_mgr, "_worker_request", None)
        with self._lock:
            single = self._single_until.get(nid, 0.0) > time.monotonic()
        if callable(send) and not single:
            known = yield from self._fetch_together(send, nid, claimed, tail, deadline_mono)
            with self._lock:
                if known:
                    self._single_until.pop(nid, None)
                    return
                self._single_until[nid] = time.monotonic() + _SINGLE_REQUEST_SEC
        for target in claimed:
            if time.monotonic() >= deadline_mono:
                return
            with self._lock:
                self._asked[target.pair] = time.monotonic()
            lines = self._parse_logs(self._fetch_service_logs(target.pair[1], nid, tail))
            if lines is not None:
                yield _Fetched(target, target.identity, lines)

    def _fetch_together(
        self, send: Callable[..., Any], nid: str, claimed: list[_Target], tail: int, deadline_mono: float
    ) -> Generator[_Fetched, None, bool]:
        """`POST /services/logs`. Returns False when this worker does not know it (older than this Master)."""
        try:
            with self.controller.config_lock:
                node = self.controller.config.get_node(nid)
        except (AttributeError, KeyError):
            return False
        waiting = {target.pair[1]: target for target in claimed}
        while waiting:
            remaining = deadline_mono - time.monotonic()
            if remaining <= 0.0:
                return True
            with self._lock:
                # A mark only for what the cursor still stands for: a new container's log has to come in full.
                marks = {name: cur.mark for name, target in waiting.items()
                         if (cur := self._cursors.get(target.pair)) is not None and cur.identity == target.identity}
                for name in waiting:
                    self._asked[(nid, name)] = time.monotonic()
            asked = [{"name": name, "tail": tail, "mark": marks.get(name, "")} for name in waiting]
            try:
                code, body = send(node, "POST", "/services/logs", payload={"apps": asked}, timeout_sec=min(12.0, remaining))
            except Exception:
                return True
            if code in (400, 404, 405):
                return False
            answers = body.get("apps") if code == 200 and isinstance(body, dict) else None
            if not isinstance(answers, dict) or not answers:
                return True
            for name, answer in answers.items():
                target = waiting.pop(name, None)
                if target is None or not isinstance(answer, dict):
                    continue
                identity = self._service_identity({**target.service, **answer}, target.identity[0])
                mark = str(answer.get("mark") or "")
                if answer.get("same") is True:
                    if mark and mark == marks.get(name):
                        yield _Fetched(target, identity, None, mark)
                    continue
                lines = self._parse_logs(answer) if "error" not in answer else None
                if lines is not None:
                    yield _Fetched(target, identity, lines, mark)
            later = body.get("later")
            waiting = {name: t for name, t in waiting.items() if isinstance(later, list) and name in later}
        return True

    def poll_once(
        self,
        *,
        stack: str | None = None,
        app: str | None = None,
        node_id: str | None = None,
        level: str | None = None,
        tail: int = 100,
        exact_level: bool = False,
        min_interval_sec: float = 0.0,
        deadline_sec: float | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch logs from matching cluster services, deduplicate, redact, buffer, and return new lines."""
        min_level = normalize_level(level)
        clean_node = str(node_id).strip() if node_id else None
        allowed_apps = self._allowed_apps(stack=stack, app=app)
        safe_tail = max(1, min(1000, int(tail)))
        eff_deadline_sec = self._poll_deadline_sec if deadline_sec is None else max(0.1, float(deadline_sec))
        deadline_mono = time.monotonic() + eff_deadline_sec
        config_gen = self._config_generation()
        with self._lock:
            self._reset_on_config_change_locked(config_gen)

        list_age = min_interval_sec
        with self._lock:
            if min_interval_sec > 0.0 and self._asked and self._fetch_fn is None and not self._single_until:
                # Every phone names the container in its answer, so a restarted app is noticed without a new list.
                list_age = max(min_interval_sec, _SERVICE_LIST_SEC)
        services = self._list_services(
            node_id=clean_node,
            min_interval_sec=list_age,
            deadline_mono=deadline_mono,
            config_gen=config_gen,
        )
        wanted: dict[tuple[str, str], dict[str, Any] | None] = {}
        for svc in services:
            nid = str(svc.get("node_id") or "").strip()
            sname = str(svc.get("name") or svc.get("app") or "").strip()
            if not nid or not sname:
                continue
            if clean_node and nid != clean_node:
                continue
            if allowed_apps is not None and sname not in allowed_apps:
                continue
            wanted.setdefault((nid, sname), svc)

        # Support direct single-service fetch when node_id + app are explicitly given
        if not wanted and clean_node and allowed_apps and len(allowed_apps) == 1 and self._fetch_fn is not None:
            wanted[(clean_node, next(iter(allowed_apps)))] = None

        targets = [
            _Target(idx, pair, self._service_identity(svc, config_gen), svc or {})
            for idx, (pair, svc) in enumerate(sorted(wanted.items(), key=lambda kv: kv[0]))
        ]
        with self._lock:
            if len(self._asked) > 2 * _MAX_CURSOR_KEYS:
                self._asked.clear()
            # Those that waited longest go first, so that a poll that runs out of time does not always miss the same.
            targets.sort(key=lambda t: self._asked.get(t.pair, 0.0))
        emitted: list[dict[str, Any]] = []
        for start in range(0, len(targets), _MAX_TARGETS_PER_ROUND):
            if start and time.monotonic() >= deadline_mono:
                break
            emitted += self._poll_targets(
                targets[start : start + _MAX_TARGETS_PER_ROUND],
                safe_tail=safe_tail,
                min_interval_sec=min_interval_sec,
                deadline_mono=deadline_mono,
                allowed_apps=allowed_apps,
                clean_node=clean_node,
                min_level=min_level,
                exact_level=exact_level,
            )
        return emitted

    def _poll_targets(
        self,
        targets: list[_Target],
        *,
        safe_tail: int,
        min_interval_sec: float,
        deadline_mono: float,
        allowed_apps: set[str] | None,
        clean_node: str | None,
        min_level: str | None,
        exact_level: bool,
    ) -> list[dict[str, Any]]:
        """Fetch and commit the logs of up to `_MAX_TARGETS_PER_ROUND` services."""
        poll_ts = float(self._now_fn())
        batch_done = threading.Event()

        # Group by node_id so each worker thread handles one node sequentially (max 1 active fetch/node)
        by_node: dict[str, list[_Target]] = {}
        for target in targets:
            by_node.setdefault(target.pair[0], []).append(target)

        arrived: list[_Fetched] = []  # as they come, so that a phone that is too slow only costs what is missing
        owned_tokens: list[tuple[tuple[str, str], _InFlightFetch]] = []
        deferred_waits: list[_InFlightFetch] = []
        tokens_lock = threading.Lock()

        def _fetch_node_batch(nid: str, items: list[_Target]) -> None:
            if time.monotonic() >= deadline_mono:
                return
            claimed: list[_Target] = []
            for target in items:
                claim = self._claim_fetch(
                    target.pair,
                    safe_tail,
                    target.identity,
                    min_interval_sec=min_interval_sec,
                    batch_done=batch_done,
                    deferred_waits=deferred_waits,
                )
                if claim is not None:
                    claimed.append(replace(target, launch_seq=claim[0]))
                    with tokens_lock:
                        owned_tokens.append((target.pair, claim[1]))
            node_lk = self._node_lock(nid)
            if not claimed or not node_lk.acquire(timeout=max(0.0, deadline_mono - time.monotonic())):
                return
            try:
                for got in self._fetch_claimed(nid, claimed, safe_tail, deadline_mono):
                    if time.monotonic() >= deadline_mono:
                        return
                    with tokens_lock:
                        arrived.append(got)
            finally:
                node_lk.release()

        emitted: list[dict[str, Any]] = []
        try:
            pool_size = min(self._max_fanout_workers, len(by_node))
            pool = concurrent.futures.ThreadPoolExecutor(max_workers=pool_size)
            try:
                futs = [pool.submit(_fetch_node_batch, nid, items) for nid, items in by_node.items()]
                rem = max(0.0, deadline_mono - time.monotonic())
                _done, not_done = concurrent.futures.wait(futs, timeout=rem)
                for fut in not_done:
                    fut.cancel()
            finally:
                pool.shutdown(wait=False)

            with tokens_lock:
                fetched = list(arrived)
            if fetched:
                emitted = self._commit_fetched_batch(
                    fetched,
                    poll_ts=poll_ts,
                    safe_tail=safe_tail,
                    allowed_apps=allowed_apps,
                    clean_node=clean_node,
                    min_level=min_level,
                    exact_level=exact_level,
                )
        finally:
            with tokens_lock:
                to_clear = list(owned_tokens)
            with self._lock:
                for pair, tok in to_clear:
                    if self._inflight_fetches.get(pair) is tok:
                        self._inflight_fetches.pop(pair, None)
                # Also sweep any inflight entries bound to this batch_done (in case a timed-out task registered one)
                for pair, existing in list(self._inflight_fetches.items()):
                    if existing.done is batch_done:
                        self._inflight_fetches.pop(pair, None)
            batch_done.set()

        # Services another poll was already fetching: wait (now that ours are committed and released)
        # until that poll has committed them too, so a snapshot taken right after sees every service.
        for tok in list(deferred_waits):
            rem = deadline_mono - time.monotonic()
            if rem <= 0.0:
                break
            tok.done.wait(timeout=rem)

        return emitted

    def _commit_fetched_batch(
        self,
        fetched: list[_Fetched],
        *,
        poll_ts: float,
        safe_tail: int,
        allowed_apps: set[str] | None,
        clean_node: str | None,
        min_level: str | None,
        exact_level: bool,
    ) -> list[dict[str, Any]]:
        """Commit fetched service batches into cursors & ring buffer in deterministic order."""
        fetched.sort(key=lambda got: got.target.index)
        raw_entries: list[tuple[float, int, int, str, str, str]] = []
        now_done = time.monotonic()
        emitted: list[dict[str, Any]] = []

        with self._lock:
            for got in fetched:
                pair, t_idx, lseq = got.target.pair, got.target.index, got.target.launch_seq
                (nid, sname), ident, lines = pair, got.identity, got.lines
                cur = self._cursors.get(pair)
                if lines is None:  # nothing new since the answer this cursor stands for, if it still does
                    if cur is not None and cur.identity == ident and cur.mark == got.mark and lseq >= cur.last_seq:
                        cur.last_seq = lseq
                        cur.last_ok_mono = now_done
                        cur.max_tail = max(cur.max_tail, safe_tail)
                    continue
                if cur is None:
                    if len(self._cursors) >= _MAX_CURSOR_KEYS:
                        oldest_key = next(iter(self._cursors))
                        self._cursors.pop(oldest_key, None)
                    cur = _ServiceCursor(identity=ident)
                    self._cursors[pair] = cur
                elif cur.identity != ident:
                    # Deployment or config generation changed: start a clean cursor for this service.
                    cur = _ServiceCursor(identity=ident)
                    self._cursors[pair] = cur
                elif lseq < cur.last_seq:
                    # Stale older response arrived after a newer fetch already committed:
                    # drop it so it never rolls the cursor backward or duplicates entries.
                    continue
                cur.mark = got.mark

                if not lines:
                    cur.last_seq = max(cur.last_seq, lseq)
                    cur.last_ok_mono = now_done
                    continue

                # Most services write nothing between two polls: the same answer again has no new lines.
                answer = _line_fingerprint("\n".join(lines))
                if answer == cur.answer:
                    cur.max_tail = max(cur.max_tail, safe_tail)
                    cur.last_seq = max(cur.last_seq, lseq)
                    cur.last_ok_mono = now_done
                    continue
                cur.answer = answer

                new_lines, updated_hashes = _dedup_tail_lines(
                    cur.hashes,
                    lines,
                    prev_tail=cur.max_tail,
                    curr_tail=safe_tail,
                )
                cur.hashes = updated_hashes
                cur.max_tail = max(cur.max_tail, safe_tail)
                cur.last_seq = max(cur.last_seq, lseq)
                cur.last_ok_mono = now_done

                for line_idx, ln in enumerate(new_lines):
                    line_ts = _parse_line_timestamp(ln, poll_ts + (line_idx * 1e-6))
                    raw_entries.append((line_ts, t_idx, line_idx, nid, sname, ln))

            if raw_entries:
                raw_entries.sort(key=lambda item: (item[0], item[1], item[2]))
                # Redacting is the expensive part: not for lines that would drop out of the buffer right away.
                raw_entries = raw_entries[-(self._buffer.maxlen or len(raw_entries)):]
                for line_ts, _t_idx, _line_idx, nid, sname, ln in raw_entries:
                    self._seq += 1
                    redacted = redact_log_line(ln)
                    lvl = classify_log_level(redacted)
                    entry = {
                        "id": self._seq,
                        "ts": round(line_ts, 6),
                        "timestamp": _format_iso_utc(line_ts),
                        "node_id": nid,
                        "app": sname,
                        "level": lvl,
                        "message": redacted,
                    }
                    self._buffer.append(entry)
                    if self._matches_filters(
                        entry,
                        allowed_apps=allowed_apps,
                        node_id=clean_node,
                        min_level=min_level,
                        exact_level=exact_level,
                    ):
                        emitted.append(entry)
        return emitted

    def recent(
        self,
        *,
        stack: str | None = None,
        app: str | None = None,
        node_id: str | None = None,
        level: str | None = None,
        limit: int = 200,
        after_id: int = 0,
        exact_level: bool = False,
    ) -> list[dict[str, Any]]:
        """Return filtered entries currently in the in-memory ring buffer."""
        min_level = normalize_level(level)
        clean_node = str(node_id).strip() if node_id else None
        allowed_apps = self._allowed_apps(stack=stack, app=app)
        max_out = max(1, int(limit))

        with self._lock:
            items = [
                dict(entry)
                for entry in self._buffer
                if int(entry["id"]) > after_id
                and self._matches_filters(
                    entry,
                    allowed_apps=allowed_apps,
                    node_id=clean_node,
                    min_level=min_level,
                    exact_level=exact_level,
                )
            ]
        items.sort(key=lambda e: (float(e["ts"]), int(e["id"])))
        return items[-max_out:]

    def snapshot(
        self,
        *,
        stack: str | None = None,
        app: str | None = None,
        node_id: str | None = None,
        level: str | None = None,
        tail: int = 100,
        limit: int = 200,
        poll: bool = True,
        exact_level: bool = False,
        min_interval_sec: float = 0.0,
    ) -> list[dict[str, Any]]:
        """Return a time-sorted snapshot of recent logs (for one-shot CLI / `/api/logs/recent`)."""
        if poll:
            # Separate per-service collection tail from smaller viewer windows so
            # concurrent viewers requesting different tails share one backfill cleanly.
            collect_tail = max(1, min(1000, max(int(tail), int(limit), _DEFAULT_COLLECT_TAIL)))
            self.poll_once(
                stack=stack,
                app=app,
                node_id=node_id,
                level=level,
                tail=collect_tail,
                exact_level=exact_level,
                min_interval_sec=min_interval_sec,
            )
        return self.recent(
            stack=stack,
            app=app,
            node_id=node_id,
            level=level,
            limit=limit,
            exact_level=exact_level,
        )

    def iter_follow(
        self,
        *,
        stack: str | None = None,
        app: str | None = None,
        node_id: str | None = None,
        level: str | None = None,
        tail: int = 100,
        stop_event: threading.Event | None = None,
        poll_interval: float = 1.5,
        max_polls: int | None = None,
        exact_level: bool = False,
    ) -> Iterator[dict[str, Any]]:
        """Continuously yield merged, redacted log entries until `stop_event` is set."""
        stopper = stop_event if stop_event is not None else threading.Event()
        interval = max(0.05, float(poll_interval))
        collect_tail = max(1, min(1000, max(int(tail), _DEFAULT_COLLECT_TAIL)))
        viewer_limit = max(1, min(1000, int(tail)))
        last_id = 0
        polls = 0

        while not stopper.is_set():
            self.poll_once(
                stack=stack,
                app=app,
                node_id=node_id,
                level=level,
                tail=collect_tail,
                exact_level=exact_level,
                min_interval_sec=max(0.0, interval * 0.5) if polls > 0 else 0.0,
            )
            batch = self.recent(
                stack=stack,
                app=app,
                node_id=node_id,
                level=level,
                limit=viewer_limit if polls == 0 else (len(self._buffer) or 200),
                after_id=last_id,
                exact_level=exact_level,
            )
            for entry in batch:
                if stopper.is_set():
                    return
                last_id = max(last_id, int(entry["id"]))
                yield entry

            polls += 1
            if max_polls is not None and polls >= max_polls:
                return
            if stopper.wait(timeout=interval):
                return


def _send_json_fallback(handler: Any, status: int, payload: dict[str, Any]) -> None:
    send_json = getattr(handler, "_send_json", None)
    if callable(send_json):
        send_json(status, payload)
        return
    body = safe_json_dumps(payload).encode("utf-8")
    handler.send_response(int(status))
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)
    handler.wfile.flush()


def _write_sse_batch(
    handler: Any,
    entries: list[dict[str, Any]],
    *,
    stop_event: threading.Event,
    last_id: int,
    max_batch_bytes: int = _SSE_BATCH_MAX_BYTES,
    max_batch_events: int = _SSE_BATCH_MAX_EVENTS,
    max_batch_sec: float = _SSE_BATCH_MAX_SEC,
) -> tuple[int, bool, float]:
    """Write complete SSE frames in bounded batches, returning `(new_last_id, stopped, last_write_mono)`."""
    buf = bytearray()
    count = 0
    batch_start = time.monotonic()
    last_write = batch_start

    def _flush() -> None:
        nonlocal count, batch_start, last_write
        if not buf:
            return
        handler.wfile.write(bytes(buf))
        handler.wfile.flush()
        buf.clear()
        count = 0
        last_write = time.monotonic()
        batch_start = last_write

    for entry in entries:
        if stop_event.is_set():
            _flush()
            return last_id, True, last_write
        frame = format_sse_event(entry, event="log", event_id=entry["id"])
        # Flush before appending if adding this complete frame would exceed byte budget
        if buf and (len(buf) + len(frame) > max_batch_bytes):
            _flush()
            if stop_event.is_set():
                return last_id, True, last_write
        buf.extend(frame)
        count += 1
        last_id = max(last_id, int(entry["id"]))
        if (
            len(buf) >= max_batch_bytes
            or count >= max_batch_events
            or (time.monotonic() - batch_start) >= max_batch_sec
        ):
            _flush()

    _flush()
    return last_id, False, last_write


def stream_sse_response(
    handler: Any,
    stream: ClusterLogStream,
    *,
    stop_event: threading.Event,
    limiter: SSEClientLimiter,
    stack: str | None = None,
    app: str | None = None,
    node_id: str | None = None,
    level: str | None = None,
    tail: int = 100,
    poll_interval: float = 1.5,
    heartbeat_sec: float = 15.0,
) -> bool:
    """Serve a Dashboard `/api/logs/stream` SSE response with client cap and clean shutdown.

    Returns `True` if streaming started, or `False` if rejected by `limiter` or invalid filter.
    """
    try:
        normalize_level(level)
    except ValueError as exc:
        _send_json_fallback(handler, int(http.HTTPStatus.BAD_REQUEST), {"error": str(exc)})
        return False

    if not limiter.acquire():
        _send_json_fallback(
            handler,
            int(http.HTTPStatus.TOO_MANY_REQUESTS),
            {
                "error": f"too many concurrent log stream clients (max {limiter.max_clients})",
                "max_clients": limiter.max_clients,
                "active_clients": limiter.active_count,
            },
        )
        return False

    interval = max(0.05, float(poll_interval))
    hb_sec = max(1.0, float(heartbeat_sec))
    viewer_tail = max(1, min(500, int(tail)))
    collect_tail = max(viewer_tail, _DEFAULT_COLLECT_TAIL)
    coalesce_window = max(0.05, interval * 0.75)
    last_id = 0

    try:
        handler.send_response(int(http.HTTPStatus.OK))
        handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
        handler.send_header("Cache-Control", "no-cache, no-transform")
        handler.send_header("Connection", "close")
        handler.send_header("X-Accel-Buffering", "no")
        sec_hdrs = getattr(handler, "_write_security_headers", None)
        if callable(sec_hdrs):
            sec_hdrs("text/event-stream; charset=utf-8")
        handler.end_headers()
        if hasattr(handler, "_response_sent"):
            handler._response_sent = True

        handler.wfile.write(b": connected\n\n")
        handler.wfile.flush()
        last_write = time.monotonic()

        # Initial backlog snapshot (shared collection window, viewer-specific display limit)
        if not stop_event.is_set():
            initial = stream.snapshot(
                stack=stack,
                app=app,
                node_id=node_id,
                level=level,
                tail=collect_tail,
                limit=viewer_tail,
                poll=True,
                min_interval_sec=coalesce_window,
            )
            if initial:
                last_id, stopped, last_write = _write_sse_batch(
                    handler, initial, stop_event=stop_event, last_id=last_id
                )
                if stopped:
                    return True

        while not stop_event.is_set():
            if stop_event.wait(timeout=interval):
                break
            stream.poll_once(
                stack=stack,
                app=app,
                node_id=node_id,
                level=level,
                tail=collect_tail,
                min_interval_sec=coalesce_window,
            )
            batch = stream.recent(
                stack=stack,
                app=app,
                node_id=node_id,
                level=level,
                limit=500,
                after_id=last_id,
            )
            if batch:
                last_id, stopped, last_write = _write_sse_batch(
                    handler, batch, stop_event=stop_event, last_id=last_id
                )
                if stopped:
                    return True
            elif (time.monotonic() - last_write) >= hb_sec:
                handler.wfile.write(b": heartbeat\n\n")
                handler.wfile.flush()
                last_write = time.monotonic()
        return True
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, OSError):
        return True
    finally:
        limiter.release()
