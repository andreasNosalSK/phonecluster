"""Merged cluster log stream & bounded SSE streamer for CLI and Dashboard.

Provides `pc logs --all --follow [--stack <s|app>] [--node <n>] [--level <l>]`
and `/api/logs/recent` + `/api/logs/stream` SSE helpers with:
- Pure Python 3.9+ stdlib (zero pip dependencies)
- Bounded in-memory ring buffer (`collections.deque(maxlen=2000)`, zero MicroSD writes)
- Per-(node, app) sliding tail deduplication across poll iterations
- Automatic redaction of bearer tokens, passwords, secrets, and URL credentials
- Strict SSE concurrent-client limiter (`max_clients=4`) and immediate shutdown via `stop_event`
"""

from __future__ import annotations

import collections
import datetime
import hashlib
import http
import re
import threading
import time
from typing import Any, Callable, Iterator

from .auth import safe_json_dumps

DEFAULT_RING_BUFFER_SIZE = 2000
MAX_SSE_CLIENTS = 4
_MAX_CURSOR_KEYS = 256
_MAX_CURSOR_LINES = 1000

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
        return dt.timestamp()
    except (ValueError, OverflowError):
        return fallback_ts


def _format_iso_utc(ts: float) -> str:
    dt = datetime.datetime.fromtimestamp(float(ts), tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _line_fingerprint(raw_line: str) -> str:
    return hashlib.blake2b(raw_line.encode("utf-8", errors="replace"), digest_size=12).hexdigest()


def _dedup_tail_lines(prev_hashes: list[str], raw_lines: list[str]) -> tuple[list[str], list[str]]:
    """Return `(new_lines, updated_hashes)` using longest suffix-prefix overlap."""
    curr_hashes = [_line_fingerprint(ln) for ln in raw_lines]
    if not curr_hashes:
        return [], prev_hashes
    if not prev_hashes:
        return list(raw_lines), curr_hashes[-_MAX_CURSOR_LINES:]

    max_k = min(len(prev_hashes), len(curr_hashes))
    overlap = 0
    for k in range(max_k, 0, -1):
        if prev_hashes[-k:] == curr_hashes[:k]:
            overlap = k
            break
    return raw_lines[overlap:], curr_hashes[-_MAX_CURSOR_LINES:]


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


class ClusterLogStream:
    """Aggregates, filters, deduplicates, and redacts service logs across cluster nodes.

    Stores recent lines strictly in an in-memory bounded ring buffer (zero MicroSD writes).
    """

    def __init__(
        self,
        controller: Any = None,
        *,
        maxlen: int = DEFAULT_RING_BUFFER_SIZE,
        fetch_fn: Callable[..., dict[str, Any]] | None = None,
        list_fn: Callable[..., list[dict[str, Any]]] | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.controller = controller
        self._fetch_fn = fetch_fn
        self._list_fn = list_fn
        self._now_fn = now_fn or time.time
        self._lock = threading.RLock()
        self._buffer: collections.deque[dict[str, Any]] = collections.deque(maxlen=max(1, int(maxlen)))
        self._cursors: dict[tuple[str, str], list[str]] = {}
        self._seq = 0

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

    def _list_services(self, node_id: str | None = None) -> list[dict[str, Any]]:
        list_callable = self._list_fn
        if list_callable is None and self.controller is not None:
            apps_mgr = getattr(self.controller, "apps", None)
            list_callable = getattr(apps_mgr, "list_deployed", None) if apps_mgr is not None else None
        if not callable(list_callable):
            return []
        try:
            if node_id:
                try:
                    rows = list_callable(node_ids=[node_id])
                except TypeError:
                    rows = list_callable()
            else:
                rows = list_callable()
        except Exception:
            return []
        return [r for r in (rows or []) if isinstance(r, dict)]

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

    def poll_once(
        self,
        *,
        stack: str | None = None,
        app: str | None = None,
        node_id: str | None = None,
        level: str | None = None,
        tail: int = 100,
        exact_level: bool = False,
    ) -> list[dict[str, Any]]:
        """Fetch logs from matching cluster services, deduplicate, redact, buffer, and return new lines."""
        min_level = normalize_level(level)
        clean_node = str(node_id).strip() if node_id else None
        allowed_apps = self._allowed_apps(stack=stack, app=app)
        safe_tail = max(1, min(1000, int(tail)))

        services = self._list_services(node_id=clean_node)
        targets: list[tuple[str, str]] = []
        seen_pairs: set[tuple[str, str]] = set()
        for svc in services:
            nid = str(svc.get("node_id") or "").strip()
            sname = str(svc.get("name") or svc.get("app") or "").strip()
            if not nid or not sname:
                continue
            if clean_node and nid != clean_node:
                continue
            if allowed_apps is not None and sname not in allowed_apps:
                continue
            pair = (nid, sname)
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                targets.append(pair)

        # Support direct single-service fetch when node_id + app are explicitly given
        if not targets and clean_node and allowed_apps and len(allowed_apps) == 1 and self._fetch_fn is not None:
            targets.append((clean_node, next(iter(allowed_apps))))

        poll_ts = float(self._now_fn())
        raw_entries: list[tuple[float, int, str, str, str]] = []
        order_idx = 0

        for nid, sname in targets:
            resp = self._fetch_service_logs(sname, nid, safe_tail)
            if not resp.get("ok", True) and not resp.get("logs"):
                continue
            logs_raw = resp.get("logs")
            if isinstance(logs_raw, list):
                lines = [str(ln) for ln in logs_raw if str(ln).strip()]
            elif isinstance(logs_raw, str):
                lines = [ln for ln in logs_raw.splitlines() if ln.strip()]
            else:
                continue
            if not lines:
                continue

            with self._lock:
                prev_hashes = self._cursors.get((nid, sname), [])
                new_lines, updated_hashes = _dedup_tail_lines(prev_hashes, lines)
                if len(self._cursors) >= _MAX_CURSOR_KEYS and (nid, sname) not in self._cursors:
                    oldest_key = next(iter(self._cursors))
                    self._cursors.pop(oldest_key, None)
                self._cursors[(nid, sname)] = updated_hashes

            for idx, ln in enumerate(new_lines):
                line_ts = _parse_line_timestamp(ln, poll_ts + (idx * 1e-6))
                raw_entries.append((line_ts, order_idx, nid, sname, ln))
                order_idx += 1

        raw_entries.sort(key=lambda item: (item[0], item[1]))
        emitted: list[dict[str, Any]] = []

        with self._lock:
            for line_ts, _ord, nid, sname, ln in raw_entries:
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
    ) -> list[dict[str, Any]]:
        """Return a time-sorted snapshot of recent logs (for one-shot CLI / `/api/logs/recent`)."""
        if poll:
            self.poll_once(
                stack=stack,
                app=app,
                node_id=node_id,
                level=level,
                tail=tail,
                exact_level=exact_level,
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
        last_id = 0
        polls = 0

        while not stopper.is_set():
            self.poll_once(
                stack=stack,
                app=app,
                node_id=node_id,
                level=level,
                tail=tail,
                exact_level=exact_level,
            )
            batch = self.recent(
                stack=stack,
                app=app,
                node_id=node_id,
                level=level,
                limit=len(self._buffer) or 200,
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

        # Initial backlog snapshot
        if not stop_event.is_set():
            initial = stream.snapshot(
                stack=stack,
                app=app,
                node_id=node_id,
                level=level,
                tail=tail,
                limit=max(1, min(500, int(tail))),
                poll=True,
            )
            for entry in initial:
                if stop_event.is_set():
                    return True
                last_id = max(last_id, int(entry["id"]))
                handler.wfile.write(format_sse_event(entry, event="log", event_id=entry["id"]))
                handler.wfile.flush()
                last_write = time.monotonic()

        while not stop_event.is_set():
            if stop_event.wait(timeout=interval):
                break
            stream.poll_once(
                stack=stack,
                app=app,
                node_id=node_id,
                level=level,
                tail=tail,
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
                for entry in batch:
                    if stop_event.is_set():
                        return True
                    last_id = max(last_id, int(entry["id"]))
                    handler.wfile.write(format_sse_event(entry, event="log", event_id=entry["id"]))
                    handler.wfile.flush()
                    last_write = time.monotonic()
            elif (time.monotonic() - last_write) >= hb_sec:
                handler.wfile.write(b": heartbeat\n\n")
                handler.wfile.flush()
                last_write = time.monotonic()
        return True
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, OSError):
        return True
    finally:
        limiter.release()
