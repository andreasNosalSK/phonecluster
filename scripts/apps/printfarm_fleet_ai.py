#!/usr/bin/env python3
"""PhoneCluster Print Farm Fleet AI Watcher & Lab Coordinator (`:8180`).

Stdlib-first edge service for 3D print-farm failure detection, fleet coordination,
material usage accounting, cross-app Air Quality Hub sync, and optional local LLM briefing:
- Pulls snapshots from `CAMERA_URL` (SSRF-validated) or accepts `POST /api/analyze`.
- Uses ONNX Runtime if `MODEL_PATH` + `onnxruntime` are installed, else pure-Python
  entropy / edge-density / frame-diff spaghetti heuristic analyzer.
- Safe by default (`AUTO_PAUSE=FALSE`): only calls Moonraker `/printer/print/pause`
  or OctoPrint `/api/job` when `AUTO_PAUSE=TRUE` and consecutive failure streak
  reaches `FAILURE_STREAK_THRESHOLD` (default 3).
- Cross-app link to `air_quality_hub` (explicit `AIR_QUALITY_HUB_URL` or auto-discovered
  via `$PHONECLUSTER_SERVICES`): pushes live `{online_count, printing_count,
  paused_or_failed, active_materials}` whenever printer states change.
- Tracks cumulative filament grams per material (`PLA`, `PETG`, `TPU`, `ABS`, `ASA`, `OTHER`),
  firing a restock webhook every `RESTOCK_INTERVAL_G` (default 1000 g).
- Batch-finished "Safe to Enter" alert: when `printing_count` drops from `> 0` to `0`,
  queries `air_quality_hub` and emits a single summary alert.
- Optional Local AI Supervisor (`AI_SUPERVISOR_URL`, OpenAI-compatible e.g. `llama-server`):
  strictly advisory — all deterministic safety/hardware rules execute unconditionally even
  if the AI endpoint times out or errors.
"""

from __future__ import annotations

import base64
import collections
import hmac
import html
import http.client
import ipaddress
import json
import math
import operator
import os
import re
import signal
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_AI_RESP_BYTES = 64 * 1024
MAX_AI_CTX_BYTES = 16 * 1024
MAX_PRINTERS = 64
REDACTED_VALUE = "***REDACTED***"

_PRINTER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_MQTT_HOST_RE = re.compile(r"^[A-Za-z0-9\[][A-Za-z0-9._:\[\]-]{0,127}$")
_CANONICAL_MATERIALS = ("PLA", "PETG", "TPU", "ABS", "ASA", "OTHER")
_SENSITIVE_KEY_TOKENS = (
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "local_key",
    "localkey",
    "access_code",
    "accesscode",
    "auth",
    "bearer",
    "cookie",
    "credential",
)
_AIR_HUB_SERVICE_KEYS = (
    "air-quality-ai-guardian",
    "air-quality-telemetry-hub",
    "air-quality-hub",
    "air_quality_hub",
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise urllib.error.URLError(f"HTTP redirect blocked by SSRF guard ({code})")


_DIRECT_HTTP_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
_ONNX_SESSION_CACHE: dict[str, Any] = {}

_DISALLOWED_V4_NETS = (
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_RFC1918_V4_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
)
_DISALLOWED_V6_NETS = (ipaddress.IPv6Network("fd00:ec2::254/128"),)
_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")


def resolve_api_token(explicit: str | None = None) -> str:
    """Token guarding this service's write API: `explicit`, else `$APP_API_TOKEN` ("" disables writes)."""
    raw = os.environ.get("APP_API_TOKEN", "") if explicit is None else explicit
    token = str(raw or "").strip()
    return "" if token.startswith("{{") else token


def bearer_matches(header_value: str | None, expected: str) -> bool:
    """Constant-time `Authorization: Bearer <token>` check; an unset expected token never matches."""
    scheme, _, supplied = str(header_value or "").strip().partition(" ")
    if not expected or scheme.lower() != "bearer":
        return False
    return hmac.compare_digest(supplied.strip().encode("utf-8"), expected.encode("utf-8"))


def split_basic_auth(url: str) -> tuple[str, str]:
    """Move `user:pass@` out of a URL into a Basic `Authorization` header (urllib ignores URL credentials)."""
    parts = urllib.parse.urlsplit(url)
    if parts.username is None and parts.password is None:
        return url, ""
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    clean = urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    user = urllib.parse.unquote(parts.username or "")
    password = urllib.parse.unquote(parts.password or "")
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return clean, f"Basic {token}"


def is_url_safe(raw_url: str, *, allow_public: bool = False) -> tuple[bool, str]:
    """Validate http/https URL and block link-local, metadata, special/reserved, and non-LAN SSRF."""
    url = str(raw_url or "").strip()
    if not url or any(c.isspace() or ord(c) < 32 for c in url):
        return False, "empty or malformed URL"
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
    except ValueError:
        return False, "invalid URL syntax"
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False, "URL must use http:// or https:// with a hostname"
    host = parsed.hostname.strip().rstrip(".")
    try:
        infos = socket.getaddrinfo(
            host,
            parsed.port or (443 if parsed.scheme.lower() == "https" else 80),
            type=socket.SOCK_STREAM,
        )
    except OSError:
        try:
            ip = ipaddress.ip_address(host)
            infos = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (str(ip), 0))]
        except ValueError:
            return False, f"unresolvable host '{host}'"
    for _fam, _ty, _pr, _cn, sockaddr in infos:
        ip_s = str(sockaddr[0]).split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(ip_s)
        except ValueError:
            return False, "invalid resolved IP"
        candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [addr]
        if isinstance(addr, ipaddress.IPv6Address):
            if addr.ipv4_mapped is not None:
                candidates.append(addr.ipv4_mapped)
            if addr.sixtofour is not None:
                candidates.append(addr.sixtofour)
            if addr.teredo is not None:
                candidates.extend(addr.teredo)
            if addr in _NAT64_PREFIX:
                candidates.append(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF))
        for cand in candidates:
            if cand.is_link_local or cand.is_multicast or cand.is_unspecified or cand.is_reserved:
                return False, f"SSRF blocked disallowed target IP {cand}"
            if isinstance(cand, ipaddress.IPv4Address):
                if any(cand in net for net in _DISALLOWED_V4_NETS):
                    return False, f"SSRF blocked disallowed IPv4 range {cand}"
                if not allow_public and not any(cand in net for net in _RFC1918_V4_NETS):
                    return False, f"SSRF blocked non-LAN target IP {cand}"
            else:
                if any(cand in net for net in _DISALLOWED_V6_NETS):
                    return False, f"SSRF blocked metadata IPv6 {cand}"
                if not allow_public and not (cand.is_loopback or cand in ipaddress.IPv6Network("fc00::/7")):
                    return False, f"SSRF blocked non-LAN IPv6 target {cand}"
    return True, ""


def _is_sensitive_key(key: str) -> bool:
    lk = key.strip().lower().replace("-", "_")
    return any(tok in lk for tok in _SENSITIVE_KEY_TOKENS)


def redact_url(raw_url: str) -> str:
    s = str(raw_url or "")
    if "://" not in s:
        return s
    try:
        p = urllib.parse.urlsplit(s)
        netloc = p.netloc
        if "@" in netloc:
            _, hostpart = netloc.rsplit("@", 1)
            netloc = f"{REDACTED_VALUE}@{hostpart}"
        query = p.query
        if query:
            q_pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
            query = urllib.parse.urlencode([(k, REDACTED_VALUE if _is_sensitive_key(k) else v) for k, v in q_pairs])
        return urllib.parse.urlunsplit((p.scheme, netloc, p.path, query, p.fragment))
    except ValueError:
        return s


def redact_secrets(obj: Any) -> Any:
    """Recursively redact Bambu access_codes, API keys, tokens, URL credentials, and passwords."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if isinstance(k, str) and _is_sensitive_key(k):
                out[k] = REDACTED_VALUE if (v is not None and str(v) != "") else ""
            elif isinstance(v, str) and "://" in v:
                out[k] = redact_url(v)
            else:
                out[k] = redact_secrets(v)
        return out
    if isinstance(obj, list):
        return [redact_secrets(x) for x in obj]
    return obj


def _merge_preserved_secrets(new_obj: Any, old_obj: Any) -> Any:
    if isinstance(new_obj, dict) and isinstance(old_obj, dict):
        out: dict[str, Any] = {}
        for k, v in new_obj.items():
            if isinstance(k, str) and _is_sensitive_key(k) and v == REDACTED_VALUE and k in old_obj:
                out[k] = old_obj[k]
            else:
                out[k] = _merge_preserved_secrets(v, old_obj.get(k))
        return out
    return new_obj


def _keep_damaged(path: Path, why: object) -> None:
    """Put a file that cannot be read aside: the next save would overwrite what may still be rescued from it."""
    kept = path.with_name(f"{path.name}.damaged")
    try:
        os.replace(path, kept)
        print(f"WARN: {path.name} is damaged ({why}); kept as {kept.name}, starting without it", flush=True)
    except OSError as exc:
        print(f"WARN: {path.name} is damaged ({why}) and could not be kept: {exc}", flush=True)


def _atomic_write_json(path: Path, data: Any, *, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())  # a power cut must never leave an empty file behind the rename
        os.replace(str(tmp_path), str(path))
        os.chmod(str(path), mode)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def discover_service_url(
    explicit_url: str,
    service_keys: tuple[str, ...],
    *,
    services_env: str | None = None,
) -> str:
    """Resolve a companion PhoneCluster service URL from explicit env or `$PHONECLUSTER_SERVICES`."""
    if explicit_url and explicit_url.strip():
        return explicit_url.strip().rstrip("/")
    raw = services_env if services_env is not None else os.environ.get("PHONECLUSTER_SERVICES", "")
    if not raw.strip():
        return ""
    try:
        mapping = json.loads(raw)
        if not isinstance(mapping, dict):
            return ""
        for k in service_keys:
            val = mapping.get(k)
            if isinstance(val, str) and val.strip():
                return val.strip().rstrip("/")
            if isinstance(val, dict) and val.get("url"):
                return str(val["url"]).strip().rstrip("/")
    except ValueError:
        pass
    return ""


def normalize_material(raw: str) -> str:
    up = str(raw or "").strip().upper()
    for base in ("PLA", "PETG", "TPU", "ABS", "ASA"):
        if up == base or up.startswith(base + "-") or up.startswith(base + " ") or up.startswith(base + "+"):
            return base
    return "OTHER"


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = float(len(data))
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _edge_variation(data: bytes) -> float:
    if len(data) < 2:
        return 0.0
    step = max(1, len(data) // 8192)
    sample = data[::step]
    if len(sample) < 2:
        return 0.0
    diffs = sum(map(abs, map(operator.sub, sample[1:], sample)))
    return diffs / ((len(sample) - 1) * 255.0)


def _frame_diff_ratio(cur: bytes, prev: bytes | None) -> float:
    if not prev or not cur:
        return 0.0
    n = min(len(cur), len(prev), 8192)
    if n <= 0:
        return 0.0
    diff = sum(map(abs, map(operator.sub, cur[:n], prev[:n])))
    return diff / (n * 255.0)


def analyze_frame_bytes(
    raw_bytes: bytes,
    prev_bytes: bytes | None = None,
    *,
    model_path: str = "",
    threshold: float = 0.65,
) -> dict[str, Any]:
    """Score a snapshot frame for 3D print failure (`0.0` calm -> `1.0` chaotic spaghetti)."""
    if not raw_bytes:
        return {
            "score": 0.0,
            "is_failure": False,
            "backend": "empty",
            "entropy_bits": 0.0,
            "edge_variation": 0.0,
            "frame_diff": 0.0,
            "bytes": 0,
        }

    if model_path and Path(model_path).is_file():
        try:
            import numpy as np  # type: ignore[import-not-found]
            import onnxruntime as ort  # type: ignore[import-not-found]

            sess = _ONNX_SESSION_CACHE.get(model_path)
            if sess is None:
                sess = ort.InferenceSession(model_path, providers=["CPUExecutionProvider"])
                _ONNX_SESSION_CACHE[model_path] = sess
            inp = sess.get_inputs()[0]
            shape = [d if isinstance(d, int) and d > 0 else 1 for d in inp.shape]
            arr = np.frombuffer(raw_bytes[: int(np.prod(shape))], dtype=np.uint8).astype(np.float32) / 255.0
            if arr.size < int(np.prod(shape)):
                arr = np.pad(arr, (0, int(np.prod(shape)) - arr.size))
            out = sess.run(None, {inp.name: arr.reshape(shape)})
            raw_score = float(np.ravel(out[0])[0])
            if not math.isfinite(raw_score):
                raise ValueError("ONNX returned non-finite score")
            score = max(0.0, min(1.0, raw_score))
            return {
                "score": round(score, 4),
                "is_failure": score >= threshold,
                "backend": "onnxruntime",
                "entropy_bits": round(_shannon_entropy(raw_bytes[:16384]), 3),
                "edge_variation": round(_edge_variation(raw_bytes), 4),
                "frame_diff": round(_frame_diff_ratio(raw_bytes, prev_bytes), 4),
                "bytes": len(raw_bytes),
            }
        except Exception:
            pass

    ent = _shannon_entropy(raw_bytes[:16384])
    edge = _edge_variation(raw_bytes)
    fdiff = _frame_diff_ratio(raw_bytes, prev_bytes)
    ent_norm = min(1.0, max(0.0, (ent - 3.5) / 4.2))
    edge_norm = min(1.0, max(0.0, edge * 3.0))
    diff_norm = min(1.0, max(0.0, fdiff * 2.5))
    score = round(min(1.0, max(0.0, 0.50 * ent_norm + 0.35 * edge_norm + 0.15 * diff_norm)), 4)
    return {
        "score": score,
        "is_failure": score >= threshold,
        "backend": "stdlib-heuristic",
        "entropy_bits": round(ent, 3),
        "edge_variation": round(edge, 4),
        "frame_diff": round(fdiff, 4),
        "bytes": len(raw_bytes),
    }


def mqtt_publish_direct(host: str, port: int, username: str, password: str, topic: str, payload: bytes, *, retain: bool = False) -> None:
    """One MQTT 3.1.1 message at QoS 0. Not through `mosquitto_pub`: its command line would show the password to every process."""

    def text(value: str) -> bytes:
        raw = value.encode("utf-8")
        return len(raw).to_bytes(2, "big") + raw

    def packet(kind: int, body: bytes) -> bytes:
        size, head = len(body), bytearray([kind])
        while True:
            size, digit = divmod(size, 128)
            head.append(digit | (0x80 if size else 0))
            if not size:
                return bytes(head) + body

    login = bool(username and password)
    hello = text("MQTT") + bytes([4, 0xC2 if login else 0x02]) + (30).to_bytes(2, "big") + text(f"pc-{os.getpid()}-{time.time_ns() % 10**9}")
    if login:
        hello += text(username) + text(password)
    with socket.create_connection((host, port), timeout=4.0) as sock:
        sock.sendall(packet(0x10, hello))
        reply = b""
        while len(reply) < 4:
            chunk = sock.recv(4 - len(reply))
            if not chunk:
                raise OSError("the MQTT broker closed the connection")
            reply += chunk
        if reply[0] != 0x20 or reply[3] != 0:
            raise OSError(f"the MQTT broker refused the login (code {reply[3]})")
        sock.sendall(packet(0x31 if retain else 0x30, text(topic) + payload) + b"\xe0\x00")


class PrintFarmFleetAI:
    """Thread-safe print failure monitor, fleet coordinator, material tracker & AI advisor."""

    def __init__(
        self,
        *,
        camera_url: str = "",
        moonraker_url: str = "",
        octoprint_url: str = "",
        octoprint_api_key: str = "",
        mqtt_host: str = "",
        mqtt_port: int = 1883,
        model_path: str = "",
        auto_pause: bool = False,
        streak_threshold: int = 3,
        score_threshold: float = 0.65,
        check_interval_sec: float = 5.0,
        allow_public_urls: bool = False,
        air_quality_hub_url: str = "",
        ai_supervisor_url: str = "",
        ai_supervisor_model: str = "local-model",
        restock_webhook_url: str = "",
        alert_webhook_url: str = "",
        restock_interval_g: float = 1000.0,
        data_dir: Path | None = None,
        http_client_fn: Callable[[str, str, dict[str, str], bytes, float], tuple[int, str]] | None = None,
        mqtt_username: str = "",
        mqtt_password: str = "",
        air_quality_hub_token: str = "",
    ) -> None:
        self.mqtt_username = str(mqtt_username or "").strip()
        self.mqtt_password = str(mqtt_password or "")
        self.air_quality_hub_token = resolve_api_token(air_quality_hub_token)
        self.camera_url = camera_url.strip()
        self.moonraker_url = moonraker_url.strip().rstrip("/")
        self.octoprint_url = octoprint_url.strip().rstrip("/")
        self.octoprint_api_key = octoprint_api_key.strip()
        raw_mh = mqtt_host.strip()
        self.mqtt_host = raw_mh if (raw_mh and not raw_mh.startswith("-") and _MQTT_HOST_RE.fullmatch(raw_mh)) else ""
        self.mqtt_port = max(1, min(65535, int(mqtt_port)))
        self.model_path = model_path.strip()
        self.auto_pause = bool(auto_pause)
        self.streak_threshold = max(1, int(streak_threshold))
        self.score_threshold = max(0.1, min(0.99, float(score_threshold)))
        self.check_interval_sec = max(1.0, float(check_interval_sec))
        self.allow_public_urls = bool(allow_public_urls)
        self.air_quality_hub_url = discover_service_url(air_quality_hub_url, _AIR_HUB_SERVICE_KEYS)
        self.ai_supervisor_url = ai_supervisor_url.strip()
        self.ai_supervisor_model = str(ai_supervisor_model or "local-model").strip()
        self.restock_webhook_url = restock_webhook_url.strip()
        self.alert_webhook_url = alert_webhook_url.strip()
        self.restock_interval_g = max(50.0, float(restock_interval_g))
        self.data_dir = Path(data_dir) if data_dir is not None else None
        self._http_client_override = http_client_fn

        self._lock = threading.RLock()
        self._hub_push_lock = threading.Lock()
        self._prev_bytes: bytes | None = None
        self.failure_streak = 0
        self._pause_latched = False
        self.pause_triggered_count = 0
        self.last_pause_result = ""
        self.last_error = ""
        self.history: collections.deque[dict[str, Any]] = collections.deque(maxlen=200)
        self.alerts: collections.deque[dict[str, Any]] = collections.deque(maxlen=100)

        # Multi-printer fleet registry & live summary
        self.printers: dict[str, dict[str, Any]] = {}
        self._last_fleet_summary: dict[str, Any] = {
            "online_count": 0,
            "printing_count": 0,
            "paused_or_failed": 0,
            "active_materials": [],
        }
        self._last_hub_push_result: str = ""
        self._last_batch_alert: dict[str, Any] | None = None
        self._last_ai_briefing: dict[str, Any] | None = None

        # Cumulative material gram counters & restock buckets
        self.material_grams: dict[str, float] = {m: 0.0 for m in _CANONICAL_MATERIALS}
        self._restock_buckets: dict[str, int] = {m: 0 for m in _CANONICAL_MATERIALS}

        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._load_state()

    # ------------------------------------------------------------------
    # State Persistence & HTTP Helper
    # ------------------------------------------------------------------

    def _load_state(self) -> None:
        if self.data_dir is None:
            return
        p_file = self.data_dir / "printers.json"
        if p_file.is_file():
            try:
                raw = json.loads(p_file.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self.printers = {str(k): v for k, v in raw.items() if isinstance(v, dict)}
            except (OSError, ValueError) as exc:
                _keep_damaged(p_file, exc)
        s_file = self.data_dir / "fleet_state.json"
        if s_file.is_file():
            try:
                raw = json.loads(s_file.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    mg = raw.get("material_grams")
                    if isinstance(mg, dict):
                        for m in _CANONICAL_MATERIALS:
                            if m in mg and not isinstance(mg[m], bool):
                                fv = float(mg[m])
                                if math.isfinite(fv) and fv >= 0.0:
                                    self.material_grams[m] = fv
                    rb = raw.get("restock_buckets")
                    if isinstance(rb, dict):
                        for m in _CANONICAL_MATERIALS:
                            if m in rb and not isinstance(rb[m], bool):
                                self._restock_buckets[m] = max(0, int(rb[m]))
            except (OSError, ValueError, TypeError, OverflowError) as exc:
                _keep_damaged(s_file, exc)

    def _save_state_locked(self) -> None:
        if self.data_dir is None:
            return
        _atomic_write_json(self.data_dir / "printers.json", self.printers, mode=0o600)
        _atomic_write_json(
            self.data_dir / "fleet_state.json",
            {"material_grams": self.material_grams, "restock_buckets": self._restock_buckets},
            mode=0o644,
        )

    def _http_call(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        timeout: float = 5.0,
    ) -> tuple[bool, int, str]:
        ok_u, err_u = is_url_safe(url, allow_public=self.allow_public_urls)
        if not ok_u:
            return False, 0, f"SSRF blocked: {err_u}"
        hdrs = dict(headers or {})
        if self._http_client_override is not None:
            try:
                code, txt = self._http_client_override(method, url, hdrs, body, timeout)
                return (200 <= code < 300), int(code), str(txt)
            except Exception as exc:
                return False, 0, redact_url(str(exc))[:200]
        try:
            req = urllib.request.Request(url, data=body if method != "GET" else None, headers=hdrs, method=method)
            with _DIRECT_HTTP_OPENER.open(req, timeout=timeout) as resp:
                raw = resp.read(MAX_AI_RESP_BYTES)
                return (200 <= int(resp.status) < 300), int(resp.status), raw.decode("utf-8", errors="replace")
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            return False, 0, redact_url(str(exc))[:200]

    def _emit_alert(self, kind: str, message: str, extra: dict[str, Any] | None = None, *, webhook_url: str = "") -> dict[str, Any]:
        rec = {
            "ts": int(time.time()),
            "kind": kind,
            "message": message,
            **(extra or {}),
        }
        with self._lock:
            self.alerts.appendleft(rec)
        target_hook = webhook_url or self.alert_webhook_url
        if target_hook:
            self._http_call(
                target_hook,
                method="POST",
                headers={"Content-Type": "application/json"},
                body=json.dumps(rec).encode("utf-8"),
                timeout=4.0,
            )
        if self.mqtt_host:
            try:
                mqtt_publish_direct(self.mqtt_host, self.mqtt_port, self.mqtt_username, self.mqtt_password,
                                    "printfarm/ai/alert", json.dumps(rec).encode("utf-8"))
            except (OSError, ValueError):
                pass
        return rec

    # ------------------------------------------------------------------
    # Fleet State Sync to Air Quality Hub & Batch-Finished Safe-To-Enter
    # ------------------------------------------------------------------

    def _compute_fleet_summary_locked(self) -> dict[str, Any]:
        online = 0
        printing = 0
        paused_failed = 0
        materials: set[str] = set()
        for p in self.printers.values():
            st = str(p.get("state") or "offline").strip().lower()
            if st != "offline":
                online += 1
            if st in {"printing", "running", "heating", "active"}:
                printing += 1
                mat = str(p.get("material") or "").strip().upper()
                if mat:
                    materials.add(mat)
            elif st in {"paused", "failed", "error"}:
                paused_failed += 1
        return {
            "online_count": online,
            "printing_count": printing,
            "paused_or_failed": paused_failed,
            "active_materials": sorted(materials),
        }

    def _push_fleet_to_air_hub(self, summary: dict[str, Any]) -> str:
        if not self.air_quality_hub_url:
            return "not-configured"
        with self._hub_push_lock:
            # Always push the latest fleet snapshot so concurrent updates never arrive out of order
            with self._lock:
                latest_summary = dict(self._last_fleet_summary)
            hub_headers = {"Content-Type": "application/json"}
            if self.air_quality_hub_token:
                hub_headers["Authorization"] = f"Bearer {self.air_quality_hub_token}"
            ok, code, txt = self._http_call(
                f"{self.air_quality_hub_url}/api/fleet",
                method="POST",
                headers=hub_headers,
                body=json.dumps(latest_summary).encode("utf-8"),
                timeout=4.0,
            )
            res = f"HTTP {code}" if ok else f"err({txt[:120]})"
            with self._lock:
                self._last_hub_push_result = res
            return res

    def _check_batch_finished_air_safety(self) -> dict[str, Any]:
        """Query air_quality_hub when printing_count drops from >0 to 0 and emit a single summary alert."""
        if not self.air_quality_hub_url:
            alert = self._emit_alert(
                "batch_complete",
                "Batch complete — air quality hub not configured (check ventilation manually).",
                {"safe_to_enter": None},
            )
            with self._lock:
                self._last_batch_alert = alert
            return alert

        ok, _code, txt = self._http_call(f"{self.air_quality_hub_url}/api/status", method="GET", timeout=4.0)
        if not ok:
            alert = self._emit_alert(
                "batch_complete",
                f"Batch complete — air quality hub unreachable ({txt[:80]}); verify ventilation before entering.",
                {"safe_to_enter": None},
            )
            with self._lock:
                self._last_batch_alert = alert
            return alert

        try:
            hub_st = json.loads(txt)
            if not isinstance(hub_st, dict) or "safe_to_enter" not in hub_st:
                raise ValueError("malformed air hub status response")
            # A missing value or "not a number" is no measurement: it must not lose this alert or break the status page.
            target_pct = int(hub_st.get("target_pct", hub_st.get("recommended_fan_duty_pct", 100)))
            severity = float(hub_st.get("severity", 1.0))
            if not math.isfinite(severity):
                raise ValueError("malformed air hub severity")
        except (ValueError, TypeError, OverflowError):
            # Fail closed: never report "lab air is clean" on corrupted/incomplete hub telemetry
            alert = self._emit_alert(
                "batch_complete",
                "Batch complete — air quality hub returned invalid telemetry; verify ventilation before entering.",
                {"safe_to_enter": None},
            )
            with self._lock:
                self._last_batch_alert = alert
            return alert

        safe = bool(hub_st.get("safe_to_enter", False))
        # Newer air hubs also say when nobody can know: no sensor, a silent one, or only dust measured after ABS.
        entry = hub_st.get("entry") if isinstance(hub_st.get("entry"), dict) else {}
        answer = str(entry.get("answer") or ("yes" if safe else "no"))
        dominant = str(hub_st.get("dominant_pollutant") or "None")
        purge_active = bool(hub_st.get("purge_active", False))

        is_clean: bool | None
        if safe and answer == "unknown":
            msg = f"Batch complete — not known if the lab air is clean: {str(entry.get('why') or 'no measurement')[:160]}"
            is_clean = None
        elif safe and answer == "yes" and not purge_active and target_pct <= 20 and severity < 0.42:
            msg = "Batch complete — lab air is clean"
            is_clean = True
        else:
            msg = f"Batch complete — exhaust still purging (fan {target_pct}%, severity {severity:.2f}, dominant: {dominant})"
            is_clean = False

        alert = self._emit_alert(
            "batch_complete",
            msg,
            {
                "safe_to_enter": is_clean,
                "hub_target_pct": target_pct,
                "hub_severity": severity,
                "dominant_pollutant": dominant,
            },
        )
        with self._lock:
            self._last_batch_alert = alert
        return alert

    def update_printer(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Register or update a printer's live state, push fleet summary to air_quality_hub, and detect batch finish."""
        if not isinstance(raw, dict):
            raise ValueError("Printer payload must be a JSON object")
        if len(json.dumps(raw).encode("utf-8")) > 16 * 1024:
            raise ValueError("Printer payload exceeds 16 KB limit")
        pid = str(raw.get("id") or raw.get("printer_id") or "").strip().lower()
        if not _PRINTER_ID_RE.fullmatch(pid):
            raise ValueError("Printer 'id' must match ^[a-z0-9][a-z0-9_-]{0,47}$")
        for url_key in ("url", "camera_url", "moonraker_url", "octoprint_url"):
            if raw.get(url_key):
                ok_u, err_u = is_url_safe(str(raw[url_key]), allow_public=self.allow_public_urls)
                if not ok_u:
                    raise ValueError(f"Printer '{pid}' {url_key} rejected: {err_u}")

        # Validate grams_used upfront BEFORE committing printer state
        parsed_grams: float | None = None
        grams_used = raw.get("grams_used")
        if grams_used is not None:
            if isinstance(grams_used, bool):
                raise ValueError("'grams_used' must be numeric")
            gv = float(grams_used)
            if not math.isfinite(gv) or gv < 0:
                raise ValueError("'grams_used' must be a non-negative finite number")
            if gv > 0:
                parsed_grams = gv

        batch_finished = False
        state_changed = False

        with self._lock:
            if pid not in self.printers and len(self.printers) >= MAX_PRINTERS:
                raise ValueError(f"Printer registry limit reached (max {MAX_PRINTERS})")
            prev_summary = dict(self._last_fleet_summary)
            existing = self.printers.get(pid)
            merged = _merge_preserved_secrets(dict(raw), existing) if existing else dict(raw)
            merged["id"] = pid
            merged["name"] = str(merged.get("name") or pid)[:64]
            merged["state"] = str(merged.get("state") or "idle").strip().lower()[:24]
            if "material" in merged and merged["material"] is not None:
                merged["material"] = str(merged["material"]).strip().upper()[:24]
            merged["updated_at"] = int(time.time())
            self.printers[pid] = merged

            new_summary = self._compute_fleet_summary_locked()
            state_changed = new_summary != prev_summary
            batch_finished = int(prev_summary.get("printing_count", 0)) > 0 and int(new_summary.get("printing_count", 0)) == 0
            self._last_fleet_summary = new_summary
            self._save_state_locked()
            safe_printer = redact_secrets(merged)

        restock_alert = None
        if parsed_grams is not None:
            restock_alert = self.record_material_usage(str(merged.get("material") or "OTHER"), parsed_grams)

        push_due = state_changed or self._last_hub_push_result.startswith("err")  # a message that got lost left the fan off
        hub_push = self._push_fleet_to_air_hub(new_summary) if push_due else "unchanged"
        batch_alert = self._check_batch_finished_air_safety() if batch_finished else None

        # Optional advisory AI briefing AFTER all deterministic actions have completed!
        if batch_finished and self.ai_supervisor_url:
            self.request_ai_briefing(
                {
                    "event": "batch_complete",
                    "fleet": new_summary,
                    "batch_alert": batch_alert,
                },
                trigger="batch_complete",
            )

        return {
            "printer": safe_printer,
            "fleet": new_summary,
            "air_hub_push": hub_push,
            "batch_alert": batch_alert,
            "restock_alert": restock_alert,
        }

    def list_printers(self) -> list[dict[str, Any]]:
        with self._lock:
            return [redact_secrets(self.printers[k]) for k in sorted(self.printers.keys())]

    def record_material_usage(self, material: str, grams: float) -> dict[str, Any] | None:
        """Accumulate grams used per material and trigger restock webhook every RESTOCK_INTERVAL_G."""
        if isinstance(grams, bool):
            raise ValueError("grams must be numeric")
        gv = float(grams)
        if not math.isfinite(gv) or gv <= 0:
            raise ValueError("grams must be a positive finite number")
        mat = normalize_material(material)
        triggered_bucket: int | None = None
        total_g = 0.0
        with self._lock:
            self.material_grams[mat] = round(self.material_grams.get(mat, 0.0) + gv, 2)
            total_g = self.material_grams[mat]
            new_bucket = int(total_g // self.restock_interval_g)
            prev_bucket = int(self._restock_buckets.get(mat, 0))
            if new_bucket > prev_bucket:
                self._restock_buckets[mat] = new_bucket
                triggered_bucket = new_bucket
            self._save_state_locked()

        if triggered_bucket is not None:
            return self._emit_alert(
                "material_restock",
                f"Filament restock threshold reached: {mat} cumulative usage is {total_g:.0f} g "
                f"(milestone #{triggered_bucket} x {self.restock_interval_g:.0f} g).",
                {
                    "material": mat,
                    "total_grams": total_g,
                    "milestone_g": round(triggered_bucket * self.restock_interval_g, 1),
                },
                webhook_url=self.restock_webhook_url,
            )
        return None

    # ------------------------------------------------------------------
    # Optional Local AI Supervisor Hook (Strictly Advisory / Fail-Safe)
    # ------------------------------------------------------------------

    def request_ai_briefing(self, context: dict[str, Any] | None = None, *, trigger: str = "manual") -> dict[str, Any]:
        """Query optional OpenAI-compatible local LLM (`llama-server`); never blocks hardware safety."""
        with self._lock:
            fleet_snap = dict(self._last_fleet_summary)
            streak_snap = self.failure_streak
            mat_snap = dict(self.material_grams)
            batch_snap = self._last_batch_alert
        ctx = context if context is not None else {
            "fleet": fleet_snap,
            "failure_streak": streak_snap,
            "material_grams": mat_snap,
            "last_batch_alert": batch_snap,
        }
        ctx_json = json.dumps(redact_secrets(ctx))
        if len(ctx_json.encode("utf-8")) > MAX_AI_CTX_BYTES:
            raise ValueError("AI briefing context exceeds 16 KB limit")
        deterministic_summary = (
            f"Fleet: {fleet_snap['printing_count']} printing / "
            f"{fleet_snap['online_count']} online, "
            f"paused/failed={fleet_snap['paused_or_failed']}, "
            f"failure_streak={streak_snap}/{self.streak_threshold}."
        )
        if not self.ai_supervisor_url:
            res = {
                "ok": False,
                "trigger": trigger,
                "error": "AI_SUPERVISOR_URL not configured",
                "deterministic_summary": deterministic_summary,
                "ts": int(time.time()),
            }
            with self._lock:
                self._last_ai_briefing = res
            return res

        url = self.ai_supervisor_url.rstrip("/")
        if not url.endswith("/chat/completions"):
            url = url + "/v1/chat/completions"

        req_payload = {
            "model": self.ai_supervisor_model,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a concise 3D print-lab supervisor. Summarize status and safety recommendations in <= 3 sentences.",
                },
                {
                    "role": "user",
                    "content": ctx_json,
                },
            ],
            "max_tokens": 160,
            "temperature": 0.2,
        }
        ok, code, txt = self._http_call(
            url,
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps(req_payload).encode("utf-8"),
            timeout=6.0,
        )
        if not ok:
            res = {
                "ok": False,
                "trigger": trigger,
                "error": f"AI supervisor unavailable (HTTP {code}): {txt[:160]}",
                "deterministic_summary": deterministic_summary,
                "ts": int(time.time()),
            }
            with self._lock:
                self._last_ai_briefing = res
            return res

        briefing_txt = ""
        try:
            parsed = json.loads(txt)
            choices = parsed.get("choices") or []
            if choices and isinstance(choices[0], dict):
                msg_obj = choices[0].get("message") or {}
                briefing_txt = str(msg_obj.get("content") or choices[0].get("text") or "").strip()[:1000]
        except ValueError:
            briefing_txt = txt[:400]

        res = {
            "ok": bool(briefing_txt),
            "trigger": trigger,
            "briefing": briefing_txt or deterministic_summary,
            "deterministic_summary": deterministic_summary,
            "ts": int(time.time()),
        }
        with self._lock:
            self._last_ai_briefing = res
        return res

    # ------------------------------------------------------------------
    # Deterministic Print Failure Evaluation & Gated Auto-Pause
    # ------------------------------------------------------------------

    def _trigger_printer_pause(self, reason: str) -> str:
        """Pause Moonraker or OctoPrint ONLY when `auto_pause` is explicitly enabled."""
        if not self.auto_pause:
            return "alert-only (AUTO_PAUSE=FALSE)"
        results: list[str] = []
        if self.moonraker_url:
            ok, code, txt = self._http_call(
                f"{self.moonraker_url}/printer/print/pause",
                method="POST",
                headers={"Content-Type": "application/json"},
                body=b"{}",
                timeout=5.0,
            )
            results.append(f"moonraker:HTTP {code}" if ok else f"moonraker:err({txt[:80]})")
        if self.octoprint_url:
            hdrs = {"Content-Type": "application/json"}
            if self.octoprint_api_key:
                hdrs["X-Api-Key"] = self.octoprint_api_key
            ok, code, txt = self._http_call(
                f"{self.octoprint_url}/api/job",
                method="POST",
                headers=hdrs,
                body=json.dumps({"command": "pause", "action": "pause"}).encode("utf-8"),
                timeout=5.0,
            )
            results.append(f"octoprint:HTTP {code}" if ok else f"octoprint:err({txt[:80]})")
        self._emit_alert("print_failure_pause", f"Deterministic auto-pause triggered: {reason}")
        return "; ".join(results) if results else "no printer URL configured"

    def evaluate_frame(self, raw_bytes: bytes, *, source: str = "upload") -> dict[str, Any]:
        with self._lock:
            prev = self._prev_bytes
            self._prev_bytes = raw_bytes[:8192]  # what _frame_diff_ratio looks at
        res = analyze_frame_bytes(
            raw_bytes,
            prev,
            model_path=self.model_path,
            threshold=self.score_threshold,
        )
        pause_called = False
        pause_detail = ""
        with self._lock:
            if res["is_failure"]:
                self.failure_streak += 1
            else:
                self.failure_streak = 0
                self._pause_latched = False
            streak = self.failure_streak
            # Latch once per failure episode so polling a paused bed doesn't trigger a 5s pause/alert/LLM storm
            should_pause = streak >= self.streak_threshold and not self._pause_latched
            if should_pause:
                self._pause_latched = True

        # Deterministic hardware safety ALWAYS executes unconditionally BEFORE any optional AI hook!
        if should_pause:
            pause_detail = self._trigger_printer_pause(
                f"failure streak {streak}/{self.streak_threshold} (score={res['score']})"
            )
            if self.auto_pause:
                pause_called = True
                with self._lock:
                    self.pause_triggered_count += 1
            with self._lock:
                self.last_pause_result = pause_detail

        ai_result = None
        if should_pause and self.ai_supervisor_url:
            # Advisory only: exceptions or timeouts NEVER affect deterministic pause outcome
            ai_result = self.request_ai_briefing(
                {"event": "print_failure", "score": res["score"], "streak": streak, "pause_triggered": pause_called},
                trigger="print_failure",
            )

        safe_src = redact_url(str(source or "upload"))[:128]
        record = {
            "ts": int(time.time()),
            "source": safe_src,
            **res,
            "failure_streak": streak,
            "streak_threshold": self.streak_threshold,
            "auto_pause_enabled": self.auto_pause,
            "pause_triggered": pause_called,
            "pause_detail": pause_detail,
            "ai_briefing": ai_result,
        }
        with self._lock:
            self.history.appendleft(record)
        return record

    def fetch_and_analyze_url(self, url: str) -> dict[str, Any]:
        ok_u, err_u = is_url_safe(url, allow_public=self.allow_public_urls)
        if not ok_u:
            raise ValueError(f"Camera URL rejected by SSRF guard: {err_u}")
        fetch_url, auth_header = split_basic_auth(url)
        req_headers = {"User-Agent": "PhoneCluster-PrintWatcher/2.0"}
        if auth_header:
            req_headers["Authorization"] = auth_header
        req = urllib.request.Request(fetch_url, headers=req_headers)
        with _DIRECT_HTTP_OPENER.open(req, timeout=8.0) as resp:
            raw = resp.read(MAX_SNAPSHOT_BYTES + 1)
            if len(raw) > MAX_SNAPSHOT_BYTES:
                raise ValueError("Snapshot exceeds 4 MB limit")
        return self.evaluate_frame(raw, source=redact_url(url))

    def start_background_poll(self) -> None:
        if not self.camera_url:
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._poll_loop, name="printfarm-watcher", daemon=True)
        self._thread.start()

    def stop_background_poll(self) -> None:
        self._stop.set()

    def _poll_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.fetch_and_analyze_url(self.camera_url)
                with self._lock:
                    self.last_error = ""
            except Exception as exc:
                with self._lock:
                    self.last_error = redact_url(str(exc))[:200]
            self._stop.wait(self.check_interval_sec)

    def status(self) -> dict[str, Any]:
        with self._lock:
            hist = list(self.history)
            return {
                "service": "printfarm-fleet-ai",
                "camera_url_configured": bool(self.camera_url),
                "moonraker_configured": bool(self.moonraker_url),
                "octoprint_configured": bool(self.octoprint_url),
                "air_quality_hub_configured": bool(self.air_quality_hub_url),
                "ai_supervisor_configured": bool(self.ai_supervisor_url),
                "auto_pause": self.auto_pause,
                "streak_threshold": self.streak_threshold,
                "score_threshold": self.score_threshold,
                "failure_streak": self.failure_streak,
                "pause_triggered_count": self.pause_triggered_count,
                "last_pause_result": self.last_pause_result,
                "last_error": self.last_error,
                "fleet": dict(self._last_fleet_summary),
                "printers": [redact_secrets(self.printers[k]) for k in sorted(self.printers.keys())],
                "material_grams": dict(self.material_grams),
                "restock_interval_g": self.restock_interval_g,
                "last_hub_push_result": self._last_hub_push_result,
                "last_batch_alert": self._last_batch_alert,
                "last_ai_briefing": self._last_ai_briefing,
                "alerts": list(self.alerts)[:25],
                "latest": hist[0] if hist else None,
                "history": hist[:50],
            }

    def render_html(self) -> str:
        st = self.status()
        latest = st["latest"] or {}
        badge = "ALERT" if latest.get("is_failure") else "OK"
        rows = "".join(
            f"<tr><td>{html.escape(time.strftime('%H:%M:%S', time.localtime(h['ts'])))}</td>"
            f"<td>{html.escape(str(h['score']))}</td>"
            f"<td>{'FAILURE' if h['is_failure'] else 'OK'}</td>"
            f"<td>{int(h['failure_streak'])}/{int(h['streak_threshold'])}</td>"
            f"<td>{html.escape(str(h.get('backend', '')))}</td>"
            f"<td>{html.escape(str(h.get('pause_detail', '') or '-'))}</td></tr>"
            for h in st["history"][:25]
        )
        mat_items = " · ".join(
            f"{html.escape(k)}: <strong>{v:.0f}g</strong>"
            for k, v in st["material_grams"].items()
        )
        fleet = st["fleet"]
        err_html = (
            f"<p style='color:#f85149;'>Last error: {html.escape(st['last_error'])}</p>"
            if st["last_error"]
            else ""
        )
        empty_row = "<tr><td colspan='6'>No frames analyzed yet.</td></tr>"
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>PhoneCluster Print Farm AI Failure Watcher &amp; Fleet Coordinator</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;}"
            "table{border-collapse:collapse;width:100%;margin-top:12px;}th,td{border:1px solid #30363d;padding:6px 10px;text-align:left;}"
            ".pill{display:inline-block;padding:3px 10px;border-radius:999px;background:#1f6feb;font-weight:700;}</style></head><body>"
            f"<h1>Print Farm AI Failure Watcher &amp; Fleet Coordinator <span class='pill'>{html.escape(badge)}</span></h1>"
            f"<p>Auto-Pause: <strong>{'ENABLED' if st['auto_pause'] else 'DISABLED (Alert-Only Safe Default)'}</strong> · "
            f"Streak: <strong>{int(st['failure_streak'])}/{int(st['streak_threshold'])}</strong> · "
            f"Pauses Triggered: <strong>{int(st['pause_triggered_count'])}</strong></p>"
            f"<p>Fleet: <strong>{int(fleet['printing_count'])} printing</strong> / {int(fleet['online_count'])} online · "
            f"Paused/Failed: <strong>{int(fleet['paused_or_failed'])}</strong> · "
            f"Active Materials: <strong>{html.escape(', '.join(fleet['active_materials']) or 'none')}</strong></p>"
            f"<p>Material Usage: {mat_items}</p>"
            f"{err_html}"
            "<p>API: <code>GET /api/status</code> · <code>POST /api/analyze</code> · "
            "<code>POST /api/printers</code> · <code>POST /api/materials/usage</code> · <code>POST /api/ai/briefing</code></p>"
            "<table><thead><tr><th>Time</th><th>Score</th><th>State</th><th>Streak</th><th>Backend</th><th>Action</th></tr></thead>"
            f"<tbody>{rows or empty_row}</tbody></table>"
            "</body></html>"
        )


# Backward-compatible class alias
PrintFarmWatcher = PrintFarmFleetAI


class _HardenedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(watcher: PrintFarmFleetAI, api_token: str | None = None) -> type[BaseHTTPRequestHandler]:
    write_token = resolve_api_token(api_token)

    class Handler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            self.request.settimeout(10.0)
            super().setup()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, ctype: str, raw: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", watcher.render_html().encode("utf-8"))
            elif path == "/api/status":
                self._send(HTTPStatus.OK, "application/json", json.dumps(watcher.status()).encode("utf-8"))
            elif path == "/api/printers":
                self._send(HTTPStatus.OK, "application/json", json.dumps({"printers": watcher.list_printers()}).encode("utf-8"))
            else:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path not in {"/api/analyze", "/api/printers", "/api/fleet/update", "/api/materials/usage", "/api/ai/briefing"}:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')
                return
            # Printer registration (URLs, API keys), fleet state, analysis and LLM calls: require the token.
            if not write_token:
                self._send(
                    HTTPStatus.FORBIDDEN,
                    "application/json",
                    b'{"error":"write API disabled: set APP_API_TOKEN (PhoneCluster generates it at deploy time)"}',
                )
                return
            if not bearer_matches(self.headers.get("Authorization"), write_token):
                self._send(
                    HTTPStatus.UNAUTHORIZED,
                    "application/json",
                    b'{"error":"unauthorized: send Authorization: Bearer <APP_API_TOKEN>"}',
                )
                return
            try:
                clen = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"invalid Content-Length"}')
                return
            if clen < 0:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"invalid Content-Length"}')
                return
            if clen > MAX_BODY_BYTES:
                self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "application/json", b'{"error":"payload exceeds 4 MB"}')
                return
            raw = self.rfile.read(clen) if clen > 0 else b""
            if len(raw) != clen:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"truncated body"}')
                return
            ct = (self.headers.get("Content-Type") or "").lower()
            try:
                if path == "/api/analyze":
                    if clen <= 0:
                        raise ValueError("Empty body")
                    if "application/json" in ct:
                        obj = json.loads(raw.decode("utf-8"))
                        if not isinstance(obj, dict):
                            raise ValueError("JSON body must be an object")
                        if obj.get("image_b64"):
                            img_bytes = base64.b64decode(str(obj["image_b64"]), validate=True)
                            res = watcher.evaluate_frame(img_bytes, source=str(obj.get("source") or "api-b64")[:128])
                        elif obj.get("url"):
                            res = watcher.fetch_and_analyze_url(str(obj["url"]))
                        else:
                            raise ValueError("Provide 'image_b64' or 'url'")
                    else:
                        res = watcher.evaluate_frame(raw, source="api-raw")
                elif path in {"/api/printers", "/api/fleet/update"}:
                    obj = json.loads(raw.decode("utf-8"))
                    res = watcher.update_printer(obj)
                elif path == "/api/materials/usage":
                    obj = json.loads(raw.decode("utf-8"))
                    if not isinstance(obj, dict) or "grams" not in obj or isinstance(obj["grams"], bool):
                        raise ValueError("Provide JSON object with numeric 'grams'")
                    alert = watcher.record_material_usage(str(obj.get("material") or "OTHER"), float(obj["grams"]))
                    with watcher._lock:
                        mat_snap = dict(watcher.material_grams)
                    res = {"material_grams": mat_snap, "restock_alert": alert}
                else:
                    obj = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                    res = watcher.request_ai_briefing(obj if isinstance(obj, dict) and obj else None, trigger="api")
            except (ValueError, KeyError, TypeError, urllib.error.URLError, http.client.HTTPException, OSError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", json.dumps({"error": redact_url(str(exc))}).encode("utf-8"))
                return
            self._send(HTTPStatus.OK, "application/json", json.dumps(res).encode("utf-8"))

    return Handler


def main() -> None:
    # In a container this is process 1, which ignores SIGTERM without a handler: stopping took 10 seconds.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    port = int(os.environ.get("PORT", "8180"))
    data_dir = Path(os.environ.get("DATA_DIR", "./data"))
    watcher = PrintFarmFleetAI(
        camera_url=os.environ.get("CAMERA_URL", ""),
        moonraker_url=os.environ.get("MOONRAKER_URL", ""),
        octoprint_url=os.environ.get("OCTOPRINT_URL", ""),
        octoprint_api_key=os.environ.get("OCTOPRINT_API_KEY", ""),
        mqtt_host=os.environ.get("MQTT_HOST") or os.environ.get("PHONECLUSTER_MQTT_HOST", ""),
        mqtt_port=int(os.environ.get("MQTT_PORT") or os.environ.get("PHONECLUSTER_MQTT_PORT", "1883")),
        mqtt_username=os.environ.get("MQTT_USERNAME") or os.environ.get("PHONECLUSTER_MQTT_USERNAME", ""),
        mqtt_password=os.environ.get("MQTT_PASSWORD") or os.environ.get("PHONECLUSTER_MQTT_PASSWORD", ""),
        air_quality_hub_token=os.environ.get("AIR_QUALITY_HUB_TOKEN", ""),
        model_path=os.environ.get("MODEL_PATH", ""),
        auto_pause=os.environ.get("AUTO_PAUSE", "FALSE").strip().upper() in {"1", "TRUE", "YES"},
        streak_threshold=int(os.environ.get("FAILURE_STREAK_THRESHOLD", "3")),
        score_threshold=float(os.environ.get("SCORE_THRESHOLD", "0.65")),
        check_interval_sec=float(os.environ.get("CHECK_INTERVAL_SEC", "5")),
        allow_public_urls=os.environ.get("ALLOW_PUBLIC_URLS", "FALSE").strip().upper() in {"1", "TRUE", "YES"},
        air_quality_hub_url=os.environ.get("AIR_QUALITY_HUB_URL", ""),
        ai_supervisor_url=os.environ.get("AI_SUPERVISOR_URL", "") or os.environ.get("PHONECLUSTER_LLAMA_API_URL", ""),
        ai_supervisor_model=os.environ.get("AI_SUPERVISOR_MODEL", "local-model"),
        restock_webhook_url=os.environ.get("RESTOCK_WEBHOOK_URL", ""),
        alert_webhook_url=os.environ.get("ALERT_WEBHOOK_URL", ""),
        restock_interval_g=float(os.environ.get("RESTOCK_INTERVAL_G", "1000")),
        data_dir=data_dir,
    )
    watcher.start_background_poll()
    if not resolve_api_token():
        print("WARN: APP_API_TOKEN is not set; the write API is disabled.", flush=True)
    srv = _HardenedHTTPServer(("0.0.0.0", port), make_handler(watcher))
    print(
        f"printfarm_fleet_ai listening on 0.0.0.0:{port} (AUTO_PAUSE={watcher.auto_pause}, air_hub={bool(watcher.air_quality_hub_url)})",
        flush=True,
    )
    try:
        srv.serve_forever(poll_interval=3600)  # requests wake it; the default wakes the phone twice a second
    except KeyboardInterrupt:
        pass
    finally:
        watcher.stop_background_poll()
        srv.server_close()


if __name__ == "__main__":
    main()
