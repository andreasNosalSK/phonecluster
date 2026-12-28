#!/usr/bin/env python3
"""PhoneCluster Universal Smart Print-Lab & Air-Quality Hub (`:8182` HTTP/REST/SSE/Prometheus + `:8183` TCP).

Zero-pip stdlib-only sensor fusion, proportional hysteresis ventilation control,
pluggable LAN device/actuator registry, mandatory sanitizer safety interlocks,
and bidirectional Home Assistant MQTT Discovery bridge.

Endpoints (`:8182`):
- `GET /`                             — Offline XSS-safe live control dashboard
- `GET /api/view`                     — What the dashboard shows (small, asked for every 5 s while the page is visible)
- `GET /api/status`                   — Full JSON telemetry, fusion, hysteresis & device state
- `GET /api/events`                   — Server-Sent Events (`text/event-stream`) live stream
- `GET /metrics`                      — Prometheus text exposition metrics
- `GET /api/thresholds` / `POST`      — Read/update live thresholds (`data/config.json`)
- `GET /api/devices` / `POST` / `DEL` — Pluggable device registry (`data/devices.json`, 0600, redacted)
- `POST /api/devices/<id>/sanitizer`  — Arm/disarm/start/stop air sanitizer (occupancy+armed interlock)
- `POST /api/override` / `DELETE`     — Manual override yield (default 20 min, hazard-overridable)
- `POST /api/ingest`                  — Multi-metric sensor ingestion
- `POST /api/fleet`                   — Live printer fleet state (`active_printers_count`, `active_materials`)
- `POST /api/occupancy`               — Room occupancy (`occupied` | `empty` | `unknown`)
- `GET /api/ha/discovery`             — Inspect generated Home Assistant MQTT Discovery payloads
- `GET /api/report?format=json|csv|md`— Lab report export
- `POST /api/logging`                 — Toggle persistent SQLite logging vs. RAM-only mode

TCP Stream & Control Socket (`:8183`, optional `TCP_PORT=0` to disable):
- Line commands: `STATUS`, `OVERRIDE <pct> [min]`, `AUTO`, `OCCUPANCY <state>`, `INGEST <json>`, `STREAM`, `PING`,
  `AUTH <token>`.

Auth: every write (HTTP `POST`/`DELETE`, TCP `OVERRIDE`/`AUTO`/`OCCUPANCY`/`INGEST`) requires the service
token `APP_API_TOKEN` (generated per cluster by the PhoneCluster Master; `pc apps credentials
air-quality-ai-guardian`), sent as `Authorization: Bearer <token>` or a prior TCP `AUTH <token>` line.
Without a configured token the write API stays disabled. Read-only pages, metrics and streams stay open.
"""

from __future__ import annotations

import collections
import hmac
import csv
import functools
import html
import http.client
import io
import ipaddress
import json
import math
import os
import re
import select
import signal
import socket
import sqlite3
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

MAX_BODY_BYTES = 128 * 1024
MAX_TCP_LINE_BYTES = 4096
TCP_WRITE_COMMANDS = frozenset({"OVERRIDE", "AUTO", "OCCUPANCY", "INGEST"})
MAX_TCP_CLIENTS = 32
MAX_SSE_CLIENTS = 32
MAX_ZONES = 64
MAX_DEVICES = 128
RETENTION_SEC = 7 * 86400
ANALYTICS_ROWS = 120  # readings behind the averages, the forecast and the graph
DB_FLUSH_SEC = 300.0  # readings go to the database in one write per 5 minutes, to spare the phone's flash
DB_ROW_SEC = 60.0  # one row per sensor and minute, more only while the air changes: a reading per second made 160 MB a week
FILTER_SAVE_HOURS = 6.0
TREND_MINUTES = 180
HA_STATE_REPEAT_SEC = 300.0  # an unchanged state goes to MQTT again after this long (the broker may have restarted)
HA_STATE_RETRY_SEC = 10.0
HA_STATE_MIN_SEC = 10.0  # mere measurements go to Home Assistant at most this often; decisions and alarms go at once
SANITIZER_OFF_RETRY_SEC = 10.0
COMMAND_RETRY_SEC = 10.0  # a device that does not answer gets the same command again this often, in a purge with every check
FAN_REPEAT_SEC = 300.0  # a fan controller that lost its power comes back switched off, and tells nobody
MQTT_PING_SEC = 45.0
SLOW_ANSWER_FACTOR = 3  # a device may take three times its timeout for a whole answer
MAX_CONNECTIONS = 64
MQTT_LOST_STOP_SEC = 60.0  # nobody can report over MQTT that somebody went in: an ozone or UV-C cycle ends
MQTT_RETRY_SEC = 5.0  # not longer: somebody may report over MQTT that the room is occupied
MAX_MQTT_PACKET = 256 * 1024
MQTT_AVAILABILITY_TOPIC = "phonecluster/aq/availability"
REDACTED_VALUE = "***REDACTED***"
FAN_DOWN_HOLD_SEC = 300.0  # the fan speeds up at once, and slows down when the higher speed was not needed for this long
AIRING_HIGH_SEC = 3600.0  # after a print that gives off fumes the fan goes on: the room still holds them, and the part gives off more
AIRING_LOW_SEC = 900.0  # after any other print
SILENT_SENSOR_SEC = 3600.0  # a sensor that fell silent counts with its last values for this long
FORGET_SENSOR_SEC = 86400.0
PRINT_HUB_SILENT_SEC = 12 * 3600.0  # prints go on without the print hub, so its last report counts for this long
LOST_PRINTER_SEC = 2 * 3600.0  # the same for a single printer that went offline while it printed
MAX_REPORT_INTERVAL_SEC = 3600.0

_DEVICE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_ZONE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")
_MQTT_TOPIC_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_MQTT_HOST_RE = re.compile(r"^[A-Za-z0-9\[][A-Za-z0-9._:\[\]-]{0,127}$")
_HA_ENTITY_RE = re.compile(r"^[a-z0-9_]{1,32}\.[a-z0-9_]{1,64}$")
_HA_ALLOWED_DOMAINS = frozenset({"fan", "switch", "humidifier", "light", "climate", "input_boolean", "script"})
_SAFE_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH"})
_TPL_TOKEN_RE = re.compile(r"\{([a-zA-Z0-9_]+)\}")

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

# All normalized numeric sensor metrics supported by the fusion engine
NUMERIC_METRICS: tuple[str, ...] = (
    # Particulate & gas
    "pm1_0",
    "pm2_5",
    "pm4_0",
    "pm10_0",
    "pmc0_5",
    "pmc1_0",
    "pmc2_5",
    "pmc4_0",
    "pmc10",
    "hcho_ppb",
    "hcho_ugm3",
    "tvoc_ppb",
    "voc_index",
    "voc_aqi_1_5",
    "nox_index",
    "co2_ppm",
    "eco2_ppm",
    "co_ppm",
    "ozone_ppb",
    # Environment & diagnostics
    "temp_c",
    "humidity_pct",
    "pressure_hpa",
    "sensor_pcb_temp_c",
    "enclosure_temp_c",
    "power_w",
)

_METRIC_ALIASES: dict[str, str] = {
    "pm25": "pm2_5",
    "pm2.5": "pm2_5",
    "pm10": "pm10_0",
    "pm1": "pm1_0",
    "pm4": "pm4_0",
    "hcho": "hcho_ppb",
    "formaldehyde_ppb": "hcho_ppb",
    "formaldehyde_ugm3": "hcho_ugm3",
    "tvoc": "tvoc_ppb",
    "voc_aqi": "voc_aqi_1_5",
    "aqi_1_5": "voc_aqi_1_5",
    "co2": "co2_ppm",
    "eco2": "eco2_ppm",
    "co": "co_ppm",
    "o3_ppb": "ozone_ppb",
    "ozone": "ozone_ppb",
    "temperature_c": "temp_c",
    "rh": "humidity_pct",
    "humidity": "humidity_pct",
    "pcb_temp_c": "sensor_pcb_temp_c",
}

_POLLUTANT_METRICS = frozenset(
    {
        "pm1_0",
        "pm2_5",
        "pm4_0",
        "pm10_0",
        "pmc0_5",
        "pmc1_0",
        "pmc2_5",
        "pmc4_0",
        "pmc10",
        "hcho_ppb",
        "hcho_ugm3",
        "tvoc_ppb",
        "voc_index",
        "voc_aqi_1_5",
        "nox_index",
        "co2_ppm",
        "eco2_ppm",
        "co_ppm",
        "ozone_ppb",
    }
)

# A sensor with a loose wire reports values like -273.15 or -127 degrees, or a huge number.
CELSIUS_RANGE = (-100.0, 300.0)
MAX_METRIC_VALUE = 1e7

HIGH_VOC_MATERIALS = frozenset({
    "ABS", "ASA", "RESIN", "NYLON", "PC", "POLYCARBONATE", "HIPS", "PA", "PAHT", "PPA", "PPS", "PPSU", "PSU", "PEEK", "PEKK",
    "PEI", "ULTEM", "POM",
})
_NYLON_RE = re.compile(r"PA(?:6|11|12|46|66|612)+")
VALID_OCCUPANCY = frozenset({"occupied", "empty", "unknown"})
VALID_DEVICE_TYPES = frozenset({"pwm_fan", "slow_pwm_fan", "air_purifier", "air_sanitizer", "wled_hud"})
VALID_TRANSPORTS = frozenset({"mqtt", "http_rest", "homeassistant", "tuya_bridge"})
VALID_SANITIZER_TYPES = frozenset({"hepa_uvc_enclosed", "ionizer", "ozone_open", "uvc_open"})
OPEN_HAZARD_SANITIZER_TYPES = frozenset({"ozone_open", "uvc_open"})

DEFAULT_THRESHOLDS: dict[str, float] = {
    "hcho_ppb": 80.0,
    "tvoc_ppb": 500.0,
    "co2_ppm": 1200.0,
    "pm2_5": 35.0,
    "pm10_0": 75.0,
    "chemical_fume_ppm": 450.0,
    "voc_aqi": 3.0,
    "voc_index": 350.0,
    "co_ppm": 35.0,
    "ozone_ppb": 70.0,
    "stale_timeout_sec": 300.0,
    "manual_override_minutes": 20.0,
    "moisture_rh_pct": 55.0,
    "moisture_abs_gm3": 12.5,
    "pcb_delta_warn_c": 4.0,
    "pcb_heat_soak_min": 15.0,
}

# WLED 4-state visual lighting palettes & speeds
WLED_STATE_PROFILES: dict[str, dict[str, Any]] = {
    "clean": {"name": "Ocean", "pal": 9, "fx": 2, "sx": 40, "bri": 128, "col": [[0, 140, 255]]},
    "printing": {"name": "Aurora", "pal": 50, "fx": 38, "sx": 100, "bri": 160, "col": [[0, 220, 140]]},
    "paused_failed": {"name": "Sunset", "pal": 13, "fx": 2, "sx": 160, "bri": 200, "col": [[255, 120, 20]]},
    "fume_alert": {"name": "Lava", "pal": 8, "fx": 1, "sx": 200, "bri": 255, "col": [[255, 20, 0]]},
}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Hard-block HTTP redirects so SSRF validation and Authorization headers can never be bypassed."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise urllib.error.URLError(f"HTTP redirect blocked by SSRF guard ({code})")


class _LimitedReader(io.RawIOBase):
    """What a device answers. A timeout of a socket starts anew with every byte: a printer or camera that sends one byte
    now and then would keep a thread for ever. So the whole answer gets a limit as well."""

    def __init__(self, sock: Any) -> None:
        super().__init__()
        self._sock = sock
        self._raw = sock.makefile("rb", buffering=0)
        self._pause = sock.gettimeout()
        self._until = time.monotonic() + self._pause * SLOW_ANSWER_FACTOR if self._pause else None

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> Any:
        if self._until is not None:
            left = self._until - time.monotonic()
            if left <= 0:
                raise socket.timeout("the device answers too slowly")
            self._sock.settimeout(min(self._pause, left))
        return self._raw.readinto(buffer)

    def close(self) -> None:
        if not self.closed:
            self._raw.close()
        super().close()


class _LimitedResponse(http.client.HTTPResponse):
    def __init__(self, sock: Any, *args: Any, **kwargs: Any) -> None:
        super().__init__(sock, *args, **kwargs)
        self.fp.close()
        self.fp = io.BufferedReader(_LimitedReader(sock))


class _LimitedAnswers:
    def do_open(self, http_class: Any, req: Any, **kwargs: Any) -> Any:
        def connection(*args: Any, **options: Any) -> Any:
            conn = http_class(*args, **options)
            conn.response_class = _LimitedResponse
            return conn

        return super().do_open(connection, req, **kwargs)  # type: ignore[misc]


class _DeviceHTTPHandler(_LimitedAnswers, urllib.request.HTTPHandler):
    pass


class _DeviceHTTPSHandler(_LimitedAnswers, urllib.request.HTTPSHandler):
    pass


_DIRECT_HTTP_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirectHandler(), _DeviceHTTPHandler(), _DeviceHTTPSHandler()
)

_DISALLOWED_V4_NETS = (
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local / Cloud IMDS
    ipaddress.IPv4Network("100.64.0.0/10"),   # CGNAT / Alibaba IMDS
    ipaddress.IPv4Network("192.0.0.0/24"),    # IETF protocol assignments
    ipaddress.IPv4Network("198.18.0.0/15"),   # Benchmark
    ipaddress.IPv4Network("240.0.0.0/4"),     # Reserved + 255.255.255.255 broadcast
)
_RFC1918_V4_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
)
_DISALLOWED_V6_NETS = (
    ipaddress.IPv6Network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
)
_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")


def _check_resolved_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_public: bool) -> tuple[bool, str]:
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


def is_lan_url_safe(raw_url: str, *, allow_public: bool = False) -> tuple[bool, str]:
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
        ok_ip, err_ip = _check_resolved_ip(addr, allow_public=allow_public)
        if not ok_ip:
            return False, err_ip
    return True, ""


@functools.lru_cache(maxsize=512)
def _is_sensitive_key(key: str) -> bool:
    lk = key.strip().lower().replace("-", "_")
    return any(tok in lk for tok in _SENSITIVE_KEY_TOKENS)


def redact_url(raw_url: str) -> str:
    """Scrub embedded userinfo (`user:pass@`) and sensitive query params from URLs."""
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
            redacted_q = [
                (k, REDACTED_VALUE if _is_sensitive_key(k) else v)
                for k, v in q_pairs
            ]
            query = urllib.parse.urlencode(redacted_q)
        return urllib.parse.urlunsplit((p.scheme, netloc, p.path, query, p.fragment))
    except ValueError:
        return s


def redact_secrets(obj: Any) -> Any:
    """Recursively redact tokens, API keys, local_keys, access_codes, URL credentials, and passwords."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if isinstance(k, str) and _is_sensitive_key(k):
                out[k] = REDACTED_VALUE if (v is not None and str(v) != "") else ""
            elif isinstance(v, str) and ("://" in v):
                out[k] = redact_url(v)
            else:
                out[k] = redact_secrets(v)
        return out
    if isinstance(obj, list):
        return [redact_secrets(x) for x in obj]
    return obj


def steady_clock() -> Callable[[], float]:
    """Seconds that go on evenly, also when the system clock is corrected: a Pi has the wrong time after a power cut."""
    source = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)  # BOOTTIME also counts while a phone sleeps
    offset = time.time() - time.clock_gettime(source)
    return lambda: offset + time.clock_gettime(source)


def _zone_name(raw: Any) -> str:
    name = str(raw).strip()[:48]
    return name if _ZONE_ID_RE.fullmatch(name) else re.sub(r"[^A-Za-z0-9._-]", "_", name)[:48] or "default"


def _validate_mqtt_topic(topic: str, *, allow_internal: bool = False) -> str:
    t = str(topic or "").strip()
    if not _MQTT_TOPIC_RE.fullmatch(t) or "+" in t or "#" in t or "\x00" in t or t.startswith(("-", "$")):
        raise ValueError(f"Unsafe MQTT topic: {topic!r}")
    if not allow_internal and (t.startswith("phonecluster/aq/cmd") or t.startswith("homeassistant/")):
        raise ValueError(f"Device MQTT topic cannot target reserved control prefix: {topic!r}")
    return t


def _validate_mqtt_host(host: str) -> str:
    h = str(host or "").strip()
    if not h:
        return ""
    if h.startswith("-") or not _MQTT_HOST_RE.fullmatch(h):
        return ""
    return h


def _safe_render_template(tmpl: str, ctx: dict[str, Any]) -> str:
    bounded = str(tmpl or "")[:512]

    def _repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in ctx:
            return str(ctx[key])[:128]
        return match.group(0)

    return _TPL_TOKEN_RE.sub(_repl, bounded)


def _url_origin(raw_url: str) -> tuple[str, str, int]:
    p = urllib.parse.urlsplit(str(raw_url or "").strip())
    scheme = p.scheme.lower()
    host = (p.hostname or "").strip().lower().rstrip(".")
    port = p.port or (443 if scheme == "https" else 80)
    return scheme, host, int(port)


def _merge_preserved_secrets(new_obj: Any, old_obj: Any) -> Any:
    """When updating a device, preserve existing secrets if caller submitted REDACTED_VALUE."""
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


def _mqtt_text(value: str) -> bytes:
    raw = value.encode("utf-8")
    return len(raw).to_bytes(2, "big") + raw


def _mqtt_packet(kind: int, body: bytes) -> bytes:
    size, head = len(body), bytearray([kind])
    while True:
        size, digit = divmod(size, 128)
        head.append(digit | (0x80 if size else 0))
        if not size:
            return bytes(head) + body


def mqtt_publish_direct(host: str, port: int, username: str, password: str, topic: str, payload: bytes) -> None:
    """One message over a connection of its own, which fails when the broker does not answer now."""
    hello = _mqtt_text("MQTT") + bytes([4, 0xC2 if username and password else 0x02]) + (30).to_bytes(2, "big")
    hello += _mqtt_text(f"pc-{os.getpid()}-{time.time_ns() % 10**9}")
    if username and password:
        hello += _mqtt_text(username) + _mqtt_text(password)
    with socket.create_connection((host, port), timeout=4.0) as sock:
        sock.sendall(_mqtt_packet(0x10, hello))
        reply = b""
        while len(reply) < 4:
            chunk = sock.recv(4 - len(reply))
            if not chunk:
                raise OSError("the MQTT broker closed the connection")
            reply += chunk
        if reply[0] != 0x20 or reply[3] != 0:
            raise OSError(f"the MQTT broker refused the login (code {reply[3]})")
        sock.sendall(_mqtt_packet(0x30, _mqtt_text(topic) + payload) + b"\xe0\x00")


class MqttLink:
    """One lasting MQTT 3.1.1 connection at QoS 0, for sending and receiving, without `mosquitto_sub`.

    When it breaks, the broker itself announces "offline" on `will_topic`, so that Home Assistant shows no old values.
    Callbacks run in the thread of this link.
    """

    def __init__(
        self, host: str, port: int, username: str, password: str, *, topics: tuple[str, ...], will_topic: str,
        on_message: Callable[[str, str, bool], None], on_connect: Callable[[], None],
        on_lost: Callable[[], None],
    ) -> None:
        self._address = (host, port)
        self._login = (username, password) if username and password else None
        self._topics = topics
        self._will_topic = will_topic
        self._on_message = on_message
        self._on_connect = on_connect
        self._on_lost = on_lost
        self._stop = threading.Event()
        self._send_lock = threading.Lock()
        self._sock: socket.socket | None = None  # only while the broker has accepted the login
        self._next_ping = 0.0
        self._problem = ""
        self._skip = 0  # bytes left of a message that is too large
        self._thread = threading.Thread(target=self._run, name="airq-mqtt", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        if not self._stop.is_set():
            self.publish(self._will_topic, "offline", retain=True)
            self._stop.set()
            self._send(b"\xe0\x00")
            self._hang_up()
        if self._thread.is_alive() and self._thread is not threading.current_thread():
            self._thread.join(timeout=2.0)

    def publish(self, topic: str, payload: str, *, retain: bool = False) -> bool:
        return self._send(_mqtt_packet(0x31 if retain else 0x30, _mqtt_text(topic) + payload.encode("utf-8")))

    def _send(self, packet: bytes) -> bool:
        with self._send_lock:
            if self._sock is None:
                return False
            try:
                self._sock.sendall(packet)
            except OSError:
                self._sock = self._shut(self._sock)
                return False
            self._next_ping = time.monotonic() + MQTT_PING_SEC
            return True

    @staticmethod
    def _shut(sock: socket.socket) -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)  # wakes the thread that waits for messages; that one closes it
        except OSError:
            pass

    def _hang_up(self) -> None:
        with self._send_lock:
            if self._sock is not None:
                self._sock = self._shut(self._sock)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self._session()
                problem = "the broker closed the connection"
            except (OSError, ValueError) as exc:
                problem = str(exc) or type(exc).__name__
            except Exception as exc:  # one odd message must not end the link for good
                problem = type(exc).__name__
            if self._stop.is_set():
                break
            if problem != self._problem:
                print(f"WARN: MQTT: {problem}; trying again", flush=True)
                self._problem = problem
            self._stop.wait(MQTT_RETRY_SEC)

    def _session(self) -> None:
        with socket.create_connection(self._address, timeout=5.0) as sock:
            flags = 0x26 | (0xC0 if self._login else 0)  # clean session, retained last will
            hello = _mqtt_text("MQTT") + bytes([4, flags]) + (60).to_bytes(2, "big") + _mqtt_text(f"pc-air-{os.getpid()}-{time.time_ns() % 10**9}")
            hello += _mqtt_text(self._will_topic) + _mqtt_text("offline")
            for part in self._login or ():
                hello += _mqtt_text(part)
            sock.sendall(_mqtt_packet(0x10, hello))
            buf, self._skip = bytearray(), 0
            deadline = time.monotonic() + 5.0
            while len(buf) < 4:
                self._receive(sock, buf, max(0.01, deadline - time.monotonic()))
                if time.monotonic() > deadline:
                    raise OSError("the broker does not answer")
            if buf[0] != 0x20 or buf[3] != 0:
                raise OSError(f"the broker refused the login (code {buf[3]})")
            del buf[:4]
            sock.sendall(_mqtt_packet(0x82, b"\x00\x01" + b"".join(_mqtt_text(t) + b"\x00" for t in self._topics)))
            with self._send_lock:
                self._sock = sock
                self._next_ping = time.monotonic() + MQTT_PING_SEC
            try:
                if self._stop.is_set():
                    return
                self._problem = ""
                self._on_connect()
                self._listen(sock, buf)
            finally:
                self._hang_up()
                self._on_lost()

    @staticmethod
    def _receive(sock: socket.socket, buf: bytearray, timeout: float) -> bool:
        if not select.select([sock], [], [], timeout)[0]:
            return False
        chunk = sock.recv(16384)
        if not chunk:
            raise OSError("the broker closed the connection")
        buf += chunk
        return True

    def _listen(self, sock: socket.socket, buf: bytearray) -> None:
        heard = time.monotonic()
        while not self._stop.is_set():
            self._take_packets(buf)
            now = time.monotonic()
            if now - heard > 2 * MQTT_PING_SEC:
                raise OSError("the broker fell silent")
            if now >= self._next_ping:
                self._send(b"\xc0\x00")
            if self._receive(sock, buf, max(0.01, self._next_ping - time.monotonic())):
                heard = time.monotonic()
            elif time.monotonic() - heard >= MQTT_PING_SEC - 1.0:
                self._send(b"\xc0\x00")  # we sent a lot and heard nothing: ask for an answer

    def _take_packets(self, buf: bytearray) -> None:
        if self._skip:
            passed = min(self._skip, len(buf))
            del buf[:passed]
            self._skip -= passed
        while len(buf) >= 2:
            size, at = 0, 1
            while True:
                if at >= len(buf):
                    return
                size |= (buf[at] & 0x7F) << (7 * (at - 1))
                at += 1
                if not buf[at - 1] & 0x80:
                    break
                if at > 4:
                    raise OSError("the broker sent something that is not MQTT")
            if size > MAX_MQTT_PACKET:  # let it pass by: a retained one would come again at every new connection
                self._skip = max(0, at + size - len(buf))
                del buf[:at + size]
                continue
            if len(buf) < at + size:
                return
            kind, body = buf[0], bytes(buf[at:at + size])
            del buf[:at + size]
            if kind & 0xF0 == 0x30 and len(body) >= 2:
                end = 2 + int.from_bytes(body[:2], "big") + (2 if kind & 0x06 else 0)
                topic = body[2:2 + int.from_bytes(body[:2], "big")].decode("utf-8", errors="replace")
                self._on_message(topic, body[end:].decode("utf-8", errors="replace").strip(), bool(kind & 1))
            elif kind == 0x90 and 0x80 in body[2:]:
                print("WARN: MQTT: the broker does not let this login read the sensor topics", flush=True)


def compute_aqi(pm25: float, voc_index: float, co2_ppm: float) -> int:
    """Compute composite indoor AQI (0..500) combining PM2.5 EPA scale, VOC index, and CO2."""
    p = max(0.0, float(pm25))
    if p <= 12.0:
        pm_aqi = (p / 12.0) * 50.0
    elif p <= 35.4:
        pm_aqi = 50.0 + ((p - 12.0) / 23.4) * 50.0
    elif p <= 55.4:
        pm_aqi = 100.0 + ((p - 35.4) / 20.0) * 50.0
    elif p <= 150.4:
        pm_aqi = 150.0 + ((p - 55.4) / 95.0) * 50.0
    else:
        pm_aqi = min(500.0, 200.0 + ((p - 150.4) / 100.0) * 100.0)
    voc_aqi = max(0.0, (float(voc_index) - 100.0) * 0.75)
    co2_aqi = max(0.0, (float(co2_ppm) - 800.0) * 0.12)
    return int(round(min(500.0, max(pm_aqi, voc_aqi, co2_aqi))))


def compute_dew_point_c(temp_c: float, humidity_pct: float) -> float:
    """Compute dew point (°C) via Magnus formula (Alduchov-Eskridge constants)."""
    rh = max(0.5, min(100.0, float(humidity_pct)))
    t = float(temp_c)
    a = 17.625
    b = 243.04
    gamma = math.log(rh / 100.0) + (a * t) / (b + t)
    return round((b * gamma) / (a - gamma), 2)


def compute_absolute_humidity_gm3(temp_c: float, humidity_pct: float) -> float:
    """Compute absolute humidity (g/m³) from temperature (°C) and relative humidity (%)."""
    rh = max(0.0, min(100.0, float(humidity_pct)))
    t = float(temp_c)
    sat_vp = 6.112 * math.exp((17.67 * t) / (t + 243.5))
    ah = (sat_vp * rh * 2.1674) / (273.15 + t)
    return round(max(0.0, ah), 2)


def compute_derived_metrics(metrics: dict[str, float]) -> dict[str, float | None]:
    """Compute fused derived metrics cleanly; gracefully returns None when inputs are missing."""
    eco2 = metrics.get("eco2_ppm")
    co2 = metrics.get("co2_ppm")
    chem_fume: float | None = None
    if eco2 is not None and co2 is not None:
        chem_fume = round(max(0.0, float(eco2) - float(co2)), 1)

    temp_c = metrics.get("temp_c")
    rh = metrics.get("humidity_pct")
    dew_pt: float | None = None
    abs_hum: float | None = None
    if temp_c is not None and rh is not None:
        dew_pt = compute_dew_point_c(temp_c, rh)
        abs_hum = compute_absolute_humidity_gm3(temp_c, rh)

    pcb_temp = metrics.get("sensor_pcb_temp_c")
    pcb_delta: float | None = None
    if pcb_temp is not None and temp_c is not None:
        pcb_delta = round(float(pcb_temp) - float(temp_c), 2)

    return {
        "chemical_fume_anomaly_ppm": chem_fume,
        "dew_point_c": dew_pt,
        "absolute_humidity_gm3": abs_hum,
        "pcb_thermal_delta_c": pcb_delta,
    }


def compute_severity_and_dominant(
    metrics: dict[str, float],
    derived: dict[str, float | None],
    thresholds: dict[str, float],
) -> tuple[float, float, str, dict[str, float]]:
    """Compute normalized multi-pollutant severity (0.00-1.00+) and identify dominant pollutant."""
    ratios: dict[str, tuple[float, str]] = {}

    hcho_ratio = 0.0
    if "hcho_ppb" in metrics:
        val = max(0.0, metrics["hcho_ppb"])
        hcho_ratio = val / max(1.0, float(thresholds.get("hcho_ppb", 80.0)))
        ratios["hcho_ppb"] = (hcho_ratio, f"Formaldehyde ({val:.0f} ppb)")

    if "tvoc_ppb" in metrics:
        val = max(0.0, metrics["tvoc_ppb"])
        r = val / max(1.0, float(thresholds.get("tvoc_ppb", 500.0)))
        ratios["tvoc_ppb"] = (r, f"TVOC ({val:.0f} ppb)")

    if "co2_ppm" in metrics:
        val = max(0.0, metrics["co2_ppm"])
        thr = max(500.0, float(thresholds.get("co2_ppm", 1200.0)))
        r = max(0.0, val - 400.0) / max(100.0, thr - 400.0)
        ratios["co2_ppm"] = (r, f"CO2 ({val:.0f} ppm)")

    if "pm2_5" in metrics:
        val = max(0.0, metrics["pm2_5"])
        r = val / max(1.0, float(thresholds.get("pm2_5", 35.0)))
        ratios["pm2_5"] = (r, f"PM2.5 ({val:.1f} µg/m³)")

    if "pm10_0" in metrics:
        val = max(0.0, metrics["pm10_0"])
        r = val / max(1.0, float(thresholds.get("pm10_0", 75.0)))
        ratios["pm10_0"] = (r, f"PM10 ({val:.1f} µg/m³)")

    chem = derived.get("chemical_fume_anomaly_ppm")
    if chem is not None:
        r = max(0.0, float(chem)) / max(1.0, float(thresholds.get("chemical_fume_ppm", 450.0)))
        ratios["chemical_fume_ppm"] = (r, f"Chemical Fumes ({float(chem):.0f} ppm)")

    if "voc_aqi_1_5" in metrics:
        val = max(1.0, metrics["voc_aqi_1_5"])
        thr = max(2.0, float(thresholds.get("voc_aqi", 3.0)))
        r = max(0.0, val - 1.0) / max(0.5, thr - 1.0)
        ratios["voc_aqi"] = (r, f"VOC AQI ({val:.1f}/5)")

    if "voc_index" in metrics:
        val = max(0.0, metrics["voc_index"])
        thr = max(150.0, float(thresholds.get("voc_index", 350.0)))
        r = max(0.0, val - 100.0) / max(50.0, thr - 100.0)
        ratios["voc_index"] = (r, f"VOC Index ({val:.0f})")

    if "co_ppm" in metrics:
        val = max(0.0, metrics["co_ppm"])
        r = val / max(1.0, float(thresholds.get("co_ppm", 35.0)))
        ratios["co_ppm"] = (r, f"CO ({val:.1f} ppm)")

    if "ozone_ppb" in metrics:
        val = max(0.0, metrics["ozone_ppb"])
        r = val / max(1.0, float(thresholds.get("ozone_ppb", 70.0)))
        ratios["ozone_ppb"] = (r, f"Ozone ({val:.0f} ppb)")

    if not ratios:
        return 0.0, 0.0, "None (Waiting for sensors)", {}

    dom_key = max(ratios.keys(), key=lambda k: ratios[k][0])
    sev, dom_label = ratios[dom_key]
    if sev < 0.08:
        dom_label = "None (Clean Air)"
    return round(sev, 3), round(hcho_ratio, 3), dom_label, {k: round(v[0], 3) for k, v in ratios.items()}


def gives_off_fumes(material: str) -> bool:
    """ABS, ASA, nylon and the like, also as "ABS-CF", "PA6-GF", "PC BLEND" or "GENERIC ASA"."""
    words = re.split(r"[^A-Z0-9]+", str(material).upper())
    return any(w in HIGH_VOC_MATERIALS or _NYLON_RE.fullmatch(w) for w in words)


def stepped_hysteresis_target(
    prev_pct: int,
    severity: float,
    hcho_ratio: float,
    *,
    active_printers: int = 0,
    active_materials: list[str] | None = None,
) -> int:
    """Compute stepped extraction fan percentage (0/20/40/60/80/100) with hysteresis deadbands."""
    has_printers = int(active_printers) >= 1
    high_voc_active = has_printers and any(gives_off_fumes(m) for m in active_materials or [])
    floor_pct = 40 if high_voc_active else (20 if has_printers else 0)

    # Step-up target
    if severity >= 1.00 or hcho_ratio >= 1.00:
        up_pct = 100
    elif severity >= 0.80:
        up_pct = 80
    elif severity >= 0.60:
        up_pct = 60
    elif severity >= 0.42:
        up_pct = 40
    elif severity >= 0.25 or has_printers:
        up_pct = 20
    else:
        up_pct = 0

    up_pct = max(up_pct, floor_pct)

    # If severity drives us upward (or equal), move immediately
    if up_pct >= prev_pct:
        return up_pct

    # Otherwise apply step-down release thresholds (hysteresis deadband)
    if prev_pct >= 100 and (severity >= 0.88 or hcho_ratio >= 0.85):
        return 100
    if prev_pct >= 80 and severity >= 0.68:
        return max(80, floor_pct)
    if prev_pct >= 60 and severity >= 0.48:
        return max(60, floor_pct)
    if prev_pct >= 40 and severity >= 0.30:
        return max(40, floor_pct)
    if prev_pct >= 20 and (severity >= 0.15 or has_printers):
        return max(20, floor_pct)
    return max(0, floor_pct)


def purifier_mode_for_pct(target_pct: int) -> str:
    if target_pct <= 0:
        return "off"
    if target_pct <= 20:
        return "sleep"
    if target_pct <= 40:
        return "low"
    if target_pct <= 60:
        return "medium"
    if target_pct <= 80:
        return "high"
    return "turbo"


def stepped_fan_level_for_pct(target_pct: int) -> str:
    if target_pct <= 0:
        return "OFF"
    if target_pct <= 50:
        return "LOW"
    return "HIGH"


# What the page shows of the measurements: name, unit, decimals, and the rating that belongs to it.
PAGE_METRICS: tuple[tuple[str, str, str, int, str], ...] = (
    ("tvoc_ppb", "TVOC (fumes)", "ppb", 0, "tvoc_ppb"),
    ("voc_index", "VOC index (fumes)", "", 0, "voc_index"),
    ("voc_aqi_1_5", "VOC rating (fumes)", "of 5", 1, "voc_aqi"),
    ("hcho_ppb", "Formaldehyde", "ppb", 0, "hcho_ppb"),
    ("pm2_5", "Fine dust PM2.5", "\u00b5g/m\u00b3", 1, "pm2_5"),
    ("pm10_0", "Dust PM10", "\u00b5g/m\u00b3", 1, "pm10_0"),
    ("ozone_ppb", "Ozone", "ppb", 0, "ozone_ppb"),
    ("co_ppm", "Carbon monoxide", "ppm", 1, "co_ppm"),
    ("co2_ppm", "CO2", "ppm", 0, "co2_ppm"),
    ("temp_c", "Room temperature", "\u00b0C", 1, ""),
    ("humidity_pct", "Humidity", "%", 0, ""),
    ("enclosure_temp_c", "Enclosure temperature", "\u00b0C", 1, ""),
)

_PAGE_CSP = (
    "default-src 'none'; connect-src 'self'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "base-uri 'none'; form-action 'none'"
)
_PAGE_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Print room air</title>
<link rel="icon" href="data:,">
<noscript><meta http-equiv="refresh" content="30"></noscript>
<style>
:root{--bg:#0b0f14;--panel:#131922;--line:#3b4a61;--text:#e6edf3;--muted:#a3adb8;--link:#79c0ff;--ok:#7ee787;--warn:#f2cc60;--bad:#ff9a92;--fan:#79c0ff;}
*{box-sizing:border-box;}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:16px;line-height:1.45;background:var(--bg);color:var(--text);}
main{max-width:860px;margin:0 auto;padding:12px;display:grid;gap:12px;grid-template-columns:minmax(0,1fr);}
h1{font-size:1rem;margin:4px 0 0;color:var(--muted);font-weight:600;}
h2{font-size:1.05rem;margin:0 0 8px;}
p{margin:0;overflow-wrap:anywhere;}
section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;}
#answer{border-width:2px;border-left-width:8px;}
#answer.yes{border-color:var(--ok);}#answer.no{border-color:var(--bad);}#answer.unknown{border-color:var(--warn);}
#word{font-size:clamp(1.5rem,7vw,2.2rem);font-weight:750;line-height:1.2;}
.yes #word{color:var(--ok);}.no #word{color:var(--bad);}.unknown #word{color:var(--warn);}
#why{margin-top:4px;}
.small{color:var(--muted);font-size:.875rem;}
.big{font-size:1.5rem;font-weight:700;}
ul{list-style:none;margin:0;padding:0;}
li{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 12px;padding:8px 0;border-top:1px solid var(--line);}
li:first-child{border-top:0;padding-top:0;}
li>*{overflow-wrap:anywhere;}
.val{font-weight:650;text-align:right;}
.note{grid-column:1/-1;}
.bar{grid-column:1/-1;height:8px;border-radius:4px;border:1px solid var(--line);overflow:hidden;}
.bar i{display:block;height:100%;width:0;background:var(--ok);}
.bar i.warn{background:var(--warn);}.bar i.bad{background:var(--bad);}
.badtext{color:var(--bad);}.warntext{color:var(--warn);}
svg{display:block;width:100%;height:120px;margin:6px 0;}
svg text{fill:var(--muted);font-size:12px;}
.key{display:inline-block;width:18px;height:0;border-top:3px solid var(--ok);vertical-align:middle;margin-right:6px;}
.key.fan{border-top-style:dashed;border-color:var(--fan);}
.keys span{margin-right:16px;white-space:nowrap;}
summary{cursor:pointer;padding:10px 0;min-height:44px;}
a{color:var(--link);display:inline-block;padding:11px 12px 11px 0;}
summary:focus-visible,a:focus-visible{outline:3px solid var(--link);outline-offset:2px;border-radius:4px;}
[hidden]{display:none!important;}
@media (min-width:700px){main{grid-template-columns:repeat(2,minmax(0,1fr));align-items:start;}h1,#answer,#trend,#more{grid-column:1/-1;}}
@media (prefers-reduced-motion:no-preference){.bar i{transition:width .4s;}}
@media (forced-colors:active){.bar i{background:CanvasText;forced-color-adjust:none;}}
</style>
</head>
<body>
<main>
<h1>Print room air</h1>
<section id="answer" class="%%ANSWER%%" role="status"><p id="word">%%WORD%%</p><p id="why">%%WHY%%</p></section>
<section><h2>Exhaust fan</h2><p class="big" id="fan">%%FAN%%</p><p id="advice">%%ADVICE%%</p><p class="small" id="prints"></p></section>
<section><h2>Measurements</h2><ul id="values"></ul><p class="small" id="novalues" hidden>No sensor reports now.</p><p class="warntext" id="moisture" hidden>The air is damp: keep filament in a dry box.</p></section>
<section id="trend"><h2>The last three hours</h2>
<svg viewBox="0 0 600 120" preserveAspectRatio="none" role="img" aria-labelledby="trendtext">
<line x1="0" x2="600" y1="24" y2="24" stroke="#ff9a92" stroke-width="1" vector-effect="non-scaling-stroke"/>
<polyline id="airline" fill="none" stroke="#7ee787" stroke-width="2" vector-effect="non-scaling-stroke"/>
<polyline id="fanline" fill="none" stroke="#79c0ff" stroke-width="2" stroke-dasharray="6 4" vector-effect="non-scaling-stroke"/></svg>
<p class="small keys"><span><i class="key"></i>Air, compared to the limit (red line)</span> <span><i class="key fan"></i>Fan</span></p>
<p class="small" id="trendtext"></p></section>
<section id="sensorbox" hidden><h2>Sensors</h2><ul id="sensors"></ul></section>
<section id="devicebox" hidden><h2>Devices</h2><ul id="devices"></ul></section>
<section id="more"><details><summary>For other programs</summary>
<p class="small">Readings come in with <code>POST /api/ingest</code>, limits are changed with <code>POST /api/thresholds</code>, devices are added with <code>POST /api/devices</code>, and the fan is set by hand with <code>POST /api/override</code>. These need the token of this app.</p>
<a href="api/status">Everything as JSON</a><a href="api/report?format=md">Report</a><a href="metrics">Prometheus</a></details></section>
</main>
<script>
"use strict";
(function () {
  var WORDS = {yes: "\u2713 Safe to enter", no: "\u2715 Do not enter", unknown: "? Not known if it is safe"};
  var byId = function (id) { return document.getElementById(id); };
  var last = 0, timer = 0, busy = false;
  function text(node, value) { if (node.textContent !== value) node.textContent = value; }
  function cls(node, value) { if (node.className !== value) node.className = value; }
  function show(node, on) { if (node.hidden === on) node.hidden = !on; }
  function el(tag, name) { var n = document.createElement(tag); if (name) n.className = name; return n; }
  function ago(sec) { return sec < 60 ? Math.round(sec) + " s ago" : sec < 7200 ? Math.round(sec / 60) + " min ago" : Math.round(sec / 3600) + " h ago"; }
  // Keeps the rows that are there: only what differs is written.
  function rows(list, items, bar) {
    items.forEach(function (it, i) {
      var li = list.children[i];
      if (!li) {
        li = el("li"); li.append(el("span"), el("span", "val"));
        if (bar) { var b = el("span", "bar"); b.setAttribute("aria-hidden", "true"); b.append(el("i")); li.append(b); }
        li.append(el("span", "small note")); list.append(li);
      }
      text(li.children[0], it.name); text(li.children[1], it.value);
      cls(li.children[1], "val" + (it.tone ? " " + it.tone : ""));
      if (bar) {
        show(li.children[2], it.part !== null);
        if (it.part !== null) {
          var w = Math.min(100, it.part) + "%", inner = li.children[2].firstChild;
          if (inner.style.width !== w) inner.style.width = w;
          cls(inner, it.part >= 100 ? "bad" : it.part >= 60 ? "warn" : "");
        }
      }
      var note = li.lastChild; text(note, it.note || ""); show(note, !!it.note);
    });
    while (list.children.length > items.length) list.lastChild.remove();
  }
  function answer(word, why) { cls(byId("answer"), word); text(byId("word"), WORDS[word]); text(byId("why"), why); }
  function line(id, points, at) {
    var end = points.length ? points[points.length - 1][0] : 0;
    var value = points.filter(function (p) { return p[at] >= 0; }).map(function (p) { return (600 - (end - p[0]) * 600 / 180).toFixed(1) + "," + (120 - Math.min(125, p[at]) * 0.96).toFixed(1); }).join(" ");
    if (byId(id).getAttribute("points") !== value) byId(id).setAttribute("points", value);
  }
  function draw(s) {
    answer(s.entry.answer, s.entry.why);
    text(byId("fan"), s.fan.pct ? s.fan.pct + "%" : "Off");
    text(byId("advice"), s.fan.why);
    var p = [];
    if (s.printing.count) p.push(s.printing.count + (s.printing.count === 1 ? " printer is" : " printers are") + " printing" + (s.printing.materials.length ? ": " + s.printing.materials.join(", ") : "") + ".");
    if (s.printing.hub_silent) p.push("The print hub has not reported lately; the fan goes on as if the print did.");
    text(byId("prints"), p.join(" "));
    rows(byId("values"), s.values.map(function (v) {
      return {name: v.name, value: v.value + (v.unit ? " " + v.unit : ""), part: v.part, note: v.part === null ? "" : v.part + "% of the limit"};
    }), true);
    show(byId("novalues"), !s.values.length);
    show(byId("moisture"), s.moisture);
    line("airline", s.trend, 1); line("fanline", s.trend, 2);
    var worst = 0, top = 0; s.trend.forEach(function (t) { worst = Math.max(worst, t[1]); top = Math.max(top, t[2]); });
    var gaps = s.trend.filter(function (t) { return t[1] < 0; }).length;
    text(byId("trendtext"), s.trend.length < 2 ? "Nothing to show yet." : (gaps === s.trend.length ? "Nothing measured the air." : "The air reached at most " + worst + "% of the limit" + (gaps ? ", not measured for " + gaps + " min" : "") + ".") + " The fan reached at most " + top + "%.");
    rows(byId("sensors"), s.sensors.map(function (z) {
      return {name: z.name, value: z.state === "online" ? ago(z.age) : z.state === "warming_up" ? "warming up" : "silent", tone: z.state === "unavailable" ? "badtext" : "", note: z.state === "unavailable" ? "Last reading " + ago(z.age) : ""};
    }));
    show(byId("sensorbox"), !!s.sensors.length);
    rows(byId("devices"), s.devices.map(function (d) {
      return {name: d.name, value: !d.enabled ? "switched off here" : d.answered === false ? "does not answer" : d.state, tone: d.enabled && d.answered === false ? "badtext" : "", note: d.kind};
    }));
    show(byId("devicebox"), !!s.devices.length);
  }
  function lost() {
    if (Date.now() - last > 30000) answer("unknown", "This page gets no answer from the air hub" + (last ? "; the values below are old." : "."));
  }
  function poll() {
    if (busy || document.hidden) return;
    busy = true; clearTimeout(timer);
    var stop = new AbortController(), limit = setTimeout(function () { stop.abort(); }, 10000);
    fetch("api/view", {signal: stop.signal, cache: "no-store"}).then(function (r) {
      if (!r.ok) throw new Error(r.status);
      return r.json();
    }).then(function (s) { last = Date.now(); draw(s); }).catch(lost).then(function () {
      clearTimeout(limit); busy = false; if (!document.hidden) timer = setTimeout(poll, 5000);
    });
  }
  document.addEventListener("visibilitychange", function () { if (document.hidden) clearTimeout(timer); else { lost(); poll(); } });
  last = Date.now(); poll();
})();
</script>
</body>
</html>
"""
_ENTRY_WORDS = {"yes": "\u2713 Safe to enter", "no": "\u2715 Do not enter", "unknown": "? Not known if it is safe"}
_DEVICE_KINDS = {
    "pwm_fan": "Fan", "slow_pwm_fan": "Fan (slow pulses)", "air_purifier": "Air purifier", "air_sanitizer": "Air sanitizer",
    "wled_hud": "Status light",
}


class AirQualityHub:
    """Universal Smart Print-Lab & Air-Quality Hub engine."""

    def __init__(
        self,
        db_path: Path,
        *,
        mqtt_host: str = "",
        mqtt_port: int = 1883,
        ha_mqtt_discovery: bool = False,
        logging_enabled: bool = True,
        allow_public_urls: bool = False,
        clock: Callable[[], float] | None = None,
        mqtt_publish_fn: Callable[[str, str, bool], None] | None = None,
        http_dispatch_fn: Callable[[str, str, dict[str, str], bytes], tuple[int, str]] | None = None,
        async_dispatch: bool | None = None,
        mqtt_username: str = "",
        mqtt_password: str = "",
        tuya_bridge_token: str = "",
    ) -> None:
        self.db_path = Path(db_path)
        self.data_dir = self.db_path.parent
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = self.data_dir / "config.json"
        self.devices_path = self.data_dir / "devices.json"
        self.sanitizer_state_path = self.data_dir / "sanitizer_state.json"
        self.fleet_path = self.data_dir / "print_state.json"
        self.mqtt_host = _validate_mqtt_host(mqtt_host)
        self.mqtt_port = max(1, min(65535, int(mqtt_port)))
        self.mqtt_username = str(mqtt_username or "").strip()
        self.mqtt_password = str(mqtt_password or "")
        self.tuya_bridge_token = str(tuya_bridge_token or "").strip()
        self.ha_mqtt_discovery = bool(ha_mqtt_discovery)
        self.logging_enabled = bool(logging_enabled)
        self.allow_public_urls = bool(allow_public_urls)
        self._clock = clock or steady_clock()  # for everything that is measured
        self._wall_clock = clock or time.time  # for everything that is shown or stored with a date
        self._mqtt_publish_override = mqtt_publish_fn
        self._http_dispatch_override = http_dispatch_fn
        if async_dispatch is None:
            self._async_dispatch = (mqtt_publish_fn is None and http_dispatch_fn is None)
        else:
            self._async_dispatch = bool(async_dispatch)

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._mqtt_link: MqttLink | None = None
        self._dispatch_queue: collections.deque[tuple[dict[str, Any], dict[str, Any], str]] = collections.deque()
        self._dispatching: str | None = None  # the device that is being told something
        self._command_retry: dict[str, tuple[str, float]] = {}  # device: command that failed, not again before
        self._purging = False
        self._sent_at: dict[str, float] = {}
        self._dispatch_cond = threading.Condition()
        self._dispatch_thread: threading.Thread | None = None

        # Persisted thresholds & device registry
        self.thresholds: dict[str, float] = dict(DEFAULT_THRESHOLDS)
        self._load_config()
        self.devices: dict[str, dict[str, Any]] = {}
        self._load_devices()

        # Live runtime state
        self._zones: dict[str, dict[str, Any]] = {}
        # The newest readings: (ts, source, voc_index, pm25, co2_ppm, temp_c, humidity_pct, aqi)
        self._recent_rows: collections.deque[tuple[Any, ...]] = collections.deque(maxlen=ANALYTICS_ROWS)
        self._unsaved_rows: list[tuple[Any, ...]] = []
        self._analytics: tuple[Any, dict[str, Any]] | None = None
        self._last_row: dict[str, tuple[float, int]] = {}  # sensor: time and AQI of its newest row for the database
        self._trend: collections.deque[list[int]] = collections.deque(maxlen=TREND_MINUTES)  # [minute, % of the limit, fan %]
        self._filter_hours_unsaved = 0.0
        self._device_answers: dict[str, bool] = {}  # did the newest command arrive?
        self._last_flush = 0.0
        self._last_ha_state = ""
        self._last_ha_decision = ""
        self._ha_known: set[str] = set()  # discovery topics that Home Assistant has got
        self._ha_seen: set[str] = set()  # measurements that were in a state it has got
        self._next_ha_state_at = 0.0
        self._ha_quiet_until = 0.0
        self._ha_state_lock = threading.Lock()
        self._current_target_pct: int = 0
        # The automatic speed goes its own way below a manual one: (percent, when it was last needed, highest wish since)
        self._auto: tuple[int, float, int] = (0, float("-inf"), 0)
        self._last_fan_duty: int = -1
        self._fan_topic_at = 0.0  # when the fan topic is due again, although nothing changed
        self._last_dispatched_sig: dict[str, str] = {}
        self._last_purifier_tick_ts: float = self._clock()
        self.suppressed_command_count: int = 0
        self.dispatch_log: collections.deque[dict[str, Any]] = collections.deque(maxlen=100)

        # Manual override yield
        self._manual_override_pct: int | None = None
        self._manual_override_until: float = 0.0
        self._manual_override_source: str = ""
        self._emergency_override_active: bool = False

        # PCB heat-soak tracker per zone (timestamps from sensor/clock)
        self._pcb_soak_start_by_zone: dict[str, float] = {}
        self._pcb_heat_soak_warning: bool = False

        # Fleet & occupancy state
        self.occupancy: str = "unknown"
        self._occupancy_over_mqtt = False
        self._occupied_by: set[str] = set()  # sensors that saw somebody and have not said "empty" since
        self._empty_from = ""  # the sensor that said "empty"; "" if it was a person or a command
        self._mqtt_lost_at: float | None = None
        self._empty_in_doubt = False  # "empty" came over MQTT, and that connection broke since: somebody may have come in
        self.fleet_state: dict[str, Any] = {
            "online_count": 0,
            "printing_count": 0,
            "paused_or_failed": 0,
            "active_materials": [],
            "updated_at": 0.0,
        }
        self._fleet_heard_at = self._clock()
        self._fleet_repeat_sec = 0.0  # how often the print hub promised to report; 0 = only when something changes
        self._fleet_restored = False
        self._lost_prints: dict[str, Any] = {"count": 0, "materials": [], "until": 0.0}
        self._printing_before: tuple[bool, bool] = (False, False)  # any print, a print with fumes
        self._airing_until = {"high": 0.0, "low": 0.0}
        self._saved_print_state = ""

        # Sanitizer runtime & purge state per device_id (persisted + fail-safe OFF on startup)
        self._sanitizer_state: dict[str, dict[str, Any]] = {}
        self._load_sanitizer_state_and_failsafe()
        self._load_print_state()  # after the sanitizers are off

        # SSE / TCP stream subscribers
        self._stream_subscribers: list[Callable[[dict[str, Any]], None]] = []

        # SQLite connection (only when logging_enabled; the newest readings are always in memory)
        self._conn: sqlite3.Connection | None = None
        self._init_db()

        if self.ha_mqtt_discovery and self._mqtt_publish_override is not None:
            self.publish_ha_discovery()  # else as soon as the broker answers

    def _save_sanitizer_state_locked(self) -> bool:
        try:
            _atomic_write_json(self.sanitizer_state_path, self._sanitizer_state, mode=0o600)
            return True
        except OSError:
            return False

    def _load_sanitizer_state_and_failsafe(self) -> None:
        now = self._clock()
        try:
            raw = json.loads(self.sanitizer_state_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("not a JSON object")
        except FileNotFoundError:
            raw = {}
        except (OSError, ValueError) as exc:
            print(f"WARN: {self.sanitizer_state_path.name} is damaged ({exc}); switching every sanitizer off", flush=True)
            raw = {k: {"active": True} for k, dev in self.devices.items() if dev.get("type") == "air_sanitizer"}
        for dev_id, st in raw.items():
            if isinstance(st, dict) and dev_id in self.devices:
                self._get_sanitizer_state_locked(dev_id).update(st)
        # Fail-safe startup: send OFF to any previously active sanitizer & preserve active purge window
        changed = False
        for dev_id, dev in self.devices.items():
            if dev.get("type") != "air_sanitizer":
                continue
            st = self._sanitizer_state.get(dev_id)
            if st and (st.get("active") or st.get("off_failed")):
                st["active"] = False
                st["armed"] = False
                st["last_abort_reason"] = "hub_restart_failsafe"
                st["off_retry_at"] = 0.0
                if dev.get("sanitizer_type") in OPEN_HAZARD_SANITIZER_TYPES:
                    purge_sec = max(10.0, float(dev.get("exhaust_purge_min", 20.0))) * 60.0
                    st["state"] = "purging"
                    st["purge_until"] = now + purge_sec
                else:
                    st["state"] = "idle"
                self._dispatch_device_locked(dev, {"on": False, "state": "off", "reason": "startup_failsafe"}, force=True)
                changed = True
            elif st and st.get("state") == "purging":
                # The saved time may come from a wrong clock. A full purge is right with any clock.
                st["purge_until"] = now + max(10.0, float(dev.get("exhaust_purge_min", 20.0))) * 60.0
                changed = True
        if changed:
            self._save_sanitizer_state_locked()

    # ------------------------------------------------------------------
    # What is printing, and the airing afterwards
    # ------------------------------------------------------------------

    def _load_print_state(self) -> None:
        """A restart during a print must not switch the fan off until the print hub reports again."""
        try:
            raw = json.loads(self.fleet_path.read_text(encoding="utf-8"))
            count = max(0, int(raw["printing_count"]))
            materials = [str(m)[:24] for m in raw["active_materials"]][:32]
            airing = str(raw["airing"])
        except FileNotFoundError:
            return
        except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError) as exc:
            _keep_damaged(self.fleet_path, exc)
            return
        self.fleet_state.update(printing_count=count, online_count=count, active_materials=materials)
        self._fleet_restored = True
        now = self._clock()
        if airing == "high":  # its saved end would come from a clock that may be wrong: the full time is right with any clock
            self._airing_until["high"] = now + AIRING_HIGH_SEC
        elif airing == "low":
            self._airing_until["low"] = now + AIRING_LOW_SEC
        self._printing_before = (count > 0, count > 0 and any(gives_off_fumes(m) for m in materials))

    def _prints_locked(self, now: float) -> tuple[int, list[str]]:
        """How many prints to expect in the room, and their materials. A lost connection is not a finished print."""
        count = int(self.fleet_state.get("printing_count", 0))
        materials = list(self.fleet_state.get("active_materials") or [])
        if (self._fleet_repeat_sec or self._fleet_restored) and now - self._fleet_heard_at > PRINT_HUB_SILENT_SEC:
            count, materials = 0, []
        if self._lost_prints["count"] and now < self._lost_prints["until"]:
            count += self._lost_prints["count"]
            materials += self._lost_prints["materials"]
        return count, materials

    def _print_hub_silent_locked(self, now: float) -> bool:
        return self._fleet_repeat_sec > 0 and now - self._fleet_heard_at > 3 * self._fleet_repeat_sec

    def _advance_prints_locked(self, now: float) -> None:
        """Start the airing when a print ends, and keep on disk what a restart must know: a few writes per print."""
        count, materials = self._prints_locked(now)
        printing = (count > 0, count > 0 and any(gives_off_fumes(m) for m in materials))
        if self._printing_before[1] and not printing[1]:
            self._airing_until["high"] = now + AIRING_HIGH_SEC
        elif self._printing_before[0] and not printing[0]:
            self._airing_until["low"] = now + AIRING_LOW_SEC
        self._printing_before = printing
        airing = next((k for k in ("high", "low") if now < self._airing_until[k]), "")
        state = {"printing_count": count, "active_materials": sorted(set(materials)), "airing": airing}
        text = json.dumps(state)
        if text != self._saved_print_state and (count or airing or self._saved_print_state or self.fleet_path.exists()):
            self._saved_print_state = text
            try:
                _atomic_write_json(self.fleet_path, state)
            except OSError:
                pass  # a full disk costs this memory, not the control

    def _least_fan_locked(self, now: float, *, blind: bool, warm_enclosure: bool) -> int:
        """The speed that the prints ask for, whatever the sensors say. `blind`: a sensor of this room fell silent."""
        count, materials = self._prints_locked(now)
        least = 0
        if count:
            fumes = any(gives_off_fumes(m) for m in materials)
            least = 40 if blind or (fumes and not warm_enclosure) else 20
        if now < self._airing_until["high"]:
            least = max(least, 40)
        elif now < self._airing_until["low"]:
            least = max(least, 20)
        return least

    def _auto_level_locked(self, now: float, severity: float, hcho_ratio: float, least: int) -> tuple[int, float, int]:
        """The next `self._auto`: up at once, down when the higher speed was not needed for FAN_DOWN_HOLD_SEC."""
        level, needed_at, wish = self._auto
        want = max(least, stepped_hysteresis_target(level, severity, hcho_ratio))
        if want >= level:
            return want, now, 0
        wish = max(wish, want)
        return (wish, now, 0) if now - needed_at >= FAN_DOWN_HOLD_SEC else (level, needed_at, wish)

    # ------------------------------------------------------------------
    # Persistence: SQLite / RAM-only, config.json, devices.json (0600)
    # ------------------------------------------------------------------

    def _init_db(self) -> None:
        """Open the history. A damaged or unreachable file loses history, not the control of fans and sanitizers."""
        for last_try in (False, True):
            try:
                self._open_db()
                return
            except sqlite3.Error as exc:
                with self._lock:
                    if self._conn is not None:
                        self._conn.close()
                        self._conn = None
                if last_try or isinstance(exc, sqlite3.OperationalError):  # full or read-only disk: nothing is damaged
                    print(f"WARN: the history {self.db_path.name} cannot be used ({exc}); readings are only in memory", flush=True)
                    return
                try:
                    Path(f"{self.db_path}-journal").unlink()  # belongs to the damaged file, not to the next one
                except OSError:
                    pass
                _keep_damaged(self.db_path, exc)

    def _open_db(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._flush_readings_locked()
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None
            if not self.logging_enabled:
                return
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS readings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    source TEXT NOT NULL,
                    voc_index REAL NOT NULL,
                    pm25 REAL NOT NULL,
                    co2_ppm REAL NOT NULL,
                    temp_c REAL NOT NULL,
                    humidity_pct REAL NOT NULL,
                    aqi INTEGER NOT NULL,
                    metrics_json TEXT DEFAULT '{}'
                )
                """
            )
            # Upgrade legacy tables seamlessly if metrics_json column is missing
            cols = {row[1] for row in self._conn.execute("PRAGMA table_info(readings)").fetchall()}
            if "metrics_json" not in cols:
                self._conn.execute("ALTER TABLE readings ADD COLUMN metrics_json TEXT DEFAULT '{}'")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_readings_ts ON readings(ts)")
            self._conn.commit()
            if not self._recent_rows:
                rows = self._conn.execute(
                    "SELECT ts, source, voc_index, pm25, co2_ppm, temp_c, humidity_pct, aqi "
                    "FROM readings ORDER BY id DESC LIMIT ?",
                    (ANALYTICS_ROWS,),
                ).fetchall()
                self._recent_rows.extend(reversed(rows))

    def _flush_readings_locked(self) -> None:
        """Write the collected readings in one transaction. A full or read-only disk loses history, not control."""
        self._last_flush = time.monotonic()
        rows, self._unsaved_rows = self._unsaved_rows, []
        if self._conn is None or not rows:
            return
        try:
            with self._conn:
                self._conn.executemany(
                    "INSERT INTO readings (ts, source, voc_index, pm25, co2_ppm, temp_c, humidity_pct, aqi, metrics_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    rows,
                )
                # Never later than the server clock, so a future-dated packet cannot wipe history
                cutoff_ts = min(self._wall_clock(), max(row[0] for row in rows)) - RETENTION_SEC
                self._conn.execute("DELETE FROM readings WHERE ts < ?", (cutoff_ts,))
        except sqlite3.Error as exc:
            print(f"WARN: could not save {len(rows)} readings: {exc}", flush=True)

    def _flush_if_due_locked(self) -> None:
        if self._unsaved_rows and time.monotonic() - self._last_flush >= DB_FLUSH_SEC:
            self._flush_readings_locked()

    def set_logging_enabled(self, enabled: bool) -> dict[str, Any]:
        with self._lock:
            new_val = bool(enabled)
            if new_val != self.logging_enabled:
                self.logging_enabled = new_val
                self._init_db()
                self._save_config()
            return {"logging_enabled": self.logging_enabled}

    def _load_config(self) -> None:
        if not self.config_path.is_file():
            return
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                thr = raw.get("thresholds", raw)
                if isinstance(thr, dict):
                    for k, default_v in DEFAULT_THRESHOLDS.items():
                        if k in thr and not isinstance(thr[k], bool):
                            fv = float(thr[k])
                            if math.isfinite(fv) and fv > 0:
                                self.thresholds[k] = fv
                if "logging_enabled" in raw and isinstance(raw["logging_enabled"], bool):
                    self.logging_enabled = raw["logging_enabled"]
        except (OSError, ValueError, TypeError) as exc:
            _keep_damaged(self.config_path, exc)

    def _save_config(self) -> None:
        _atomic_write_json(
            self.config_path,
            {"thresholds": self.thresholds, "logging_enabled": self.logging_enabled},
            mode=0o644,
        )

    def _load_devices(self) -> None:
        if not self.devices_path.is_file():
            return
        try:
            raw = json.loads(self.devices_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for dev_id, cfg in raw.items():
                    if isinstance(cfg, dict) and _DEVICE_ID_RE.fullmatch(str(dev_id)):
                        self.devices[str(dev_id)] = cfg
        except (OSError, ValueError, TypeError) as exc:
            _keep_damaged(self.devices_path, exc)

    def _save_devices(self) -> None:
        _atomic_write_json(self.devices_path, self.devices, mode=0o600)

    def _save_filter_hours_locked(self) -> None:
        self._filter_hours_unsaved = 0.0
        try:
            self._save_devices()
        except OSError:
            pass

    def close(self) -> None:
        self._stop.set()
        with self._dispatch_cond:
            self._dispatch_cond.notify_all()
        if self._mqtt_link is not None:
            self._mqtt_link.close()
        with self._lock:
            if self._filter_hours_unsaved > 0.01:
                self._save_filter_hours_locked()
            self._flush_readings_locked()
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None

    # ------------------------------------------------------------------
    # Stream Subscriber Management (SSE & TCP :8183)
    # ------------------------------------------------------------------

    def add_subscriber(self, cb: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            self._stream_subscribers.append(cb)

    def remove_subscriber(self, cb: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            try:
                self._stream_subscribers.remove(cb)
            except ValueError:
                pass

    def _notify_subscribers(self, snapshot: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._stream_subscribers)
        for cb in subs:
            try:
                cb(snapshot)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Low-Level Transport Helpers (MQTT & SSRF-Validated HTTP)
    # ------------------------------------------------------------------

    def _mqtt_publish(self, topic: str, payload: str, *, retain: bool = False) -> bool:
        try:
            clean_topic = _validate_mqtt_topic(topic, allow_internal=True)
        except ValueError:
            return False
        if self._mqtt_publish_override is not None:
            self._mqtt_publish_override(clean_topic, payload, retain)
            return True
        return self._mqtt_link is not None and self._mqtt_link.publish(clean_topic, payload, retain=retain)

    def _http_call(
        self,
        url: str,
        *,
        method: str = "POST",
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> tuple[bool, str]:
        ok_u, err_u = is_lan_url_safe(url, allow_public=self.allow_public_urls)
        if not ok_u:
            return False, f"SSRF blocked: {err_u}"
        m_up = str(method or "POST").upper()
        if m_up not in _SAFE_HTTP_METHODS:
            return False, f"Unsupported HTTP method '{m_up}'"
        hdrs = dict(headers or {})
        if self._http_dispatch_override is not None:
            code, resp_txt = self._http_dispatch_override(m_up, url, hdrs, body)
            return (200 <= code < 300), f"HTTP {code}: {redact_url(str(resp_txt))[:120]}"
        try:
            req = urllib.request.Request(url, data=body if m_up != "GET" else None, headers=hdrs, method=m_up)
            with _DIRECT_HTTP_OPENER.open(req, timeout=5.0) as resp:
                return (200 <= int(resp.status) < 300), f"HTTP {resp.status}"
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            return False, redact_url(str(exc))[:160]

    # ------------------------------------------------------------------
    # Thresholds, Fleet, Occupancy & Manual Override API
    # ------------------------------------------------------------------

    def update_thresholds(self, updates: dict[str, Any]) -> dict[str, float]:
        if not isinstance(updates, dict):
            raise ValueError("Thresholds payload must be a JSON object")
        with self._lock:
            for k, v in updates.items():
                if k not in DEFAULT_THRESHOLDS:
                    raise ValueError(f"Unknown threshold key '{k}'")
                if isinstance(v, bool):
                    raise ValueError(f"Threshold '{k}' must be numeric")
                fv = float(v)
                if not math.isfinite(fv) or fv <= 0:
                    raise ValueError(f"Threshold '{k}' must be a positive finite number")
                self.thresholds[k] = fv
            self._save_config()
            snap = self._evaluate_and_dispatch_locked(self._clock())
        self._publish_ha_if_enabled(snap)
        self._notify_subscribers(snap)
        return dict(self.thresholds)

    def set_fleet_state(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("Fleet payload must be a JSON object")
        now = self._clock()
        with self._lock:
            online = max(0, int(payload.get("online_count", self.fleet_state["online_count"])))
            printing = max(0, int(payload.get("printing_count", payload.get("active_printers_count", self.fleet_state["printing_count"]))))
            paused_failed = max(0, int(payload.get("paused_or_failed", self.fleet_state["paused_or_failed"])))
            raw_mats = payload.get("active_materials", self.fleet_state["active_materials"])
            if not isinstance(raw_mats, list):
                raise ValueError("active_materials must be a list of strings")
            mats = sorted({str(m).strip().upper()[:24] for m in raw_mats if str(m).strip()})
            repeat = float(payload.get("repeat_sec") or 0)
            if not math.isfinite(repeat) or not 0 <= repeat <= MAX_REPORT_INTERVAL_SEC:
                raise ValueError(f"repeat_sec must be between 0 and {MAX_REPORT_INTERVAL_SEC:.0f}")
            before = self.fleet_state
            gone = min(before["printing_count"] - printing, before["online_count"] - online)
            if gone > 0 and not repeat:  # went offline while printing: it may well go on. A hub that repeats counts it itself.
                self._lost_prints = {
                    "count": gone, "materials": [m for m in before["active_materials"] if m not in mats], "until": now + LOST_PRINTER_SEC,
                }
            elif repeat or online > before["online_count"] or printing > before["printing_count"]:
                self._lost_prints = {"count": 0, "materials": [], "until": 0.0}
            self._fleet_heard_at, self._fleet_repeat_sec, self._fleet_restored = now, repeat, False
            self.fleet_state = {
                "online_count": online,
                "printing_count": printing,
                "paused_or_failed": paused_failed,
                "active_materials": mats,
                "updated_at": round(self._wall_clock(), 2),
            }
            snap = self._evaluate_and_dispatch_locked(now)
        self._publish_ha_if_enabled(snap)
        self._notify_subscribers(snap)
        return snap

    def _known_occupancy_locked(self) -> str:
        """What arming and starting may rely on."""
        return "unknown" if self._doubt_note_locked() else self.occupancy

    def _doubt_note_locked(self) -> str:
        """Why "empty" no longer counts, or ""."""
        if self.occupancy != "empty":
            return ""
        if self._empty_in_doubt:
            return "; the MQTT connection broke after the room was reported empty, so report it again"
        zone = self._zones.get(self._empty_from) if self._empty_from else None
        if zone is not None and zone["metrics"] and self._clock() - float(zone["received_at"]) > self._stale_after(zone):
            return f"; sensor {self._empty_from} reported the room empty and has been silent since, so report it again"
        return ""

    def _apply_occupancy_locked(self, clean: str, now: float, over_mqtt: bool = False, sensor: str = "") -> None:
        if clean != "empty":
            if sensor:
                self._occupied_by.add(sensor if len(self._occupied_by) < MAX_ZONES else "(others)")
        elif sensor:
            self._occupied_by.discard(sensor)
            if self._occupied_by:
                return  # one sensor that sees nobody does not outweigh another one that does
        else:
            self._occupied_by.clear()
        self.occupancy = clean
        self._occupancy_over_mqtt = over_mqtt
        self._empty_in_doubt = False
        self._empty_from = sensor
        # Safety interlock: immediately shut off and disarm any open-hazard sanitizer if room is NOT empty!
        if clean != "empty":
            changed = False
            for dev_id, dev in self.devices.items():
                if dev.get("type") == "air_sanitizer" and dev.get("sanitizer_type") in OPEN_HAZARD_SANITIZER_TYPES:
                    st = self._get_sanitizer_state_locked(dev_id)
                    if st["active"] or st["armed"]:
                        was_active = st["active"]
                        st["active"] = False
                        st["armed"] = False
                        st["last_abort_reason"] = f"Occupancy changed to '{clean}'"
                        if was_active:
                            purge_sec = max(10.0, float(dev.get("exhaust_purge_min", 20.0))) * 60.0
                            st["state"] = "purging"
                            st["purge_until"] = now + purge_sec
                            self._dispatch_device_locked(
                                dev,
                                {"on": False, "state": "off", "reason": "occupancy_abort"},
                                force=True,
                            )
                        else:
                            st["state"] = "idle"
                        changed = True
            if changed:
                self._save_sanitizer_state_locked()

    def set_occupancy(self, state: str, *, over_mqtt: bool = False, sensor: str = "") -> dict[str, Any]:
        clean = str(state or "").strip().lower()
        if clean not in VALID_OCCUPANCY:
            raise ValueError(f"occupancy must be one of {sorted(VALID_OCCUPANCY)}")
        now = self._clock()
        with self._lock:
            self._apply_occupancy_locked(clean, now, over_mqtt, sensor)
            snap = self._evaluate_locked(now, dispatch=True)
        self._publish_ha_if_enabled(snap)
        self._notify_subscribers(snap)
        return snap

    def set_manual_override(
        self,
        target_pct: int,
        *,
        minutes: float | None = None,
        source: str = "api",
    ) -> dict[str, Any]:
        if isinstance(target_pct, bool):
            raise ValueError("target_pct must be an integer 0..100")
        pct = max(0, min(100, int(target_pct)))
        now = self._clock()
        with self._lock:
            dur_min = float(minutes) if minutes is not None else float(self.thresholds.get("manual_override_minutes", 20.0))
            if not math.isfinite(dur_min) or dur_min <= 0 or dur_min > 720:
                raise ValueError("override minutes must be between 0.1 and 720")
            self._manual_override_pct = pct
            self._manual_override_until = now + dur_min * 60.0
            self._manual_override_source = str(source or "api")[:32]
            snap = self._evaluate_and_dispatch_locked(now)
        self._publish_ha_if_enabled(snap)
        self._notify_subscribers(snap)
        return snap

    def clear_manual_override(self) -> dict[str, Any]:
        now = self._clock()
        with self._lock:
            self._manual_override_pct = None
            self._manual_override_until = 0.0
            self._manual_override_source = ""
            self._emergency_override_active = False
            snap = self._evaluate_and_dispatch_locked(now)
        self._publish_ha_if_enabled(snap)
        self._notify_subscribers(snap)
        return snap

    # ------------------------------------------------------------------
    # Pluggable Device Registry & Mandatory Sanitizer Safety Interlock
    # ------------------------------------------------------------------

    def register_device(self, raw: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise ValueError("Device config must be a JSON object")
        dev_id = str(raw.get("id") or "").strip().lower()
        if not _DEVICE_ID_RE.fullmatch(dev_id):
            raise ValueError("Device 'id' must match ^[a-z0-9][a-z0-9_-]{0,47}$")
        dtype = str(raw.get("type") or "").strip().lower()
        if dtype not in VALID_DEVICE_TYPES:
            raise ValueError(f"Unsupported device type '{dtype}' (allowed: {sorted(VALID_DEVICE_TYPES)})")
        transport = str(raw.get("transport") or "mqtt").strip().lower()
        if transport not in VALID_TRANSPORTS:
            raise ValueError(f"Unsupported transport '{transport}' (allowed: {sorted(VALID_TRANSPORTS)})")

        # Validate LAN-only SSRF on all URLs inside device definition
        for url_key in ("url", "ha_url", "bridge_url", "webhook_url"):
            if raw.get(url_key):
                ok_u, err_u = is_lan_url_safe(str(raw[url_key]), allow_public=self.allow_public_urls)
                if not ok_u:
                    raise ValueError(f"Device '{dev_id}' {url_key} rejected: {err_u}")

        if transport == "mqtt" and raw.get("topic"):
            _validate_mqtt_topic(str(raw["topic"]), allow_internal=False)
        if transport == "http_rest" and raw.get("method"):
            m_up = str(raw["method"]).strip().upper()
            if m_up not in _SAFE_HTTP_METHODS:
                raise ValueError(f"Unsupported HTTP method '{m_up}' (allowed: {sorted(_SAFE_HTTP_METHODS)})")
        if transport == "homeassistant":
            ent = str(raw.get("entity_id") or "").strip().lower()
            if ent and not _HA_ENTITY_RE.fullmatch(ent):
                raise ValueError(f"Invalid Home Assistant entity_id: {raw.get('entity_id')!r}")
            dom = str(raw.get("ha_domain") or (ent.split(".", 1)[0] if "." in ent else "")).strip().lower()
            if dom and dom not in _HA_ALLOWED_DOMAINS:
                raise ValueError(f"Disallowed Home Assistant domain '{dom}' (allowed: {sorted(_HA_ALLOWED_DOMAINS)})")

        # Validate sanitizer parameters
        if dtype == "air_sanitizer":
            stype = str(raw.get("sanitizer_type") or raw.get("subtype") or "hepa_uvc_enclosed").strip().lower()
            if stype not in VALID_SANITIZER_TYPES:
                raise ValueError(f"Invalid sanitizer_type '{stype}' (allowed: {sorted(VALID_SANITIZER_TYPES)})")
            raw_max_rt = raw.get("max_runtime_min", 15.0)
            raw_purge_m = raw.get("exhaust_purge_min", 20.0)
            if isinstance(raw_max_rt, bool) or isinstance(raw_purge_m, bool):
                raise ValueError("max_runtime_min and exhaust_purge_min must be numeric")
            max_rt = float(raw_max_rt)
            purge_m = float(raw_purge_m)
            if not math.isfinite(max_rt) or max_rt <= 0 or max_rt > 120:
                raise ValueError("max_runtime_min must be between 0.1 and 120")
            min_purge = 10.0 if stype in OPEN_HAZARD_SANITIZER_TYPES else 0.0
            if not math.isfinite(purge_m) or purge_m < min_purge or purge_m > 180:
                raise ValueError(f"exhaust_purge_min for {stype} must be between {min_purge:.0f} and 180 minutes")
        else:
            stype = ""
            max_rt = 0.0
            purge_m = 0.0

        with self._lock:
            existing = self.devices.get(dev_id)
            if existing is None and len(self.devices) >= MAX_DEVICES:
                raise ValueError(f"Device limit reached (max {MAX_DEVICES} devices)")
            # Safety interlock: block mutating an air_sanitizer while it is active or purging!
            if existing is not None and existing.get("type") == "air_sanitizer":
                st = self._sanitizer_state.get(dev_id)
                if st and (st.get("active") or st.get("state") == "purging"):
                    raise PermissionError(
                        f"Safety interlock blocked modifying sanitizer '{dev_id}' while state is '{st.get('state')}'"
                    )
                if st and st.get("off_failed") and existing.get("sanitizer_type") in OPEN_HAZARD_SANITIZER_TYPES and stype not in OPEN_HAZARD_SANITIZER_TYPES:
                    raise PermissionError(
                        f"Safety interlock blocked modifying sanitizer '{dev_id}': it did not take the off command and may still run. "
                        "Its address may be changed, its type may not."
                    )
                if st:
                    st["armed"] = False
            merged = _merge_preserved_secrets(dict(raw), existing) if existing else dict(raw)
            merged["id"] = dev_id
            merged["name"] = str(merged.get("name") or dev_id)[:64]
            merged["type"] = dtype
            merged["transport"] = transport
            merged["enabled"] = bool(merged.get("enabled", True))
            if transport == "mqtt" and merged.get("topic"):
                merged["topic"] = _validate_mqtt_topic(str(merged["topic"]), allow_internal=False)
            if dtype in {"pwm_fan", "slow_pwm_fan"}:
                merged["control_mode"] = str(merged.get("control_mode") or ("slow_pwm" if dtype == "slow_pwm_fan" else "pwm")).lower()
            if dtype == "air_purifier":
                merged.setdefault("filter_hours_used", 0.0)
                merged.setdefault("filter_max_hours", 2000.0)
            if dtype == "air_sanitizer":
                merged["sanitizer_type"] = stype
                merged["max_runtime_min"] = max_rt
                merged["exhaust_purge_min"] = purge_m
            self.devices[dev_id] = merged
            self._last_dispatched_sig.pop(dev_id, None)  # its address may be new
            self._command_retry.pop(dev_id, None)
            self._save_devices()
            return redact_secrets(merged)

    def remove_device(self, dev_id: str) -> bool:
        clean = str(dev_id or "").strip().lower()
        with self._lock:
            dev = self.devices.get(clean)
            if dev is None:
                return False
            if dev.get("type") == "air_sanitizer":
                st = self._sanitizer_state.get(clean)
                if st and (st.get("active") or st.get("state") == "purging"):
                    raise PermissionError(
                        f"Safety interlock blocked removing sanitizer '{clean}' while state is '{st.get('state')}'"
                    )
            del self.devices[clean]
            self._last_dispatched_sig.pop(clean, None)
            self._command_retry.pop(clean, None)
            self._sent_at.pop(clean, None)
            self._device_answers.pop(clean, None)
            self._sanitizer_state.pop(clean, None)
            self._save_devices()
            self._save_sanitizer_state_locked()
            return True

    def list_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            return [redact_secrets(self.devices[k]) for k in sorted(self.devices.keys())]

    def _get_sanitizer_state_locked(self, dev_id: str) -> dict[str, Any]:
        if dev_id not in self._sanitizer_state:
            self._sanitizer_state[dev_id] = {
                "armed": False,
                "active": False,
                "state": "idle",  # idle | running | purging
                "started_at": 0.0,
                "max_stop_at": 0.0,
                "purge_until": 0.0,
                "last_abort_reason": "",
                "off_failed": False,  # the last OFF did not arrive: it is sent again until it does
            }
        return self._sanitizer_state[dev_id]

    def control_sanitizer(self, dev_id: str, action: str) -> dict[str, Any]:
        """Control an air_sanitizer device with strict occupancy + armed safety interlock."""
        clean_id = str(dev_id or "").strip().lower()
        act = str(action or "").strip().lower()
        if act not in {"arm", "disarm", "start", "stop"}:
            raise ValueError("action must be one of: arm, disarm, start, stop")
        now = self._clock()
        with self._lock:
            dev = self.devices.get(clean_id)
            if not dev or dev.get("type") != "air_sanitizer":
                raise KeyError(f"Sanitizer device '{clean_id}' not found")
            stype = str(dev.get("sanitizer_type") or "hepa_uvc_enclosed")
            is_open_hazard = stype in OPEN_HAZARD_SANITIZER_TYPES
            st = self._get_sanitizer_state_locked(clean_id)

            if act == "arm":
                if not dev.get("enabled", True):
                    raise PermissionError(f"Sanitizer '{clean_id}' is disabled")
                if is_open_hazard and self._known_occupancy_locked() != "empty":
                    raise PermissionError(
                        f"Safety interlock blocked arming {stype}: occupancy is '{self._known_occupancy_locked()}' (must be 'empty'){self._doubt_note_locked()}"
                    )
                st["armed"] = True
            elif act == "disarm":
                st["armed"] = False
                if st["active"]:
                    st["active"] = False
                    if is_open_hazard:
                        purge_sec = max(10.0, float(dev.get("exhaust_purge_min", 20.0))) * 60.0
                        st["state"] = "purging"
                        st["purge_until"] = now + purge_sec
                    else:
                        st["state"] = "idle"
                    self._dispatch_device_locked(dev, {"on": False, "state": "off", "reason": "disarmed"}, force=True)
            elif act == "start":
                if not dev.get("enabled", True):
                    raise PermissionError(f"Sanitizer '{clean_id}' is disabled")
                if st["active"]:
                    raise PermissionError(
                        f"Safety interlock blocked repeat start on '{clean_id}': stop and re-arm before starting a new cycle"
                    )
                if is_open_hazard:
                    if self._known_occupancy_locked() != "empty":
                        raise PermissionError(
                            f"Safety interlock blocked starting {stype}: room occupancy is '{self._known_occupancy_locked()}' (must be 'empty'){self._doubt_note_locked()}"
                        )
                    if not st["armed"]:
                        raise PermissionError(
                            f"Safety interlock blocked starting {stype}: device must be explicitly armed first"
                        )
                max_rt_sec = max(1.0, float(dev.get("max_runtime_min", 15.0))) * 60.0
                st["active"] = True
                st["armed"] = False
                st["state"] = "running"
                st["started_at"] = now
                st["max_stop_at"] = now + max_rt_sec
                st["purge_until"] = 0.0
                st["last_abort_reason"] = ""
                if not self._save_sanitizer_state_locked():
                    # After a power cut nobody would know that it has to be switched off.
                    st.update(active=False, state="idle", last_abort_reason="state_not_saved")
                    raise PermissionError(f"Sanitizer '{clean_id}' not started: its state cannot be saved (disk full or read-only?)")
                self._dispatch_device_locked(
                    dev,
                    {"on": True, "state": "on", "max_runtime_min": dev.get("max_runtime_min", 15.0)},
                    force=True,
                )
            elif act == "stop":
                was_active = st["active"]
                st["active"] = False
                st["armed"] = False
                if was_active and is_open_hazard:
                    purge_sec = max(10.0, float(dev.get("exhaust_purge_min", 20.0))) * 60.0
                    st["state"] = "purging"
                    st["purge_until"] = now + purge_sec
                elif not st["purge_until"] or now >= st["purge_until"]:
                    st["state"] = "idle"
                self._dispatch_device_locked(dev, {"on": False, "state": "off", "reason": "manual_stop"}, force=True)

            self._save_sanitizer_state_locked()
            snap = self._evaluate_locked(now, dispatch=True)
        self._publish_ha_if_enabled(snap)
        self._notify_subscribers(snap)
        return {"device_id": clean_id, "sanitizer": dict(st), "safe_to_enter": snap["safe_to_enter"], "target_pct": snap["target_pct"]}

    def _update_sanitizers_locked(self, now: float, *, dispatch: bool = True) -> tuple[bool, bool]:
        """Advance sanitizer timers; returns (any_purge_active, safe_to_enter)."""
        any_purge = False
        safe_to_enter = True
        changed = False
        deaf = self._empty_in_doubt and self._mqtt_lost_at is not None and now - self._mqtt_lost_at >= MQTT_LOST_STOP_SEC
        for dev_id, dev in self.devices.items():
            if dev.get("type") != "air_sanitizer":
                continue
            stype = str(dev.get("sanitizer_type") or "hepa_uvc_enclosed")
            is_open_hazard = stype in OPEN_HAZARD_SANITIZER_TYPES
            st = self._get_sanitizer_state_locked(dev_id)

            if st["active"]:
                if is_open_hazard:
                    safe_to_enter = False
                ends = "max_runtime_reached" if now >= st["max_stop_at"] else "mqtt_lost" if deaf and is_open_hazard else ""
                if ends:
                    if dispatch:
                        if ends == "mqtt_lost":
                            st["last_abort_reason"] = "The MQTT connection is lost, so nobody can report that the room is occupied"
                        st["active"] = False
                        st["armed"] = False
                        self._dispatch_device_locked(
                            dev,
                            {"on": False, "state": "off", "reason": ends},
                            force=True,
                        )
                        if is_open_hazard:
                            purge_sec = max(10.0, float(dev.get("exhaust_purge_min", 20.0))) * 60.0
                            st["state"] = "purging"
                            st["purge_until"] = now + purge_sec
                            any_purge = True
                        else:
                            st["state"] = "idle"
                        changed = True
                    elif is_open_hazard:
                        any_purge = True
                        safe_to_enter = False
            elif st["state"] == "purging":
                if now < st["purge_until"]:
                    any_purge = True
                    safe_to_enter = False
                elif dispatch:
                    st["state"] = "idle"
                    st["purge_until"] = 0.0
                    changed = True
            if st.get("off_failed") and not st["active"]:
                # It may still be running, so no timer makes the room safe.
                if is_open_hazard:
                    any_purge = True
                    safe_to_enter = False
                if dispatch and now >= st.get("off_retry_at", 0.0):
                    st["off_retry_at"] = now + SANITIZER_OFF_RETRY_SEC
                    self._dispatch_device_locked(dev, {"on": False, "state": "off", "reason": "off_retry"}, force=True)
        if changed:
            self._save_sanitizer_state_locked()
        return any_purge, safe_to_enter

    def _dispatch_worker_loop(self) -> None:
        while not self._stop.is_set():
            item: tuple[dict[str, Any], dict[str, Any], str] | None = None
            with self._dispatch_cond:
                while not self._dispatch_queue and not self._stop.is_set():
                    self._dispatch_cond.wait()
                if self._stop.is_set():
                    break
                if self._dispatch_queue:
                    item = self._dispatch_queue.popleft()
                    self._dispatching = str(item[0]["id"])
            if item is not None:
                self._dispatch_one(item)
                with self._dispatch_cond:
                    self._dispatching = None

    def _dispatch_one(self, item: tuple[dict[str, Any], dict[str, Any], str]) -> None:
        try:
            self._execute_device_dispatch(item[0], item[1], item[2])
        except Exception as exc:
            with self._lock:
                if item[0].get("type") == "air_sanitizer" and item[1].get("on") is False:
                    self._note_sanitizer_off_locked(str(item[0].get("id")), False)
                self.dispatch_log.appendleft(
                    {
                        "ts": round(self._wall_clock(), 2),
                        "device_id": item[0].get("id", "?"),
                        "type": item[0].get("type"),
                        "transport": item[0].get("transport"),
                        "command": item[1],
                        "ok": False,
                        "detail": f"dispatch error: {redact_url(str(exc))[:140]}",
                    }
                )

    def _enqueue_async_dispatch(self, dev: dict[str, Any], cmd_payload: dict[str, Any], sig: str) -> None:
        item = (dict(dev), dict(cmd_payload), sig)
        with self._dispatch_cond:
            # Only the newest command for a device matters. One that is off holds up the others for seconds, so switching
            # a sanitizer off waits for no other device, and nothing takes such a command out of the queue again.
            urgent = dev.get("type") == "air_sanitizer" and cmd_payload.get("on") is False
            for old in [q for q in self._dispatch_queue if q[0]["id"] == dev["id"]]:
                if urgent or dev.get("type") != "air_sanitizer":
                    self._dispatch_queue.remove(old)
            if urgent and self._dispatching not in (None, dev["id"]):
                threading.Thread(target=self._dispatch_one, args=(item,), name="airq-off", daemon=True).start()
                return
            if urgent:
                self._dispatch_queue.appendleft(item)
            else:
                self._dispatch_queue.append(item)
            if self._dispatch_thread is None or not self._dispatch_thread.is_alive():
                self._dispatch_thread = threading.Thread(
                    target=self._dispatch_worker_loop,
                    name="airq-dispatch",
                    daemon=True,
                )
                self._dispatch_thread.start()
            self._dispatch_cond.notify()

    def _execute_device_dispatch(self, dev: dict[str, Any], cmd_payload: dict[str, Any], sig: str) -> None:
        dev_id = dev["id"]
        transport = dev.get("transport", "mqtt")
        ok = False
        detail = ""

        if transport == "mqtt":
            raw_topic = str(dev.get("topic") or f"phonecluster/devices/{dev_id}/cmd")
            try:
                topic = _validate_mqtt_topic(raw_topic, allow_internal=False)
            except ValueError as exc:
                topic = ""
                detail = str(exc)
            if topic:
                tmpl = dev.get("payload_template")
                if isinstance(tmpl, str) and tmpl.strip():
                    msg = _safe_render_template(tmpl, cmd_payload)
                else:
                    msg = json.dumps(cmd_payload)
                if dev.get("type") == "air_sanitizer" and self._mqtt_publish_override is None and self.mqtt_host:
                    # The lasting connection notices a dead broker only after a while. An OFF must not count as sent until then.
                    try:
                        mqtt_publish_direct(self.mqtt_host, self.mqtt_port, self.mqtt_username, self.mqtt_password, topic, msg.encode("utf-8"))
                        ok = True
                    except (OSError, ValueError):
                        ok = False
                else:
                    ok = self._mqtt_publish(topic, msg)
                detail = f"mqtt:{topic}"

        elif transport == "http_rest":
            url = str(dev.get("url") or "").strip()
            if not url:
                detail = "missing url"
            else:
                if dev.get("type") == "wled_hud" and not url.rstrip("/").endswith("/json/state"):
                    url = url.rstrip("/") + "/json/state"
                hdrs = {"Content-Type": "application/json"}
                if dev.get("token"):
                    hdrs["Authorization"] = f"Bearer {dev['token']}"
                method = str(dev.get("method") or "POST").upper()
                ok, detail = self._http_call(
                    url,
                    method=method,
                    headers=hdrs,
                    body=json.dumps(cmd_payload).encode("utf-8"),
                )

        elif transport == "homeassistant":
            env_ha_url = str(os.environ.get("HA_URL") or "").strip().rstrip("/")
            dev_ha_url = str(dev.get("ha_url") or "").strip().rstrip("/")
            ha_url = dev_ha_url or env_ha_url
            # Security: NEVER leak server env HA_TOKEN to a different caller-supplied ha_url origin!
            ha_token = str(dev.get("ha_token") or dev.get("token") or "").strip()
            if not ha_token and ha_url and env_ha_url and (not dev_ha_url or _url_origin(dev_ha_url) == _url_origin(env_ha_url)):
                ha_token = str(os.environ.get("HA_TOKEN") or "").strip()
            entity_id = str(dev.get("entity_id") or "").strip().lower()
            domain = str(dev.get("ha_domain") or (entity_id.split(".", 1)[0] if "." in entity_id else "")).strip().lower()
            if not ha_url or not entity_id or not _HA_ENTITY_RE.fullmatch(entity_id):
                detail = "missing or invalid ha_url / entity_id"
            elif domain not in _HA_ALLOWED_DOMAINS:
                detail = f"disallowed HA domain '{domain}'"
            else:
                if "target_pct" in cmd_payload:
                    pct = int(cmd_payload["target_pct"])
                    if pct <= 0:
                        svc = "turn_off"
                        svc_data: dict[str, Any] = {"entity_id": entity_id}
                    elif domain == "fan":
                        svc = "set_percentage"
                        svc_data = {"entity_id": entity_id, "percentage": pct}
                    else:
                        svc = "turn_on"
                        svc_data = {"entity_id": entity_id}
                elif "mode" in cmd_payload:
                    mode = str(cmd_payload["mode"])
                    if mode == "off":
                        svc = "turn_off"
                        svc_data = {"entity_id": entity_id}
                    else:
                        svc = "set_preset_mode" if domain == "fan" else "turn_on"
                        svc_data = {"entity_id": entity_id, **({"preset_mode": mode} if domain == "fan" else {})}
                else:
                    svc = "turn_on" if cmd_payload.get("on") else "turn_off"
                    svc_data = {"entity_id": entity_id}
                hdrs = {"Content-Type": "application/json"}
                if ha_token:
                    hdrs["Authorization"] = f"Bearer {ha_token}"
                ok, detail = self._http_call(
                    f"{ha_url}/api/services/{domain}/{svc}",
                    method="POST",
                    headers=hdrs,
                    body=json.dumps(svc_data).encode("utf-8"),
                )

        elif transport == "tuya_bridge":
            bridge_url = str(dev.get("bridge_url") or os.environ.get("TUYA_BRIDGE_URL") or "").strip().rstrip("/")
            tuya_id = str(dev.get("tuya_device_id") or dev_id).strip()
            if not bridge_url:
                detail = "missing bridge_url"
            else:
                dps_map = dev.get("dps_map") if isinstance(dev.get("dps_map"), dict) else {}
                power_dp = str(dps_map.get("power") or "1")
                speed_dp = str(dps_map.get("speed") or "3")
                mode_dp = str(dps_map.get("mode") or "4")
                dps: dict[str, Any] = {}
                if "target_pct" in cmd_payload:
                    pct = int(cmd_payload["target_pct"])
                    dps[power_dp] = pct > 0
                    if pct > 0:
                        dps[speed_dp] = pct
                elif "mode" in cmd_payload:
                    mode = str(cmd_payload["mode"])
                    dps[power_dp] = mode != "off"
                    if mode != "off":
                        dps[mode_dp] = mode
                elif "on" in cmd_payload:
                    dps[power_dp] = bool(cmd_payload["on"])
                bridge_hdrs = {"Content-Type": "application/json"}
                if self.tuya_bridge_token:
                    bridge_hdrs["Authorization"] = f"Bearer {self.tuya_bridge_token}"
                ok, detail = self._http_call(
                    f"{bridge_url}/device/{urllib.parse.quote(tuya_id, safe='')}/dps",
                    method="POST",
                    headers=bridge_hdrs,
                    body=json.dumps({"dps": dps}).encode("utf-8"),
                )

        entry = {
            "ts": round(self._wall_clock(), 2),
            "device_id": dev_id,
            "type": dev.get("type"),
            "transport": transport,
            "command": cmd_payload,
            "ok": ok,
            "detail": redact_url(detail),
        }
        with self._lock:
            self.dispatch_log.appendleft(entry)
            self._device_answers[dev_id] = ok
            if dev.get("type") == "air_sanitizer" and cmd_payload.get("on") is False:
                self._note_sanitizer_off_locked(dev_id, ok)
            if ok:
                self._command_retry.pop(dev_id, None)
                self._sent_at[dev_id] = self._clock()
            elif self._last_dispatched_sig.get(dev_id) == sig:
                # Try again, but not with every sensor reading: that kept the queue busy for a device that is off
                self._last_dispatched_sig.pop(dev_id, None)
                self._command_retry[dev_id] = (sig, self._clock() + COMMAND_RETRY_SEC)

    def _note_sanitizer_off_locked(self, dev_id: str, ok: bool) -> None:
        """Remember an OFF that did not arrive. Once it does, the purge starts anew: the device ran until now."""
        dev, st = self.devices.get(dev_id), self._sanitizer_state.get(dev_id)
        if dev is None or st is None or st.get("active") or bool(st.get("off_failed")) == (not ok):
            return
        now = self._clock()
        st["off_failed"] = not ok
        if not ok:
            st["off_retry_at"] = now + SANITIZER_OFF_RETRY_SEC
        elif dev.get("sanitizer_type") in OPEN_HAZARD_SANITIZER_TYPES:
            st["state"] = "purging"
            st["purge_until"] = now + max(10.0, float(dev.get("exhaust_purge_min", 20.0))) * 60.0
        self._save_sanitizer_state_locked()

    def _dispatch_device_locked(self, dev: dict[str, Any], cmd_payload: dict[str, Any], *, force: bool = False, repeat: bool = False) -> bool:
        """Dispatch command via device's configured transport with duplicate-command suppression."""
        if not force and not dev.get("enabled", True):
            return False
        dev_id = dev["id"]
        sig = json.dumps(cmd_payload, sort_keys=True)
        due = repeat and self._clock() - self._sent_at.get(dev_id, float("inf")) >= FAN_REPEAT_SEC
        if not force and not due and self._last_dispatched_sig.get(dev_id) == sig:
            self.suppressed_command_count += 1
            return False
        failed = self._command_retry.get(dev_id)
        if not force and not self._purging and failed is not None and failed[0] == sig and self._clock() < failed[1]:
            return False

        self._last_dispatched_sig[dev_id] = sig
        self._sent_at.pop(dev_id, None)  # until it has arrived
        if self._async_dispatch:
            self._enqueue_async_dispatch(dev, cmd_payload, sig)
        else:
            self._execute_device_dispatch(dict(dev), dict(cmd_payload), sig)
        return True

    def _determine_wled_state_locked(self, severity: float, hcho_ratio: float, safe_to_enter: bool) -> str:
        if not safe_to_enter or severity >= 0.60 or hcho_ratio >= 0.85:
            return "fume_alert"
        if int(self.fleet_state.get("paused_or_failed", 0)) > 0:
            return "paused_failed"
        if int(self.fleet_state.get("printing_count", 0)) > 0:
            return "printing"
        return "clean"

    def _dispatch_all_actuators_locked(
        self,
        target_pct: int,
        severity: float,
        hcho_ratio: float,
        safe_to_enter: bool,
        advisory: str,
    ) -> None:
        # Fan command topic. A command that did not reach the broker is sent again, and a running fan is told now and then.
        now = self._clock()
        if target_pct != self._last_fan_duty or (target_pct > 0 and now >= self._fan_topic_at):
            changed = target_pct != self._last_fan_duty
            arrived = self._mqtt_publish(
                "printfarm/fan/cmd",
                json.dumps({"fan_duty_pct": target_pct, "reason": advisory, "ts": int(self._wall_clock())}),
            )
            self._last_fan_duty = target_pct if arrived or not self.mqtt_host else -1
            self._fan_topic_at = now + FAN_REPEAT_SEC
            if self.ha_mqtt_discovery and changed and arrived:
                self._mqtt_publish("phonecluster/aq/fan/percentage", str(target_pct), retain=True)
                self._mqtt_publish("phonecluster/aq/fan/state", "ON" if target_pct > 0 else "OFF", retain=True)

        wled_key = self._determine_wled_state_locked(severity, hcho_ratio, safe_to_enter)
        wled_prof = WLED_STATE_PROFILES[wled_key]

        for dev in self.devices.values():
            dtype = dev.get("type")
            if dtype in {"pwm_fan", "slow_pwm_fan"}:
                cmode = dev.get("control_mode", "pwm")
                if cmode == "stepped":
                    cmd: dict[str, Any] = {
                        "target_pct": target_pct,
                        "level": stepped_fan_level_for_pct(target_pct),
                        "on": target_pct > 0,
                    }
                elif cmode == "slow_pwm" or dtype == "slow_pwm_fan":
                    cmd = {
                        "target_pct": target_pct,
                        "duty_cycle": round(target_pct / 100.0, 2),
                        "window_sec": float(dev.get("window_sec", 60.0)),
                        "on": target_pct > 0,
                    }
                else:
                    cmd = {"target_pct": target_pct, "on": target_pct > 0}
                self._dispatch_device_locked(dev, cmd, repeat=target_pct > 0)

            elif dtype == "air_purifier":
                mode = purifier_mode_for_pct(target_pct)
                self._dispatch_device_locked(dev, {"mode": mode, "on": mode != "off"})

            elif dtype == "wled_hud":
                wled_payload = {
                    "on": True,
                    "bri": wled_prof["bri"],
                    "seg": [
                        {
                            "id": 0,
                            "fx": wled_prof["fx"],
                            "pal": wled_prof["pal"],
                            "sx": wled_prof["sx"],
                            "col": wled_prof["col"],
                        }
                    ],
                    "preset_label": wled_prof["name"],
                    "hub_state": wled_key,
                }
                self._dispatch_device_locked(dev, wled_payload)

    # ------------------------------------------------------------------
    # Sensor Ingestion, Fusion & Staleness Watchdog
    # ------------------------------------------------------------------

    def ingest(self, payload: dict[str, Any], *, over_mqtt: bool = False) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a JSON object")

        now_clock = self._clock()
        source = _zone_name(payload.get("zone") or payload.get("source") or "default")
        occ_raw = payload.get("occupancy")
        occ_clean = str(occ_raw).strip().lower() if occ_raw is not None else ""
        if occ_clean in VALID_OCCUPANCY and occ_clean != "empty":
            with self._lock:  # at once: a wrong number further on refuses the message, but somebody is in the room
                self._apply_occupancy_locked(occ_clean, now_clock, over_mqtt, source)

        def _opt_float(raw_v: Any, key: str) -> float | None:
            if raw_v is None:
                return None
            if isinstance(raw_v, str):
                s = raw_v.strip().lower()
                if s in {"", "none", "null", "nan", "warming", "warming_up", "unavailable", "unknown"}:
                    return None
            if isinstance(raw_v, bool):
                raise ValueError(f"'{key}' must be numeric")
            fv = float(raw_v)
            if not math.isfinite(fv):
                raise ValueError(f"'{key}' must be finite")
            return fv

        ts_opt = _opt_float(payload.get("ts"), "ts")
        ts = ts_opt if ts_opt is not None else self._wall_clock()
        warming_all = bool(payload.get("warming_up", False))
        warming_set = {
            _METRIC_ALIASES.get(str(k).strip().lower(), str(k).strip().lower())
            for k in (payload.get("warming_sensors") or [])
            if str(k).strip()
        }

        parsed_metrics: dict[str, float] = {}
        for k, v in payload.items():
            lk = str(k).strip().lower()
            canon = _METRIC_ALIASES.get(lk, lk)
            if canon not in NUMERIC_METRICS:
                continue
            if warming_all or canon in warming_set:
                continue
            fv = _opt_float(v, k)
            if fv is None:
                continue
            if canon == "humidity_pct":
                fv = max(0.0, min(100.0, fv))
            elif canon in _POLLUTANT_METRICS:
                fv = max(0.0, min(MAX_METRIC_VALUE, fv))
            elif canon.endswith("_c") and not CELSIUS_RANGE[0] < fv < CELSIUS_RANGE[1]:
                continue  # the same as no reading; the formulas divide by zero near absolute zero
            elif abs(fv) > MAX_METRIC_VALUE:
                continue
            parsed_metrics[canon] = fv

        # Convert between hcho_ugm3 and hcho_ppb cleanly when only one is supplied
        if "hcho_ugm3" in parsed_metrics and "hcho_ppb" not in parsed_metrics:
            parsed_metrics["hcho_ppb"] = round(parsed_metrics["hcho_ugm3"] / 1.228, 2)
        elif "hcho_ppb" in parsed_metrics and "hcho_ugm3" not in parsed_metrics:
            parsed_metrics["hcho_ugm3"] = round(parsed_metrics["hcho_ppb"] * 1.228, 2)

        interval = _opt_float(payload.get("interval_sec"), "interval_sec") or 0.0  # a dust sensor measures every 5 minutes
        interval = max(0.0, min(MAX_REPORT_INTERVAL_SEC, interval))

        with self._lock:
            if occ_clean == "empty":
                self._apply_occupancy_locked(occ_clean, now_clock, over_mqtt, source)

            # Cap distinct zones to prevent unbounded RAM growth from arbitrary zone names
            if source not in self._zones and len(self._zones) >= MAX_ZONES:
                oldest_key = min(self._zones.keys(), key=lambda k: float(self._zones[k].get("received_at", 0.0)))
                self._zones.pop(oldest_key, None)
                self._pcb_soak_start_by_zone.pop(oldest_key, None)

            z = self._zones.setdefault(
                source,
                {"source": source, "metrics": {}, "metric_received_at": {}, "last_ts": ts, "received_at": now_clock, "warming_sensors": []},
            )
            z["last_ts"] = ts
            z["received_at"] = now_clock
            z["warming_sensors"] = sorted(warming_set)
            z["warming_up"] = bool(warming_all)
            z["interval_sec"] = interval
            for mk, mv in parsed_metrics.items():
                z["metrics"][mk] = mv
                z["metric_received_at"][mk] = now_clock

            # Persist row (keep backward-compatible columns for EWMA/Z-score/10m forecast)
            voc_val = parsed_metrics.get("voc_index", z["metrics"].get("voc_index", 100.0))
            pm25_val = parsed_metrics.get("pm2_5", z["metrics"].get("pm2_5", 5.0))
            co2_val = parsed_metrics.get("co2_ppm", z["metrics"].get("co2_ppm", 450.0))
            temp_val = parsed_metrics.get("temp_c", z["metrics"].get("temp_c", 23.0))
            hum_val = parsed_metrics.get("humidity_pct", z["metrics"].get("humidity_pct", 45.0))
            aqi = compute_aqi(pm25_val, voc_val, co2_val)

            row = (ts, source, voc_val, pm25_val, co2_val, temp_val, hum_val, aqi)
            self._recent_rows.append(row)
            last_ts, last_aqi = self._last_row.get(source, (float("-inf"), 0))
            if self._conn is not None and (abs(ts - last_ts) >= DB_ROW_SEC or abs(aqi - last_aqi) >= 10):
                self._last_row[source] = (ts, aqi)
                self._unsaved_rows.append((*row, json.dumps(parsed_metrics)))
                self._flush_if_due_locked()

            # Track PCB thermal delta heat-soak per zone (never mixes temp_c from zone A with pcb_temp from zone B!)
            z_derived = compute_derived_metrics(z["metrics"])
            pcb_d = z_derived.get("pcb_thermal_delta_c")
            warn_delta = float(self.thresholds.get("pcb_delta_warn_c", 4.0))
            soak_sec = float(self.thresholds.get("pcb_heat_soak_min", 15.0)) * 60.0
            if pcb_d is not None and abs(pcb_d) > warn_delta:
                if source not in self._pcb_soak_start_by_zone:
                    self._pcb_soak_start_by_zone[source] = ts
            elif pcb_d is not None:
                self._pcb_soak_start_by_zone.pop(source, None)
            self._pcb_heat_soak_warning = any(
                (float(self._zones.get(zn, {}).get("last_ts", ts)) - start_t) >= soak_sec
                for zn, start_t in self._pcb_soak_start_by_zone.items()
            )

            snap = self._evaluate_locked(now_clock, dispatch=True)

        self._publish_ha_if_enabled(snap)
        self._notify_subscribers(snap)
        return snap

    def _stale_after(self, zone: dict[str, Any]) -> float:
        """A sensor that reports every 5 minutes is not silent after 5 minutes and a second."""
        return max(float(self.thresholds.get("stale_timeout_sec", 300.0)), 2.5 * float(zone.get("interval_sec") or 0.0))

    def _silent_sensors_locked(self, now: float) -> list[dict[str, Any]]:
        """Sensors that reported the air before and do not now, with their last ratings (1.0 = at the limit)."""
        out = []
        printing = self._prints_locked(now)[0] > 0
        for src, z in sorted(self._zones.items()):
            limit = self._stale_after(z)
            ages = {k: now - float(z["metric_received_at"].get(k, 0.0)) for k in z["metrics"]}
            old = {k: v for k, v in z["metrics"].items() if ages[k] > limit}
            if not old:
                continue
            derived = compute_derived_metrics(old)
            old.pop("co2_ppm", None)  # tells about the people in the room, not about the print
            severity, hcho, dominant, ratios = compute_severity_and_dominant(old, derived, self.thresholds)
            if ratios:
                age = min(ages[k] for k in old)
                out.append({"source": src, "age_sec": round(age, 1), "severity": severity, "hcho_ratio": hcho, "dominant": dominant,
                            "counts": printing or age <= limit + SILENT_SENSOR_SEC})  # a print gives off fumes as long as it runs
        return out

    def _fuse_zones_locked(self, now_clock: float) -> tuple[dict[str, float], dict[str, Any], list[str]]:
        """Fuse fresh metrics across all registered sensor zones; flag stale zones as unavailable."""
        fused: dict[str, float] = {}
        zones_view: dict[str, Any] = {}
        stale_sources: list[str] = []

        for src, z in sorted(self._zones.items()):
            stale_sec = self._stale_after(z)
            age = max(0.0, now_clock - float(z.get("received_at", 0.0)))
            is_stale = age > stale_sec
            if is_stale:
                stale_sources.append(src)
            fresh_metrics: dict[str, float] = {}
            for mk, mv in z["metrics"].items():
                m_age = max(0.0, now_clock - float(z["metric_received_at"].get(mk, 0.0)))
                if m_age <= stale_sec:
                    fresh_metrics[mk] = mv
                    if mk in _POLLUTANT_METRICS:
                        fused[mk] = max(fused.get(mk, mv), mv)
                    else:
                        fused[mk] = mv
            zones_view[src] = {
                "source": src,
                "status": "unavailable" if is_stale else ("warming_up" if z.get("warming_up") else "online"),
                "unavailable": is_stale,
                "age_sec": round(age, 1),
                "last_ts": z.get("last_ts", 0.0),
                "warming_sensors": list(z.get("warming_sensors") or []),
                "metrics": fresh_metrics,
                "derived": compute_derived_metrics(fresh_metrics),
            }
        return fused, zones_view, stale_sources

    def _legacy_analytics_locked(self) -> dict[str, Any]:
        """Worked out once per reading, not once per question."""
        newest = self._recent_rows[-1] if self._recent_rows else None
        if self._analytics is None or self._analytics[0] is not newest:
            self._analytics = (newest, self._compute_legacy_analytics_locked())
        return self._analytics[1]

    def _compute_legacy_analytics_locked(self) -> dict[str, Any]:
        rows = list(self._recent_rows)
        if not rows:
            return {
                "latest": None,
                "count": 0,
                "ewma_voc": 0.0,
                "ewma_pm25": 0.0,
                "zscore_voc": 0.0,
                "zscore_pm25": 0.0,
                "anomaly_detected": False,
                "forecast_10m": {"voc_index": 0.0, "pm25": 0.0},
                "recent": [],
            }

        vocs = [float(r[2]) for r in rows]
        pms = [float(r[3]) for r in rows]
        ts_arr = [float(r[0]) for r in rows]

        alpha = 0.25
        ewma_voc = vocs[0]
        ewma_pm = pms[0]
        for v, p in zip(vocs[1:-1], pms[1:-1]):
            ewma_voc = alpha * v + (1.0 - alpha) * ewma_voc
            ewma_pm = alpha * p + (1.0 - alpha) * ewma_pm

        base_vocs = vocs[:-1] if len(vocs) > 1 else vocs
        base_pms = pms[:-1] if len(pms) > 1 else pms
        mean_v = sum(base_vocs) / len(base_vocs)
        mean_p = sum(base_pms) / len(base_pms)
        std_v = math.sqrt(sum([(x - mean_v) ** 2 for x in base_vocs]) / len(base_vocs))
        std_p = math.sqrt(sum([(x - mean_p) ** 2 for x in base_pms]) / len(base_pms))

        cur_v = vocs[-1]
        cur_p = pms[-1]
        z_v = (cur_v - ewma_voc) / max(std_v, 5.0)
        z_p = (cur_p - ewma_pm) / max(std_p, 1.5)
        anomaly = (len(rows) >= 4) and (z_v >= 2.5 or z_p >= 2.5)

        win = min(len(rows), 10)
        dt = max(1.0, ts_arr[-1] - ts_arr[-win]) if win >= 2 else 60.0
        dv_dt = (vocs[-1] - vocs[-win]) / dt if win >= 2 else 0.0
        dp_dt = (pms[-1] - pms[-win]) / dt if win >= 2 else 0.0
        f_voc = max(0.0, round(cur_v + dv_dt * 600.0, 1))
        f_pm = max(0.0, round(cur_p + dp_dt * 600.0, 1))

        last = rows[-1]
        return {
            "latest": {
                "ts": last[0],
                "source": last[1],
                "voc_index": last[2],
                "pm25": last[3],
                "co2_ppm": last[4],
                "temp_c": last[5],
                "humidity_pct": last[6],
                "aqi": last[7],
            },
            "count": len(rows),
            "ewma_voc": round(ewma_voc, 2),
            "ewma_pm25": round(ewma_pm, 2),
            "zscore_voc": round(z_v, 2),
            "zscore_pm25": round(z_p, 2),
            "anomaly_detected": anomaly,
            "forecast_10m": {"voc_index": f_voc, "pm25": f_pm},
            "recent": [
                {"ts": r[0], "voc_index": r[2], "pm25": r[3], "co2_ppm": r[4], "aqi": r[7]}
                for r in rows[-40:]
            ],
        }

    def _publish_ha_if_enabled(self, snap: dict[str, Any]) -> None:
        if self.ha_mqtt_discovery and self.mqtt_host:
            self._publish_ha_state(snap)

    def _aggregate_zone_derived(self, zones_view: dict[str, Any], fused: dict[str, float]) -> dict[str, float | None]:
        """Compute derived metrics per-zone first so multi-zone sensors never cross-contaminate thermal deltas."""
        per_zone = [z["derived"] for z in zones_view.values() if not z.get("unavailable") and isinstance(z.get("derived"), dict)]
        if not per_zone:
            return compute_derived_metrics(fused)
        chem_vals = [d["chemical_fume_anomaly_ppm"] for d in per_zone if d.get("chemical_fume_anomaly_ppm") is not None]
        dew_vals = [d["dew_point_c"] for d in per_zone if d.get("dew_point_c") is not None]
        ah_vals = [d["absolute_humidity_gm3"] for d in per_zone if d.get("absolute_humidity_gm3") is not None]
        pcb_vals = [d["pcb_thermal_delta_c"] for d in per_zone if d.get("pcb_thermal_delta_c") is not None]
        return {
            "chemical_fume_anomaly_ppm": max(chem_vals) if chem_vals else compute_derived_metrics(fused)["chemical_fume_anomaly_ppm"],
            "dew_point_c": max(dew_vals) if dew_vals else None,
            "absolute_humidity_gm3": max(ah_vals) if ah_vals else None,
            "pcb_thermal_delta_c": max(pcb_vals, key=lambda x: abs(x)) if pcb_vals else None,
        }

    def _entry_answer_locked(
        self, now: float, severity: float, hcho_ratio: float, dominant: str, ratios: dict[str, float], zones: dict[str, Any],
        silent: list[dict[str, Any]], not_off: list[str],
    ) -> dict[str, str]:
        """May a person go in? "yes" needs a fresh measurement; without one nobody knows. Never "yes" where `safe_to_enter` is false."""

        def answer(word: str, why: str) -> dict[str, str]:
            return {"answer": word, "why": why}

        def ago(seconds: float) -> str:
            return f"{seconds / 3600.0:.0f} hours" if seconds >= 7200 else f"{max(1.0, seconds / 60.0):.0f} min"

        if not_off:
            return answer("no", f"{', '.join(not_off)} did not take the off command and may still run. Cut its power by hand.")
        for dev_id, dev in self.devices.items():
            st = self._sanitizer_state.get(dev_id)
            if st is None or dev.get("type") != "air_sanitizer" or dev.get("sanitizer_type") not in OPEN_HAZARD_SANITIZER_TYPES:
                continue
            name = str(dev.get("name") or dev_id)
            if st["active"]:
                return answer("no", f"{name} is running.")
            if st["state"] == "purging":
                return answer("no", f"The room is being aired after {name}: {ago(max(0.0, st['purge_until'] - now))} left.")
            if st["armed"]:
                return answer("no", f"{name} is armed and can start at any moment.")
        if severity >= 1.0 or hcho_ratio >= 1.0:
            return answer("no", f"{dominant} is over the limit.")
        for s in silent:
            if s["severity"] >= 1.0 or s["hcho_ratio"] >= 1.0:
                return answer("no", f"{s['dominant']} was over the limit when sensor {s['source']} fell silent {ago(s['age_sec'])} ago.")
        if silent:
            return answer("unknown", f"Sensor {silent[0]['source']} has been silent for {ago(silent[0]['age_sec'])}.")
        rated = [k for k in ratios if k != "co2_ppm"]
        if not rated:
            if any(z["status"] == "warming_up" or z["warming_sensors"] for z in zones.values()):
                return answer("unknown", "The sensor is still warming up.")
            return answer("unknown", "Only CO2 is measured, and that says nothing about fumes." if ratios else "No air sensor has reported yet.")
        _count, materials = self._prints_locked(now)
        fumes = any(gives_off_fumes(m) for m in materials) or now < self._airing_until["high"]
        gas_measured = any(k not in ("pm2_5", "pm10_0") for k in rated)
        if fumes and not gas_measured:
            return answer("unknown", "A material that gives off fumes is or was just printed, and only dust is measured here.")
        if severity >= 0.6:
            return answer("yes", f"Within the limits, but {dominant} is at {severity * 100:.0f}% of its limit.")
        return answer("yes", "Fumes and dust are within the limits." if gas_measured and {"pm2_5", "pm10_0"} & set(rated)
                      else "The measured gases are within the limits." if gas_measured else "Dust is within the limits. Fumes are not measured.")

    def _evaluate_locked(self, now_clock: float, *, dispatch: bool) -> dict[str, Any]:
        fused, zones_view, stale_sources = self._fuse_zones_locked(now_clock)
        derived = self._aggregate_zone_derived(zones_view, fused)
        severity, hcho_ratio, dominant, ratios = compute_severity_and_dominant(fused, derived, self.thresholds)
        any_purge, safe_to_enter = self._update_sanitizers_locked(now_clock, dispatch=dispatch)
        if severity >= 1.0 or hcho_ratio >= 1.0:
            safe_to_enter = False

        # A sensor that fell silent says nothing about the air now, so its last values go on steering the fan for a while.
        silent = self._silent_sensors_locked(now_clock)
        counting = [s for s in silent if s["counts"]]
        worst = max([severity, *(s["severity"] for s in counting)])
        worst_hcho = max([hcho_ratio, *(s["hcho_ratio"] for s in counting)])
        if any(s["severity"] >= 1.0 or s["hcho_ratio"] >= 1.0 for s in silent):
            safe_to_enter = False  # over the limit when last heard of

        if dispatch:
            self._purging = any_purge
            self._advance_prints_locked(now_clock)
        # Air drawn through a heated chamber cools the part. Where the chamber and the gas in the room are both measured,
        # little air is enough to begin with: the measured gas raises the speed when that is not so.
        warm_enclosure = "enclosure_temp_c" in fused and not silent and any(
            k in ratios for k in ("tvoc_ppb", "voc_index", "voc_aqi", "hcho_ppb", "chemical_fume_ppm")
        )
        auto = self._auto_level_locked(
            now_clock, worst, worst_hcho,
            self._least_fan_locked(now_clock, blind=bool(silent), warm_enclosure=warm_enclosure),
        )
        auto_pct = auto[0]
        if dispatch:
            self._auto = auto

        # Manual override yield + hazard emergency override
        override_active = self._manual_override_pct is not None and now_clock < self._manual_override_until
        emergency_override = False
        if override_active:
            # Once taken over, the fan stays at 100% as long as the automatic speed does: no jumping around the limit
            if worst >= 1.00 or worst_hcho >= 1.00 or any_purge or (self._emergency_override_active and auto_pct >= 100):
                emergency_override = True
                target_pct = 100
            else:
                target_pct = int(self._manual_override_pct or 0)
        else:
            if dispatch and self._manual_override_pct is not None and now_clock >= self._manual_override_until:
                self._manual_override_pct = None
                self._manual_override_until = 0.0
                self._manual_override_source = ""
            target_pct = 100 if any_purge else auto_pct

        if dispatch:
            self._emergency_override_active = emergency_override
            self._current_target_pct = target_pct
            for src in [k for k, z in self._zones.items() if now_clock - z["received_at"] > max(FORGET_SENSOR_SEC, self._stale_after(z))]:
                del self._zones[src]
                self._pcb_soak_start_by_zone.pop(src, None)
            # Accumulate air_purifier filter_hours_used when running
            elapsed_h = max(0.0, (now_clock - self._last_purifier_tick_ts) / 3600.0)
            self._last_purifier_tick_ts = now_clock
            if target_pct > 0 and elapsed_h > 0.0:
                for dev in self.devices.values():
                    if dev.get("type") == "air_purifier" and dev.get("enabled", True):
                        dev["filter_hours_used"] = round(float(dev.get("filter_hours_used") or 0.0) + elapsed_h, 6)
                        self._filter_hours_unsaved += elapsed_h
                if self._filter_hours_unsaved >= FILTER_SAVE_HOURS:
                    self._save_filter_hours_locked()
            minute = int(now_clock // 60)
            rated = round(severity * 100) if ratios else -1  # -1: nothing measured, which is not the same as clean
            if self._trend and self._trend[-1][0] == minute:
                self._trend[-1][1:] = [max(self._trend[-1][1], rated), target_pct]
            else:
                self._trend.append([minute, rated, target_pct])

        # Filament Moisture Guard (worst-case across active zones)
        rh_thr = float(self.thresholds.get("moisture_rh_pct", 55.0))
        ah_thr = float(self.thresholds.get("moisture_abs_gm3", 12.5))
        moisture_alert = any(
            (not z.get("unavailable"))
            and (
                (z["metrics"].get("humidity_pct") is not None and z["metrics"]["humidity_pct"] > rh_thr)
                or (z["derived"].get("absolute_humidity_gm3") is not None and z["derived"]["absolute_humidity_gm3"] > ah_thr)
            )
            for z in zones_view.values()
        )

        printing_now = self._prints_locked(now_clock)[0]
        airing_left = 0.0 if printing_now else max(0.0, max(self._airing_until.values()) - now_clock)

        # Build human-readable advisory
        not_off = [
            k for k, st in self._sanitizer_state.items()
            if st.get("off_failed") and not st["active"] and self.devices.get(k, {}).get("sanitizer_type") in OPEN_HAZARD_SANITIZER_TYPES
        ]
        if not_off:
            advisory = f"SANITIZER {', '.join(not_off)} DID NOT TAKE THE OFF COMMAND and may still run — DO NOT ENTER; cut its power by hand."
        elif any_purge:
            advisory = "POST-SANITIZATION PURGE ACTIVE — Exhaust forced to 100%; DO NOT ENTER until purge completes."
        elif emergency_override:
            advisory = f"EMERGENCY HAZARD OVERRIDE ({dominant}) — Overrode manual hold; exhaust at 100%."
        elif override_active:
            rem = max(0.0, (self._manual_override_until - now_clock) / 60.0)
            advisory = f"Manual override active ({target_pct}%, {rem:.1f} min remaining; source={self._manual_override_source})."
        elif counting and worst > severity and target_pct >= 40:
            names = ", ".join(s["source"] for s in counting)
            advisory = f"Sensor {names} fell silent; the fan stays at {target_pct}% as its last values asked for."
        elif target_pct >= 100:
            advisory = f"HIGH POLLUTANTS ({dominant}) — Exhaust at 100%; ventilate print lab."
        elif target_pct >= 60:
            advisory = f"Elevated fumes/particulates ({dominant}) — Exhaust stepped to {target_pct}%."
        elif target_pct >= 20 and airing_left > 0:
            advisory = f"Airing after a print ({target_pct}%, {airing_left / 60.0:.0f} min left)."
        elif target_pct >= 20:
            advisory = f"Active ventilation ({target_pct}%, dominant: {dominant})."
        elif not fused:
            advisory = "Waiting for air quality sensor readings."
        else:
            advisory = "Air quality nominal — Exhaust fan idle (0%)."

        entry = self._entry_answer_locked(now_clock, severity, hcho_ratio, dominant, ratios, zones_view, silent, not_off)
        if entry["answer"] == "yes" and not safe_to_enter:  # two answers must never contradict each other
            entry = {"answer": "no", "why": advisory}

        if dispatch:
            self._dispatch_all_actuators_locked(target_pct, severity, hcho_ratio, safe_to_enter, advisory)

        legacy = self._legacy_analytics_locked()
        return {
            "service": "air-quality-hub",
            **legacy,
            "severity": severity,
            "hcho_ratio": hcho_ratio,
            "pollutant_ratios": ratios,
            "dominant_pollutant": dominant,
            "target_pct": target_pct,
            "recommended_fan_duty_pct": target_pct,
            "ventilation_needed": target_pct >= 40 or severity >= 0.42 or any_purge,
            "advisory": advisory,
            "fused_metrics": fused,
            "derived": derived,
            "zones": zones_view,
            "stale_sources": stale_sources,
            "silent_sensors": silent,
            "airing_after_print_sec": round(airing_left),
            "print_hub_silent": self._print_hub_silent_locked(now_clock),
            "filament_moisture_alert": moisture_alert,
            "pcb_heat_soak_warning": self._pcb_heat_soak_warning,
            "occupancy": self._known_occupancy_locked(),
            "fleet_state": dict(self.fleet_state),
            "override": {
                "active": override_active,
                "target_pct": self._manual_override_pct if override_active else None,
                "remaining_sec": round(max(0.0, self._manual_override_until - now_clock), 1) if override_active else 0.0,
                "source": self._manual_override_source if override_active else "",
                "emergency_override": emergency_override,
            },
            "safe_to_enter": safe_to_enter,
            "entry": entry,
            "purge_active": any_purge,
            "sanitizers": {k: dict(v) for k, v in self._sanitizer_state.items()},
            "devices": [redact_secrets(self.devices[k]) for k in sorted(self.devices.keys())],
            "thresholds": dict(self.thresholds),
            "logging_enabled": self.logging_enabled,
            "suppressed_command_count": self.suppressed_command_count,
            "recent_dispatches": list(self.dispatch_log)[:20],
        }

    def _evaluate_and_dispatch_locked(self, now_clock: float) -> dict[str, Any]:
        return self._evaluate_locked(now_clock, dispatch=True)

    def status(self, *, now_ts: float | None = None) -> dict[str, Any]:
        """Pure read-only snapshot (never mutates hysteresis or dispatches actuators on GET scrapes)."""
        with self._lock:
            now_clock = float(now_ts) if now_ts is not None else self._clock()
            return self._evaluate_locked(now_clock, dispatch=False)

    def tick(self) -> dict[str, Any]:
        """Advance time-based watchdogs (staleness, sanitizer timers, override expiry) and dispatch changes."""
        with self._lock:
            self._flush_if_due_locked()
            snap = self._evaluate_locked(self._clock(), dispatch=True)
        self._publish_ha_if_enabled(snap)
        self._notify_subscribers(snap)
        return snap

    def watch(self, interval_sec: float = 15.0) -> None:
        """Call `tick()` until the hub closes. It ends sanitizer runs, so no error may end this loop."""
        while not self._stop.wait(interval_sec):
            try:
                self.tick()
            except Exception as exc:
                print(f"WARN: watchdog: {type(exc).__name__}: {exc}", flush=True)

    # ------------------------------------------------------------------
    # Bidirectional Home Assistant MQTT Discovery
    # ------------------------------------------------------------------

    def build_ha_discovery_configs(self) -> list[tuple[str, dict[str, Any]]]:
        """Generate standard Home Assistant MQTT Discovery configs (zero invalid `device_class: gas` on HCHO)."""
        device_block = {
            "identifiers": ["phonecluster_air_quality_hub"],
            "name": "PhoneCluster Air Quality Hub",
            "manufacturer": "PhoneCluster",
            "model": "Smart Print-Lab Air Hub",
        }
        common = {
            "availability_topic": MQTT_AVAILABILITY_TOPIC,
            "device": device_block,
            "origin": {"name": "PhoneCluster air hub"},
        }
        state_topic = "phonecluster/aq/state"
        configs: list[tuple[str, dict[str, Any]]] = []

        # (key, friendly_name, unit, device_class_or_None, state_class_or_None, icon, value_tpl)
        sensor_defs: list[tuple[str, str, str | None, str | None, str | None, str, str]] = [
            ("pm1_0", "PM1.0", "µg/m³", "pm1", "measurement", "mdi:blur", "{{ value_json.fused_metrics.pm1_0 | default(none) }}"),
            ("pm2_5", "PM2.5", "µg/m³", "pm25", "measurement", "mdi:blur", "{{ value_json.fused_metrics.pm2_5 | default(none) }}"),
            ("pm10_0", "PM10", "µg/m³", "pm10", "measurement", "mdi:blur", "{{ value_json.fused_metrics.pm10_0 | default(none) }}"),
            # CRITICAL: Formaldehyde MUST NOT set device_class: "gas" (causes HA statistics errors)
            ("hcho_ppb", "Formaldehyde (HCHO)", "ppb", None, "measurement", "mdi:molecule", "{{ value_json.fused_metrics.hcho_ppb | default(none) }}"),
            ("hcho_ugm3", "Formaldehyde Mass", "µg/m³", None, "measurement", "mdi:molecule", "{{ value_json.fused_metrics.hcho_ugm3 | default(none) }}"),
            ("tvoc_ppb", "TVOC", "ppb", "volatile_organic_compounds_parts", "measurement", "mdi:chemical-weapon", "{{ value_json.fused_metrics.tvoc_ppb | default(none) }}"),
            ("voc_index", "VOC Index", None, None, "measurement", "mdi:air-filter", "{{ value_json.fused_metrics.voc_index | default(none) }}"),
            ("co2_ppm", "CO2", "ppm", "carbon_dioxide", "measurement", "mdi:molecule-co2", "{{ value_json.fused_metrics.co2_ppm | default(none) }}"),
            ("eco2_ppm", "eCO2", "ppm", None, "measurement", "mdi:molecule-co2", "{{ value_json.fused_metrics.eco2_ppm | default(none) }}"),
            ("co_ppm", "CO", "ppm", "carbon_monoxide", "measurement", "mdi:molecule-co", "{{ value_json.fused_metrics.co_ppm | default(none) }}"),
            ("ozone_ppb", "Ozone", "ppb", None, "measurement", "mdi:molecule", "{{ value_json.fused_metrics.ozone_ppb | default(none) }}"),
            ("enclosure_temp_c", "Enclosure Temperature", "°C", "temperature", "measurement", "mdi:thermometer", "{{ value_json.fused_metrics.enclosure_temp_c | default(none) }}"),
            ("temp_c", "Temperature", "°C", "temperature", "measurement", "mdi:thermometer", "{{ value_json.fused_metrics.temp_c | default(none) }}"),
            ("humidity_pct", "Humidity", "%", "humidity", "measurement", "mdi:water-percent", "{{ value_json.fused_metrics.humidity_pct | default(none) }}"),
            ("pressure_hpa", "Pressure", "hPa", "atmospheric_pressure", "measurement", "mdi:gauge", "{{ value_json.fused_metrics.pressure_hpa | default(none) }}"),
            ("chemical_fume_anomaly", "Chemical Fume Anomaly", "ppm", None, "measurement", "mdi:alert-decagram", "{{ value_json.derived.chemical_fume_anomaly_ppm | default(none) }}"),
            ("dew_point", "Dew Point", "°C", "temperature", "measurement", "mdi:thermometer-water", "{{ value_json.derived.dew_point_c | default(none) }}"),
            ("absolute_humidity", "Absolute Humidity", "g/m³", None, "measurement", "mdi:water", "{{ value_json.derived.absolute_humidity_gm3 | default(none) }}"),
            ("pcb_thermal_delta", "Sensor PCB Thermal Delta", "°C", None, "measurement", "mdi:chip", "{{ value_json.derived.pcb_thermal_delta_c | default(none) }}"),
            ("severity", "Air Quality Severity", None, None, "measurement", "mdi:gauge-full", "{{ value_json.severity }}"),
            ("dominant_pollutant", "Dominant Pollutant", None, None, None, "mdi:alert-circle-outline", "{{ value_json.dominant_pollutant }}"),
        ]
        for key, label, unit, dclass, sclass, icon, tpl in sensor_defs:
            cfg: dict[str, Any] = {
                "name": label,
                "unique_id": f"phonecluster_aq_{key}",
                "state_topic": state_topic,
                "value_template": tpl,
                "icon": icon,
                "default_entity_id": f"sensor.phonecluster_aq_{key}",
                **common,
            }
            if unit is not None:
                cfg["unit_of_measurement"] = unit
            if dclass is not None:
                cfg["device_class"] = dclass
            if sclass is not None:
                cfg["state_class"] = sclass
            configs.append((f"homeassistant/sensor/phonecluster_aq/{key}/config", cfg))

        # Binary sensors
        binary_defs = [
            ("ventilation_needed", "Ventilation Needed", "problem", "{{ 'ON' if value_json.ventilation_needed else 'OFF' }}"),
            ("filament_moisture_alert", "Filament Moisture Guard", "moisture", "{{ 'ON' if value_json.filament_moisture_alert else 'OFF' }}"),
            ("pcb_heat_soak_warning", "Sensor PCB Heat-Soak Warning", "heat", "{{ 'ON' if value_json.pcb_heat_soak_warning else 'OFF' }}"),
            ("safe_to_enter", "Lab Safe To Enter", "safety",
             "{{ {'yes': 'OFF', 'no': 'ON'}.get(value_json.entry, 'None') }}"),  # None: Home Assistant shows "unknown"
        ]
        for key, label, dclass, tpl in binary_defs:
            configs.append(
                (
                    f"homeassistant/binary_sensor/phonecluster_aq/{key}/config",
                    {
                        "name": label,
                        "unique_id": f"phonecluster_aq_{key}",
                        "state_topic": state_topic,
                        "value_template": tpl,
                        "device_class": dclass,
                        "default_entity_id": f"binary_sensor.phonecluster_aq_{key}",
                        **common,
                    },
                )
            )

        # Tunable threshold numbers
        num_defs = [
            ("hcho_ppb", "HCHO Threshold", "ppb", 10, 500, 5),
            ("tvoc_ppb", "TVOC Threshold", "ppb", 100, 5000, 25),
            ("co2_ppm", "CO2 Threshold", "ppm", 600, 3000, 50),
            ("pm2_5", "PM2.5 Threshold", "µg/m³", 5, 250, 5),
            ("pm10_0", "PM10 Threshold", "µg/m³", 10, 500, 5),
            ("chemical_fume_ppm", "Chemical Fume Threshold", "ppm", 50, 2000, 25),
            ("voc_aqi", "VOC AQI Threshold", None, 2, 5, 1),
        ]
        for key, label, unit, vmin, vmax, step in num_defs:
            ncfg: dict[str, Any] = {
                "name": label,
                "unique_id": f"phonecluster_aq_thr_{key}",
                "state_topic": state_topic,
                "value_template": f"{{{{ value_json.thresholds.{key} }}}}",
                "command_topic": f"phonecluster/aq/cmd/threshold/{key}",
                "min": vmin,
                "max": vmax,
                "step": step,
                "entity_category": "config",
                "default_entity_id": f"number.phonecluster_aq_thr_{key}",
                **common,
            }
            if unit:
                ncfg["unit_of_measurement"] = unit
            configs.append((f"homeassistant/number/phonecluster_aq/thr_{key}/config", ncfg))

        # Exhaust Fan entity (bidirectional override support)
        configs.append(
            (
                "homeassistant/fan/phonecluster_aq/exhaust/config",
                {
                    "name": "Print Lab Exhaust Fan",
                    "unique_id": "phonecluster_aq_exhaust_fan",
                    "state_topic": "phonecluster/aq/fan/state",
                    "command_topic": "phonecluster/aq/cmd/fan/state",
                    "percentage_state_topic": "phonecluster/aq/fan/percentage",
                    "percentage_command_topic": "phonecluster/aq/cmd/fan/percentage",
                    "speed_range_min": 1,
                    "speed_range_max": 100,
                    "default_entity_id": "fan.phonecluster_aq_exhaust",
                    **common,
                },
            )
        )
        # A fan set by hand in Home Assistant is held for a while; this ends the hold
        configs.append(
            (
                "homeassistant/button/phonecluster_aq/fan_auto/config",
                {
                    "name": "Exhaust Fan Back To Automatic",
                    "unique_id": "phonecluster_aq_fan_auto",
                    "command_topic": "phonecluster/aq/cmd/fan/state",
                    "payload_press": "AUTO",
                    "icon": "mdi:fan-auto",
                    "default_entity_id": "button.phonecluster_aq_fan_auto",
                    **common,
                },
            )
        )
        return configs

    def publish_ha_discovery(self, snapshot: dict[str, Any] | None = None) -> int:
        """Announce the entities that are not announced yet; a measurement only when a sensor delivers it."""
        measured = snapshot or {"fused_metrics": {}, "derived": {}}
        published = 0
        for topic, payload in self.build_ha_discovery_configs():
            source = re.search(r"value_json\.(fused_metrics|derived)\.(\w+)", str(payload.get("value_template")))
            if topic in self._ha_known or (source and measured[source.group(1)].get(source.group(2)) is None):
                continue
            if self._mqtt_publish(topic, json.dumps(payload), retain=True):
                self._ha_known.add(topic)
                published += 1
        return published

    def _publish_ha_state(self, snapshot: dict[str, Any]) -> None:
        compact = {
            "severity": snapshot["severity"],
            "dominant_pollutant": snapshot["dominant_pollutant"],
            "target_pct": snapshot["target_pct"],
            "ventilation_needed": snapshot["ventilation_needed"],
            "filament_moisture_alert": snapshot["filament_moisture_alert"],
            "pcb_heat_soak_warning": snapshot["pcb_heat_soak_warning"],
            "safe_to_enter": snapshot["safe_to_enter"],
            "entry": snapshot["entry"]["answer"],
            "thresholds": snapshot["thresholds"],
        }
        decision = json.dumps({k: v for k, v in compact.items() if k not in ("severity", "dominant_pollutant")})
        compact["fused_metrics"] = snapshot["fused_metrics"]
        compact["derived"] = snapshot["derived"]
        seen = {k for part in ("fused_metrics", "derived") for k, v in snapshot[part].items() if v is not None}
        state = json.dumps(compact)
        with self._ha_state_lock:
            # The topic is retained, so sending the same state again tells nobody anything new. Home Assistant keeps every
            # change in its database, so new measurements wait for each other. `_last_ha_state` is "" after a failure.
            now = time.monotonic()
            if now < self._next_ha_state_at:
                if self._last_ha_state in ("", state) or (decision == self._last_ha_decision and now < self._ha_quiet_until):
                    return
            if not seen <= self._ha_seen:
                self.publish_ha_discovery(snapshot)
            sent = self._mqtt_publish("phonecluster/aq/state", state, retain=True)
            self._ha_seen = seen | self._ha_seen if sent else set()
            self._last_ha_state = state if sent else ""
            self._last_ha_decision = decision
            self._ha_quiet_until = now + HA_STATE_MIN_SEC
            self._next_ha_state_at = now + (HA_STATE_REPEAT_SEC if sent else HA_STATE_RETRY_SEC)

    # ------------------------------------------------------------------
    # MQTT Listener & Prometheus / Report Exports
    # ------------------------------------------------------------------

    def start_mqtt_listener(self) -> None:
        """Keep one connection to the broker: sensor readings and commands come in, states and fan commands go out."""
        if not self.mqtt_host or self._mqtt_link is not None:
            return

        def _message(topic: str, text: str, retained: bool) -> None:
            # The broker hands out a retained message at every new connection. Nobody knows how old that is: an "empty" room
            # or a reading from last week would count as fresh. It may only make things safer: "occupied" and "unknown" count.
            if retained:
                self._heed_retained_occupancy(topic, text)
            else:
                self.handle_mqtt_message(topic, text)

        self._mqtt_link = MqttLink(
            self.mqtt_host, self.mqtt_port, self.mqtt_username, self.mqtt_password,
            topics=("printfarm/air/#", "phonecluster/air/#", "phonecluster/aq/cmd/#"),
            will_topic=MQTT_AVAILABILITY_TOPIC, on_message=_message, on_connect=self._mqtt_connected,
            on_lost=self._mqtt_lost,
        )
        self._mqtt_link.start()

    def _heed_retained_occupancy(self, topic: str, text: str) -> None:
        try:
            state: Any = text
            sensor = ""
            if topic != "phonecluster/aq/cmd/occupancy":
                obj = json.loads(text)
                state = obj.get("occupancy") if isinstance(obj, dict) else None
                sensor = _zone_name((obj.get("zone") or obj.get("source") if isinstance(obj, dict) else "") or topic.rsplit("/", 1)[-1])
            clean = str(state or "").strip().lower()
            if clean in VALID_OCCUPANCY and clean != "empty":
                self.set_occupancy(clean, over_mqtt=True, sensor=sensor)
        except (ValueError, RecursionError):
            pass

    def _mqtt_lost(self) -> None:
        with self._lock:
            if self.occupancy == "empty" and self._occupancy_over_mqtt:
                self._empty_in_doubt = True
            if self._mqtt_lost_at is None:
                self._mqtt_lost_at = self._clock()

    def _mqtt_connected(self) -> None:
        self._mqtt_publish(MQTT_AVAILABILITY_TOPIC, "online", retain=True)
        with self._lock:
            self._mqtt_lost_at = None
            self._last_fan_duty = -1  # a broker that restarted lost it
        with self._ha_state_lock:
            self._ha_known.clear()
            self._ha_seen.clear()
            self._last_ha_state = ""
            self._next_ha_state_at = 0.0
            if self.ha_mqtt_discovery:
                self.publish_ha_discovery()
        self.tick()

    def handle_mqtt_message(self, topic: str, raw_msg: str) -> None:
        """Process inbound MQTT sensor telemetry or Home Assistant command topics."""
        try:
            if topic.startswith("phonecluster/aq/cmd/threshold/"):
                key = topic.rsplit("/", 1)[-1]
                self.update_thresholds({key: float(raw_msg)})
                return
            if topic == "phonecluster/aq/cmd/fan/percentage":
                self.set_manual_override(int(float(raw_msg)), source="homeassistant")
                return
            if topic == "phonecluster/aq/cmd/fan/state":
                val = raw_msg.strip().upper()
                if val == "OFF":
                    self.set_manual_override(0, source="homeassistant")
                elif val == "ON":
                    with self._lock:
                        cur_pct = self._current_target_pct
                    self.set_manual_override(max(20, cur_pct), source="homeassistant")
                elif val == "AUTO":
                    self.clear_manual_override()
                return
            if topic == "phonecluster/aq/cmd/occupancy":
                self.set_occupancy(raw_msg, over_mqtt=True)
                return
            obj = json.loads(raw_msg)
            if isinstance(obj, dict):
                if "source" not in obj and "zone" not in obj:
                    obj["zone"] = topic.rsplit("/", 1)[-1] or "mqtt"
                self.ingest(obj, over_mqtt=True)
        except (ValueError, TypeError, ArithmeticError, RecursionError, PermissionError):
            pass

    def render_prometheus(self) -> str:
        st = self.status()
        lines = [
            "# HELP phonecluster_aq_severity Normalized multi-pollutant severity ratio (0..1+)",
            "# TYPE phonecluster_aq_severity gauge",
            f"phonecluster_aq_severity {st['severity']}",
            "# HELP phonecluster_aq_target_fan_pct Stepped extraction fan target percentage (0..100)",
            "# TYPE phonecluster_aq_target_fan_pct gauge",
            f"phonecluster_aq_target_fan_pct {st['target_pct']}",
            "# HELP phonecluster_aq_safe_to_enter 1 if safe to enter print lab, 0 if purging or hazard",
            "# TYPE phonecluster_aq_safe_to_enter gauge",
            f"phonecluster_aq_safe_to_enter {1 if st['safe_to_enter'] else 0}",
            "# HELP phonecluster_aq_filament_moisture_alert 1 if RH > 55% or abs_humidity > 12.5 g/m3",
            "# TYPE phonecluster_aq_filament_moisture_alert gauge",
            f"phonecluster_aq_filament_moisture_alert {1 if st['filament_moisture_alert'] else 0}",
            "# HELP phonecluster_aq_suppressed_commands_total Duplicate actuator commands suppressed",
            "# TYPE phonecluster_aq_suppressed_commands_total counter",
            f"phonecluster_aq_suppressed_commands_total {st['suppressed_command_count']}",
        ]
        for mk, mv in sorted(st["fused_metrics"].items()):
            lines.append(f'phonecluster_aq_metric{{metric="{mk}"}} {mv}')
        for dk, dv in sorted(st["derived"].items()):
            if dv is not None:
                lines.append(f'phonecluster_aq_derived{{metric="{dk}"}} {dv}')
        return "\n".join(lines) + "\n"

    def export_report(self, fmt: str = "json") -> tuple[str, str]:
        st = self.status()
        f_clean = str(fmt or "json").strip().lower()
        if f_clean == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["ts", "voc_index", "pm25", "co2_ppm", "aqi"])
            for r in st["recent"]:
                writer.writerow([r["ts"], r["voc_index"], r["pm25"], r["co2_ppm"], r["aqi"]])
            return "text/csv; charset=utf-8", buf.getvalue()
        if f_clean in {"md", "markdown"}:
            lines = [
                "# PhoneCluster Air Quality Lab Report",
                "",
                f"- **Severity:** `{st['severity']}` (Dominant: `{st['dominant_pollutant']}`)",
                f"- **Target Fan:** `{st['target_pct']}%`",
                f"- **Safe to Enter:** `{st['safe_to_enter']}`",
                f"- **Filament Moisture Guard:** `{st['filament_moisture_alert']}`",
                f"- **Advisory:** {st['advisory']}",
                "",
                "## Fused Metrics",
            ]
            for k, v in sorted(st["fused_metrics"].items()):
                lines.append(f"- `{k}`: `{v}`")
            lines.append("")
            lines.append("## Derived Metrics")
            for k, v in sorted(st["derived"].items()):
                lines.append(f"- `{k}`: `{v}`")
            return "text/markdown; charset=utf-8", "\n".join(lines) + "\n"
        return "application/json", json.dumps(st, indent=2)

    def view(self) -> dict[str, Any]:
        """What the page shows, and nothing else: a fraction of `/api/status`."""
        with self._lock:
            now = self._clock()
            st = self._evaluate_locked(now, dispatch=False)
            count, materials = self._prints_locked(now)
            answers = dict(self._device_answers)
            trend = [list(t) for t in self._trend]
        fused, ratios = st["fused_metrics"], st["pollutant_ratios"]
        values = [
            {"name": name, "value": f"{fused[key]:.{digits}f}", "unit": unit, "part": round(ratios[rating] * 100) if rating in ratios else None}
            for key, name, unit, digits, rating in PAGE_METRICS if key in fused
        ]
        devices = []
        for dev in st["devices"]:
            sanitizer = st["sanitizers"].get(dev["id"]) or {}
            if dev["type"] == "air_sanitizer":
                state = {"running": "running", "purging": "off, airing"}.get(str(sanitizer.get("state")), "armed" if sanitizer.get("armed") else "off")
            elif dev["type"] == "wled_hud":
                state = "on"
            else:
                state = f"{st['target_pct']}%" if st["target_pct"] else "off"
            devices.append({
                "name": str(dev.get("name") or dev["id"]), "kind": _DEVICE_KINDS.get(dev["type"], dev["type"]), "state": state,
                "enabled": bool(dev.get("enabled", True)), "answered": answers.get(dev["id"]),
            })
        return {
            "entry": st["entry"],
            "fan": {"pct": st["target_pct"], "why": st["advisory"]},
            "printing": {"count": count, "materials": sorted(set(materials)), "hub_silent": bool(count) and st["print_hub_silent"]},
            "values": values,
            "moisture": st["filament_moisture_alert"],
            "sensors": [{"name": z["source"], "state": z["status"], "age": round(z["age_sec"])} for z in st["zones"].values()],
            "devices": devices,
            "trend": trend,
        }

    def render_html(self) -> str:
        """The page with the answer already in it; its script fills in the rest and keeps it up to date."""
        st = self.status()
        entry = st["entry"]
        parts = {
            "ANSWER": entry["answer"], "WORD": _ENTRY_WORDS[entry["answer"]], "WHY": entry["why"],
            "FAN": f"{st['target_pct']}%" if st["target_pct"] else "Off", "ADVICE": st["advisory"],
        }
        return re.sub(r"%%([A-Z]+)%%", lambda m: html.escape(parts[m.group(1)]), _PAGE_HTML)


# Backward-compatible class alias
AirQualityGuardian = AirQualityHub


class _HardenedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._places = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*args, **kwargs)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._places.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:  # no thread for it
            self._places.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._places.release()


_HOME_NAMES = (
    ".local", ".lan", ".home", ".home.arpa", ".internal", ".intranet", ".localdomain", ".localhost", ".cluster", ".ts.net", ".fritz.box",
)


def is_home_address(host_header: str | None, more: tuple[str, ...] = ()) -> bool:
    """Whether a page asked under an address that only this network has.

    A web page elsewhere can let its own name point to this hub for a moment (DNS rebinding). The browser then takes the
    hub for a part of that page and hands over what it answers. An IP address or a name of the home network cannot be
    used like that.
    """
    raw = str(host_header or "").strip().lower()
    name = raw[1:].partition("]")[0] if raw.startswith("[") else raw.partition(":")[0]
    name = name.rstrip(".")
    if not name or "." not in name or name.endswith(_HOME_NAMES) or name in more:
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def resolve_api_token(explicit: str | None = None) -> str:
    """Token guarding this service's write API: `explicit`, else `$APP_API_TOKEN` ("" disables writes)."""
    raw = os.environ.get("APP_API_TOKEN", "") if explicit is None else explicit
    token = str(raw or "").strip()
    return "" if token.startswith("{{") else token


def token_matches(supplied: str, expected: str) -> bool:
    """Constant-time token comparison; an unset expected token never matches."""
    if not expected:
        return False
    return hmac.compare_digest(str(supplied or "").strip().encode("utf-8"), expected.encode("utf-8"))


def bearer_matches(header_value: str | None, expected: str) -> bool:
    scheme, _, supplied = str(header_value or "").strip().partition(" ")
    return scheme.lower() == "bearer" and token_matches(supplied, expected)


def make_handler(hub: AirQualityHub, api_token: str | None = None) -> type[BaseHTTPRequestHandler]:
    sse_sem = threading.BoundedSemaphore(MAX_SSE_CLIENTS)
    write_token = resolve_api_token(api_token)
    allowed_hosts = tuple(name.strip().lower() for name in os.environ.get("ALLOWED_HOSTS", "").split(",") if name.strip())

    class Handler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            self.request.settimeout(10.0)
            super().setup()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, ctype: str, raw: bytes, *, csp: str = "") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")  # an old "safe to enter" must not come out of a cache
            if csp:
                self.send_header("Content-Security-Policy", csp)
            self.end_headers()
            self.wfile.write(raw)

        def _authorized_write(self) -> bool:
            """Fans, plugs, sanitizers and safety interlocks change state: require the service token."""
            if not write_token:
                self._send(
                    HTTPStatus.FORBIDDEN,
                    "application/json",
                    b'{"error":"write API disabled: set APP_API_TOKEN (PhoneCluster generates it at deploy time)"}',
                )
                return False
            if not bearer_matches(self.headers.get("Authorization"), write_token):
                self._send(
                    HTTPStatus.UNAUTHORIZED,
                    "application/json",
                    b'{"error":"unauthorized: send Authorization: Bearer <APP_API_TOKEN>"}',
                )
                return False
            return True

        def _read_json_body(self) -> dict[str, Any] | None:
            raw_cl = self.headers.get("Content-Length")
            if raw_cl is None:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"missing Content-Length"}')
                return None
            try:
                clen = int(raw_cl)
            except ValueError:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"invalid Content-Length"}')
                return None
            if clen <= 0:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"request body must be non-empty"}')
                return None
            if clen > MAX_BODY_BYTES:
                self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "application/json", b'{"error":"payload exceeds 128 KB"}')
                return None
            try:
                obj = json.loads(self.rfile.read(clen).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return None
            if not isinstance(obj, dict):
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"JSON body must be an object"}')
                return None
            return obj

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            host = self.headers.get("Host")
            if not is_home_address(host, allowed_hosts) and not bearer_matches(self.headers.get("Authorization"), write_token):
                name = re.sub(r"[^A-Za-z0-9.:-]", "", str(host))[:100]
                self._send(HTTPStatus.FORBIDDEN, "application/json", json.dumps({"error": (
                    f"The hub does not know the address {name} and shows nothing there without the access token, because foreign web pages could "
                    f"read along. Open the hub by its IP address, or set ALLOWED_HOSTS={name.partition(':')[0]} for it.")}).encode("utf-8"))
                return
            if path == "/":
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", hub.render_html().encode("utf-8"), csp=_PAGE_CSP)
            elif path == "/api/view":
                self._send(HTTPStatus.OK, "application/json", json.dumps(hub.view(), separators=(",", ":")).encode("utf-8"))
            elif path == "/api/status":
                self._send(HTTPStatus.OK, "application/json", json.dumps(hub.status()).encode("utf-8"))
            elif path == "/metrics":
                self._send(HTTPStatus.OK, "text/plain; version=0.0.4; charset=utf-8", hub.render_prometheus().encode("utf-8"))
            elif path == "/api/thresholds":
                with hub._lock:
                    thr_snap = dict(hub.thresholds)
                self._send(HTTPStatus.OK, "application/json", json.dumps(thr_snap).encode("utf-8"))
            elif path == "/api/devices":
                self._send(HTTPStatus.OK, "application/json", json.dumps({"devices": hub.list_devices()}).encode("utf-8"))
            elif path == "/api/ha/discovery":
                cfgs = [{"topic": t, "payload": p} for t, p in hub.build_ha_discovery_configs()]
                self._send(HTTPStatus.OK, "application/json", json.dumps({"configs": cfgs}).encode("utf-8"))
            elif path == "/api/report":
                fmt = (qs.get("format") or ["json"])[0]
                ctype, body = hub.export_report(fmt)
                self._send(HTTPStatus.OK, ctype, body.encode("utf-8"))
            elif path == "/api/events":
                self._handle_sse()
            else:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

        def _handle_sse(self) -> None:
            if not sse_sem.acquire(blocking=False):
                self._send(HTTPStatus.SERVICE_UNAVAILABLE, "application/json", b'{"error":"too many SSE clients"}')
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            q: collections.deque[str] = collections.deque(maxlen=16)
            ev = threading.Event()

            def _on_update(snap: dict[str, Any]) -> None:
                q.append(json.dumps(snap))
                ev.set()

            hub.add_subscriber(_on_update)
            try:
                initial = json.dumps(hub.status())
                self.wfile.write(f"data: {initial}\n\n".encode("utf-8"))
                self.wfile.flush()
                deadline = time.monotonic() + 300.0
                while time.monotonic() < deadline and not hub._stop.is_set():
                    if ev.wait(timeout=15.0):
                        ev.clear()
                        while q:
                            msg = q.popleft()
                            self.wfile.write(f"data: {msg}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    else:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except OSError:
                pass
            finally:
                hub.remove_subscriber(_on_update)
                sse_sem.release()

        def do_POST(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            known = path in {
                "/api/ingest",
                "/api/thresholds",
                "/api/devices",
                "/api/override",
                "/api/fleet",
                "/api/occupancy",
                "/api/logging",
            } or (path.startswith("/api/devices/") and path.endswith("/sanitizer"))
            if not known:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')
                return
            if not self._authorized_write():
                return
            obj = self._read_json_body()
            if obj is None:
                return
            try:
                if path == "/api/ingest":
                    res = hub.ingest(obj)
                elif path == "/api/thresholds":
                    res = {"thresholds": hub.update_thresholds(obj)}
                elif path == "/api/devices":
                    res = {"device": hub.register_device(obj)}
                elif path == "/api/override":
                    if "target_pct" not in obj or isinstance(obj["target_pct"], bool):
                        raise ValueError("missing or non-numeric 'target_pct'")
                    raw_min = obj.get("minutes")
                    if raw_min is not None and isinstance(raw_min, bool):
                        raise ValueError("'minutes' must be numeric")
                    res = hub.set_manual_override(
                        int(obj["target_pct"]),
                        minutes=float(raw_min) if raw_min is not None else None,
                        source=str(obj.get("source") or "api"),
                    )
                elif path == "/api/fleet":
                    res = hub.set_fleet_state(obj)
                elif path == "/api/occupancy":
                    res = hub.set_occupancy(str(obj.get("occupancy") or obj.get("state") or ""))
                elif path == "/api/logging":
                    res = hub.set_logging_enabled(bool(obj.get("enabled", True)))
                else:
                    dev_id = path[len("/api/devices/") : -len("/sanitizer")].strip("/")
                    res = hub.control_sanitizer(dev_id, str(obj.get("action") or ""))
            except KeyError as exc:
                self._send(HTTPStatus.NOT_FOUND, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            except PermissionError as exc:
                self._send(HTTPStatus.CONFLICT, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            except (ValueError, TypeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            self._send(HTTPStatus.OK, "application/json", json.dumps(res).encode("utf-8"))

        def do_DELETE(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path != "/api/override" and not path.startswith("/api/devices/"):
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')
                return
            if not self._authorized_write():
                return
            if path == "/api/override":
                res = hub.clear_manual_override()
                self._send(HTTPStatus.OK, "application/json", json.dumps(res).encode("utf-8"))
            elif path.startswith("/api/devices/"):
                dev_id = path[len("/api/devices/") :].strip("/")
                try:
                    removed = hub.remove_device(dev_id)
                except PermissionError as exc:
                    self._send(HTTPStatus.CONFLICT, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                    return
                if removed:
                    self._send(HTTPStatus.OK, "application/json", json.dumps({"deleted": dev_id}).encode("utf-8"))
                else:
                    self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"device not found"}')
            else:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

    return Handler


class AirQualityTcpServer:
    """Bounded line-oriented TCP stream & control server (`:8183`)."""

    def __init__(
        self,
        hub: AirQualityHub,
        host: str = "0.0.0.0",
        port: int = 8183,
        api_token: str | None = None,
    ) -> None:
        self.hub = hub
        self.host = host
        self.port = int(port)
        self.api_token = resolve_api_token(api_token)
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._sem = threading.BoundedSemaphore(MAX_TCP_CLIENTS)
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        if self._sock is None:
            return self.port
        return int(self._sock.getsockname()[1])

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(16)
        self._sock = sock
        self._thread = threading.Thread(target=self._accept_loop, name="airq-tcp", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)  # wakes the thread waiting in accept()
            except OSError:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except OSError:
                if self._stop.is_set():
                    break
                self._stop.wait(0.5)  # out of file handles, or a client that already left
                continue
            if not self._sem.acquire(blocking=False):
                try:
                    conn.sendall(b'{"error":"too many clients"}\n')
                    conn.close()
                except OSError:
                    pass
                continue
            try:
                threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()
            except RuntimeError:
                try:
                    conn.close()
                except OSError:
                    pass
                self._sem.release()

    def _handle_client(self, conn: socket.socket) -> None:
        sub_cb: Callable[[dict[str, Any]], None] | None = None
        stream_q: collections.deque[bytes] = collections.deque(maxlen=16)
        send_lock = threading.Lock()
        streaming = False
        authed = False
        idle_deadline = time.monotonic() + 60.0
        try:
            conn.settimeout(1.0)
            buf = b""
            while not self._stop.is_set():
                # Drain any queued stream pushes non-blockingly
                while stream_q:
                    msg = stream_q.popleft()
                    with send_lock:
                        conn.sendall(msg)
                try:
                    chunk = conn.recv(2048)
                except socket.timeout:
                    if not streaming and time.monotonic() >= idle_deadline:
                        break
                    continue
                if not chunk:
                    break
                idle_deadline = time.monotonic() + 60.0
                buf += chunk
                if len(buf) > MAX_TCP_LINE_BYTES * 2:
                    with send_lock:
                        conn.sendall(b'{"error":"line too long"}\n')
                    break
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    cmd_word = line.split(None, 1)[0].upper()
                    start_stream = False
                    if cmd_word == "AUTH":
                        authed = token_matches(line[len("AUTH"):].strip(), self.api_token)
                        resp = {"auth": "ok"} if authed else {"error": "unauthorized"}
                    elif cmd_word in TCP_WRITE_COMMANDS and not authed:
                        resp = {
                            "error": "unauthorized: send AUTH <APP_API_TOKEN> first"
                            if self.api_token
                            else "write commands disabled: set APP_API_TOKEN"
                        }
                    else:
                        resp, start_stream = self._process_command(line)
                    with send_lock:
                        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                    if start_stream and sub_cb is None:
                        streaming = True

                        def _push(snap: dict[str, Any]) -> None:
                            stream_q.append((json.dumps(snap) + "\n").encode("utf-8"))

                        sub_cb = _push
                        self.hub.add_subscriber(sub_cb)
        except OSError:
            pass
        finally:
            if sub_cb is not None:
                self.hub.remove_subscriber(sub_cb)
            try:
                conn.close()
            except OSError:
                pass
            self._sem.release()

    def _process_command(self, line: str) -> tuple[dict[str, Any], bool]:
        parts = line.split(None, 2)
        cmd = parts[0].upper()
        try:
            if cmd == "PING":
                return {"pong": True}, False
            if cmd == "STATUS":
                return self.hub.status(), False
            if cmd == "STREAM":
                return {"streaming": True, "status": self.hub.status()}, True
            if cmd == "AUTO":
                return self.hub.clear_manual_override(), False
            if cmd == "OVERRIDE" and len(parts) >= 2:
                pct = int(parts[1])
                mins = float(parts[2]) if len(parts) >= 3 else None
                return self.hub.set_manual_override(pct, minutes=mins, source="tcp"), False
            if cmd == "OCCUPANCY" and len(parts) >= 2:
                return self.hub.set_occupancy(parts[1]), False
            if cmd == "INGEST" and len(parts) >= 2:
                raw_json = line[len(parts[0]) :].strip()
                return self.hub.ingest(json.loads(raw_json)), False
            return {"error": f"unknown command '{cmd}'"}, False
        except (ValueError, TypeError, json.JSONDecodeError, PermissionError) as exc:
            return {"error": str(exc)}, False


def main() -> None:
    # In a container this is process 1, which ignores SIGTERM without a handler: stopping took 10 seconds.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    port = int(os.environ.get("PORT", "8182"))
    tcp_port = int(os.environ.get("TCP_PORT", "8183"))
    data_dir = Path(os.environ.get("DATA_DIR", "./data"))
    mqtt_host = os.environ.get("MQTT_HOST") or os.environ.get("PHONECLUSTER_MQTT_HOST", "")
    mqtt_port = int(os.environ.get("MQTT_PORT") or os.environ.get("PHONECLUSTER_MQTT_PORT", "1883"))
    ha_disc = os.environ.get("HA_MQTT_DISCOVERY", "FALSE").strip().upper() in {"1", "TRUE", "YES"}
    logging_en = os.environ.get("LOGGING_ENABLED", "TRUE").strip().upper() not in {"0", "FALSE", "NO"}
    allow_pub = os.environ.get("ALLOW_PUBLIC_URLS", "FALSE").strip().upper() in {"1", "TRUE", "YES"}

    hub = AirQualityHub(
        data_dir / "air_quality.db",
        mqtt_host=mqtt_host,
        mqtt_port=mqtt_port,
        ha_mqtt_discovery=ha_disc,
        logging_enabled=logging_en,
        allow_public_urls=allow_pub,
        mqtt_username=os.environ.get("MQTT_USERNAME") or os.environ.get("PHONECLUSTER_MQTT_USERNAME", ""),
        mqtt_password=os.environ.get("MQTT_PASSWORD") or os.environ.get("PHONECLUSTER_MQTT_PASSWORD", ""),
        tuya_bridge_token=os.environ.get("TUYA_BRIDGE_TOKEN", ""),
    )
    hub.start_mqtt_listener()

    if not resolve_api_token():
        print("WARN: APP_API_TOKEN is not set; the HTTP/TCP write API is disabled.", flush=True)
    tcp_srv: AirQualityTcpServer | None = None
    if tcp_port > 0:
        tcp_srv = AirQualityTcpServer(hub, "0.0.0.0", tcp_port)
        tcp_srv.start()

    # Background 15s watchdog tick for staleness, sanitizer max runtime & post-purge completion
    threading.Thread(target=hub.watch, name="airq-watchdog", daemon=True).start()

    srv = _HardenedHTTPServer(("0.0.0.0", port), make_handler(hub))
    print(
        f"air_quality_hub listening on 0.0.0.0:{port} (tcp={tcp_port}, logging={hub.logging_enabled}, ha_discovery={ha_disc})",
        flush=True,
    )
    try:
        srv.serve_forever(poll_interval=3600)  # requests wake it; the default wakes the phone twice a second
    except KeyboardInterrupt:
        pass
    finally:
        if tcp_srv is not None:
            tcp_srv.stop()
        hub.close()
        srv.server_close()


if __name__ == "__main__":
    main()
