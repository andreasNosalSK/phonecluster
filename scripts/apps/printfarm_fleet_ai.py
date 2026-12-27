#!/usr/bin/env python3
"""PhoneCluster Print Farm Fleet AI Watcher & Lab Coordinator (`:8180`).

Stdlib-first edge service for 3D print-farm failure detection, fleet coordination,
material usage accounting, cross-app Air Quality Hub sync, and optional local LLM briefing:
- Pulls snapshots from `CAMERA_URL` (SSRF-validated) or accepts `POST /api/analyze`.
- Compares each picture with the ones before it, without any AI model. It can say that the camera
  is dark, frozen or gone, or that a part of the picture became much more cluttered and stayed that
  way. It does not know what a failed print looks like: for a model use `printfarm-ai-node`.
- Asks Moonraker or OctoPrint first (if configured) and fetches no pictures while nothing is printed.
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
import hashlib
import hmac
import html
import http.client
import io
import ipaddress
import json
import math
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
from array import array
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Sequence

MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_AI_RESP_BYTES = 64 * 1024
MAX_AI_CTX_BYTES = 16 * 1024
MAX_PRINTERS = 64
SLOW_ANSWER_FACTOR = 3  # a device may take three times its timeout for a whole answer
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


# --- picture watch: the same text in printfarm_hub.py, printfarm_ai_node.py and printfarm_fleet_ai.py (a test compares them)
WATCH_COLS, WATCH_ROWS = 32, 18  # pictures are compared as this many areas
WATCH_CELLS = WATCH_COLS * WATCH_ROWS
WATCH_MAX_PIXELS = 12_000_000
WATCH_MAX_PRINTERS = 64
WATCH_LEARN_LOOKS = 8  # pictures with movement in them before anything is judged
WATCH_LEARN = 0.03  # how fast "normal" follows the pictures
WATCH_RECENT = 0.2  # how fast "now" follows them: one odd picture alone changes little
WATCH_LIMIT = 0.035  # this share of the picture must have changed and stayed changed
WATCH_GAP_SEC = 900.0  # after a longer break the old pictures say nothing about the new one
# Cameras that send MJPEG often leave the usual tables out (JPEG standard, annex K).
_JPEG_USUAL_TABLES = bytes.fromhex(
    "0000010501010101010100000000000000000102030405060708090a0b"
    "100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f0243362728209"
    "0a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a83848586"
    "8788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6"
    "e7e8e9eaf1f2f3f4f5f6f7f8f9fa"
    "0100030101010101010101010000000000000102030405060708090a0b"
    "1100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a16"
    "2434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a828384"
    "85868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5"
    "e6e7e8e9eaf2f3f4f5f6f7f8f9fa"
)


class PictureError(ValueError):
    """A picture that cannot be looked at; the text says why."""


class _JpegTable:
    """One Huffman table, looked up with the next 16 bits of the picture."""

    def __init__(self, spec: bytes) -> None:
        one = array("H", bytes(131072))  # symbol << 8 | length of its code; 0: no such code
        code, at = 0, 16
        for length in range(1, 17):
            for symbol in spec[at:at + spec[length - 1]]:
                first, count = code << (16 - length), 1 << (16 - length)
                if first + count > 65536:
                    raise PictureError("the picture is damaged")
                one[first:first + count] = array("H", [symbol << 8 | length]) * count
                code += 1
            at += spec[length - 1]
            code <<= 1
        self.one = one
        self.many = array("I", bytes(262144))  # filled when needed, see skip()

    def skip(self, window: int) -> int:
        """All codes that fit in these 16 bits at once: end of block << 16 | coefficients << 8 | bits."""
        used = passed = 0
        while used < 16:
            entry = self.one[window << used & 0xFFFF]
            length, symbol = entry & 255, entry >> 8
            if not entry or used + length > 16:
                break
            used += length
            if symbol == 0:
                self.many[window] = found = 65536 | passed << 8 | used
                return found
            used += symbol & 15
            passed += (symbol >> 4) + 1
        if not used:
            raise PictureError("the picture is damaged")
        self.many[window] = found = passed << 8 | used
        return found


_JPEG_TABLES: dict[bytes, _JpegTable] = {}


def _jpeg_table(spec: bytes) -> _JpegTable:
    table = _JPEG_TABLES.get(spec)
    if table is None:
        if len(_JPEG_TABLES) >= 8:  # a camera that makes its own tables for each picture must not fill the memory
            _JPEG_TABLES.clear()
        table = _JPEG_TABLES[spec] = _JpegTable(spec)
    return table


def _jpeg_tables(data: bytes) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    at = 0
    while at + 17 <= len(data):
        size = 17 + sum(data[at + 1:at + 17])
        if at + size > len(data):
            break
        found[data[at]] = data[at + 1:at + size]
        at += size
    return found


def picture_areas(data: bytes) -> tuple[list[float], list[float]]:
    """Brightness (0 to 255) and detail (bits per 8x8 block) of each area of a JPEG.

    JPEG stores the average of every block; the other numbers of a block are only skipped and their length counted. That
    makes it cheap enough for a phone without any library.
    """
    if data[:2] != b"\xff\xd8":
        raise PictureError("the camera does not send JPEG pictures")
    tables = _jpeg_tables(_JPEG_USUAL_TABLES)
    quant: dict[int, int] = {}
    parts: list[tuple[int, int, int, int]] = []
    width = height = restart = 0
    progressive = False
    at, end = 2, len(data)
    while True:
        while at < end and data[at] != 0xFF:
            at += 1
        while at < end and data[at] == 0xFF:
            at += 1
        if at + 3 > end:
            raise PictureError("the picture is damaged")
        marker = data[at]
        size = data[at + 1] << 8 | data[at + 2]
        body = data[at + 3:at + 1 + size]
        at += 1 + size
        if size < 2 or at > end:
            raise PictureError("the picture is damaged")
        if marker == 0xDB:
            i = 0
            while i < len(body):
                wide = body[i] >> 4
                if i + (129 if wide else 65) > len(body):
                    raise PictureError("the picture is damaged")
                quant[body[i] & 15] = body[i + 1] << 8 | body[i + 2] if wide else body[i + 1]
                i += 129 if wide else 65
        elif marker == 0xC4:
            tables.update(_jpeg_tables(body))
        elif marker == 0xDD and len(body) >= 2:
            restart = body[0] << 8 | body[1]
        elif marker in (0xC0, 0xC1, 0xC2):
            if len(body) < 6 or len(body) < 6 + 3 * body[5] or body[0] != 8:
                raise PictureError("this kind of JPEG picture is not supported")
            progressive = marker == 0xC2
            height, width = body[1] << 8 | body[2], body[3] << 8 | body[4]
            parts = [(body[i], body[i + 1] >> 4, body[i + 1] & 15, body[i + 2]) for i in range(6, 6 + 3 * body[5], 3)]
        elif 0xC3 <= marker <= 0xCF and marker != 0xC8 and marker != 0xCC:
            raise PictureError("this kind of JPEG picture is not supported")
        elif marker == 0xD9:
            raise PictureError("the picture is damaged")
        elif marker == 0xDA:
            break
    if not parts or not body or len(body) < 4 + 2 * body[0]:
        raise PictureError("the picture is damaged")
    if width * height > WATCH_MAX_PIXELS:
        raise PictureError("the camera picture is larger than 12 megapixels")
    if not width or not height or any(not 1 <= h <= 4 or not 1 <= v <= 4 for _, h, v, _ in parts):
        raise PictureError("the picture is damaged")
    chosen = {body[1 + 2 * i]: body[2 + 2 * i] for i in range(body[0])}
    if parts[0][0] not in chosen or (progressive and (body[-3] != 0 or body[-2] != 0)):
        raise PictureError("this kind of JPEG picture is not supported")
    shift = body[-1] & 15 if progressive else 0
    most_h, most_v = max(p[1] for p in parts), max(p[2] for p in parts)
    scanned = [p for p in parts if p[0] in chosen]
    if len(scanned) == 1:  # a picture without colour (or one part per scan) is stored block by block
        _, h, v, q = scanned[0]
        unit_w, unit_h = 8 * most_h // h, 8 * most_v // v
        scanned = [(scanned[0][0], 1, 1, q)]
    else:
        unit_w, unit_h = 8 * most_h, 8 * most_v
    across, down = -(-width // unit_w), -(-height // unit_h)
    main_h, main_v = scanned[0][1], scanned[0][2]
    plan: list[tuple[array[int], _JpegTable | None, bool]] = []
    try:
        for index, (part, h, v, _q) in enumerate(scanned):
            pick = chosen[part]
            plan += [(
                _jpeg_table(tables[pick >> 4]).one, None if progressive else _jpeg_table(tables[16 | pick & 15]), index == 0,
            )] * (h * v)
        step = quant[scanned[0][3]] << shift
    except KeyError:
        raise PictureError("the picture is damaged") from None

    averages: list[int] = []
    lengths: list[int] = []
    units = across * down
    # Without restart marks the rest is one piece; the marks start with a byte that cannot appear in a piece.
    pieces = re.split(rb"\xff+[\xd0-\xd7]", data[at:]) if restart else [data[at:]]
    del data
    left = units
    for piece in pieces:
        if left <= 0:
            break
        count = min(left, restart) if restart else left
        left -= count
        _jpeg_piece(piece, count, plan, averages, lengths)
    if left > 0:
        raise PictureError("the picture is damaged")

    # Which area does each block belong to?
    sums, bits, counts = [0] * WATCH_CELLS, [0] * WATCH_CELLS, [0] * WATCH_CELLS
    cols = [min(WATCH_COLS - 1, x * unit_w // main_h * WATCH_COLS // width) for x in range(across * main_h)]
    per_unit = main_h * main_v
    for y in range(down):
        for v in range(main_v):
            row = min(WATCH_ROWS - 1, (y * main_v + v) * unit_h // main_v * WATCH_ROWS // height) * WATCH_COLS
            for h in range(main_h):
                start = y * across * per_unit + v * main_h + h
                span = slice(start, start + across * per_unit, per_unit)
                for col, value, length in zip(cols[h::main_h], averages[span], lengths[span]):
                    sums[row + col] += value
                    bits[row + col] += length
                    counts[row + col] += 1
    before = 1
    for i in range(WATCH_CELLS):  # a very small picture has fewer blocks than areas
        if i % WATCH_COLS == 0:
            before = 1 if counts[i] else WATCH_COLS  # the area to the left, or in an empty row the one above
        if not counts[i]:
            j = i - before
            sums[i], bits[i], counts[i] = sums[j], bits[j], counts[j]
    scale = step / 8.0
    return (
        [min(255.0, max(0.0, total / n * scale + 128.0)) for total, n in zip(sums, counts)],
        [total / n for total, n in zip(bits, counts)],
    )


def _jpeg_piece(
    piece: bytes, units: int, plan: list[tuple[array[int], _JpegTable | None, bool]], averages: list[int], lengths: list[int]
) -> None:
    """Read `units` groups of blocks; adds the average of each block of the first part (the brightness) and its length."""
    stop = piece.find(b"\xff\xd9")
    bits = (piece[:stop] if stop >= 0 else piece).replace(b"\xff\x00", b"\xff")
    limit = len(bits) * 8
    bits += bytes(12 - len(bits) % 4)
    # words[i] holds the 32 bits from bit 16 * i on: any 16 bits can then be read with one look.
    words = array("I", bytes(2 * len(bits)))
    words[0::2], words[1::2] = array("I", bits), array("I", bits[2:] + b"\0\0")
    if sys.byteorder == "little":
        words.byteswap()
    del bits, piece
    at = value = 0
    note = averages.append
    try:
        for _ in range(units):
            for first, rest, bright in plan:
                entry = first[words[at >> 4] >> 16 - (at & 15) & 0xFFFF]
                if not entry:
                    raise PictureError("the picture is damaged")
                at += entry & 255
                size = entry >> 8 & 15
                if bright:
                    if size:
                        step = words[at >> 4] >> 32 - size - (at & 15) & (1 << size) - 1
                        value += step if step >> size - 1 else step - (1 << size) + 1
                    note(value)
                at += size
                if rest is None:
                    if bright:
                        lengths.append(0)
                    continue
                began = at
                many = rest.many
                passed = 0
                while passed < 63:
                    window = words[at >> 4] >> 16 - (at & 15) & 0xFFFF
                    entry = many[window] or rest.skip(window)
                    now = passed + (entry >> 8 & 255)
                    if now >= 63 and (now > 63 or entry > 65535):  # what follows belongs to the next block
                        entry = rest.one[window]
                        symbol = entry >> 8
                        at += (entry & 255) + (symbol & 15)
                        if not symbol:
                            break
                        passed += (symbol >> 4) + 1
                        continue
                    at += entry & 255
                    if entry > 65535:
                        break
                    passed = now
                if bright:
                    lengths.append(at - began)
    except IndexError:
        raise PictureError("the picture is cut off") from None
    if at > limit:
        raise PictureError("the picture is cut off")


class PictureWatch:
    """Compares each picture of a printer with the ones before it. It does not know what a failed print looks like.

    What it can say: the camera shows nothing, or a part of the picture changed and stayed changed while the printer moves.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()

    def forget(self, printer_id: str) -> None:
        with self._lock:
            self._seen.pop(printer_id, None)

    def look(self, printer_id: str, data: bytes, *, print_id: str = "", threshold: float = 0.65) -> dict[str, Any]:
        """`label`: ok, learning, dark, looks_different or not_checked. Only looks_different is a reason to go and look."""
        started = time.monotonic()
        changed = 0.0
        try:
            areas = picture_areas(data)
        except PictureError as exc:
            label, reason = "not_checked", str(exc)
        else:
            with self._lock:
                label, reason, changed = self._compare(printer_id, areas, print_id, started)
        score = round(min(1.0, 0.65 * changed / WATCH_LIMIT), 4)
        failed = label == "ok" and score >= threshold
        if failed:
            label = "looks_different"
            reason = f"{round(changed * 100)}% of the picture became much more cluttered within the last minutes and stayed that way"
        return {
            "score": score,
            "is_failure": failed,
            "label": label,
            "reason": reason,
            "confidence": 0.0,  # comparing pictures gives no probability
            "backend": "stdlib-picture-watch",
            "latency_ms": round((time.monotonic() - started) * 1000.0, 1),
        }

    def _compare(
        self, printer_id: str, areas: tuple[list[float], list[float]], print_id: str, now: float
    ) -> tuple[str, str, float]:
        light, detail = areas
        seen = self._seen.pop(printer_id, None)
        if seen is None or seen["print"] != print_id or now - seen["at"] > WATCH_GAP_SEC:
            seen = {"print": print_id, "still": 0, "normal": None}
        self._seen[printer_id] = seen
        while len(self._seen) > WATCH_MAX_PRINTERS:
            self._seen.popitem(last=False)
        seen["at"] = now

        ordered = sorted(light)
        if ordered[WATCH_CELLS * 95 // 100] < 24 or ordered[WATCH_CELLS * 98 // 100] - ordered[WATCH_CELLS // 50] < 4:
            seen["normal"] = None  # what comes after the dark may be lit differently
            return "dark", "the camera picture is dark or shows nothing", 0.0

        normal = seen["normal"]
        if normal is not None:
            moved = _areas_off(light, seen["last"], 6.0)
            seen["still"] = seen["still"] + 1 if moved * 100 < WATCH_CELLS else 0
            if seen["still"] >= 3 or _areas_off(light, seen["usual"], 25.0) * 10 > WATCH_CELLS * 3:
                # Parked or heating, or a different view altogether: what is normal has to be learned again.
                normal = None
        seen["last"] = array("f", light)
        if normal is None:
            seen.update(
                looks=0, usual=array("f", light), normal=array("f", detail),
                spread=array("f", bytes(4 * WATCH_CELLS)), recent=array("f", bytes(4 * WATCH_CELLS)),
            )
            return "learning", "learning what this printer looks like", 0.0

        usual, spread, recent = seen["usual"], seen["spread"], seen["recent"]
        seen["looks"] += 1
        learning = seen["looks"] <= WATCH_LEARN_LOOKS
        learn = 1.0 / (seen["looks"] + 1) if learning else WATCH_LEARN
        gain = _middle_ratio(detail, normal)
        more = 0
        for i, value in enumerate(detail):
            off = (value + 4.0) / gain - 4.0 - normal[i]
            recent[i] += WATCH_RECENT * (off - recent[i])
            most = 8.0 + 1.5 * spread[i]
            if recent[i] > most:
                more += 1
            elif recent[i] < -most:
                more -= 2  # something moved away from here: a knock against the camera is no new tangle
            if not learning:
                off = max(-most, min(most, off))
            normal[i] += learn * off
            spread[i] += learn * (abs(off) - spread[i])
            usual[i] += 0.1 * (light[i] - usual[i])
        if learning:
            return "learning", "learning what this printer looks like", 0.0
        return "ok", "", max(0, more) / WATCH_CELLS


def _middle_ratio(now: Sequence[float], before: Sequence[float]) -> float:
    """A lamp or the camera's own exposure changes everything by about the same factor: this one."""
    return sorted((a + 4.0) / (b + 4.0) for a, b in zip(now, before))[len(now) // 2]


def _areas_off(now: Sequence[float], before: Sequence[float], limit: float) -> int:
    gain = _middle_ratio(now, before)
    return sum(1 for a, b in zip(now, before) if abs((a + 4.0) / gain - 4.0 - b) > limit)


# --- picture watch: end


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


MIN_CHECK_SEC = 10.0  # closer together, pictures say nothing new about the last minutes
LONGEST_CHECK_SEC = 60.0  # while everything is calm
CAMERA_REST_SEC = 300.0  # a camera that does not answer is asked at least this often
FROZEN_AFTER_SEC = 180.0  # the very same picture for so long: a real camera always has some noise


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
        check_interval_sec: float = 15.0,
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
        self.check_interval_sec = max(MIN_CHECK_SEC, float(check_interval_sec))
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
        self._watch = PictureWatch()
        self._prints_seen = 0  # each print is learned from its start
        self._printing: bool | None = None  # None: there is no printer to ask, or it does not answer
        self._digest = b""
        self._same_since = 0.0
        self._calm = 0
        self._no_picture = 0
        self._dark = 0
        self._told: set[str] = set()
        self.camera = "ok"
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
            self._emit_alert("print_failure_alert", f"Print: {reason}. The printer was not paused (AUTO_PAUSE=FALSE).")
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
        outcome = "; ".join(results) if results else "no printer URL configured"
        self._emit_alert("print_failure_pause", f"Print: {reason}. Auto-pause: {outcome}.")
        return outcome

    def judge_picture(self, raw_bytes: bytes, *, printer_id: str, print_id: str = "") -> dict[str, Any]:
        """The picture of a printer that somebody else looks after (the PrintFarm Hub): only an answer, no pause and no alert."""
        return self._watch.look(f"other:{printer_id[:64]}", raw_bytes, print_id=print_id[:64], threshold=self.score_threshold)

    def evaluate_frame(self, raw_bytes: bytes, *, source: str = "upload") -> dict[str, Any]:
        res = self._watch.look("camera", raw_bytes, print_id=str(self._prints_seen), threshold=self.score_threshold)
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
                f"the camera picture looks very different: {res['reason']} ({streak} checks in a row). Please have a look. "
                "This check only compares pictures, it cannot tell whether the print failed"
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

    def _fetch_picture(self, url: str) -> bytes:
        ok_u, err_u = is_url_safe(url, allow_public=self.allow_public_urls)
        if not ok_u:
            raise ValueError(f"Camera URL rejected by SSRF guard: {err_u}")
        fetch_url, auth_header = split_basic_auth(url)
        req_headers = {"User-Agent": "PhoneCluster-PrintWatcher/2.0"}
        if auth_header:
            req_headers["Authorization"] = auth_header
        req = urllib.request.Request(fetch_url, headers=req_headers)
        with _DIRECT_HTTP_OPENER.open(req, timeout=8.0) as resp:
            if "multipart/x-mixed-replace" in str(resp.headers.get("Content-Type") or "").lower():
                raw = self._first_picture(resp)  # a live stream never ends
            else:
                raw = resp.read(MAX_SNAPSHOT_BYTES + 1)
                if len(raw) > MAX_SNAPSHOT_BYTES:
                    raise ValueError("Snapshot exceeds 4 MB limit")
        return raw

    def fetch_and_analyze_url(self, url: str) -> dict[str, Any]:
        return self.evaluate_frame(self._fetch_picture(url), source=redact_url(url))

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

    @staticmethod
    def _first_picture(resp: Any) -> bytes:
        buf = bytearray()
        begin = -1
        while len(buf) < MAX_SNAPSHOT_BYTES:
            chunk = resp.read(8192)
            if not chunk:
                break
            searched = max(0, len(buf) - 1)
            buf += chunk
            if begin < 0:
                begin = buf.find(b"\xff\xd8")
            if begin >= 0:
                end = buf.find(b"\xff\xd9", max(begin + 2, searched))
                if end >= 0:
                    return bytes(buf[begin:end + 2])
        raise ValueError("No complete picture found in the camera stream")

    def _ask_whether_it_prints(self) -> bool | None:
        """A few bytes from the printer instead of a picture that nobody needs. None: no printer to ask, or no answer."""
        try:
            if self.moonraker_url:
                ok, _code, txt = self._http_call(f"{self.moonraker_url}/printer/objects/query?print_stats=state")
                return json.loads(txt)["result"]["status"]["print_stats"]["state"] == "printing" if ok else None
            if self.octoprint_url:
                headers = {"X-Api-Key": self.octoprint_api_key} if self.octoprint_api_key else {}
                ok, _code, txt = self._http_call(f"{self.octoprint_url}/api/job", headers=headers)
                return str(json.loads(txt)["state"]).lower().startswith("printing") if ok else None
        except (ValueError, KeyError, TypeError):
            pass
        return None

    def _camera_trouble(self, trouble: str, text: str, *, sure: bool) -> None:
        """Shown at once; told once for each print, and only if something is surely being printed."""
        with self._lock:
            self.camera, self.last_error = trouble, text
            if not sure or not self._printing or trouble in self._told:
                return
            self._told.add(trouble)
        self._emit_alert("camera_problem", f"{text}. The print itself may be fine, but its pictures cannot be checked until this is solved.")

    def check_camera(self) -> float:
        """One round of the background check; returns the seconds until the next one."""
        base = self.check_interval_sec
        longest = max(base, LONGEST_CHECK_SEC)
        printing = self._ask_whether_it_prints()
        with self._lock:
            if printing and not self._printing:
                self._prints_seen += 1
                self._told.clear()
                self._digest = b""
                self._calm = self._no_picture = self._dark = self.failure_streak = 0
                self._pause_latched = False
            if printing is not None or not (self.moonraker_url or self.octoprint_url):
                self._printing = printing
        if printing is False:
            return max(base, 30.0)
        try:
            raw = self._fetch_picture(self.camera_url)
        except Exception as exc:
            self._no_picture += 1
            text = f"The camera does not answer ({redact_url(str(exc))[:160]})"
            self._camera_trouble("no_answer", text, sure=self._no_picture >= 3)
            return max(base, min(CAMERA_REST_SEC, base * 2 ** min(10, self._no_picture)))
        self._no_picture = 0
        digest, now = hashlib.sha256(raw).digest(), time.monotonic()
        if digest == self._digest:
            if now - self._same_since >= FROZEN_AFTER_SEC:
                minutes = round((now - self._same_since) / 60)
                self._camera_trouble("frozen", f"The camera has sent the very same picture for {minutes} minutes", sure=True)
            return base
        self._digest, self._same_since = digest, now
        res = self.evaluate_frame(raw, source=redact_url(self.camera_url))
        if res["label"] == "dark":
            self._dark += 1
            self._camera_trouble("dark", "The camera picture is dark or shows nothing", sure=self._dark >= 3)
            return longest
        with self._lock:
            self._dark, self.camera = 0, "ok"
            self.last_error = res["reason"] if res["label"] == "not_checked" else ""
        if res["is_failure"] or res["score"] * 2 >= self.score_threshold:
            self._calm = 0
            return base
        self._calm += 1
        return min(longest, base * (1 if self._calm < 12 else 2 if self._calm < 24 else 4))

    def _poll_loop(self) -> None:
        while not self._stop.is_set():
            wait = CAMERA_REST_SEC
            try:
                wait = self.check_camera()
            except Exception as exc:
                with self._lock:
                    self.last_error = redact_url(str(exc))[:200]
            self._stop.wait(wait)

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
                "camera": self.camera,
                "printing": self._printing,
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
        badge = "ALERT" if latest.get("is_failure") else "OK" if st["camera"] == "ok" else f"CAMERA: {st['camera'].replace('_', ' ')}"
        rows = "".join(
            f"<tr><td>{html.escape(time.strftime('%H:%M:%S', time.localtime(h['ts'])))}</td>"
            f"<td>{html.escape(str(h['score']))}</td>"
            f"<td>{html.escape(str(h.get('label') or 'ok').replace('_', ' '))}</td>"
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
    allowed_hosts = tuple(name.strip().lower() for name in os.environ.get("ALLOWED_HOSTS", "").split(",") if name.strip())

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
            host = self.headers.get("Host")
            if not is_home_address(host, allowed_hosts) and not bearer_matches(self.headers.get("Authorization"), write_token):
                name = re.sub(r"[^A-Za-z0-9.:-]", "", str(host))[:100]
                self._send(HTTPStatus.FORBIDDEN, "application/json", json.dumps({"ok": False, "error": (
                    f"The address {name} is not known here, and nothing is shown there without the access token, because foreign web pages could "
                    f"read along. Use the IP address, or set ALLOWED_HOSTS={name.partition(':')[0]} for it.")}).encode("utf-8"))
                return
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
                    elif self.headers.get("X-Printer-Id"):
                        res = watcher.judge_picture(
                            raw, printer_id=self.headers["X-Printer-Id"], print_id=self.headers.get("X-Print-Id") or ""
                        )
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
        check_interval_sec=float(os.environ.get("CHECK_INTERVAL_SEC", "15")),
        allow_public_urls=os.environ.get("ALLOW_PUBLIC_URLS", "FALSE").strip().upper() in {"1", "TRUE", "YES"},
        air_quality_hub_url=os.environ.get("AIR_QUALITY_HUB_URL", ""),
        ai_supervisor_url=os.environ.get("AI_SUPERVISOR_URL", "") or os.environ.get("PHONECLUSTER_LLAMA_API_URL", ""),
        ai_supervisor_model=os.environ.get("AI_SUPERVISOR_MODEL", "local-model"),
        restock_webhook_url=os.environ.get("RESTOCK_WEBHOOK_URL", ""),
        alert_webhook_url=os.environ.get("ALERT_WEBHOOK_URL", ""),
        restock_interval_g=float(os.environ.get("RESTOCK_INTERVAL_G", "1000")),
        data_dir=data_dir,
    )
    if watcher.model_path:
        print("WARN: MODEL_PATH is not used here; deploy printfarm-ai-node to look at pictures with a model.", flush=True)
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
