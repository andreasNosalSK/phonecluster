#!/usr/bin/env python3
"""PhoneCluster Distributed Local AI Print-Failure Vision Worker (`:8181`).

Zero-pip edge vision worker designed to run on a dedicated phone in PhoneCluster
to offload 3D print failure (spaghetti / bed detachment / anomaly) detection for
`printfarm-hub`:

- Pluggable 3-tier local AI inference pipeline (`PrintVisionEngine`):
  1. ONNX Runtime (`MODEL_PATH`, e.g. `/models/spaghetti.onnx`) when the model
     file exists and `onnxruntime`, `numpy` and `Pillow` are installed (this program and
     its profile do not install them). It must be an image classifier: RGB or grey input
     from 0 to 1, output either the chance of a failure or two numbers [fine, failed].
     Detectors that return boxes (YOLO, Obico) are refused.
  2. Local Multimodal Vision LLM (`VLM_URL` or auto-discovered `ollama` /
     `llama-server` via `$PHONECLUSTER_SERVICES` when `ENABLE_VLM=TRUE`),
     supporting both OpenAI-compatible vision chat (`/v1/chat/completions`) and
     native Ollama (`/api/generate`), with SSRF validation, bounded responses,
     strict JSON extraction, and automatic fallback to Tier 3.
  3. Always there: a look at the picture without any model (`stdlib-picture-watch`).
     It compares brightness and detail of 576 areas with the pictures before it (up to
     64 printers). It can say that the camera is dark, or that a part of the picture
     became much more cluttered and stayed that way. It does not know what a failed
     print looks like.
- Authenticated REST API (`POST /api/infer`, `POST /api/baseline/reset`) guarded
  by fail-closed Bearer auth (`APP_API_TOKEN`), plus lightweight unauthenticated
  `GET /api/health`, redacted `GET /api/status`, and server-rendered `GET /`.
"""

from __future__ import annotations

import base64
import binascii
import collections
import hmac
import html
import http.client
import importlib.util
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

MAX_BODY_BYTES = 6 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_VLM_RESP_BYTES = 64 * 1024
MAX_PRINTERS = 64
SLOW_ANSWER_FACTOR = 3  # a device may take three times its timeout for a whole answer
HISTORY_MAXLEN = 200
STATE_SAVE_SEC = 300.0  # counters and baselines go to flash at most this often, not after every frame
STATUS_HISTORY_LIMIT = 50
VLM_REST_SEC = (30.0, 600.0)  # a model server that failed is left alone this long, twice as long after each failure
REDACTED_VALUE = "***REDACTED***"

_PRINTER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")
_NO_FAILURE = frozenset({"ok", "learning", "dark", "not_checked"})
_DATA_URI_B64_RE = re.compile(r"^data:[A-Za-z0-9.+/-]+;base64,", re.IGNORECASE)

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

_VLM_SERVICE_KEYS = (
    "ollama",
    "llama-server",
    "llama_server",
    "vision-llm",
    "vlm",
    "local-vlm",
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
_ONNX_SESSION_CACHE: dict[str, Any] = {}
_ONNX_CACHE_LOCK = threading.Lock()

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
)
_DISALLOWED_V6_NETS = (
    ipaddress.IPv6Network("fd00:ec2::254/128"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
)
_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")


# ---------------------------------------------------------------------------
# Security Helpers: Auth, SSRF Guard, Redaction, Atomic Persistence
# ---------------------------------------------------------------------------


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
    """Resolve Bearer token guarding mutating endpoints ('' disables writes)."""
    raw = os.environ.get("APP_API_TOKEN", "") if explicit is None else explicit
    token = str(raw or "").strip()
    return "" if token.startswith("{{") else token


def bearer_matches(header_value: str | None, expected: str) -> bool:
    """Constant-time `Authorization: Bearer <token>` check; unset token never matches."""
    scheme, _, supplied = str(header_value or "").strip().partition(" ")
    if not expected or scheme.lower() != "bearer":
        return False
    return hmac.compare_digest(supplied.strip().encode("utf-8"), expected.encode("utf-8"))


def split_basic_auth(url: str) -> tuple[str, str]:
    """Move `user:pass@` out of a URL into a Basic `Authorization` header."""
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


def is_url_safe(
    raw_url: str,
    *,
    allow_public: bool = False,
    allow_loopback: bool = False,
) -> tuple[bool, str]:
    """Validate http/https URL and block loopback, link-local, metadata, reserved, and non-LAN SSRF."""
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
    if not infos:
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
            if cand.is_loopback:
                if not allow_loopback:
                    return False, f"SSRF blocked loopback target IP {cand}"
                continue
            if cand.is_link_local or cand.is_multicast or cand.is_unspecified or cand.is_reserved:
                return False, f"SSRF blocked disallowed target IP {cand}"
            if isinstance(cand, ipaddress.IPv4Address):
                if any(cand in net for net in _DISALLOWED_V4_NETS):
                    return False, f"SSRF blocked disallowed IPv4 range {cand}"
                if not allow_public and not any(cand in net for net in _RFC1918_V4_NETS):
                    return False, f"SSRF blocked non-LAN target IP {cand}"
            else:
                if any(cand in net for net in _DISALLOWED_V6_NETS):
                    return False, f"SSRF blocked disallowed IPv6 range {cand}"
                if not allow_public and cand not in ipaddress.IPv6Network("fc00::/7"):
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
    """Recursively redact tokens, API keys, passwords, and embedded URL credentials."""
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


def _atomic_write_json(path: Path, data: Any, *, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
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
) -> tuple[str, str]:
    """Resolve a companion PhoneCluster service URL and matched service key."""
    if explicit_url and explicit_url.strip():
        return explicit_url.strip().rstrip("/"), "explicit"
    raw = services_env if services_env is not None else os.environ.get("PHONECLUSTER_SERVICES", "")
    if not raw.strip():
        return "", ""
    try:
        mapping = json.loads(raw)
        if not isinstance(mapping, dict):
            return "", ""
        for k in service_keys:
            val = mapping.get(k)
            if isinstance(val, str) and val.strip():
                return val.strip().rstrip("/"), k
            if isinstance(val, dict) and val.get("url"):
                return str(val["url"]).strip().rstrip("/"), k
    except ValueError:
        pass
    return "", ""


def normalize_printer_id(raw: Any) -> str:
    """Validate and normalize a printer identifier; defaults to `'default'` when empty."""
    if raw is None:
        return "default"
    pid = str(raw).strip().lower()
    if not pid:
        return "default"
    if ".." in pid or not _PRINTER_ID_RE.fullmatch(pid):
        raise ValueError("Invalid 'printer_id' (use 1-64 lowercase chars a-z, 0-9, '.', '_', ':', '-')")
    return pid


def _detect_image_mime(raw_bytes: bytes) -> str:
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        return "image/webp"
    if raw_bytes.startswith(b"GIF8"):
        return "image/gif"
    return "image/jpeg"


def _is_compressed_image(raw_bytes: bytes) -> bool:
    """Return True if raw_bytes starts with JPEG, PNG, WebP, or GIF magic bytes."""
    if raw_bytes.startswith(b"\xff\xd8\xff"):
        return True
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return True
    if len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        return True
    if raw_bytes.startswith(b"GIF8"):
        return True
    return False


def _resolve_onnx_image_layout(raw_shape: list[Any]) -> tuple[str, int, int, int, bool] | None:
    """Infer `(layout, channels, height, width, has_batch)` for 3D/4D ONNX vision inputs.

    Handles both NCHW (`[1, 3, H, W]` / `[1, 1, H, W]`) and NHWC (`[1, H, W, 3]` / `[1, H, W, 1]`),
    as well as unbatched CHW/HWC tensors. Returns `None` for unsupported shapes.
    """
    def _pos_int(val: Any) -> int | None:
        return val if isinstance(val, int) and not isinstance(val, bool) and val > 0 else None

    if len(raw_shape) == 4:
        batch = _pos_int(raw_shape[0])
        if batch is not None and batch != 1:
            return None
        d1, d2, d3 = _pos_int(raw_shape[1]), _pos_int(raw_shape[2]), _pos_int(raw_shape[3])
        if d1 == 3 and d3 != 3:
            return ("NCHW", 3, d2 or 224, d3 or 224, True)
        if d3 == 3 and d1 != 3:
            return ("NHWC", 3, d1 or 224, d2 or 224, True)
        if d1 == 3 and d3 == 3:
            return ("NCHW", 3, d2 or 224, d3, True)
        if d1 == 1 and d3 != 1:
            return ("NCHW", 1, d2 or 224, d3 or 224, True)
        if d3 == 1 and d1 != 1:
            return ("NHWC", 1, d1 or 224, d2 or 224, True)
        if d1 == 1 and d3 == 1:
            return ("NCHW", 1, d2 or 224, d3, True)
        return None
    if len(raw_shape) == 3:
        d0, d1, d2 = _pos_int(raw_shape[0]), _pos_int(raw_shape[1]), _pos_int(raw_shape[2])
        if d0 == 3 and d2 != 3:
            return ("NCHW", 3, d1 or 224, d2 or 224, False)
        if d2 == 3 and d0 != 3:
            return ("NHWC", 3, d0 or 224, d1 or 224, False)
        if d0 == 3 and d2 == 3:
            return ("NCHW", 3, d1 or 224, d2, False)
        if d0 == 1 and d2 != 1:
            return ("NCHW", 1, d1 or 224, d2 or 224, False)
        if d2 == 1 and d0 != 1:
            return ("NHWC", 1, d0 or 224, d1 or 224, False)
        if d0 == 1 and d2 == 1:
            return ("NCHW", 1, d1 or 224, d2, False)
        return None
    return None


# ---------------------------------------------------------------------------
# What a vision model is asked, and the look at the picture without a model
# ---------------------------------------------------------------------------

VISION_LABELS = ("ok", "spaghetti", "detached", "blob", "layer_shift")
VISION_QUESTION = (
    "You look at one camera picture of a running 3D printer and decide whether the print has failed. "
    "Failed means: loose strands of filament in the air or on the bed (spaghetti), the object came off the bed (detached), "
    "a lump of plastic around the nozzle (blob), or layers that no longer lie on top of each other (layer_shift). "
    "A print head in front of the object, an unfinished object and supports are normal. If you cannot see enough, the label is ok. "
    "Reply with one JSON object and nothing else. Its keys: label (one of ok, spaghetti, detached, blob, layer_shift), "
    "score (a number from 0 for surely fine to 1 for surely failed), is_failure (true or false), reason (a few words)."
)
VISION_ANSWER = {
    "type": "object",
    "properties": {
        "label": {"type": "string", "enum": list(VISION_LABELS)},
        "score": {"type": "number", "minimum": 0, "maximum": 1},
        "is_failure": {"type": "boolean"},
        "reason": {"type": "string"},
    },
    "required": ["label", "score", "is_failure"],
}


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


def _clamp01(val: float) -> float:
    return 0.0 if val < 0.0 else (1.0 if val > 1.0 else val)


def _extract_json_object(text: str) -> dict[str, Any] | None:
    """Strictly extract the first valid JSON object containing VLM vision keys from text."""
    cleaned = str(text or "").strip()
    if not cleaned:
        return None

    # Strip optional markdown code fences
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if len(lines) >= 2 and lines[-1].strip().startswith("```"):
            cleaned = "\n".join(lines[1:-1]).strip()

    try:
        direct = json.loads(cleaned)
        if isinstance(direct, dict):
            return direct
    except ValueError:
        pass

    # Balanced-brace scan for embedded JSON objects inside prose
    depth = 0
    start_idx = -1
    in_str = False
    escape = False
    candidates: list[dict[str, Any]] = []
    for idx, ch in enumerate(cleaned):
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start_idx = idx
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and start_idx >= 0:
                    snippet = cleaned[start_idx : idx + 1]
                    try:
                        parsed = json.loads(snippet)
                        if isinstance(parsed, dict):
                            candidates.append(parsed)
                    except ValueError:
                        pass
                    start_idx = -1

    for cand in candidates:
        if "score" in cand or "is_failure" in cand:
            return cand
    return candidates[0] if candidates else None


# ---------------------------------------------------------------------------
# Pluggable 3-Tier Local AI Inference Engine
# ---------------------------------------------------------------------------


class PrintVisionEngine:
    """Thread-safe 3-tier local AI print-failure vision worker engine."""

    def __init__(
        self,
        *,
        model_path: str = "",
        vlm_url: str = "",
        vlm_model: str = "moondream",
        enable_vlm: bool = False,
        vlm_timeout_sec: float = 45.0,
        score_threshold: float = 0.65,
        allow_public_urls: bool = False,
        allow_loopback_urls: bool = False,
        data_dir: Path | None = None,
        worker_host: str = "",
        services_env: str | None = None,
        http_client_fn: Callable[[str, str, dict[str, str], bytes, float], tuple[int, Any]] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.model_path = str(model_path or "").strip()
        self.enable_vlm = bool(enable_vlm)
        self.vlm_model = str(vlm_model or "moondream").strip()[:96] or "moondream"
        self.vlm_timeout_sec = max(1.0, min(60.0, float(vlm_timeout_sec)))
        self.score_threshold = max(0.05, min(0.99, float(score_threshold)))
        self.allow_public_urls = bool(allow_public_urls)
        self.allow_loopback_urls = bool(allow_loopback_urls)
        self.data_dir = Path(data_dir) if data_dir is not None else None
        self._http_client_override = http_client_fn
        self._clock = clock or time.time

        raw_host = str(worker_host or os.environ.get("PHONECLUSTER_NODE_ID") or socket.gethostname() or "worker").strip()
        self.worker_host = raw_host[:64] or "worker"

        # Resolve VLM URL (explicit VLM_URL or auto-discovery via $PHONECLUSTER_SERVICES when ENABLE_VLM=TRUE)
        if str(vlm_url or "").strip():
            self.vlm_url = str(vlm_url).strip().rstrip("/")
            self._vlm_service_key = "explicit"
        elif self.enable_vlm:
            discovered, key = discover_service_url("", _VLM_SERVICE_KEYS, services_env=services_env)
            self.vlm_url = discovered
            self._vlm_service_key = key
        else:
            self.vlm_url = ""
            self._vlm_service_key = ""

        self._started_at = float(self._clock())
        self._lock = threading.RLock()

        self._watch = PictureWatch()
        self._vlm_plain = False  # the model server does not know how to be bound to an answer format
        self._vlm_failures = 0
        self._vlm_rest_until = 0.0

        # Counters for each printer (the one not seen for the longest time leaves first, max 64)
        self._baselines: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()
        self.history: collections.deque[dict[str, Any]] = collections.deque(maxlen=HISTORY_MAXLEN)
        self.frames_analyzed = 0
        self.failures_flagged = 0
        self.total_latency_ms = 0.0
        self.vlm_fallbacks = 0
        self.onnx_fallback_reason = ""
        self.backend_counts: dict[str, int] = {}
        self.last_error = ""
        self._state_unsaved = False
        self._next_save_at = 0.0

        self._load_state()

    # ------------------------------------------------------------------
    # State Persistence & Capability Introspection
    # ------------------------------------------------------------------

    def _load_state(self) -> None:
        if self.data_dir is None:
            return
        m_file = self.data_dir / "vision_metrics.json"
        if not m_file.is_file():
            return
        try:
            raw = json.loads(m_file.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return
            fa = raw.get("frames_analyzed", 0)
            ff = raw.get("failures_flagged", 0)
            tl = raw.get("total_latency_ms", 0.0)
            vf = raw.get("vlm_fallbacks", 0)
            if isinstance(fa, int) and not isinstance(fa, bool) and fa >= 0:
                self.frames_analyzed = fa
            if isinstance(ff, int) and not isinstance(ff, bool) and ff >= 0:
                self.failures_flagged = ff
            if isinstance(tl, (int, float)) and not isinstance(tl, bool) and math.isfinite(float(tl)) and float(tl) >= 0.0:
                self.total_latency_ms = float(tl)
            if isinstance(vf, int) and not isinstance(vf, bool) and vf >= 0:
                self.vlm_fallbacks = vf
            bc = raw.get("backend_counts")
            if isinstance(bc, dict):
                for k, v in bc.items():
                    if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                        self.backend_counts[k[:48]] = v
            raw_bl = raw.get("baselines")
            if isinstance(raw_bl, dict):
                for pid, b in list(raw_bl.items())[:MAX_PRINTERS]:
                    if not isinstance(b, dict):
                        continue
                    try:
                        norm_pid = normalize_printer_id(pid)
                    except ValueError:
                        continue
                    self._baselines[norm_pid] = {
                        "sample_count": max(0, int(b.get("sample_count", 0))),
                        "failure_count": max(0, int(b.get("failure_count", 0))),
                        "last_score": float(b.get("last_score", 0.0)),
                        "last_label": str(b.get("last_label", "ok"))[:32],
                        "last_seen": float(b.get("last_seen", 0.0)),
                    }
        except (OSError, ValueError, TypeError):
            pass

    def save_unsaved_state(self) -> None:
        with self._lock:
            if self._state_unsaved:
                self._save_state_locked()

    def _save_state_locked(self) -> None:
        self._state_unsaved = False
        self._next_save_at = time.monotonic() + STATE_SAVE_SEC
        if self.data_dir is None:
            return
        payload = {
            "frames_analyzed": self.frames_analyzed,
            "failures_flagged": self.failures_flagged,
            "total_latency_ms": round(self.total_latency_ms, 3),
            "vlm_fallbacks": self.vlm_fallbacks,
            "backend_counts": dict(self.backend_counts),
            "baselines": self._summarize_baselines_locked(),
        }
        try:
            _atomic_write_json(self.data_dir / "vision_metrics.json", payload, mode=0o644)
        except OSError:
            pass

    def is_onnx_ready(self) -> bool:
        if not self.model_path or not Path(self.model_path).is_file():
            return False
        try:
            return (
                importlib.util.find_spec("onnxruntime") is not None
                and importlib.util.find_spec("numpy") is not None
            )
        except (ValueError, ImportError):
            return False

    def is_vlm_configured(self) -> bool:
        return bool(self.enable_vlm and self.vlm_url)

    def _vlm_protocol(self) -> tuple[str, str]:
        """Resolve VLM endpoint URL and protocol mode (`ollama` vs `openai`)."""
        base = self.vlm_url.rstrip("/")
        parsed = urllib.parse.urlsplit(base)
        path_low = (parsed.path or "").rstrip("/").lower()
        if path_low.endswith("/api/generate"):
            return base, "ollama"
        if path_low.endswith("/chat/completions"):
            return base, "openai"
        if path_low.endswith("/v1"):
            return f"{base}/chat/completions", "openai"
        host_low = (parsed.hostname or "").lower()
        if self._vlm_service_key == "ollama" or parsed.port == 11434 or "ollama" in host_low:
            return f"{base}/api/generate", "ollama"
        return f"{base}/v1/chat/completions", "openai"

    def active_backend(self) -> str:
        if self.is_onnx_ready():
            return "onnxruntime"
        if self.is_vlm_configured():
            _, proto = self._vlm_protocol()
            return "vlm-ollama" if proto == "ollama" else "vlm-openai"
        return "stdlib-picture-watch"

    # ------------------------------------------------------------------
    # SSRF-Guarded HTTP Transport
    # ------------------------------------------------------------------

    def _http_call(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        timeout: float = 8.0,
        max_bytes: int = MAX_VLM_RESP_BYTES,
    ) -> tuple[bool, int, bytes, str]:
        ok_u, err_u = is_url_safe(
            url,
            allow_public=self.allow_public_urls,
            allow_loopback=self.allow_loopback_urls,
        )
        if not ok_u:
            return False, 0, b"", f"SSRF blocked: {err_u}"
        fetch_url, basic_auth = split_basic_auth(url)
        hdrs = dict(headers or {})
        if basic_auth and "Authorization" not in hdrs:
            hdrs["Authorization"] = basic_auth

        if self._http_client_override is not None:
            try:
                code, resp_data = self._http_client_override(method, fetch_url, hdrs, body, timeout)
                if isinstance(resp_data, (bytes, bytearray)):
                    raw_b = bytes(resp_data)
                else:
                    raw_b = str(resp_data).encode("utf-8", errors="replace")
                if len(raw_b) > max_bytes:
                    return False, int(code), b"", f"response exceeds {max_bytes} byte limit"
                ok_flag = 200 <= int(code) < 300
                err_txt = "" if ok_flag else f"HTTP {code}"
                return ok_flag, int(code), raw_b, err_txt
            except Exception as exc:
                return False, 0, b"", redact_url(str(exc))[:200]

        try:
            req = urllib.request.Request(
                fetch_url,
                data=body if method != "GET" else None,
                headers=hdrs,
                method=method,
            )
            with _DIRECT_HTTP_OPENER.open(req, timeout=timeout) as resp:
                raw_b = resp.read(max_bytes + 1)
                if len(raw_b) > max_bytes:
                    return False, int(resp.status), b"", f"response exceeds {max_bytes} byte limit"
                code = int(resp.status)
                return (200 <= code < 300), code, raw_b, ""
        except urllib.error.HTTPError as exc:
            code = int(getattr(exc, "code", 0) or 0)
            try:
                exc.close()
            except Exception:
                pass
            return False, code, b"", f"HTTP {code}"
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            return False, 0, b"", redact_url(str(exc))[:200]

    # ------------------------------------------------------------------
    # Backend 1: ONNX Runtime
    # ------------------------------------------------------------------

    def _set_onnx_fallback(self, reason: str, fallback_out: list[str] | None = None) -> None:
        with self._lock:
            self.onnx_fallback_reason = reason
        if fallback_out is not None and reason:
            fallback_out.append(reason)

    def _try_onnx_infer(
        self,
        raw_bytes: bytes,
        threshold: float,
        *,
        fallback_out: list[str] | None = None,
    ) -> dict[str, Any] | None:
        if not self.model_path or not Path(self.model_path).is_file():
            return None
        try:
            import numpy as np  # type: ignore[import-not-found]
            import onnxruntime as ort  # type: ignore[import-not-found]
        except ImportError:
            return None

        is_compressed = _is_compressed_image(raw_bytes)
        pil_image_mod: Any = None
        if is_compressed:
            try:
                from PIL import Image as pil_image_mod  # type: ignore[import-not-found]
            except ImportError:
                self._set_onnx_fallback(
                    "Pillow not installed to decode compressed image for ONNX",
                    fallback_out,
                )
                return None

        try:
            with _ONNX_CACHE_LOCK:
                sess = _ONNX_SESSION_CACHE.get(self.model_path)
                if sess is None:
                    sess = ort.InferenceSession(self.model_path, providers=["CPUExecutionProvider"])
                    _ONNX_SESSION_CACHE[self.model_path] = sess

            inp = sess.get_inputs()[0]
            raw_shape = list(getattr(inp, "shape", ()) or ())
            if is_compressed:
                layout_info = _resolve_onnx_image_layout(raw_shape)
                if layout_info is None:
                    self._set_onnx_fallback(
                        f"unsupported ONNX image input shape {raw_shape}",
                        fallback_out,
                    )
                    return None
                layout, channels, target_h, target_w, has_batch = layout_info
                img_obj = pil_image_mod.open(io.BytesIO(raw_bytes))
                try:
                    img_size = getattr(img_obj, "size", None)
                    if (
                        isinstance(img_size, tuple)
                        and len(img_size) == 2
                        and isinstance(img_size[0], int)
                        and isinstance(img_size[1], int)
                        and img_size[0] * img_size[1] > 25_000_000
                    ):
                        raise ValueError("decoded image exceeds 25 MP safety limit")
                    converted = img_obj.convert("RGB" if channels == 3 else "L")
                    resample = getattr(
                        getattr(pil_image_mod, "Resampling", pil_image_mod),
                        "BILINEAR",
                        getattr(pil_image_mod, "BILINEAR", 2),
                    )
                    resized = converted.resize((target_w, target_h), resample)
                    arr = np.asarray(resized, dtype=np.float32) / 255.0
                finally:
                    close_fn = getattr(img_obj, "close", None)
                    if callable(close_fn):
                        close_fn()
                if channels == 3:
                    if arr.ndim != 3 or arr.shape[2] != 3:
                        raise ValueError(f"unexpected RGB decoded array shape {arr.shape}")
                    if layout == "NCHW":
                        arr = np.transpose(arr, (2, 0, 1))
                else:
                    if arr.ndim != 2:
                        raise ValueError(f"unexpected grayscale decoded array shape {arr.shape}")
                    arr = arr[None, :, :] if layout == "NCHW" else arr[:, :, None]
                if has_batch:
                    arr = np.expand_dims(arr, axis=0)
                tensor = np.ascontiguousarray(arr, dtype=np.float32)
            else:
                if not raw_shape:
                    self._set_onnx_fallback("ONNX input shape is empty", fallback_out)
                    return None
                shape: list[int] = []
                for idx, dim in enumerate(raw_shape):
                    if isinstance(dim, int) and not isinstance(dim, bool) and dim > 0:
                        shape.append(dim)
                    elif idx == 0:
                        shape.append(1)
                    else:
                        self._set_onnx_fallback(
                            f"ONNX input shape {raw_shape} has dynamic non-batch dimensions",
                            fallback_out,
                        )
                        return None
                total_elems = int(np.prod(shape))
                if total_elems <= 0 or len(raw_bytes) != total_elems:
                    self._set_onnx_fallback(
                        f"raw input bytes ({len(raw_bytes)}) do not match ONNX input shape {shape}",
                        fallback_out,
                    )
                    return None
                tensor = (np.frombuffer(raw_bytes, dtype=np.uint8).astype(np.float32) / 255.0).reshape(shape)

            out = sess.run(None, {inp.name: tensor})
            flat = np.ravel(out[0])
            if flat.size == 0:
                raise ValueError("ONNX returned empty output tensor")
            if flat.size > 2:
                raise ValueError(f"the model returns {flat.size} numbers; only classifiers with 1 or 2 are understood")
            if flat.size == 2:
                v0, v1 = float(flat[0]), float(flat[1])
                if not (math.isfinite(v0) and math.isfinite(v1)):
                    raise ValueError("ONNX returned non-finite logits")
                if 0.0 <= v0 <= 1.0 and 0.0 <= v1 <= 1.0 and abs((v0 + v1) - 1.0) <= 0.05:
                    raw_score = v1
                else:
                    mx = max(v0, v1)
                    e0, e1 = math.exp(v0 - mx), math.exp(v1 - mx)
                    raw_score = e1 / (e0 + e1)
            else:
                raw_score = float(flat[0])
                if not 0.0 <= raw_score <= 1.0:
                    raise ValueError(f"the model returns {raw_score:.3g}, not a chance between 0 and 1")
            score = round(_clamp01(raw_score), 4)
            is_fail = score >= threshold
            margin = abs(score - threshold) / max(threshold, 1.0 - threshold)
            conf = round(_clamp01(0.55 + 0.44 * margin), 4)
            self._set_onnx_fallback("", None)
            return {
                "score": score,
                "is_failure": is_fail,
                "label": "failure" if is_fail else "ok",  # one or two numbers do not say which kind
                "confidence": conf,
                "backend": "onnxruntime",
            }
        except Exception as exc:
            self._set_onnx_fallback(f"onnx_error: {redact_url(str(exc))[:160]}", fallback_out)
            return None

    # ------------------------------------------------------------------
    # Backend 2: Local Multimodal Vision LLM (OpenAI /v1 & Ollama)
    # ------------------------------------------------------------------

    def _try_vlm_infer(
        self,
        raw_bytes: bytes,
        *,
        threshold: float,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        if not self.is_vlm_configured():
            return None, ""
        with self._lock:
            if time.monotonic() < self._vlm_rest_until:
                return None, "vlm_resting_after_failures"
        verdict, reason = self._ask_vlm(raw_bytes, threshold=threshold, metadata=metadata or {})
        with self._lock:
            # An answer that makes no sense may be better for the next picture; a server that is off costs a long wait.
            gone = reason.startswith("vlm_transport_error")
            self._vlm_failures = self._vlm_failures + 1 if gone else 0
            shortest, longest = VLM_REST_SEC
            rest = min(longest, shortest * 2 ** min(10, self._vlm_failures - 1)) if gone else 0.0
            self._vlm_rest_until = time.monotonic() + rest
        return verdict, reason

    def _vlm_request(self, proto: str, raw_bytes: bytes, metadata: dict[str, Any], *, bind: bool) -> dict[str, Any]:
        about = ", ".join(
            f"{name} {str(metadata.get(key) or '').strip()[:48]}"
            for name, key in (("printer", "brand"), ("model", "model"), ("material", "material"))
            if str(metadata.get(key) or "").strip()
        )
        img_b64 = base64.b64encode(raw_bytes).decode("ascii")
        if proto == "ollama":
            return {
                "model": self.vlm_model,
                "prompt": f"{VISION_QUESTION}\n{about}",
                "images": [img_b64],
                "stream": False,
                "format": VISION_ANSWER if bind else "json",
                "options": {"temperature": 0.0, "num_predict": 180},
            }
        content: list[dict[str, Any]] = [{"type": "text", "text": about or "The picture:"}]
        content.append({"type": "image_url", "image_url": {"url": f"data:{_detect_image_mime(raw_bytes)};base64,{img_b64}"}})
        request: dict[str, Any] = {
            "model": self.vlm_model,
            "messages": [{"role": "system", "content": VISION_QUESTION}, {"role": "user", "content": content}],
            "max_tokens": 180,
            "temperature": 0.0,
        }
        if bind:
            request["response_format"] = {
                "type": "json_schema", "json_schema": {"name": "verdict", "strict": True, "schema": VISION_ANSWER},
            }
        return request

    def _ask_vlm(
        self, raw_bytes: bytes, *, threshold: float, metadata: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, str]:
        endpoint, proto = self._vlm_protocol()
        backend_name = "vlm-ollama" if proto == "ollama" else "vlm-openai"
        for bind in (False,) if self._vlm_plain else (True, False):
            ok, code, raw_resp, err = self._http_call(
                endpoint,
                method="POST",
                headers={"Content-Type": "application/json", "User-Agent": "PhoneCluster-VisionNode/1.0"},
                body=json.dumps(self._vlm_request(proto, raw_bytes, metadata, bind=bind)).encode("utf-8"),
                timeout=self.vlm_timeout_sec,
                max_bytes=MAX_VLM_RESP_BYTES,
            )
            if not bind or code not in (400, 422):
                break
            self._vlm_plain = True  # an older server: it gets the question without the answer format
        if not ok:
            reason = err or f"VLM HTTP {code}"
            return None, f"vlm_transport_error: {reason[:160]}"

        txt = raw_resp.decode("utf-8", errors="replace")
        try:
            outer = json.loads(txt)
        except ValueError:
            return None, "vlm_invalid_json_envelope"

        if not isinstance(outer, dict):
            return None, "vlm_non_object_response"

        # Extract candidate model response text or direct JSON verdict
        inner_obj: dict[str, Any] | None = None
        if "choices" in outer and isinstance(outer.get("choices"), list) and outer["choices"]:
            first = outer["choices"][0]
            content_text = ""
            if isinstance(first, dict):
                msg = first.get("message")
                if isinstance(msg, dict):
                    raw_content = msg.get("content")
                    if isinstance(raw_content, list):
                        content_text = " ".join(
                            str(part.get("text", "")) for part in raw_content if isinstance(part, dict)
                        )
                    elif raw_content is not None:
                        content_text = str(raw_content)
                elif first.get("text") is not None:
                    content_text = str(first.get("text"))
            inner_obj = _extract_json_object(content_text)
        elif "response" in outer:
            inner_obj = _extract_json_object(str(outer.get("response") or ""))
        elif "message" in outer and isinstance(outer.get("message"), dict):
            inner_obj = _extract_json_object(str(outer["message"].get("content") or ""))
        elif "score" in outer:
            inner_obj = outer

        if not isinstance(inner_obj, dict):
            return None, "vlm_non_json_prose"

        raw_score = inner_obj.get("score")
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
            return None, "vlm_missing_numeric_score"
        if not 0 <= raw_score <= 1:
            return None, "vlm_score_out_of_range"
        score = round(float(raw_score), 4)
        is_fail, label = inner_obj.get("is_failure"), inner_obj.get("label")
        if not isinstance(is_fail, bool) or label not in VISION_LABELS:
            return None, "vlm_incomplete_answer"
        if is_fail != (raw_score >= threshold) or is_fail == (label == "ok"):
            return None, "vlm_contradicts_itself"

        reason_txt = redact_url(str(inner_obj.get("reason") or "").strip())[:240]

        raw_conf = inner_obj.get("confidence")
        if isinstance(raw_conf, (int, float)) and not isinstance(raw_conf, bool) and math.isfinite(float(raw_conf)):
            conf = round(_clamp01(float(raw_conf)), 4)
        else:
            margin = abs(score - threshold) / max(threshold, 1.0 - threshold)
            conf = round(_clamp01(0.55 + 0.42 * margin), 4)

        return {
            "score": score,
            "is_failure": is_fail,
            "label": label,
            "confidence": conf,
            "reason": reason_txt,
            "backend": backend_name,
        }, ""

    def _count_printer_locked(self, printer_id: str, record: dict[str, Any], now_ts: float) -> None:
        entry = self._baselines.pop(printer_id, None) or {"sample_count": 0, "failure_count": 0}
        self._baselines[printer_id] = entry
        while len(self._baselines) > MAX_PRINTERS:
            self._baselines.popitem(last=False)
        entry["sample_count"] = int(entry["sample_count"]) + 1
        entry["failure_count"] = int(entry["failure_count"]) + (1 if record["is_failure"] else 0)
        entry["last_score"] = record["score"]
        entry["last_label"] = record["label"]
        entry["last_seen"] = now_ts

    # ------------------------------------------------------------------
    # Public Inference & Baseline Control API
    # ------------------------------------------------------------------

    def infer_bytes(
        self,
        raw_bytes: bytes,
        *,
        printer_id: str = "default",
        threshold: float | None = None,
        metadata: dict[str, Any] | None = None,
        source: str = "upload",
    ) -> dict[str, Any]:
        """Run the 3-tier AI vision pipeline on raw snapshot bytes."""
        pid = normalize_printer_id(printer_id)
        if threshold is not None:
            if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
                raise ValueError("'threshold' must be numeric")
            thr = float(threshold)
            if not math.isfinite(thr) or not (0.05 <= thr <= 0.99):
                raise ValueError("'threshold' must be between 0.05 and 0.99")
        else:
            thr = self.score_threshold

        if len(raw_bytes) > MAX_SNAPSHOT_BYTES:
            raise ValueError("Image exceeds 4 MB limit")

        t0 = time.monotonic()
        now_ts = float(self._clock())

        # Before any model: this is cheap, and a model that is asked about a black picture makes something up.
        own = self._watch.look(pid, raw_bytes, print_id=str((metadata or {}).get("print_id") or "")[:64], threshold=thr)
        dark = own["label"] == "dark"

        # Tier 1: ONNX Runtime
        onnx_fb: list[str] = []
        chosen: dict[str, Any] | None = own if dark else self._try_onnx_infer(raw_bytes, thr, fallback_out=onnx_fb)
        onnx_fallback_reason = onnx_fb[0] if onnx_fb else ""
        vlm_fallback_reason = ""

        # Tier 2: Local Multimodal VLM
        if chosen is None and self.is_vlm_configured():
            vlm_res, fb_reason = self._try_vlm_infer(
                raw_bytes,
                threshold=thr,
                metadata=metadata,
            )
            if vlm_res is not None:
                chosen = vlm_res
            else:
                vlm_fallback_reason = fb_reason

        # Tier 3: the comparison with the pictures before
        if chosen is None:
            chosen = own

        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        record: dict[str, Any] = {
            "ok": True,
            "printer_id": pid,
            "score": float(chosen["score"]),
            "is_failure": bool(chosen["is_failure"]),
            "label": str(chosen["label"]),
            "confidence": float(chosen["confidence"]),
            "latency_ms": latency_ms,
            "backend": str(chosen["backend"]),
            "worker_host": self.worker_host,
            "bytes": len(raw_bytes),
            "ts": int(now_ts),
        }
        if chosen.get("reason"):
            record["reason"] = str(chosen["reason"])
        if onnx_fallback_reason:
            record["onnx_fallback_reason"] = onnx_fallback_reason
        if vlm_fallback_reason:
            record["vlm_fallback_reason"] = vlm_fallback_reason

        safe_src = redact_url(str(source or "upload"))[:128]
        hist_entry = dict(record)
        hist_entry["source"] = safe_src

        with self._lock:
            self._count_printer_locked(pid, record, now_ts)
            self.frames_analyzed += 1
            if record["is_failure"]:
                self.failures_flagged += 1
            self.total_latency_ms += latency_ms
            b_name = record["backend"]
            self.backend_counts[b_name] = int(self.backend_counts.get(b_name, 0)) + 1
            if vlm_fallback_reason:
                self.vlm_fallbacks += 1
            self.history.appendleft(hist_entry)
            self._state_unsaved = True
            if time.monotonic() >= self._next_save_at:
                self._save_state_locked()

        return record

    def infer_url(
        self,
        url: str,
        *,
        printer_id: str = "default",
        threshold: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """SSRF-validate and fetch a snapshot URL (max 4 MB), then run inference."""
        ok_u, err_u = is_url_safe(
            url,
            allow_public=self.allow_public_urls,
            allow_loopback=self.allow_loopback_urls,
        )
        if not ok_u:
            raise ValueError(f"Snapshot URL rejected by SSRF guard: {err_u}")
        ok, code, raw, err = self._http_call(
            url,
            method="GET",
            headers={"User-Agent": "PhoneCluster-VisionNode/1.0"},
            timeout=8.0,
            max_bytes=MAX_SNAPSHOT_BYTES,
        )
        if not ok:
            detail = err or f"HTTP {code}"
            with self._lock:
                self.last_error = redact_url(detail)[:200]
            raise ValueError(f"Failed to fetch snapshot ({redact_url(detail)})")
        if not raw:
            raise ValueError("Snapshot URL returned empty body")
        return self.infer_bytes(
            raw,
            printer_id=printer_id,
            threshold=threshold,
            metadata=metadata,
            source=redact_url(url),
        )

    def reset_baseline(self, printer_id: str | None = None) -> dict[str, Any]:
        """Clear rolling temporal vision baseline for one printer or all printers."""
        now_ts = int(self._clock())
        raw_pid = str(printer_id or "").strip().lower()
        with self._lock:
            if not raw_pid or raw_pid == "all":
                cleared = len(self._baselines)
                self._baselines.clear()
                self._watch = PictureWatch()
                target = "all"
            else:
                pid = normalize_printer_id(raw_pid)
                cleared = 1 if self._baselines.pop(pid, None) is not None else 0
                self._watch.forget(pid)
                target = pid
            remaining = len(self._baselines)
            self._save_state_locked()
        return {
            "ok": True,
            "reset": target,
            "cleared_count": cleared,
            "remaining_printers": remaining,
            "ts": now_ts,
        }

    # ------------------------------------------------------------------
    # Health, Status & Server-Rendered HTML UI
    # ------------------------------------------------------------------

    def _summarize_baselines_locked(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for pid, b in self._baselines.items():
            out[pid] = {
                "sample_count": int(b["sample_count"]),
                "failure_count": int(b["failure_count"]),
                "last_score": round(float(b["last_score"]), 4),
                "last_label": str(b["last_label"]),
                "last_seen": int(b["last_seen"]),
            }
        return out

    def health(self) -> dict[str, Any]:
        with self._lock:
            frames = self.frames_analyzed
            avg_lat = round(self.total_latency_ms / frames, 2) if frames > 0 else 0.0
        uptime = round(max(0.0, float(self._clock()) - self._started_at), 1)
        return {
            "ok": True,
            "service": "printfarm-ai-node",
            "worker_host": self.worker_host,
            "active_backend": self.active_backend(),
            "onnx_ready": self.is_onnx_ready(),
            "vlm_configured": self.is_vlm_configured(),
            "frames_analyzed": frames,
            "avg_latency_ms": avg_lat,
            "uptime_sec": uptime,
        }

    def status(self, *, api_token_configured: bool | None = None) -> dict[str, Any]:
        with self._lock:
            frames = self.frames_analyzed
            failures = self.failures_flagged
            avg_lat = round(self.total_latency_ms / frames, 2) if frames > 0 else 0.0
            baselines = self._summarize_baselines_locked()
            hist = list(self.history)[:STATUS_HISTORY_LIMIT]
            backend_counts = dict(self.backend_counts)
            vlm_fallbacks = self.vlm_fallbacks
            last_err = self.last_error

        uptime = round(max(0.0, float(self._clock()) - self._started_at), 1)
        tok_cfg = bool(resolve_api_token()) if api_token_configured is None else bool(api_token_configured)
        cfg = redact_secrets(
            {
                "model_path_configured": bool(self.model_path),
                "onnx_ready": self.is_onnx_ready(),
                "enable_vlm": self.enable_vlm,
                "vlm_url": redact_url(self.vlm_url) if self.vlm_url else "",
                "vlm_model": self.vlm_model,
                "vlm_timeout_sec": self.vlm_timeout_sec,
                "score_threshold": self.score_threshold,
                "allow_public_urls": self.allow_public_urls,
                "allow_loopback_urls": self.allow_loopback_urls,
                "max_printers": MAX_PRINTERS,
            }
        )
        cfg["api_token_configured"] = tok_cfg
        return {
            "ok": True,
            "service": "printfarm-ai-node",
            "worker_host": self.worker_host,
            "active_backend": self.active_backend(),
            "onnx_ready": self.is_onnx_ready(),
            "vlm_configured": self.is_vlm_configured(),
            "frames_analyzed": frames,
            "failures_flagged": failures,
            "avg_latency_ms": avg_lat,
            "uptime_sec": uptime,
            "metrics": {
                "frames_analyzed": frames,
                "failures_flagged": failures,
                "avg_latency_ms": avg_lat,
                "vlm_fallbacks": vlm_fallbacks,
                "backend_counts": backend_counts,
                "tracked_printers": len(baselines),
                "uptime_sec": uptime,
            },
            "config": cfg,
            "baselines": baselines,
            "history": hist,
            "last_error": last_err,
        }

    def render_html(self, *, api_token_configured: bool | None = None) -> str:
        st = self.status(api_token_configured=api_token_configured)
        printer_rows = "".join(
            f"<tr>"
            f"<td><code>{html.escape(pid)}</code></td>"
            f"<td>{int(b['sample_count'])}</td>"
            f"<td>{int(b['failure_count'])}</td>"
            f"<td>{float(b['last_score']):.4f}</td>"
            f"<td><span class='badge {'ok' if b['last_label'] in _NO_FAILURE else 'fail'}'>{html.escape(str(b['last_label']))}</span></td>"
            f"</tr>"
            for pid, b in sorted(st["baselines"].items())
        )
        empty_printers = "<tr><td colspan='5'>No printer pictures yet.</td></tr>"

        hist_rows = "".join(
            f"<tr>"
            f"<td>{html.escape(time.strftime('%H:%M:%S', time.localtime(int(h['ts']))))}</td>"
            f"<td><code>{html.escape(str(h['printer_id']))}</code></td>"
            f"<td>{float(h['score']):.4f}</td>"
            f"<td><span class='badge {'fail' if h['is_failure'] else 'ok'}'>{html.escape(str(h['label']))}</span></td>"
            f"<td>{html.escape(str(h['backend']))}</td>"
            f"<td>{float(h['latency_ms']):.2f} ms</td>"
            f"<td>{html.escape(str(h.get('reason') or '-'))}</td>"
            f"</tr>"
            for h in st["history"][:25]
        )
        empty_hist = "<tr><td colspan='7'>No frames analyzed yet.</td></tr>"

        err_block = (
            f"<p class='err'>Last error: {html.escape(str(st['last_error']))}</p>"
            if st["last_error"]
            else ""
        )
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>PhoneCluster PrintFarm AI Vision Worker</title>"
            "<style>"
            "body{font-family:system-ui,-apple-system,sans-serif;background:#0d1117;color:#e6edf3;margin:0;padding:24px;line-height:1.5;}"
            "h1,h2{margin:0 0 12px 0;color:#f0f6fc;}h2{margin-top:24px;font-size:1.1rem;}"
            ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:16px 0;}"
            ".card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px 14px;}"
            ".card .k{font-size:0.8rem;color:#8b949e;text-transform:uppercase;letter-spacing:0.04em;}"
            ".card .v{font-size:1.3rem;font-weight:700;margin-top:4px;}"
            ".pill{display:inline-block;padding:3px 10px;border-radius:999px;background:#1f6feb;color:#fff;font-size:0.85rem;font-weight:700;vertical-align:middle;}"
            ".badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.8rem;font-weight:600;}"
            ".badge.ok{background:#238636;color:#fff;}.badge.fail{background:#da3633;color:#fff;}"
            "table{border-collapse:collapse;width:100%;margin-top:8px;background:#161b22;}"
            "th,td{border:1px solid #30363d;padding:7px 10px;text-align:left;font-size:0.9rem;}"
            "th{background:#21262d;color:#c9d1d9;}"
            "code{background:#21262d;padding:2px 6px;border-radius:4px;font-size:0.88rem;}"
            ".api{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px 16px;margin-top:16px;}"
            ".err{color:#f85149;font-weight:600;}"
            "</style></head><body>"
            f"<h1>PrintFarm AI Vision Worker <span class='pill'>{html.escape(str(st['active_backend']))}</span></h1>"
            f"<p>Worker Host: <code>{html.escape(str(st['worker_host']))}</code> &middot; "
            f"ONNX Ready: <strong>{'YES' if st['onnx_ready'] else 'NO'}</strong> &middot; "
            f"Local VLM: <strong>{'ENABLED' if st['vlm_configured'] else 'OFF'}</strong> &middot; "
            f"Threshold: <strong>{float(st['config']['score_threshold']):.2f}</strong></p>"
            "<div class='cards'>"
            f"<div class='card'><div class='k'>Frames Analyzed</div><div class='v'>{int(st['frames_analyzed'])}</div></div>"
            f"<div class='card'><div class='k'>Failures Flagged</div><div class='v'>{int(st['failures_flagged'])}</div></div>"
            f"<div class='card'><div class='k'>Avg Latency</div><div class='v'>{float(st['avg_latency_ms']):.2f} ms</div></div>"
            f"<div class='card'><div class='k'>Tracked Printers</div><div class='v'>{len(st['baselines'])} / {MAX_PRINTERS}</div></div>"
            f"<div class='card'><div class='k'>Uptime</div><div class='v'>{float(st['uptime_sec']):.1f} s</div></div>"
            "</div>"
            f"{err_block}"
            "<h2>Printers</h2>"
            "<table><thead><tr><th>Printer</th><th>Pictures</th><th>Failures</th><th>Last Score</th><th>Last Label</th></tr></thead>"
            f"<tbody>{printer_rows or empty_printers}</tbody></table>"
            "<h2>Recent Inferences</h2>"
            "<table><thead><tr><th>Time</th><th>Printer</th><th>Score</th><th>Label</th>"
            "<th>Backend</th><th>Latency</th><th>What was seen</th></tr></thead>"
            f"<tbody>{hist_rows or empty_hist}</tbody></table>"
            "<div class='api'><h2>REST API Reference</h2>"
            "<p><code>GET /api/health</code> &mdash; Lightweight worker health &amp; active backend check</p>"
            "<p><code>GET /api/status</code> &mdash; Detailed metrics, baselines, last 50 inferences &amp; redacted config</p>"
            "<p><code>POST /api/infer</code> &mdash; Bearer-authenticated inference (JSON <code>{printer_id, image_b64|url, threshold}</code> or raw image bytes with <code>X-Printer-Id</code>)</p>"
            "<p><code>POST /api/baseline/reset</code> &mdash; Bearer-authenticated baseline reset (<code>{printer_id}</code> or empty for all)</p>"
            "</div></body></html>"
        )


# ---------------------------------------------------------------------------
# Hardened HTTP Server & Request Handler
# ---------------------------------------------------------------------------


class _HardenedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(engine: PrintVisionEngine, api_token: str | None = None) -> type[BaseHTTPRequestHandler]:
    write_token = resolve_api_token(api_token)
    allowed_hosts = tuple(name.strip().lower() for name in os.environ.get("ALLOWED_HOSTS", "").split(",") if name.strip())

    class Handler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            self.request.settimeout(15.0)
            super().setup()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, ctype: str, raw: bytes, *, is_html: bool = False) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            if is_html:
                self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(raw)

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            self._send(code, "application/json", json.dumps(payload).encode("utf-8"))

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
                body = engine.render_html(api_token_configured=bool(write_token)).encode("utf-8")
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", body, is_html=True)
            elif path == "/api/health":
                self._send_json(HTTPStatus.OK, engine.health())
            elif path == "/api/status":
                self._send_json(HTTPStatus.OK, engine.status(api_token_configured=bool(write_token)))
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path not in {"/api/infer", "/api/baseline/reset"}:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not found"})
                return

            # Fail-closed Bearer authentication on all mutating endpoints
            if not write_token:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "write API disabled: set APP_API_TOKEN (generated by PhoneCluster at deploy time)"},
                )
                return
            if not bearer_matches(self.headers.get("Authorization"), write_token):
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": "unauthorized: send Authorization: Bearer <APP_API_TOKEN>"},
                )
                return

            try:
                clen = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid Content-Length"})
                return
            if clen < 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid Content-Length"})
                return
            if clen > MAX_BODY_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "payload exceeds 6 MB limit"})
                return

            raw = self.rfile.read(clen) if clen > 0 else b""
            if len(raw) != clen:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "truncated body"})
                return
            ct = (self.headers.get("Content-Type") or "").lower()

            try:
                if path == "/api/baseline/reset":
                    pid_arg: str | None = None
                    if raw.strip():
                        obj = json.loads(raw.decode("utf-8"))
                        if not isinstance(obj, dict):
                            raise ValueError("JSON body must be an object")
                        if not obj.get("all"):
                            pid_arg = obj.get("printer_id")
                    res = engine.reset_baseline(pid_arg)
                    self._send_json(HTTPStatus.OK, res)
                    return

                # POST /api/infer
                if clen <= 0 or not raw:
                    raise ValueError("Empty inference payload")

                if "application/json" in ct:
                    obj = json.loads(raw.decode("utf-8"))
                    if not isinstance(obj, dict):
                        raise ValueError("JSON body must be an object")
                    pid = obj.get("printer_id") or self.headers.get("X-Printer-Id") or "default"
                    thr = obj.get("threshold")
                    meta = {
                        k: obj.get(k)
                        for k in ("printer_state", "material", "brand", "model", "print_id")
                        if obj.get(k) is not None
                    }
                    if obj.get("image_b64"):
                        b64_str = str(obj["image_b64"]).strip()
                        b64_str = _DATA_URI_B64_RE.sub("", b64_str, count=1)
                        if len(b64_str) > (MAX_SNAPSHOT_BYTES * 4 // 3) + 1024:
                            raise ValueError("Encoded image exceeds 4 MB limit")
                        img_bytes = base64.b64decode(b64_str, validate=True)
                        if not img_bytes:
                            raise ValueError("Decoded image_b64 is empty")
                        res = engine.infer_bytes(
                            img_bytes,
                            printer_id=pid,
                            threshold=thr,
                            metadata=meta,
                            source="api-b64",
                        )
                    elif obj.get("url"):
                        res = engine.infer_url(
                            str(obj["url"]),
                            printer_id=pid,
                            threshold=thr,
                            metadata=meta,
                        )
                    else:
                        raise ValueError("Provide 'image_b64' or 'url' in JSON body")
                else:
                    pid = self.headers.get("X-Printer-Id") or "default"
                    thr_hdr = self.headers.get("X-Score-Threshold")
                    thr_val: float | None = float(thr_hdr) if thr_hdr and thr_hdr.strip() else None
                    meta = {
                        key: self.headers.get(header)
                        for key, header in (
                            ("printer_state", "X-Printer-State"), ("material", "X-Printer-Material"), ("brand", "X-Printer-Brand"),
                            ("model", "X-Printer-Model"), ("print_id", "X-Print-Id"),
                        )
                        if self.headers.get(header)
                    }
                    res = engine.infer_bytes(
                        raw,
                        printer_id=pid,
                        threshold=thr_val,
                        metadata=meta,
                        source="api-raw",
                    )
            except (
                ValueError,
                KeyError,
                TypeError,
                UnicodeDecodeError,
                binascii.Error,
                urllib.error.URLError,
                http.client.HTTPException,
                OSError,
            ) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": redact_url(str(exc))[:240]})
                return

            self._send_json(HTTPStatus.OK, res)

    return Handler


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().upper() in {"1", "TRUE", "YES", "ON"}


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = float(raw.strip())
        return val if math.isfinite(val) else default
    except ValueError:
        return default


def main() -> None:
    # In a container this is process 1, which ignores SIGTERM without a handler: stopping took 10 seconds.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    port = max(1, min(65535, int(_env_float("PORT", 8181))))
    data_dir = Path(os.environ.get("DATA_DIR", "./data"))
    engine = PrintVisionEngine(
        model_path=os.environ.get("MODEL_PATH", ""),
        vlm_url=os.environ.get("VLM_URL", ""),
        vlm_model=os.environ.get("VLM_MODEL", "moondream"),
        enable_vlm=_env_bool("ENABLE_VLM", False),
        vlm_timeout_sec=_env_float("VLM_TIMEOUT_SEC", 45.0),
        score_threshold=_env_float("SCORE_THRESHOLD", 0.65),
        allow_public_urls=_env_bool("ALLOW_PUBLIC_URLS", False),
        allow_loopback_urls=_env_bool("ALLOW_LOOPBACK_URLS", False),
        data_dir=data_dir,
    )
    if not resolve_api_token():
        print("WARN: APP_API_TOKEN is not set; POST /api/infer and /api/baseline/reset are disabled.", flush=True)
    srv = _HardenedHTTPServer(("0.0.0.0", port), make_handler(engine))
    print(
        f"printfarm_ai_node listening on 0.0.0.0:{port} "
        f"(host={engine.worker_host}, backend={engine.active_backend()}, "
        f"onnx_ready={engine.is_onnx_ready()}, vlm_configured={engine.is_vlm_configured()})",
        flush=True,
    )
    try:
        srv.serve_forever(poll_interval=3600)  # requests wake it; the default wakes the phone twice a second
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        engine.save_unsaved_state()


if __name__ == "__main__":
    main()
