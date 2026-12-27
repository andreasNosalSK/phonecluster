#!/usr/bin/env python3
"""PhoneCluster Multi-Vendor Unified 3D Print Farm Hub (`:8185`).

"One App, One Place for Every Printer" — zero external pip dependencies (Python 3.9+ stdlib only):
- 40 built-in FDM printer presets across Snapmaker, Prusa, Bambu Lab, Elegoo, Sovol,
  Creality, Voron/Klipper, QIDI, FlashForge, Anycubic, Duet3D, FLSUN, RatRig, Artillery & generics.
- 8 native stdlib-only printer drivers with injectable transport hooks for offline unit testing:
  `moonraker`, `octoprint`, `prusalink`, `bambu_lan` (MQTTS + Implicit FTPS), `elegoo_sdcp`
  (RFC 6455 WebSocket + chunked HTTP upload), `snapmaker_v1`, `flashforge` (TCP :8899 + HTTP :8898),
  and `duet_rrf`.
- Direct OrcaSlicer Upload Gateway (OctoPrint + Moonraker compatible per printer, `X-Api-Key`
  and `Authorization: Bearer` auth, pure-Python multipart parser, `.gcode`/`.bgcode`/`.3mf`/`.gcode.3mf`
  metadata extractor, upload archiving, and print queue).
- Checks the camera pictures of running prints: on AI phones (`AI_VISION_WORKERS` + `$PHONECLUSTER_SERVICES`
  discovery), each printer on its own phone and on another one if that fails. Without one the hub compares
  the pictures itself; that shows sudden changes, but does not recognise failures. Safe-by-default
  `AUTO_PAUSE=FALSE` (global + per-printer opt-in); deterministic native brand pause ALWAYS executes before any optional advisory LLM briefing.
- Unified SSRF-guarded camera snapshot proxy (`GET /api/printers/<id>/snapshot`, 2s cache).
- Companion integrations: `air_quality_hub`, `spoolman`, `go2rtc`, `AI_SUPERVISOR_URL`, webhooks, MQTT.
- Zero-CDN, 100% XSS-safe dark industrial Web Control Center (`document.createElement` + `textContent` only).
"""

from __future__ import annotations

import base64
import collections
import csv
import errno
import fcntl
import ftplib
import functools
import glob
import gzip
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import math
import os
import re
import secrets
import select
import shutil
import signal
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import types
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
import zlib
from array import array
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence

# ---------------------------------------------------------------------------
# Global Limits & Constants
# ---------------------------------------------------------------------------

DEFAULT_PORT = 8185
MAX_BODY_BYTES = 6 * 1024 * 1024
MAX_UPLOAD_BYTES = 64 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_RESP_BYTES = 512 * 1024
MAX_AI_RESP_BYTES = 64 * 1024
MAX_AI_CTX_BYTES = 16 * 1024
MAX_PRINTERS = 64
MAX_QUEUE_ITEMS = 256
MAX_AI_WORKERS = 32
SNAPSHOT_CACHE_TTL_SEC = 2.0
KEEP_FREE_BYTES = 512 * 1024 * 1024  # with less left on the phone, old uploads are deleted before a new one is kept
# Not image/svg+xml: opened on its own it runs the scripts of a hostile camera on the hub's own address.
_PICTURE_TYPES = frozenset({"image/jpeg", "image/jpg", "image/pjpeg", "image/png", "image/webp", "image/gif", "image/bmp", "image/avif"})
PARALLEL_POLLS = 8  # printers asked at the same time
PARALLEL_AI_CHECKS = 2  # pictures at the same time, but only one for each AI phone
BAMBU_PUSHALL_SEC = 300.0  # P1 printers must not be asked for their full state more often
BAMBU_MAX_PACKET_BYTES = 1024 * 1024
BAMBU_MAX_STATE_BYTES = 1024 * 1024  # a full report has about 20 KB
MAX_NOZZLE_C = 350.0
MAX_BED_C = 140.0
BAMBU_CANCELLED = 0x0300400C  # print_error after someone stopped the print
AI_LONGEST_INTERVAL_SEC = 60.0  # while everything is calm; a longer AI_CHECK_INTERVAL_SEC stays as it is
AI_ANSWER_SEC = 65.0  # a vision model on a phone needs its time (VLM_TIMEOUT_SEC is at most 60)
AI_PHONE_REST_SEC = (30.0, 600.0)  # an AI phone that failed is left alone this long, twice as long after each failure
CAMERA_REST_SEC = 300.0  # a camera that does not answer is asked at least this often
FROZEN_AFTER_SEC = 180.0  # the very same picture for so long: a real camera always has some noise
ALERT_AGAIN_SEC = 1800.0  # no second message about the same print before
SDCP_UPLOAD_CHUNK_BYTES = 1024 * 1024
UPLOAD_PIECE_BYTES = 256 * 1024
REDACTED_VALUE = "***REDACTED***"

ALLOWED_UPLOAD_EXTENSIONS = (".gcode.3mf", ".bgcode", ".gcode", ".3mf", ".gco")
_PRINTER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_WORKER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ ()+-]{0,179}$")
_MQTT_HOST_RE = re.compile(r"^[A-Za-z0-9\[][A-Za-z0-9._:\[\]-]{0,127}$")
_SAFE_GCODE_CHARS_RE = re.compile(r"^[A-Za-z0-9 _.:+-]{1,120}$")
_ALLOWED_GCODE_COMMANDS = frozenset(
    {
        "G0",
        "G1",
        "G4",
        "G28",
        "G29",
        "G90",
        "G91",
        "G92",
        "M0",
        "M17",
        "M18",
        "M24",
        "M25",
        "M26",
        "M27",
        "M82",
        "M83",
        "M84",
        "M104",
        "M105",
        "M106",
        "M107",
        "M109",
        "M112",
        "M114",
        "M115",
        "M117",
        "M119",
        "M140",
        "M141",
        "M190",
        "M191",
        "M220",
        "M221",
        "M400",
        "M600",
        "PAUSE",
        "RESUME",
        "CANCEL_PRINT",
        "BED_MESH_CALIBRATE",
        "SET_HEATER_TEMPERATURE",
        "TURN_OFF_HEATERS",
        "STATUS",
        "QUAD_GANTRY_LEVEL",
        "Z_TILT_ADJUST",
    }
)
_CANONICAL_MATERIALS = ("PLA", "PETG", "TPU", "ABS", "ASA", "NYLON", "PC", "OTHER")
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
AIR_HUB_REPEAT_SEC = 300.0  # the air hub learns the fleet state again after its own restart, and notices when this hub is gone
AIR_HUB_RETRY_SEC = 30.0
_AIR_HUB_SERVICE_KEYS = (
    "air-quality-ai-guardian",
    "air-quality-telemetry-hub",
    "air-quality-hub",
    "air_quality_hub",
)
_AI_WORKER_SERVICE_KEYS = (
    "printfarm-ai-node",
    "printfarm-ai-watcher",
)
_AI_WORKER_KINDS = frozenset({"printfarm-ai-node", "printfarm-ai-watcher", "openai-vlm"})
_SPOOLMAN_SERVICE_KEYS = ("spoolman",)
_GO2RTC_SERVICE_KEYS = ("go2rtc-camera-hub", "go2rtc")
SLOW_ANSWER_FACTOR = 3  # a device may take this many times the timeout of one read for its whole answer
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


# ---------------------------------------------------------------------------
# Security: SSRF Guard, Redirect Blocker, Auth, Redaction & Atomic Persistence
# ---------------------------------------------------------------------------


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Hard-block HTTP redirects so SSRF validation and auth headers cannot be bypassed."""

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
)
_DISALLOWED_V6_NETS = (ipaddress.IPv6Network("fd00:ec2::254/128"),)
_ULA_V6_NET = ipaddress.IPv6Network("fc00::/7")
_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")


def resolve_api_token(explicit: str | None = None, env_key: str = "APP_API_TOKEN") -> str:
    """Resolve an API token from explicit arg or environment; unresolved `{{...}}` returns empty."""
    raw = os.environ.get(env_key, "") if explicit is None else explicit
    token = str(raw or "").strip()
    return "" if token.startswith("{{") else token


def bearer_matches(header_value: str | None, expected: str) -> bool:
    """Constant-time `Authorization: Bearer <token>` check; empty expected token fails closed."""
    scheme, _, supplied = str(header_value or "").strip().partition(" ")
    if not expected or scheme.lower() != "bearer":
        return False
    return hmac.compare_digest(supplied.strip().encode("utf-8"), expected.encode("utf-8"))


def api_key_matches(header_value: str | None, expected: str) -> bool:
    """Constant-time `X-Api-Key: <token>` check for OrcaSlicer compatibility."""
    supplied = str(header_value or "").strip()
    if not expected or not supplied:
        return False
    return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))


def split_basic_auth(url: str) -> tuple[str, str]:
    """Move `user:pass@` out of a URL into an Authorization Basic header."""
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


def _same_origin(url_a: str, url_b: str) -> bool:
    """Return True when two HTTP(S) URLs share the exact same scheme, host, and effective port."""
    if not url_a or not url_b:
        return False
    try:
        pa = urllib.parse.urlsplit(url_a)
        pb = urllib.parse.urlsplit(url_b)
        sa, sb = pa.scheme.lower(), pb.scheme.lower()
        ha, hb = (pa.hostname or "").lower(), (pb.hostname or "").lower()
        if not sa or sa != sb or not ha or ha != hb:
            return False
        dports = {"http": 80, "https": 443}
        return (pa.port or dports.get(sa)) == (pb.port or dports.get(sb))
    except ValueError:
        return False


def _parse_digest_challenge(www_authenticate: str) -> dict[str, str]:
    s = str(www_authenticate or "").strip()
    m_dig = re.search(r"(?:^|,\s*)Digest\s+", s, flags=re.IGNORECASE)
    if not m_dig:
        return {}
    rest = s[m_dig.end() :]
    params: dict[str, str] = {}
    for m in re.finditer(r'([A-Za-z0-9_-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^\s,]+))', rest):
        k = m.group(1).lower()
        v = m.group(2).replace('\\"', '"').replace("\\\\", "\\") if m.group(2) is not None else m.group(3)
        params.setdefault(k, v)
    return params


def build_digest_auth_header(
    method: str,
    uri: str,
    username: str,
    password: str,
    www_authenticate: str,
    nc: int = 1,
) -> str:
    """Build a pure-stdlib RFC 7616 / RFC 2617 HTTP Digest Authorization header (MD5 & SHA-256, qop=auth)."""
    params = _parse_digest_challenge(www_authenticate)
    realm = params.get("realm", "")
    nonce = params.get("nonce", "")
    if not nonce:
        raise ValueError("Digest WWW-Authenticate challenge missing nonce")

    alg_raw = params.get("algorithm", "MD5").strip()
    alg_up = alg_raw.upper()
    is_sess = alg_up.endswith("-SESS")
    alg_base = alg_up[:-5] if is_sess else alg_up

    if alg_base in {"SHA-256", "SHA256"}:
        def _h(val: str) -> str:
            return hashlib.sha256(val.encode("utf-8")).hexdigest()
        alg_out = "SHA-256-sess" if is_sess else "SHA-256"
    elif alg_base == "MD5":
        def _h(val: str) -> str:
            return hashlib.md5(val.encode("utf-8")).hexdigest()
        alg_out = "MD5-sess" if is_sess else "MD5"
    else:
        raise ValueError(f"Unsupported HTTP Digest algorithm '{alg_raw}'")

    qop_opts = [q.strip().lower() for q in params.get("qop", "").split(",") if q.strip()]
    use_qop = "auth" if "auth" in qop_opts else ""

    cnonce = secrets.token_hex(8)
    nc_str = f"{max(1, int(nc)):08x}"

    ha1 = _h(f"{username}:{realm}:{password}")
    if is_sess:
        ha1 = _h(f"{ha1}:{nonce}:{cnonce}")
    ha2 = _h(f"{str(method or 'GET').upper()}:{uri or '/'}")

    if use_qop:
        response = _h(f"{ha1}:{nonce}:{nc_str}:{cnonce}:{use_qop}:{ha2}")
    else:
        response = _h(f"{ha1}:{nonce}:{ha2}")

    def _quote(val: str) -> str:
        return str(val).replace("\\", "\\\\").replace('"', '\\"')

    parts = [
        f'username="{_quote(username)}"',
        f'realm="{_quote(realm)}"',
        f'nonce="{_quote(nonce)}"',
        f'uri="{_quote(uri or "/")}"',
        f'response="{response}"',
        f"algorithm={alg_out}",
    ]
    if params.get("opaque"):
        parts.append(f'opaque="{_quote(params["opaque"])}"')
    if use_qop:
        parts.append(f"qop={use_qop}")
        parts.append(f"nc={nc_str}")
        parts.append(f'cnonce="{cnonce}"')
    return "Digest " + ", ".join(parts)


def is_host_safe(
    raw_host: str,
    port: int = 80,
    *,
    allow_public: bool = False,
    allow_loopback: bool = False,
) -> tuple[bool, str]:
    """Validate a hostname/IP against SSRF: blocks metadata, loopback, link-local, multicast, reserved & public IPs."""
    host = str(raw_host or "").strip().strip("[]").rstrip(".")
    if not host or host.startswith("-") or any(c.isspace() or ord(c) < 32 for c in host):
        return False, "empty or malformed host"
    if not (1 <= int(port) <= 65535):
        return False, f"invalid port {port}"

    infos: list[Any]
    try:
        ip_literal = ipaddress.ip_address(host)
        infos = [(socket.AF_INET6 if ip_literal.version == 6 else socket.AF_INET, socket.SOCK_STREAM, 0, "", (str(ip_literal), int(port)))]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
        except OSError:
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
                    return False, f"SSRF blocked metadata IPv6 {cand}"
                if not allow_public and cand not in _ULA_V6_NET:
                    return False, f"SSRF blocked non-LAN IPv6 target {cand}"

    return True, ""


def is_url_safe(
    raw_url: str,
    *,
    allow_public: bool = False,
    allow_loopback: bool = False,
    allowed_schemes: tuple[str, ...] = ("http", "https"),
) -> tuple[bool, str]:
    """Validate URL syntax, scheme, and SSRF target IP safety."""
    url = str(raw_url or "").strip()
    if not url or any(c.isspace() or ord(c) < 32 for c in url):
        return False, "empty or malformed URL"
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return False, "invalid URL syntax"
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes or not parsed.hostname:
        return False, f"URL must use {'/'.join(allowed_schemes)} with a hostname"
    default_ports = {"http": 80, "https": 443, "rtsp": 554, "rtsps": 322}
    eff_port = port if port is not None else default_ports.get(scheme, 80)
    return is_host_safe(parsed.hostname, eff_port, allow_public=allow_public, allow_loopback=allow_loopback)


@functools.lru_cache(maxsize=1024)
def _is_sensitive_key(key: str) -> bool:
    lk = key.strip().lower().replace("-", "_")
    return any(tok in lk for tok in _SENSITIVE_KEY_TOKENS)


# Cameras have their own names for a password: ?usr=admin&pwd=..., &loginpas=..., or even /user=admin&password=... in the path
_URL_SECRET_RE = re.compile(r"pass|pwd|psw|loginpas|^key$|^sig", re.IGNORECASE)
_PATH_SECRET_RE = re.compile(r"((?:pass(?:word|wd)?|pwd|psw)=)[^&/;]+", re.IGNORECASE)


def redact_url(raw_url: str) -> str:
    """Redact credentials in userinfo or sensitive query parameters of any URL string."""
    s = str(raw_url or "")
    if "://" not in s:
        return s

    def _repl(match: re.Match[str]) -> str:
        frag = match.group(0)
        try:
            p = urllib.parse.urlsplit(frag)
            netloc = p.netloc
            if "@" in netloc:
                _, hostpart = netloc.rsplit("@", 1)
                netloc = f"{REDACTED_VALUE}@{hostpart}"
            query = p.query
            if query:
                q_pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
                query = urllib.parse.urlencode(
                    [(k, REDACTED_VALUE if v and (_is_sensitive_key(k) or _URL_SECRET_RE.search(k)) else v) for k, v in q_pairs],
                    safe="*",  # else the page would not know it again
                )
            path = _PATH_SECRET_RE.sub(lambda m: m.group(1) + REDACTED_VALUE, p.path)
            return urllib.parse.urlunsplit((p.scheme, netloc, path, query, p.fragment))
        except ValueError:
            return frag

    return re.sub(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]+", _repl, s)


def redact_secrets(obj: Any) -> Any:
    """Recursively redact API keys, Bambu access codes, passwords, tokens, and URL credentials."""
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


def scrub_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Redact URL credentials and any literal secret values from log or error strings."""
    out = redact_url(str(text or ""))
    for sec in extra_secrets:
        s = str(sec or "").strip()
        if len(s) >= 4 and s in out:
            out = out.replace(s, REDACTED_VALUE)
    return out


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


def _error_text(exc: BaseException) -> str:
    """What went wrong, for the person who asked."""
    if isinstance(exc, OSError) and exc.errno in {errno.ENOSPC, errno.EDQUOT, errno.EFBIG}:
        return "Nothing was changed: the phone or computer that the hub runs on has no free space left. Delete something there and try again."
    return redact_url(str(exc))[:240]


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


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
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


def discover_service_entries(
    explicit_csv: str,
    service_keys: tuple[str, ...],
    *,
    services_env: str | None = None,
    default_kind: str = "printfarm-ai-node",
) -> list[dict[str, str]]:
    """Discover deduplicated service entries preserving which service key matched (`url`, `kind`, optional `api_key`)."""
    found: list[dict[str, str]] = []
    seen: set[str] = set()

    def _add(u: str, kind: str, api_key: str = "") -> None:
        clean = str(u or "").strip().rstrip("/")
        if clean and clean not in seen:
            seen.add(clean)
            rec = {"url": clean, "kind": str(kind or default_kind).strip().lower() or default_kind}
            if api_key:
                rec["api_key"] = str(api_key).strip()
            found.append(rec)

    for item in str(explicit_csv or "").split(","):
        _add(item, default_kind)

    raw = services_env if services_env is not None else os.environ.get("PHONECLUSTER_SERVICES", "")
    if raw.strip():
        try:
            mapping = json.loads(raw)
            if isinstance(mapping, dict):
                for k in service_keys:
                    val = mapping.get(k)
                    if isinstance(val, str):
                        _add(val, k)
                    elif isinstance(val, dict) and val.get("url"):
                        _add(str(val["url"]), str(val.get("kind") or k), str(val.get("api_key") or ""))
                    elif isinstance(val, list):
                        for entry in val:
                            if isinstance(entry, str):
                                _add(entry, k)
                            elif isinstance(entry, dict) and entry.get("url"):
                                _add(str(entry["url"]), str(entry.get("kind") or k), str(entry.get("api_key") or ""))
        except ValueError:
            pass
    return found


def discover_service_urls(
    explicit_csv: str,
    service_keys: tuple[str, ...],
    *,
    services_env: str | None = None,
) -> list[str]:
    """Discover a deduplicated list of service URLs from CSV env + `$PHONECLUSTER_SERVICES`."""
    return [entry["url"] for entry in discover_service_entries(explicit_csv, service_keys, services_env=services_env)]


def normalize_material(raw: str) -> str:
    up = str(raw or "").strip().upper()
    for base in ("PLA", "PETG", "TPU", "ABS", "ASA", "NYLON", "PC"):
        if up == base or up.startswith(base + "-") or up.startswith(base + " ") or up.startswith(base + "+"):
            return base
    if up.startswith("PA"):
        return "NYLON"
    return "OTHER"


_NAME_PUNCTUATION = frozenset("._ ()+-,'&[]#@!=~%$")
# Letters that Unicode does not take apart into a plain one and an accent
_PLAIN_LETTERS = str.maketrans({
    "ß": "ss", "ẞ": "SS", "æ": "ae", "Æ": "AE", "œ": "oe", "Œ": "OE", "ø": "o", "Ø": "O", "ł": "l", "Ł": "L", "đ": "d", "Đ": "D",
    "ð": "d", "Ð": "D", "þ": "th", "Þ": "Th", "ı": "i",
})


def validate_upload_filename(raw_name: str) -> str:
    """Strictly validate an uploaded G-code / 3MF filename (no traversal, NUL, slashes, or unsafe extension).

    Letters of every script are fine here; what a printer gets is `printer_filename`.
    """
    name = "".join(c for c in unicodedata.normalize("NFC", str(raw_name or "")) if unicodedata.category(c) != "Cf").strip()
    if not name:
        raise ValueError("Missing upload filename")
    if "\x00" in name or "/" in name or "\\" in name or ".." in name:
        raise ValueError("Invalid filename: path traversal, slashes, and NUL bytes are forbidden")
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError("Invalid filename: control characters are forbidden")
    strange = sorted({c for c in name if c not in _NAME_PUNCTUATION and unicodedata.category(c)[0] not in "LMN" and unicodedata.category(c) != "So"})
    if strange:
        raise ValueError(f"Invalid filename: rename the file without {' '.join(strange[:5])}")
    if name[0] in ".-":
        raise ValueError("Invalid filename: it must not begin with a dot or a hyphen")
    if len(name) > 180 or len(name.encode("utf-8", errors="replace")) > 230:
        raise ValueError("Invalid filename: it is too long (max 180 characters, fewer with other than Latin letters)")
    low = name.lower()
    if not any(low.endswith(ext) for ext in ALLOWED_UPLOAD_EXTENSIONS):
        raise ValueError(
            f"Unsupported file extension; allowed: {', '.join(ALLOWED_UPLOAD_EXTENSIONS)}"
        )
    return name


def printer_filename(filename: str) -> str:
    """The name of a file on a printer: many firmwares garble or refuse anything but plain Latin letters."""
    return _plain_name(validate_upload_filename(filename))


def _plain_name(name: str) -> str:
    if _SAFE_FILENAME_RE.fullmatch(name):
        return name
    ending = next((ext for ext in ALLOWED_UPLOAD_EXTENSIONS if name.lower().endswith(ext)), "")
    stem = unicodedata.normalize("NFC", name[: len(name) - len(ending)])
    letters = [c for c in unicodedata.normalize("NFKD", stem.translate(_PLAIN_LETTERS)) if not unicodedata.combining(c)]
    plain = re.sub(r"_{2,}", "_", "".join(c if re.fullmatch(r"[A-Za-z0-9._ ()+-]", c) else "_" for c in letters)).strip("_ ")
    if any(c.isalpha() and not c.isascii() for c in letters):  # two names must not become the same because their letters are gone
        plain = f"{plain or 'print'}-{hashlib.sha256(stem.encode('utf-8', errors='replace')).hexdigest()[:6]}"
    if not re.match(r"[A-Za-z0-9]", plain):
        plain = f"print {plain}".rstrip()
    return plain[:150] + name[len(name) - len(ending) :]


def validate_gcode_line(raw_line: str) -> str:
    """Validate a single safe G-code line against allowlist and reject newlines/control/injection chars."""
    line = str(raw_line or "").strip()
    if not line:
        raise ValueError("Empty G-code command")
    if "\n" in line or "\r" in line or "\x00" in line or ";" in line:
        raise ValueError("G-code must be a single line without newlines, NUL, or inline comments")
    if not _SAFE_GCODE_CHARS_RE.fullmatch(line):
        raise ValueError("G-code contains disallowed characters or exceeds 120 chars")
    cmd_head = line.split()[0].upper()
    if cmd_head not in _ALLOWED_GCODE_COMMANDS:
        raise ValueError(f"G-code command '{cmd_head}' is not in the safe command allowlist")
    limit = {"M104": MAX_NOZZLE_C, "M109": MAX_NOZZLE_C, "M140": MAX_BED_C, "M190": MAX_BED_C}.get(cmd_head)
    for word in re.findall(r"[SR]\s*([^A-DF-Z\s]*)", line.upper().partition(" ")[2]) if limit else ():
        try:
            value = float(word)
        except ValueError:
            raise ValueError(f"'{line}' has no readable temperature") from None
        _validate_temp(value, name="nozzle" if limit == MAX_NOZZLE_C else "bed", max_c=limit)
    return line


def _validate_temp(val: Any, *, name: str, max_c: float) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} temperature must be numeric")
    fv = float(val)
    if not math.isfinite(fv) or fv < 0.0 or fv > max_c:
        raise ValueError(f"{name} temperature must be between 0 and {int(max_c)} C")
    return int(round(fv))


# ---------------------------------------------------------------------------
# Pure-Python Multipart Form-Data Parser/Builder & G-code / .3mf Metadata
# ---------------------------------------------------------------------------


def _utf8_or_latin1(raw: bytes) -> str:
    """Browsers and slicers write file names in UTF-8, though headers were once Latin-1."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _parse_header_params(header_val: str) -> tuple[str, dict[str, str]]:
    parts = [p.strip() for p in str(header_val or "").split(";")]
    main = parts[0].lower() if parts else ""
    params: dict[str, str] = {}
    for seg in parts[1:]:
        if "=" not in seg:
            continue
        k, v = seg.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            v = v[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        params[k] = v
    return main, params


def parse_multipart_form_data(
    content_type: str,
    body: bytes,
) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    """Pure-Python RFC 7578 multipart/form-data parser (no deprecated `cgi` module)."""
    ctype, params = _parse_header_params(content_type)
    if ctype != "multipart/form-data":
        raise ValueError(f"Expected multipart/form-data Content-Type (got {ctype or 'empty'})")
    boundary = params.get("boundary", "").strip()
    if not boundary:
        raise ValueError("Missing multipart boundary")

    delim = b"--" + boundary.encode("latin-1")
    chunks = body.split(delim)
    fields: dict[str, str] = {}
    files: dict[str, dict[str, Any]] = {}

    for chunk in chunks[1:]:
        if chunk.startswith(b"--"):
            break
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        elif chunk.startswith(b"\n"):
            chunk = chunk[1:]
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        elif chunk.endswith(b"\n"):
            chunk = chunk[:-1]

        sep_idx = chunk.find(b"\r\n\r\n")
        sep_len = 4
        if sep_idx == -1:
            sep_idx = chunk.find(b"\n\n")
            sep_len = 2
        if sep_idx == -1:
            continue

        raw_hdrs = _utf8_or_latin1(chunk[:sep_idx])
        part_data = chunk[sep_idx + sep_len :]
        part_headers: dict[str, str] = {}
        for line in raw_hdrs.splitlines():
            if ":" in line:
                hk, hv = line.split(":", 1)
                part_headers[hk.strip().lower()] = hv.strip()

        disp = part_headers.get("content-disposition", "")
        _disp_type, disp_params = _parse_header_params(disp)
        field_name = disp_params.get("name", "")
        if not field_name:
            continue

        filename = disp_params.get("filename", "")
        if not filename and "filename*" in disp_params:
            fn_star = disp_params["filename*"]
            if "''" in fn_star:
                filename = urllib.parse.unquote(fn_star.split("''", 1)[1])
            else:
                filename = urllib.parse.unquote(fn_star)

        if filename or "filename" in disp_params:
            files[field_name] = {
                "filename": filename,
                "content_type": part_headers.get("content-type", "application/octet-stream"),
                "data": part_data,
            }
        else:
            fields[field_name] = part_data.decode("utf-8", errors="replace")

    return fields, files


class _StoredFile(io.FileIO):
    """A file on the disk that can be used like its bytes but is read piece by piece: phones have little memory."""

    def __init__(self, path: Path) -> None:
        super().__init__(str(path), "r")
        self._size = os.fstat(self.fileno()).st_size

    def __len__(self) -> int:
        return self._size

    def __getitem__(self, part: slice) -> bytes:
        start, stop, _step = part.indices(self._size)
        pieces = []
        while start < stop:
            piece = os.pread(self.fileno(), stop - start, start)
            if not piece:
                raise OSError("the stored file is shorter than it was")
            pieces.append(piece)
            start += len(piece)
        return b"".join(pieces)

    def __bytes__(self) -> bytes:
        return self[:]

    def __del__(self) -> None:
        self.close()


class _UploadBody:
    """A request body made of parts that stay where they are: a 60 MB file is not copied to be sent.

    It goes out in pieces, so the time limit of a request is one for each piece and not for the whole file.
    """

    def __init__(self, parts: list[Any], check: Callable[[], None] | None = None) -> None:
        self._parts = [part if isinstance(part, _StoredFile) else memoryview(part) for part in parts]
        self.check = check  # asked before each piece; it raises when the rest is not wanted any more

    def __len__(self) -> int:
        return sum(len(part) for part in self._parts)

    def __iter__(self) -> Iterator[Any]:
        for part in self._parts:
            for start in range(0, len(part), UPLOAD_PIECE_BYTES):
                if self.check is not None:
                    self.check()
                yield part[start : start + UPLOAD_PIECE_BYTES]

    def __bytes__(self) -> bytes:
        return b"".join(bytes(part) for part in self._parts)


def build_multipart_form_data(
    fields: dict[str, str],
    files: list[tuple[str, str, bytes, str]],
) -> tuple[str, bytes]:
    """Build a valid RFC 7578 multipart/form-data payload using stdlib only."""
    ctype, body = _multipart_body(fields, files)
    return ctype, bytes(body)


def _multipart_body(fields: dict[str, str], files: list[tuple[str, str, Any, str]]) -> tuple[str, _UploadBody]:
    boundary = f"----PhoneClusterForm{secrets.token_hex(12)}"
    parts: list[Any] = []
    out = bytearray()
    b_bytes = boundary.encode("ascii")

    for k, v in fields.items():
        safe_k = str(k).replace('"', "_")
        out.extend(b"--" + b_bytes + b"\r\n")
        out.extend(f'Content-Disposition: form-data; name="{safe_k}"\r\n\r\n'.encode("utf-8"))
        out.extend(str(v).encode("utf-8"))
        out.extend(b"\r\n")

    for field_name, filename, data, mime in files:
        safe_f = str(field_name).replace('"', "_")
        safe_fn = str(filename).replace('"', "_").replace("\r", "").replace("\n", "")
        safe_mime = str(mime or "application/octet-stream").replace("\r", "").replace("\n", "")
        out.extend(b"--" + b_bytes + b"\r\n")
        out.extend(
            f'Content-Disposition: form-data; name="{safe_f}"; filename="{safe_fn}"\r\n'.encode("utf-8")
        )
        out.extend(f"Content-Type: {safe_mime}\r\n\r\n".encode("utf-8"))
        parts.extend((out, data))
        out = bytearray(b"\r\n")

    out.extend(b"--" + b_bytes + b"--\r\n")
    parts.append(out)
    return f"multipart/form-data; boundary={boundary}", _UploadBody(parts)


def _parse_duration_to_seconds(text: str) -> int | None:
    s = str(text or "").strip()
    if not s:
        return None
    if re.fullmatch(r"[0-9]{1,12}(\.[0-9]*)?", s):
        return int(float(s))
    total = 0
    matched = False
    for num, unit in re.findall(r"([0-9]{1,9})\s*([dhms])", s.lower()):
        matched = True
        n = int(num)
        if unit == "d":
            total += n * 86400
        elif unit == "h":
            total += n * 3600
        elif unit == "m":
            total += n * 60
        elif unit == "s":
            total += n
    if matched:
        return total
    m_hms = re.fullmatch(r"(\d+):(\d{1,2}):(\d{1,2})", s)
    if m_hms:
        return int(m_hms.group(1)) * 3600 + int(m_hms.group(2)) * 60 + int(m_hms.group(3))
    return None


def _parse_float_sum(raw: str) -> float | None:
    nums = re.findall(r"-?\d+(?:\.\d+)?", str(raw or ""))
    if not nums:
        return None
    total = sum(float(x) for x in nums if float(x) >= 0.0)
    return round(total, 2) if math.isfinite(total) else None


def _parse_first_float(raw: str) -> float | None:
    m = re.search(r"\d+(?:\.\d+)?", str(raw or ""))
    if not m:
        return None
    v = float(m.group(0))
    return v if math.isfinite(v) else None


# What the slicers write, best source first. All keys in lower case.
_TIME_KEYS = ("estimated printing time", "estimated_printing_time", "total estimated time", "print_time", "time", "print.time")
_GRAMS_KEYS = ("total filament used [g]", "total filament weight [g]", "filament used [g]")
_NOZZLE_TEMP_KEYS = ("nozzle_temperature", "temperature", "nozzle_temperature_initial_layer", "first_layer_temperature")
_BED_TEMP_KEYS = ("bed_temperature", "first_layer_bed_temperature", "hot_plate_temp", "textured_plate_temp", "cool_plate_temp")
_BED_TYPE_KEYS = {  # OrcaSlicer and Bambu Studio list a temperature for each plate, and which plate is used
    "cool plate": "cool_plate_temp",
    "engineering plate": "eng_plate_temp",
    "high temp plate": "hot_plate_temp",
    "textured pei plate": "textured_plate_temp",
    "textured cool plate": "textured_cool_plate_temp",
    "supertack plate": "supertack_plate_temp",
}
_MODEL_KEYS = ("printer_model", "target_machine.name", "printer_settings_id")
_META_KEYS = frozenset(
    {"filament_type", "filament type", "layer_height", "layer height", "nozzle_diameter", "curr_bed_type", "producer"}
    | {*_TIME_KEYS, *_GRAMS_KEYS, *_NOZZLE_TEMP_KEYS, *_BED_TEMP_KEYS, *_BED_TYPE_KEYS.values(), *_MODEL_KEYS}
)
_BAMBU_MODEL_IDS = {
    "BL-P001": "Bambu Lab X1 Carbon",
    "BL-P002": "Bambu Lab X1",
    "C13": "Bambu Lab X1E",
    "C11": "Bambu Lab P1P",
    "C12": "Bambu Lab P1S",
    "N1": "Bambu Lab A1 mini",
    "N2S": "Bambu Lab A1",
    "O1D": "Bambu Lab H2D",
}
_GCODE_EDGE_BYTES = 256 * 1024  # the slicers' notes are at the start and the end of a file
_MAX_CONFIG_BYTES = 2 * 1024 * 1024
MAX_THUMBNAIL_BYTES = 512 * 1024
_THUMBNAIL_RE = re.compile(rb"; ?thumbnail(?:_(?:PNG|JPG))? begin (\d{1,5})[x ](\d{1,5}) \d{1,8}[^\n]{0,20}\n")


def _read_notes(text: str, notes: dict[str, str], *, ini: bool = False) -> None:
    """Collect the known "; key = value" comments of G-code, or the "key=value" lines of a .bgcode block. The first one counts."""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line[0] != ";" and not ini:
            if line[0] == "M" and line[:5] in {"M104 ", "M109 ", "M140 ", "M190 "}:
                m_t = re.search(r"\bS(\d{1,4}(?:\.\d{1,4})?)", line)
                if m_t:
                    nozzle = line[:5] in {"M104 ", "M109 "}
                    if (50.0 if nozzle else 25.0) <= float(m_t.group(1)):
                        notes.setdefault("live nozzle" if nozzle else "live bed", m_t.group(1))
            continue
        line = line.lstrip("; ")
        if "slicer" not in notes:
            m_s = re.match(r"generated (?:by|with)\s+(.+)", line, flags=re.IGNORECASE) or re.match(r"(BambuStudio\b.*|OrcaSlicer\b.*)", line)
            if m_s:
                notes["slicer"] = m_s.group(1)
                continue
        m_bambu = re.search(r"total estimated time:\s*([^;]+)", line) if "total estimated time" in line else None
        if m_bambu:  # "model printing time: 22m 17s; total estimated time: 28m 55s"
            notes.setdefault("total estimated time", m_bambu.group(1))
            continue
        for sep in "=:":
            key, found, value = line.partition(sep)
            key = key.strip().lower()
            if key.startswith("estimated printing time"):  # "(normal mode)", which is written before "(silent mode)"
                key = "estimated printing time"
            value = value.strip()[:2000]
            if found and value and key in _META_KEYS:
                notes.setdefault(key, value)
                break


def _open_3mf(data: bytes | _StoredFile) -> zipfile.ZipFile | None:
    """The archive, unless its list of files alone would fill the memory: a project has some dozens."""
    tail = data[-65557:]
    end = tail.rfind(b"PK\x05\x06")
    if end < 0 or len(tail) < end + 22 or struct.unpack_from("<I", tail, end + 12)[0] > 1024 * 1024:
        return None
    return zipfile.ZipFile(data if isinstance(data, _StoredFile) else io.BytesIO(data), "r")


def _in_3mf(archive: zipfile.ZipFile, name: str) -> bool:
    """Slicers store or deflate. Unpacking the other kinds takes much more memory, in older versions of Python without a limit."""
    try:
        return archive.getinfo(name).compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
    except KeyError:
        return False


def _bgcode_blocks(data: bytes) -> Iterator[tuple[int, int, bytes, memoryview]]:
    """(type, compression, parameters, content) of the blocks before the G-code of a binary .bgcode file."""
    if len(data) < 10 or data[:4] != b"GCDE":
        return
    checksum = 4 if struct.unpack_from("<H", data, 8)[0] == 1 else 0
    view = memoryview(data)
    pos = 10
    for _ in range(64):
        if pos + 12 > len(data):
            return
        kind, compression, size = struct.unpack_from("<HHI", data, pos)
        pos += 8
        if kind == 1 or kind > 5:
            return
        if compression:
            size = struct.unpack_from("<I", data, pos)[0]
            pos += 4
        params = 6 if kind == 5 else 2
        start = pos + params
        if start + size > len(data):
            return
        yield kind, compression, bytes(view[pos:start]), view[start : start + size]
        pos = start + size + checksum


def _main_filament(notes: dict[str, str]) -> int:
    """Which of several filaments the print needs most of, counted from 0. The slicers list the unused ones with 0 g."""
    grams = [float(x) for x in re.findall(r"\d{1,9}(?:\.\d{1,9})?", notes.get("filament used [g]", ""))]
    return grams.index(max(grams)) if grams else 0


def _one_of(raw: str, index: int) -> str:
    """The value for one filament out of "215,240" or "PLA;PETG"; a single value counts for all."""
    values = [v.strip().strip('"') for v in re.split(r"[;,]", raw)]
    return values[index] if index < len(values) else values[0]


def _read_3mf_notes(data: bytes | _StoredFile, notes: dict[str, str]) -> int | None:
    """Collect what a sliced .3mf says about its first plate. Returns the number of the filament used most, if it is said."""
    main: int | None = None
    archive = _open_3mf(data)
    if archive is None:
        return None
    with archive as zf:
        names = {name for name in zf.namelist() if _in_3mf(zf, name)}

        def config(name: str) -> str:
            if name not in names or zf.getinfo(name).file_size > _MAX_CONFIG_BYTES:
                return ""
            return zf.read(name).decode("utf-8", errors="ignore")

        plate = config("Metadata/slice_info.config").split("</plate>", 1)[0]
        for key, name in (("prediction", "estimated printing time"), ("weight", "total filament used [g]"), ("printer_model_id", "model id")):
            m_v = re.search(rf'key="{key}"\s+value="([^"]+)"', plate)
            if m_v:
                notes.setdefault(name, m_v.group(1)[:200])
        used: list[tuple[float, int, str]] = []
        for tag in re.findall(r"<filament\b[^>]{0,2000}>", plate)[:64]:
            attrs = dict(re.findall(r'(\w+)="([^"]*)"', tag))
            used.append((_parse_first_float(attrs.get("used_g", "")) or 0.0, len(used), attrs.get("type", "")))
            if attrs.get("id", "").isdecimal():
                used[-1] = (used[-1][0], int(attrs["id"][:4]) - 1, used[-1][2])
        if used:
            grams, main, kind = max(used, key=lambda item: item[0])
            if kind:
                notes.setdefault("main filament", kind[:200])
            if grams > 0:
                notes.setdefault("filament used [g]", ", ".join(f"{item[0]:.2f}" for item in used))
        try:
            settings = json.loads(config("Metadata/project_settings.config") or "{}")
        except (ValueError, RecursionError):
            settings = {}
        if isinstance(settings, dict):
            for key in _META_KEYS.intersection(settings):
                value = settings[key]
                text = ";".join(str(v) for v in value[:64]) if isinstance(value, list) else str(value)
                if text:
                    notes.setdefault(key, text[:2000])

        plates = sorted(n for n in names if n.lower().endswith(".gcode"))
        if plates and zf.getinfo(plates[0]).file_size <= 128 * 1024 * 1024:
            with zf.open(plates[0], "r") as fh:
                _read_notes(fh.read(_GCODE_EDGE_BYTES).decode("utf-8", errors="ignore"), notes)
                known = [any(k in notes for k in keys) for keys in (_TIME_KEYS, _GRAMS_KEYS, ("filament_type", "main filament"))]
                if not all(known):  # else not worth unpacking all of it
                    before = last = b""
                    while True:
                        block = fh.read(_GCODE_EDGE_BYTES)
                        if not block:
                            break
                        before, last = last, block
                    _read_notes((before + last)[-_GCODE_EDGE_BYTES:].decode("utf-8", errors="ignore"), notes)
    return main


def parse_gcode_metadata(filename: str, raw_bytes: bytes | _StoredFile) -> dict[str, Any]:
    """Extract slicer metadata from `.gcode`, `.gco`, `.bgcode`, or `.3mf`/`.gcode.3mf` archives."""
    notes: dict[str, str] = {}
    main: int | None = None
    if str(filename or "").lower().endswith(".3mf") or raw_bytes[:4] == b"PK\x03\x04":
        try:
            main = _read_3mf_notes(raw_bytes, notes)
        except Exception:  # damaged, encrypted or an unknown compression: the details are optional, the answer is not
            pass
    elif raw_bytes[:4] == b"GCDE":
        for kind, compression, _params, content in _bgcode_blocks(raw_bytes):
            if kind == 5 or compression > 1:
                continue
            try:
                raw = zlib.decompressobj().decompress(content, _MAX_CONFIG_BYTES) if compression else bytes(content[:_MAX_CONFIG_BYTES])
            except zlib.error:
                continue
            _read_notes(raw.decode("utf-8", errors="ignore"), notes, ini=True)
    elif len(raw_bytes) <= 2 * _GCODE_EDGE_BYTES:
        _read_notes(raw_bytes.decode("utf-8", errors="ignore"), notes)
    else:
        _read_notes(raw_bytes[:_GCODE_EDGE_BYTES].decode("utf-8", errors="ignore"), notes)
        _read_notes(raw_bytes[-_GCODE_EDGE_BYTES:].decode("utf-8", errors="ignore"), notes)

    if main is None:
        main = _main_filament(notes)

    def first(keys: tuple[str, ...]) -> str:
        return next((notes[k] for k in keys if k in notes), "")

    def number(keys: tuple[str, ...], low: float, high: float, digits: int) -> float | None:
        for key in keys:
            value = _parse_first_float(_one_of(notes[key], main or 0)) if key in notes else None
            if value is not None and low <= value <= high:
                return round(value, digits)
        return None

    slicer = first(("slicer", "producer"))
    plate_key = _BED_TYPE_KEYS.get(notes.get("curr_bed_type", "").strip('"').lower())
    model = first(_MODEL_KEYS).strip('"') or _BAMBU_MODEL_IDS.get(notes.get("model id", ""), notes.get("model id", ""))
    seconds = _parse_duration_to_seconds(first(_TIME_KEYS))
    return {
        "slicer": slicer.strip()[:80],
        "filament_type": (notes.get("main filament") or _one_of(first(("filament_type", "filament type")), main)).strip().upper()[:32],
        "filament_grams": _parse_float_sum(first(_GRAMS_KEYS)),
        "estimated_time_sec": seconds if seconds is not None and seconds < 366 * 86400 else None,
        "nozzle_temp": number((*_NOZZLE_TEMP_KEYS, "live nozzle"), 20.0, 400.0, 1),
        "bed_temp": number(((plate_key,) if plate_key else ()) + (*_BED_TEMP_KEYS, "live bed"), 0.0, 160.0, 1),
        "layer_height": number(("layer_height", "layer height"), 0.01, 2.0, 3),
        "nozzle_diameter": number(("nozzle_diameter",), 0.05, 5.0, 2),
        "printer_model": model[:80],
    }


def _picture(data: bytes) -> tuple[bytes, str] | None:
    """The picture with its type, if it is a PNG or JPEG of a sensible size. Looks at its first bytes only."""
    if not 32 <= len(data) <= MAX_THUMBNAIL_BYTES:
        return None
    if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        width, height = struct.unpack_from(">II", data, 16)
        return (data, "image/png") if 0 < width <= 4096 and 0 < height <= 4096 else None
    return (data, "image/jpeg") if data[:3] == b"\xff\xd8\xff" else None


def extract_thumbnail(filename: str, data: bytes | _StoredFile) -> tuple[bytes, str] | None:
    """The slicer's preview picture out of a sliced file, and its type: PNG or JPEG of at most 512 KB."""
    found: list[tuple[int, Callable[[], bytes]]] = []  # size in pixels, and how to get it
    if str(filename or "").lower().endswith(".3mf") or data[:4] == b"PK\x03\x04":
        try:
            archive = _open_3mf(data)
            if archive is None:
                return None
            with archive as zf:
                names = {name for name in zf.namelist() if _in_3mf(zf, name)}
                plates = sorted(n[: -len(".gcode")] for n in names if n.startswith("Metadata/") and n.endswith(".gcode"))
                for stem in [*plates[:1], "Metadata/plate_1"]:
                    for name in (f"{stem}.png", f"{stem}_small.png"):
                        if name in names and zf.getinfo(name).file_size <= MAX_THUMBNAIL_BYTES:
                            picture = _picture(zf.read(name))
                            if picture is not None:
                                return picture
        except Exception:  # damaged, encrypted or an unknown compression
            pass
        return None
    if data[:4] == b"GCDE":
        for kind, compression, params, content in _bgcode_blocks(data):
            if kind == 5 and not compression and len(content) <= MAX_THUMBNAIL_BYTES:
                style, width, height = struct.unpack("<HHH", params)
                if style in {0, 1}:
                    found.append((width * height, lambda content=content: bytes(content)))
    else:
        limit = min(len(data), 4 * 1024 * 1024)
        for match in _THUMBNAIL_RE.finditer(data, 0, limit):
            end = data.find(b"thumbnail", match.end(), min(limit, match.end() + 2 * MAX_THUMBNAIL_BYTES))
            if end > 0 and len(found) < 16:
                size = int(match.group(1)) * int(match.group(2))
                found.append((size, lambda a=match.end(), b=end: base64.b64decode(data[a:b].translate(None, b"; \r\n"), validate=True)))
    for _size, read in sorted(found, key=lambda item: -item[0]):
        try:
            picture = _picture(read())
        except ValueError:
            continue
        if picture is not None:
            return picture
    return None


# ---------------------------------------------------------------------------
# Built-In Multi-Vendor Printer Presets (40 FDM Models)
# ---------------------------------------------------------------------------


def _preset(
    pid: str,
    brand: str,
    model: str,
    driver: str,
    default_port: int,
    camera_template: str,
    build_volume_mm: list[int],
    *,
    toolheads: int = 1,
    ams_supported: bool = False,
    slicer_formats: list[str] | None = None,
    notes: str = "",
    ftps_port: int | None = None,
    upload_port: int | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": pid,
        "brand": brand,
        "model": model,
        "driver": driver,
        "default_port": int(default_port),
        "camera_template": camera_template,
        "build_volume_mm": list(build_volume_mm),
        "toolheads": int(toolheads),
        "ams_supported": bool(ams_supported),
        "slicer_formats": list(slicer_formats or [".gcode"]),
        "notes": notes,
    }
    if ftps_port is not None:
        entry["ftps_port"] = int(ftps_port)
    if upload_port is not None:
        entry["upload_port"] = int(upload_port)
    return entry


_PRESET_LIST: list[dict[str, Any]] = [
    # --- Snapmaker ---
    _preset(
        "snapmaker-u1",
        "Snapmaker",
        "Snapmaker U1 (4-Toolhead)",
        "moonraker",
        7125,
        "http://{host}/webcam/?action=snapshot",
        [270, 270, 270],
        toolheads=4,
        ams_supported=False,
        slicer_formats=[".gcode", ".gcode.3mf", ".3mf"],
        notes="4-toolhead SnapSwap CoreXY in LAN Klipper/Moonraker mode; native OrcaSlicer & Snapmaker Orca support.",
    ),
    _preset(
        "snapmaker-j1",
        "Snapmaker",
        "Snapmaker J1 / J1s IDEX",
        "snapmaker_v1",
        8080,
        "",
        [300, 200, 200],
        toolheads=2,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="IDEX dual-extruder; uses Snapmaker v1 LAN token handshake on port 8080.",
    ),
    _preset(
        "snapmaker-artisan",
        "Snapmaker",
        "Snapmaker Artisan / 2.0 (A350/A250/A150)",
        "snapmaker_v1",
        8080,
        "",
        [400, 400, 400],
        toolheads=2,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Snapmaker Artisan & 2.0 series; approve pairing token on touchscreen on first connect.",
    ),
    # --- Prusa --- (the firmware of these printers has no camera address of its own; PrusaLink on a Raspberry Pi has one)
    _preset(
        "prusa-core-one",
        "Prusa",
        "Prusa CORE One",
        "prusalink",
        80,
        "",
        [250, 220, 270],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".bgcode", ".gcode"],
        notes="Enclosed CoreXY with PrusaLink v1 REST API; configure X-Api-Key from printer Network settings.",
    ),
    _preset(
        "prusa-mk4s",
        "Prusa",
        "Prusa MK4 / MK4S",
        "prusalink",
        80,
        "",
        [250, 210, 220],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".bgcode", ".gcode"],
        notes="xBuddy PrusaLink v1; supports MMU3 and compressed binary .bgcode.",
    ),
    _preset(
        "prusa-xl",
        "Prusa",
        "Prusa XL (1-5 Toolhead)",
        "prusalink",
        80,
        "",
        [360, 360, 360],
        toolheads=5,
        ams_supported=False,
        slicer_formats=[".bgcode", ".gcode"],
        notes="Multi-toolhead toolchanger; PrusaLink v1 REST API with X-Api-Key.",
    ),
    _preset(
        "prusa-mini",
        "Prusa",
        "Prusa MINI+",
        "prusalink",
        80,
        "",
        [180, 180, 180],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".bgcode", ".gcode"],
        notes="Compact Buddy board printer with native PrusaLink v1.",
    ),
    _preset(
        "prusa-mk35",
        "Prusa",
        "Prusa MK3.5 / MK3.9",
        "prusalink",
        80,
        "",
        [250, 210, 210],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".bgcode", ".gcode"],
        notes="32-bit xBuddy upgrade running PrusaLink v1; MMU3 compatible.",
    ),
    _preset(
        "prusa-mk3s",
        "Prusa",
        "Prusa MK3S+",
        "octoprint",
        5000,
        "http://{host}/webcam/?action=snapshot",
        [250, 210, 210],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".gcode"],
        notes="8-bit Einsy RAMBo via OctoPrint USB host (or PrusaLink Pi Zero).",
    ),
    # --- Bambu Lab (LAN-Only / Developer Mode) ---
    _preset(
        "bambu-x1c",
        "Bambu Lab",
        "Bambu Lab X1 Carbon / X1E",
        "bambu_lan",
        8883,
        "rtsps://bblp:{access_code}@{host}:322/streaming/live/1",
        [256, 256, 256],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".gcode.3mf", ".3mf", ".gcode"],
        notes="Enable LAN Only + Developer Mode; enter Serial & Access Code. MQTTS :8883 + FTPS :990; RTSPS via go2rtc.",
        ftps_port=990,
    ),
    _preset(
        "bambu-p1s",
        "Bambu Lab",
        "Bambu Lab P1S / P1P",
        "bambu_lan",
        8883,
        "",
        [256, 256, 256],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".gcode.3mf", ".3mf", ".gcode"],
        notes="LAN Only + Developer Mode (MQTTS :8883 + Implicit FTPS :990); AMS & AMS 2 Pro. P1 camera uses TLS JPEG :6000 via Bambuddy/go2rtc.",
        ftps_port=990,
    ),
    _preset(
        "bambu-a1",
        "Bambu Lab",
        "Bambu Lab A1",
        "bambu_lan",
        8883,
        "",
        [256, 256, 256],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".gcode.3mf", ".3mf", ".gcode"],
        notes="LAN Only + Developer Mode (MQTTS :8883 + Implicit FTPS :990); AMS lite. A1 camera uses TLS JPEG :6000 via Bambuddy/go2rtc.",
        ftps_port=990,
    ),
    _preset(
        "bambu-a1-mini",
        "Bambu Lab",
        "Bambu Lab A1 mini",
        "bambu_lan",
        8883,
        "",
        [180, 180, 180],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".gcode.3mf", ".3mf", ".gcode"],
        notes="Compact bed-slinger in LAN Only + Developer Mode (MQTTS :8883 + Implicit FTPS :990). A1 mini camera uses TLS JPEG :6000 via Bambuddy/go2rtc.",
        ftps_port=990,
    ),
    _preset(
        "bambu-h2d",
        "Bambu Lab",
        "Bambu Lab H2D Dual-Nozzle",
        "bambu_lan",
        8883,
        "rtsps://bblp:{access_code}@{host}:322/streaming/live/1",
        [350, 320, 325],
        toolheads=2,
        ams_supported=True,
        slicer_formats=[".gcode.3mf", ".3mf", ".gcode"],
        notes="Dual-nozzle flagship in LAN Only + Developer Mode (MQTTS :8883 + Implicit FTPS :990, AMS 2 Pro/HT).",
        ftps_port=990,
    ),
    # --- Elegoo ---
    _preset(
        "elegoo-centauri-carbon",
        "Elegoo",
        "Elegoo Centauri Carbon",
        "elegoo_sdcp",
        3030,
        "http://{host}:3031/video",
        [256, 256, 256],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Chitu SDCP v3 WebSocket (:3030/websocket) + 1 MiB chunked HTTP upload (:3030/uploadFile/upload).",
    ),
    _preset(
        "elegoo-neptune-4",
        "Elegoo",
        "Elegoo Neptune 4 / 4 Pro / 4 Plus / 4 Max",
        "moonraker",
        7125,
        "http://{host}:8080/?action=snapshot",
        [225, 225, 265],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Factory Klipper/Moonraker on port 7125; stock webcam snapshot on port 8080.",
    ),
    _preset(
        "elegoo-orangestorm-giga",
        "Elegoo",
        "Elegoo OrangeStorm Giga",
        "moonraker",
        7125,
        "http://{host}:8080/?action=snapshot",
        [800, 800, 1000],
        toolheads=4,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Large-format industrial Klipper/Moonraker; up to 4 parallel printheads.",
    ),
    _preset(
        "elegoo-neptune-3",
        "Elegoo",
        "Elegoo Neptune 3 / 3 Pro / 3 Plus / 3 Max",
        "octoprint",
        5000,
        "http://{host}/webcam/?action=snapshot",
        [225, 225, 280],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Marlin firmware managed via OctoPrint USB host.",
    ),
    # --- Sovol ---
    _preset(
        "sovol-sv08",
        "Sovol",
        "Sovol SV08 / SV08 Max",
        "moonraker",
        7125,
        "http://{host}/webcam/?action=snapshot",
        [350, 350, 345],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Open-source Voron 2.4-inspired CoreXY running native Klipper/Moonraker.",
    ),
    _preset(
        "sovol-sv06-ace",
        "Sovol",
        "Sovol SV06 ACE / Plus ACE",
        "moonraker",
        7125,
        "http://{host}/webcam/?action=snapshot",
        [220, 220, 250],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="High-speed Klipper/Moonraker bed-slinger with integrated camera.",
    ),
    _preset(
        "sovol-zero",
        "Sovol",
        "Sovol Zero",
        "moonraker",
        7125,
        "http://{host}/webcam/?action=snapshot",
        [152, 152, 152],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Compact high-acceleration CoreXY with native Klipper/Moonraker.",
    ),
    _preset(
        "sovol-sv07",
        "Sovol",
        "Sovol SV07 / SV07 Plus",
        "moonraker",
        7125,
        "http://{host}/webcam/?action=snapshot",
        [220, 220, 250],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Klipper/Moonraker touchscreen bed-slinger.",
    ),
    _preset(
        "sovol-sv06",
        "Sovol",
        "Sovol SV06 / SV06 Plus",
        "octoprint",
        5000,
        "http://{host}/webcam/?action=snapshot",
        [220, 220, 250],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Marlin firmware via OctoPrint (switch driver to moonraker if running Klipper).",
    ),
    # --- Creality ---
    _preset(
        "creality-k2-plus",
        "Creality",
        "Creality K2 Plus / Hi CFS",
        "moonraker",
        7125,
        "http://{host}:8080/?action=snapshot",
        [350, 350, 350],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".gcode", ".gcode.3mf"],
        notes="Fluidd/Moonraker on :7125 (or :4408); supports Creality Filament System (CFS).",
    ),
    _preset(
        "creality-k1",
        "Creality",
        "Creality K1 / K1C / K1 Max",
        "moonraker",
        7125,
        "http://{host}:8080/?action=snapshot",
        [220, 220, 250],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Klipper/Moonraker (enable via Creality Helper Script); built-in camera snapshot on :8080.",
    ),
    _preset(
        "creality-ender3-v3",
        "Creality",
        "Creality Ender-3 V3 / V3 KE / V3 Plus",
        "moonraker",
        7125,
        "http://{host}:8080/?action=snapshot",
        [220, 220, 250],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Creality OS Klipper/Moonraker on port 7125 (root/Helper Script or Nebula Pad).",
    ),
    _preset(
        "creality-ender3-marlin",
        "Creality",
        "Creality Ender-3 / V2 / S1 / V3 SE",
        "octoprint",
        5000,
        "http://{host}/webcam/?action=snapshot",
        [220, 220, 250],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Classic Marlin printer bridged over USB via OctoPrint.",
    ),
    # --- Voron / RatRig / Custom Klipper ---
    _preset(
        "voron-klipper",
        "Voron",
        "Voron 2.4 / Trident / V0.2 / VzBot",
        "moonraker",
        7125,
        "http://{host}/webcam/?action=snapshot",
        [350, 350, 350],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".gcode"],
        notes="Mainsail/Fluidd Moonraker native; supports ERCF, BoxTurtle, and StealthChanger.",
    ),
    _preset(
        "ratrig-vcore4",
        "RatRig",
        "RatRig V-Core 4 / IDEX",
        "moonraker",
        7125,
        "http://{host}/webcam/?action=snapshot",
        [400, 400, 400],
        toolheads=2,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="RatOS Klipper/Moonraker CoreXY / Hybrid IDEX.",
    ),
    # --- QIDI Tech ---
    _preset(
        "qidi-plus4",
        "QIDI Tech",
        "QIDI Plus4 / Q1 Pro / X-Max 3 / X-Plus 3",
        "moonraker",
        7125,
        "http://{host}/webcam/?action=snapshot",
        [305, 305, 280],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".gcode"],
        notes="Heated-chamber Klipper/Moonraker (port 7125 or 10088); QIDI Box multi-material ready.",
    ),
    # --- FlashForge ---
    _preset(
        "flashforge-ad5m",
        "FlashForge",
        "FlashForge Adventurer 5M / 5M Pro / AD5X",
        "flashforge",
        8899,
        "http://{host}:8080/?action=snapshot",
        [220, 220, 220],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".gcode"],
        notes="Stock TCP :8899 + HTTP :8898 upload; Klipper-Mod users can switch driver to moonraker.",
        upload_port=8898,
    ),
    # --- Anycubic ---
    _preset(
        "anycubic-kobra-3",
        "Anycubic",
        "Anycubic Kobra 3 / Kobra S1 ACE Pro",
        "moonraker",
        7125,
        "http://{host}/webcam/?action=snapshot",
        [250, 250, 260],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".gcode", ".gcode.3mf"],
        notes="Uses Rinkhals Moonraker (:7125) for full LAN control or OctoPrint; supports ACE Pro.",
    ),
    # --- FLSUN & Artillery ---
    _preset(
        "flsun-t1",
        "FLSUN",
        "FLSUN T1 Pro / S1 / V400 Delta",
        "moonraker",
        7125,
        "http://{host}/webcam/?action=snapshot",
        [260, 260, 330],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="High-speed Klipper/Moonraker delta printer.",
    ),
    _preset(
        "artillery-sidewinder-x4",
        "Artillery",
        "Artillery Sidewinder X4 Pro / Plus",
        "moonraker",
        7125,
        "http://{host}:8080/?action=snapshot",
        [300, 300, 400],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Stock Klipper/Moonraker on port 7125.",
    ),
    # --- Duet3D / RepRapFirmware ---
    _preset(
        "duet-rrf",
        "Duet3D",
        "Duet 2/3 / RepRapFirmware",
        "duet_rrf",
        80,
        "http://{host}/webcam/?action=snapshot",
        [300, 300, 300],
        toolheads=2,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="RepRapFirmware HTTP API (rr_model / rr_gcode / rr_upload) on port 80.",
    ),
    # --- Generic Drivers ---
    _preset(
        "generic-moonraker",
        "Generic",
        "Generic Klipper / Moonraker",
        "moonraker",
        7125,
        "http://{host}/webcam/?action=snapshot",
        [250, 250, 250],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Any Klipper printer exposing Moonraker HTTP API (MainsailOS / FluiddPi).",
    ),
    _preset(
        "generic-octoprint",
        "Generic",
        "Generic OctoPrint (Marlin / Repetier)",
        "octoprint",
        5000,
        "http://{host}/webcam/?action=snapshot",
        [220, 220, 250],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Any printer managed by OctoPrint with X-Api-Key.",
    ),
    _preset(
        "generic-prusalink",
        "Generic",
        "Generic PrusaLink v1",
        "prusalink",
        80,
        "http://{host}/api/v1/cameras/snap",
        [250, 210, 220],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".bgcode", ".gcode"],
        notes="Any Prusa Buddy/xBuddy or PrusaLink host speaking API v1.",
    ),
    _preset(
        "generic-sdcp",
        "Generic",
        "Generic Chitu SDCP v3 Printer",
        "elegoo_sdcp",
        3030,
        "http://{host}:3031/video",
        [256, 256, 256],
        toolheads=1,
        ams_supported=False,
        slicer_formats=[".gcode"],
        notes="Any printer running Chitu SDCP v3 WebSocket (:3030/websocket) + chunked upload.",
    ),
    _preset(
        "generic-bambu-lan",
        "Generic",
        "Generic Bambu Lab LAN-Only",
        "bambu_lan",
        8883,
        "rtsps://bblp:{access_code}@{host}:322/streaming/live/1",
        [256, 256, 256],
        toolheads=1,
        ams_supported=True,
        slicer_formats=[".gcode.3mf", ".3mf", ".gcode"],
        notes="Any Bambu Lab printer in LAN-Only Developer Mode (MQTTS :8883 + Implicit FTPS :990).",
        ftps_port=990,
    ),
]

PRINTER_PRESETS: dict[str, dict[str, Any]] = {p["id"]: p for p in _PRESET_LIST}


# ---------------------------------------------------------------------------
# Stdlib Protocol Engine 1: MQTT 3.1.1 + Bambu Lab Payloads + Implicit FTPS
# ---------------------------------------------------------------------------


def mqtt_encode_remaining_length(length: int) -> bytes:
    if length < 0 or length > 268435455:
        raise ValueError(f"Invalid MQTT remaining length: {length}")
    out = bytearray()
    val = int(length)
    while True:
        encoded = val % 128
        val //= 128
        if val > 0:
            encoded |= 0x80
        out.append(encoded)
        if val == 0:
            break
    return bytes(out)


def mqtt_decode_remaining_length(buf: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode MQTT variable-byte remaining length. Returns `(value, bytes_consumed)` or `(-1, 0)` if incomplete."""
    multiplier = 1
    value = 0
    consumed = 0
    while True:
        if offset + consumed >= len(buf):
            return -1, 0
        encoded = buf[offset + consumed]
        consumed += 1
        value += (encoded & 0x7F) * multiplier
        if (encoded & 0x80) == 0:
            return value, consumed
        multiplier *= 128
        if consumed >= 4:
            raise ValueError("Malformed MQTT remaining length")


def _mqtt_str(text: str) -> bytes:
    b = str(text).encode("utf-8")
    return struct.pack("!H", len(b)) + b


def mqtt_encode_connect(
    client_id: str,
    username: str = "bblp",
    password: str = "",
    keepalive: int = 30,
) -> bytes:
    """Encode an MQTT 3.1.1 CONNECT packet."""
    flags = 0x02  # Clean Session
    payload = bytearray(_mqtt_str(client_id))
    if username:
        flags |= 0x80
        payload.extend(_mqtt_str(username))
    if password:
        flags |= 0x40
        payload.extend(_mqtt_str(password))
    var_hdr = b"\x00\x04MQTT\x04" + bytes([flags]) + struct.pack("!H", max(5, min(65535, int(keepalive))))
    body = var_hdr + bytes(payload)
    return b"\x10" + mqtt_encode_remaining_length(len(body)) + body


def mqtt_encode_subscribe(packet_id: int, topic: str, qos: int = 0) -> bytes:
    """Encode an MQTT 3.1.1 SUBSCRIBE packet."""
    body = struct.pack("!H", int(packet_id) & 0xFFFF) + _mqtt_str(topic) + bytes([int(qos) & 0x03])
    return b"\x82" + mqtt_encode_remaining_length(len(body)) + body


def mqtt_encode_publish(
    topic: str,
    payload: bytes | str,
    *,
    qos: int = 0,
    retain: bool = False,
    packet_id: int = 1,
) -> bytes:
    """Encode an MQTT 3.1.1 PUBLISH packet."""
    data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    hdr_byte = 0x30 | ((int(qos) & 0x03) << 1) | (0x01 if retain else 0x00)
    var_hdr = _mqtt_str(topic)
    if qos > 0:
        var_hdr += struct.pack("!H", int(packet_id) & 0xFFFF)
    body = var_hdr + data
    return bytes([hdr_byte]) + mqtt_encode_remaining_length(len(body)) + body


MQTT_PINGREQ = b"\xc0\x00"


def mqtt_encode_disconnect() -> bytes:
    return b"\xe0\x00"


def mqtt_decode_packets(buf: bytes) -> tuple[list[dict[str, Any]], bytes]:
    """Decode zero or more MQTT 3.1.1 packets from `buf`. Returns `(packets, leftover_bytes)`."""
    packets: list[dict[str, Any]] = []
    pos = 0
    total = len(buf)
    while pos + 2 <= total:
        first = buf[pos]
        ptype = (first >> 4) & 0x0F
        flags = first & 0x0F
        rem_len, rem_bytes = mqtt_decode_remaining_length(buf, pos + 1)
        if rem_len < 0:
            break
        pkt_end = pos + 1 + rem_bytes + rem_len
        if pkt_end > total:
            break
        body = buf[pos + 1 + rem_bytes : pkt_end]
        pos = pkt_end

        if ptype == 2 and len(body) >= 2:  # CONNACK
            packets.append({"type": "CONNACK", "session_present": bool(body[0] & 0x01), "return_code": body[1]})
        elif ptype == 3 and len(body) >= 2:  # PUBLISH
            tlen = struct.unpack("!H", body[:2])[0]
            if 2 + tlen <= len(body):
                topic = body[2 : 2 + tlen].decode("utf-8", errors="replace")
                idx = 2 + tlen
                qos = (flags >> 1) & 0x03
                pkt_id = None
                if qos > 0 and idx + 2 <= len(body):
                    pkt_id = struct.unpack("!H", body[idx : idx + 2])[0]
                    idx += 2
                packets.append(
                    {
                        "type": "PUBLISH",
                        "topic": topic,
                        "qos": qos,
                        "packet_id": pkt_id,
                        "payload": body[idx:],
                    }
                )
        elif ptype == 4 and len(body) >= 2:  # PUBACK
            packets.append({"type": "PUBACK", "packet_id": struct.unpack("!H", body[:2])[0]})
        elif ptype == 9 and len(body) >= 3:  # SUBACK
            packets.append({"type": "SUBACK", "packet_id": struct.unpack("!H", body[:2])[0], "rc": body[2]})
        elif ptype == 13:  # PINGRESP
            packets.append({"type": "PINGRESP"})
        else:
            packets.append({"type": f"PKT_{ptype}", "flags": flags, "payload": body})

    return packets, buf[pos:]


def bambu_build_mqtt_command(
    action: str,
    params: dict[str, Any] | None = None,
    serial: str = "",
    *,
    sequence_id: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build exact Bambu Lab LAN-Only MQTT topic & JSON payload."""
    act = str(action or "").strip().lower()
    p = params or {}
    seq = str(sequence_id if sequence_id is not None else int(time.time() * 1000) % 100000)
    topic = f"device/{serial}/request" if serial else "device/unknown/request"

    if act == "pushall":
        return topic, {"pushing": {"sequence_id": seq, "command": "pushall", "version": 1, "push_target": 1}}
    if act == "pause":
        return topic, {"print": {"sequence_id": seq, "command": "pause", "param": ""}}
    if act == "resume":
        return topic, {"print": {"sequence_id": seq, "command": "resume", "param": ""}}
    if act in {"cancel", "stop"}:
        return topic, {"print": {"sequence_id": seq, "command": "stop", "param": ""}}
    if act == "estop":
        return topic, {"print": {"sequence_id": seq, "command": "gcode_line", "param": "M112\n"}}
    if act == "home":
        return topic, {"print": {"sequence_id": seq, "command": "gcode_line", "param": "G28\n"}}
    if act == "preheat":
        lines: list[str] = []
        if p.get("nozzle") is not None:
            nozzle = _validate_temp(p["nozzle"], name="nozzle", max_c=MAX_NOZZLE_C)
            lines.append(f"M104 S{nozzle}")
        if p.get("bed") is not None:
            bed = _validate_temp(p["bed"], name="bed", max_c=MAX_BED_C)
            lines.append(f"M140 S{bed}")
        if not lines:
            lines = ["M104 S200", "M140 S60"]
        return topic, {"print": {"sequence_id": seq, "command": "gcode_line", "param": "\n".join(lines) + "\n"}}
    if act == "gcode":
        line = validate_gcode_line(str(p.get("gcode") or p.get("line") or ""))
        return topic, {"print": {"sequence_id": seq, "command": "gcode_line", "param": line + "\n"}}
    if act in {"project_file", "start_print"}:
        filename = validate_upload_filename(str(p.get("filename") or ""))
        plate = int(p.get("plate") or 1)
        is_a1_sdcard = (
            str(p.get("preset_id") or "").strip().lower().startswith("bambu-a1")
            or "a1" in str(p.get("model") or "").strip().lower()
            or str(p.get("url_scheme") or "").strip().lower() == "sdcard"
        )
        if filename.lower().endswith(".3mf"):
            file_url = f"file:///sdcard/{filename}" if is_a1_sdcard else f"ftp:///{filename}"
            return topic, {
                "print": {
                    "sequence_id": seq,
                    "command": "project_file",
                    "param": f"Metadata/plate_{plate}.gcode",
                    "subtask_name": filename,
                    "url": file_url,
                    "file": filename,
                    "bed_type": str(p.get("bed_type") or "auto"),
                    "timelapse": bool(p.get("timelapse", False)),
                    "bed_leveling": bool(p.get("bed_leveling", True)),
                    "flow_cali": bool(p.get("flow_cali", False)),
                    "vibration_cali": bool(p.get("vibration_cali", False)),
                    "layer_inspect": False,
                    "use_ams": bool(p.get("use_ams", False)),
                }
            }
        return topic, {
            "print": {
                "sequence_id": seq,
                "command": "gcode_file",
                "param": f"/{filename}",
                "subtask_name": filename,
            }
        }
    raise ValueError(f"Unsupported Bambu Lab action '{act}'")


def bambu_parse_report(report: dict[str, Any], *, cancelled: bool = False) -> dict[str, Any]:
    """Normalize a Bambu Lab MQTTS `device/<serial>/report` JSON packet into hub telemetry."""
    pr = report.get("print") if isinstance(report.get("print"), dict) else report
    raw_state = _said(pr.get("gcode_state")).upper()
    state_map = {
        "RUNNING": "printing",
        "PREPARE": "printing",
        "SLICING": "printing",
        "PAUSE": "paused",
        "FINISH": "complete",
        "FAILED": "failed",
        "IDLE": "idle",
        "OFFLINE": "offline",
    }
    state = state_map.get(raw_state, "idle")
    if raw_state == "FAILED" and (cancelled or _safe_int(pr.get("print_error")) == BAMBU_CANCELLED):
        state, raw_state = "idle", "CANCELLED"  # a person stopped it: the printer calls that a failure too
    nozzle = _safe_float(pr.get("nozzle_temper"))
    nozzle_t = _safe_float(pr.get("nozzle_target_temper"))
    bed = _safe_float(pr.get("bed_temper"))
    bed_t = _safe_float(pr.get("bed_target_temper"))
    chamber = _safe_float(pr.get("chamber_temper"))

    toolheads: list[dict[str, Any]] = []
    if nozzle is not None or nozzle_t is not None:
        toolheads.append({"id": "T0", "temp": nozzle, "target": nozzle_t})
    # H2D dual-extruder fields if present
    ext_info = pr.get("device", {}).get("extruder", {}).get("info") if isinstance(pr.get("device"), dict) else None
    if isinstance(ext_info, list):
        toolheads = []
        for idx, item in enumerate(ext_info[:4]):
            if isinstance(item, dict):
                toolheads.append(
                    {
                        "id": f"T{idx}",
                        "temp": _safe_float(item.get("temp")),
                        "target": _safe_float(item.get("target")),
                    }
                )

    ams_slots: list[dict[str, Any]] = []
    ams_root = pr.get("ams")
    if isinstance(ams_root, dict) and isinstance(ams_root.get("ams"), list):
        for unit in ams_root["ams"]:
            if not isinstance(unit, dict):
                continue
            uid = str(unit.get("id", "0"))
            for tray in unit.get("tray") or []:
                if isinstance(tray, dict) and tray.get("tray_type") and len(ams_slots) < 64:
                    ams_slots.append(
                        {
                            "slot": f"AMS{uid}-{tray.get('id', '?')}"[:16],
                            "material": str(tray.get("tray_type", "")).upper()[:24],
                            "color": str(tray.get("tray_color", ""))[:12],
                            "remain_pct": _safe_int(tray.get("remain")),
                        }
                    )

    rem_min = _safe_float(pr.get("mc_remaining_time"))
    began = _safe_int(pr.get("gcode_start_time"), 0) or 0  # by the clock, so with the pauses; not every model sends it
    took = int(time.time()) - began if began > 0 and state in {"printing", "paused"} else None
    telemetry = {
        "online": True,
        "state": state,
        "nozzle_temp": nozzle,
        "nozzle_target": nozzle_t,
        "bed_temp": bed,
        "bed_target": bed_t,
        "chamber_temp": chamber,
        "toolheads": toolheads,
        "progress_pct": _safe_float(pr.get("mc_percent"), 0.0),
        "filename": str(pr.get("subtask_name") or pr.get("gcode_file") or "")[:180],
        "layer": _safe_int(pr.get("layer_num")),
        "total_layers": _safe_int(pr.get("total_layer_num")),
        "ams_slots": ams_slots,
        "updated_at": int(time.time()),
        "error": "",
    }
    return _add_progress(telemetry, raw_state, took if took is not None and 0 <= took < 30 * 86400 else None, rem_min * 60 if rem_min is not None else None)


class _ImplicitFTPTLS(ftplib.FTP_TLS):
    """Implicit FTPS (port 990) client with TLS session reuse for Bambu Lab LAN uploads."""

    def __init__(self, *, tls_insecure: bool = True, timeout: float = 15.0) -> None:
        ctx = ssl.create_default_context()
        if tls_insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        super().__init__(context=ctx, timeout=timeout)

    def connect(self, host: str = "", port: int = 990, timeout: float = -999, source_address: Any = None) -> str:  # type: ignore[override]
        if host:
            self.host = host
        if port > 0:
            self.port = port
        if timeout != -999:
            self.timeout = timeout
        if source_address is not None:
            self.source_address = source_address
        raw_sock = socket.create_connection((self.host, self.port), self.timeout, source_address=self.source_address)
        self.af = raw_sock.family
        self.sock = self.context.wrap_socket(raw_sock, server_hostname=self.host)
        self.file = self.sock.makefile("r", encoding=self.encoding)
        self.welcome = self.getresp()
        return self.welcome

    def getmultiline(self) -> str:
        self._lines = 0
        return super().getmultiline()  # type: ignore[misc]

    def getline(self) -> str:
        self._lines += 1
        if self._lines > 200:
            raise OSError("the printer sends more than an answer")
        return super().getline()  # type: ignore[misc]

    def ntransfercmd(self, cmd: str, rest: Any = None) -> tuple[Any, Any]:
        conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        if self._prot_p:
            sess = getattr(self.sock, "session", None)
            conn = self.context.wrap_socket(conn, server_hostname=self.host, session=sess)
        return conn, size

    def storbinary(  # type: ignore[override]
        self,
        cmd: str,
        fp: Any,
        blocksize: int = 8192,
        callback: Callable[[bytes], Any] | None = None,
        rest: Any = None,
    ) -> str:
        """Store binary file, tolerating Bambu Lab FTPS missing TLS close_notify during data socket unwrap."""
        self.voidcmd("TYPE I")
        with self.transfercmd(cmd, rest) as conn:
            while True:
                buf = fp.read(blocksize)
                if not buf:
                    break
                conn.sendall(buf)
                if callback:
                    callback(buf)
            if isinstance(conn, ssl.SSLSocket):
                try:
                    conn.unwrap()
                except (ssl.SSLEOFError, ssl.SSLError, TimeoutError, socket.timeout, OSError):
                    pass
        return self.voidresp()


class _BambuMqtt:
    """One MQTTS 3.1.1 connection to a Bambu Lab printer's LAN broker (:8883)."""

    def __init__(self, host: str, port: int, access_code: str, *, tls_insecure: bool, timeout: float, keepalive: int = 30) -> None:
        if tls_insecure:
            # Not create_default_context(): that reads all system CA certificates, only to ignore them.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        else:
            ctx = ssl.create_default_context()
        self._buf = b""
        self._packets: collections.deque[dict[str, Any]] = collections.deque()
        deadline = time.monotonic() + timeout
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        try:
            self._sock: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=host)
        except BaseException:
            raw_sock.close()
            raise
        try:
            cid = f"phonecluster-{secrets.token_hex(4)}"
            self.send(mqtt_encode_connect(cid, username="bblp", password=access_code, keepalive=keepalive))
            while True:
                try:
                    pkt = self.next_packet(deadline)
                except (socket.timeout, TimeoutError):
                    raise OSError("Timed out waiting for Bambu MQTT CONNACK") from None
                if pkt.get("type") == "CONNACK":
                    break
            rc = int(pkt.get("return_code", 255))
            if rc != 0:
                raise OSError(f"Bambu MQTT CONNACK rejected (code={rc})")
        except BaseException:
            self._sock.close()
            raise

    def send(self, packet: bytes) -> None:
        self._sock.sendall(packet)

    def next_packet(self, deadline: float) -> dict[str, Any]:
        while not self._packets:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("Bambu MQTT exchange timed out")
            self._sock.settimeout(remaining)
            chunk = self._sock.recv(16384)
            if not chunk:
                raise OSError("MQTT broker closed connection")
            pkts, self._buf = mqtt_decode_packets(self._buf + chunk)
            if len(self._buf) > BAMBU_MAX_PACKET_BYTES:
                raise OSError("Bambu MQTT packet too large")
            self._packets.extend(pkts)
        return self._packets.popleft()

    def close(self) -> None:
        try:
            self._sock.settimeout(1.0)
            self.send(mqtt_encode_disconnect())
        except (OSError, ValueError):
            pass
        self._sock.close()


def _merge_bambu_report(state: dict[str, Any], update: dict[str, Any]) -> None:
    """Apply a report to the known state: P1 and A1 printers send only the values that changed."""
    for key, val in update.items():
        old = state.get(key)
        if isinstance(val, dict) and isinstance(old, dict):
            _merge_bambu_report(old, val)
        elif val and isinstance(val, list) and isinstance(old, list) and all(isinstance(x, dict) and "id" in x for x in val):
            # AMS units and their trays, one by one. A tray that consists of its id alone is empty.
            known = {str(x["id"]): x for x in old if isinstance(x, dict) and "id" in x}
            for item in val:
                item_id = str(item["id"])
                if len(item) > 1 and item_id in known:
                    _merge_bambu_report(known[item_id], item)
                else:
                    known[item_id] = item
            state[key] = list(known.values())
        else:
            state[key] = val


class _BambuSession:
    """The connection that stays open between polls, and the printer's state as reported so far.

    Asking for the full state ("pushall") slows a P1 printer down when done more often than every
    5 minutes, and each new connection costs both sides a TLS handshake. The printer reports changes
    by itself, so a poll only has to read what has arrived since the last one.
    """

    def __init__(self, target: tuple[Any, ...], keepalive: int) -> None:
        self.target = target
        self._keepalive = keepalive
        self._lock = threading.Lock()
        self._conn: _BambuMqtt | None = None
        self._state: dict[str, Any] = {}
        self._received = 0  # bytes since the size of the state was last looked at
        self._next_pushall = 0.0
        self._cancelled = False
        self._forgotten = False

    def poll(self, timeout: float) -> dict[str, Any]:
        """The printer's telemetry now."""
        with self._lock:
            try:
                if self._conn is not None:
                    try:
                        self._read_news(time.monotonic() + timeout)
                        return bambu_parse_report({"print": self._state}, cancelled=self._cancelled)
                    except (OSError, ValueError):
                        self._disconnect()  # the printer was restarted, for example: try a new connection
                self._connect(timeout)
                return bambu_parse_report({"print": self._state}, cancelled=self._cancelled)
            except BaseException:
                self._disconnect()
                raise
            finally:
                if self._forgotten:
                    self._disconnect()

    def forget(self) -> None:
        """Close the connection now, or when the poll that is using it ends."""
        self._forgotten = True
        if self._lock.acquire(blocking=False):
            try:
                self._disconnect()
            finally:
                self._lock.release()

    def _disconnect(self) -> None:
        conn, self._conn = self._conn, None
        self._state = {}
        if conn is not None:
            conn.close()

    def _connect(self, timeout: float) -> None:
        host, port, serial, access_code, tls_insecure = self.target
        self._state = {}
        deadline = time.monotonic() + timeout
        self._conn = _BambuMqtt(host, port, access_code, tls_insecure=tls_insecure, timeout=timeout, keepalive=self._keepalive)
        self._conn.send(mqtt_encode_subscribe(1, f"device/{serial}/report", qos=0))
        self._wait_for("SUBACK", deadline)
        self._ask_for_everything()
        while "gcode_state" not in self._state:
            try:
                self._take(self._conn.next_packet(deadline))
            except (socket.timeout, TimeoutError):
                raise OSError("Timed out waiting for Bambu status report") from None

    def _read_news(self, deadline: float) -> None:
        assert self._conn is not None
        if time.monotonic() >= self._next_pushall:
            self._ask_for_everything()
        # The answer to a ping comes after the reports that were waiting, and shows that the printer is there.
        self._conn.send(MQTT_PINGREQ)
        self._wait_for("PINGRESP", deadline)

    def _ask_for_everything(self) -> None:
        assert self._conn is not None
        topic, payload = bambu_build_mqtt_command("pushall", {}, self.target[2])
        self._conn.send(mqtt_encode_publish(topic, json.dumps(payload), qos=0))
        self._next_pushall = time.monotonic() + BAMBU_PUSHALL_SEC

    def _wait_for(self, kind: str, deadline: float) -> None:
        assert self._conn is not None
        while True:
            pkt = self._conn.next_packet(deadline)
            if pkt.get("type") == kind:
                return
            self._take(pkt)

    def _take(self, pkt: dict[str, Any]) -> None:
        if pkt.get("type") != "PUBLISH" or pkt.get("topic") != f"device/{self.target[2]}/report":
            return
        try:
            report = json.loads(pkt["payload"].decode("utf-8", errors="replace"))
        except ValueError:
            return
        if isinstance(report, dict) and isinstance(report.get("print"), dict):
            active = {"PREPARE", "SLICING", "RUNNING", "PAUSE"}
            was_active = self._state.get("gcode_state") in active
            _merge_bambu_report(self._state, report["print"])
            self._received += len(pkt["payload"])
            if self._received > BAMBU_MAX_STATE_BYTES:
                self._received = 0
                if len(json.dumps(self._state)) > BAMBU_MAX_STATE_BYTES:
                    raise OSError("the printer reports far more than a printer has to say")
            if not was_active and self._state.get("gcode_state") in active:
                self._cancelled = False  # a new print
            if _safe_int(report["print"].get("print_error")) == BAMBU_CANCELLED:
                self._cancelled = True  # the error is soon cleared, but the state stays FAILED until the next print


# ---------------------------------------------------------------------------
# Stdlib Protocol Engine 2: RFC 6455 WebSocket + Elegoo SDCP v3
# ---------------------------------------------------------------------------


def sdcp_build_command(
    cmd: int,
    data: dict[str, Any] | None = None,
    mainboard_id: str = "",
    *,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Build an Elegoo / Chitu SDCP v3 WebSocket JSON command envelope."""
    req_id = request_id or uuid.uuid4().hex
    return {
        "Id": req_id,
        "Data": {
            "Cmd": int(cmd),
            "Data": data if data is not None else {},
            "RequestID": req_id,
            "MainboardID": str(mainboard_id or ""),
            "TimeStamp": int(time.time()),
            "From": 1,
        },
    }


def ws_encode_client_frame(
    payload: bytes | str,
    *,
    opcode: int = 0x1,
    mask_key: bytes | None = None,
) -> bytes:
    """Encode an RFC 6455 masked client WebSocket frame."""
    data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    key = mask_key if (mask_key is not None and len(mask_key) == 4) else os.urandom(4)
    length = len(data)
    hdr = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        hdr.append(0x80 | length)
    elif length < 65536:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", length))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack("!Q", length))
    hdr.extend(key)
    masked = bytes(b ^ key[i & 3] for i, b in enumerate(data))
    return bytes(hdr) + masked


def ws_decode_frame(buf: bytes) -> tuple[dict[str, Any] | None, bytes]:
    """Decode one RFC 6455 WebSocket frame from `buf`. Returns `(frame_or_None, remaining_bytes)`."""
    if len(buf) < 2:
        return None, buf
    b0, b1 = buf[0], buf[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    idx = 2
    if length == 126:
        if len(buf) < 4:
            return None, buf
        length = struct.unpack("!H", buf[2:4])[0]
        idx = 4
    elif length == 127:
        if len(buf) < 10:
            return None, buf
        length = struct.unpack("!Q", buf[2:10])[0]
        idx = 10
    if length > MAX_RESP_BYTES:
        raise ValueError("WebSocket frame exceeds maximum allowed size")
    mask_key = b""
    if masked:
        if len(buf) < idx + 4:
            return None, buf
        mask_key = buf[idx : idx + 4]
        idx += 4
    if len(buf) < idx + length:
        return None, buf
    payload = buf[idx : idx + length]
    if masked:
        payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return {"fin": fin, "opcode": opcode, "payload": payload}, buf[idx + length :]


def ws_send_recv(
    host: str,
    port: int,
    path: str,
    message: str,
    *,
    timeout: float = 5.0,
    accept_fn: Callable[[dict[str, Any]], bool] | None = None,
) -> str:
    """Pure-stdlib RFC 6455 WebSocket client with continuation frame reassembly, ping/pong, and message filtering."""
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = base64.b64encode(hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
    clean_path = path if path.startswith("/") else "/" + path

    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        req = (
            f"GET {clean_path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))

        buf = b""
        deadline = time.monotonic() + timeout
        while b"\r\n\r\n" not in buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise OSError("WebSocket handshake timed out")
            sock.settimeout(remaining)
            try:
                chunk = sock.recv(4096)
            except (socket.timeout, TimeoutError):
                raise OSError("WebSocket handshake timed out") from None
            if not chunk:
                raise OSError("WebSocket peer closed during handshake")
            buf += chunk
            if len(buf) > 32768:
                raise OSError("WebSocket handshake response too large")

        hdr_raw, buf = buf.split(b"\r\n\r\n", 1)
        hdr_lines = hdr_raw.decode("latin-1", errors="replace").splitlines()
        if not hdr_lines or "101" not in hdr_lines[0]:
            raise OSError(f"WebSocket upgrade rejected: {hdr_lines[0] if hdr_lines else 'empty'}")
        hdr_map: dict[str, str] = {}
        for hl in hdr_lines[1:]:
            if ":" in hl:
                hk, hv = hl.split(":", 1)
                hdr_map[hk.strip().lower()] = hv.strip()
        if hdr_map.get("sec-websocket-accept") != expected_accept:
            raise OSError("Invalid Sec-WebSocket-Accept from WebSocket server")

        sock.sendall(ws_encode_client_frame(message, opcode=0x1))

        frag_opcode: int | None = None
        frag_buf = bytearray()

        while time.monotonic() < deadline or buf:
            frame, buf = ws_decode_frame(buf)
            if frame is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    chunk = sock.recv(16384)
                except (socket.timeout, TimeoutError):
                    break
                if not chunk:
                    raise OSError("WebSocket closed before response")
                buf += chunk
                continue
            op = int(frame["opcode"])
            fin = bool(frame["fin"])
            payload = frame["payload"]

            # Control frames may interleave fragmented data frames per RFC 6455
            if op == 0x9:  # PING -> reply masked PONG
                sock.sendall(ws_encode_client_frame(payload, opcode=0xA))
                continue
            if op == 0xA:  # PONG -> ignore
                continue
            if op == 0x8:  # CLOSE -> stop cleanly
                try:
                    sock.sendall(ws_encode_client_frame(b"", opcode=0x8))
                except OSError:
                    pass
                raise OSError("WebSocket peer sent CLOSE frame")

            msg_bytes: bytes | None = None
            if op in (0x1, 0x2):
                if fin:
                    frag_opcode = None
                    frag_buf.clear()
                    msg_bytes = payload
                else:
                    frag_opcode = op
                    frag_buf = bytearray(payload)
                    if len(frag_buf) > MAX_RESP_BYTES:
                        raise ValueError("WebSocket message exceeds maximum allowed size")
                    continue
            elif op == 0x0:  # Continuation frame
                if frag_opcode is None:
                    continue
                frag_buf.extend(payload)
                if len(frag_buf) > MAX_RESP_BYTES:
                    raise ValueError("WebSocket message exceeds maximum allowed size")
                if not fin:
                    continue
                msg_bytes = bytes(frag_buf)
                frag_opcode = None
                frag_buf.clear()

            if msg_bytes is not None:
                msg_text = msg_bytes.decode("utf-8", errors="replace")
                if accept_fn is None:
                    try:
                        sock.sendall(ws_encode_client_frame(b"", opcode=0x8))
                    except OSError:
                        pass
                    return msg_text
                try:
                    parsed = json.loads(msg_text)
                except ValueError:
                    continue
                if isinstance(parsed, dict) and accept_fn(parsed):
                    try:
                        sock.sendall(ws_encode_client_frame(b"", opcode=0x8))
                    except OSError:
                        pass
                    return msg_text
        raise OSError("Timed out waiting for WebSocket text frame")
    finally:
        try:
            sock.close()
        except OSError:
            pass


# PrintInfo.Status: 0 to 10 are in the SDCP 3.0 document, the others are what the Centauri Carbon sends on top.
_SDCP_PRINT_STATUS: dict[int, tuple[str, str]] = {
    0: ("idle", "idle"),
    1: ("homing", "printing"),
    2: ("dropping", "printing"),
    3: ("exposing", "printing"),
    4: ("lifting", "printing"),
    5: ("pausing", "paused"),
    6: ("paused", "paused"),
    7: ("stopping", "printing"),
    8: ("stopped", "idle"),  # by a person
    9: ("complete", "complete"),
    10: ("file checking", "printing"),
    11: ("printer checking", "printing"),
    12: ("resuming", "printing"),
    13: ("printing", "printing"),
    14: ("error", "failed"),
    15: ("leveling", "printing"),
    16: ("preheating", "printing"),
    17: ("resonance testing", "printing"),
    18: ("print started", "printing"),
    19: ("leveling completed", "printing"),
    20: ("preheating completed", "printing"),
    21: ("homing completed", "printing"),
    22: ("resonance testing completed", "printing"),
    23: ("feeding filament", "printing"),
    24: ("unloading filament", "printing"),
    25: ("filament unload abnormal", "paused"),
    26: ("filament unload paused", "paused"),
}


def sdcp_parse_status(msg: dict[str, Any]) -> dict[str, Any]:
    """Parse an Elegoo SDCP v3 status response into normalized hub telemetry."""
    status = msg.get("Status") if isinstance(msg.get("Status"), dict) else {}
    if not status and isinstance(msg.get("Data"), dict):
        data_obj = msg["Data"]
        if isinstance(data_obj.get("Status"), dict):
            status = data_obj["Status"]
        elif isinstance(data_obj.get("Data"), dict) and isinstance(data_obj["Data"].get("Status"), dict):
            status = data_obj["Data"]["Status"]

    pinfo = status.get("PrintInfo") if isinstance(status.get("PrintInfo"), dict) else {}
    cur_list = status.get("CurrentStatus")
    cur_code = cur_list[0] if isinstance(cur_list, list) and cur_list else _safe_int(cur_list, 0)
    p_status = _safe_int(pinfo.get("Status"), 0)
    if cur_list in (None, []) and pinfo.get("Status") is None:
        _said(None)

    word, state = _SDCP_PRINT_STATUS.get(p_status or 0, (str(p_status), "idle"))
    if state == "idle" and cur_code == 1 and p_status != 8:
        word, state = "printing", "printing"

    nozzle = _safe_float(status.get("TempOfNozzle"))
    nozzle_t = _safe_float(status.get("TempTargetNozzle"))
    bed = _safe_float(status.get("TempOfHotbed"))
    bed_t = _safe_float(status.get("TempTargetHotbed"))
    chamber = _safe_float(status.get("TempOfBox"))
    progress = _safe_float(pinfo.get("Progress"))
    cur_layer = _safe_int(pinfo.get("CurrentLayer"))
    tot_layer = _safe_int(pinfo.get("TotalLayer"))
    if progress is None and cur_layer is not None and tot_layer and tot_layer > 0:
        progress = round(min(100.0, (cur_layer / float(tot_layer)) * 100.0), 1)

    cur_ticks = _safe_float(pinfo.get("CurrentTicks"))
    tot_ticks = _safe_float(pinfo.get("TotalTicks"))
    ticks_per_sec = 1.0 if nozzle is not None else 1000.0  # filament printers count seconds, resin printers milliseconds
    took = cur_ticks / ticks_per_sec if cur_ticks is not None else None
    left = (tot_ticks - cur_ticks) / ticks_per_sec if cur_ticks is not None and tot_ticks and tot_ticks >= cur_ticks else None

    telemetry = {
        "online": True,
        "state": state,
        "nozzle_temp": nozzle,
        "nozzle_target": nozzle_t,
        "bed_temp": bed,
        "bed_target": bed_t,
        "chamber_temp": chamber,
        "toolheads": [{"id": "T0", "temp": nozzle, "target": nozzle_t}] if nozzle is not None else [],
        "progress_pct": progress if progress is not None else 0.0,
        "filename": str(pinfo.get("Filename") or "")[:180],
        "layer": cur_layer,
        "total_layers": tot_layer,
        "updated_at": int(time.time()),
        "error": "",
    }
    return _add_progress(telemetry, word, took, left)


# ---------------------------------------------------------------------------
# Stdlib Protocol Engine 3: FlashForge TCP :8899 Parsers
# ---------------------------------------------------------------------------


def flashforge_parse_temps(text: str) -> dict[str, float | None]:
    m_t = re.search(r"T0?:(\d+(?:\.\d+)?)\s*/\s*(\d+(?:\.\d+)?)", str(text or ""))
    m_b = re.search(r"B:(\d+(?:\.\d+)?)\s*/\s*(\d+(?:\.\d+)?)", str(text or ""))
    return {
        "nozzle_temp": float(m_t.group(1)) if m_t else None,
        "nozzle_target": float(m_t.group(2)) if m_t else None,
        "bed_temp": float(m_b.group(1)) if m_b else None,
        "bed_target": float(m_b.group(2)) if m_b else None,
    }


def flashforge_parse_progress(text: str) -> float:
    m = re.search(r"SD printing byte\s+(\d+)\s*/\s*(\d+)", str(text or ""), flags=re.IGNORECASE)
    if m:
        cur, tot = int(m.group(1)), int(m.group(2))
        if tot > 0:
            return round(min(100.0, (cur / float(tot)) * 100.0), 1)
    return 0.0


def flashforge_parse_status(text: str) -> tuple[str, str]:
    s = str(text or "")
    m_st = re.search(r"MachineStatus:[ \t]*([A-Z0-9_]+)", s, flags=re.IGNORECASE)
    raw_st = m_st.group(1).upper() if m_st else "READY"
    if "COMPLETED" in raw_st:  # BUILDING_COMPLETED: stays until someone confirms it on the printer
        state = "complete"
    elif "BUILDING" in raw_st or "PRINTING" in raw_st:
        state = "printing"
    elif "PAUSED" in raw_st:
        state = "paused"
    elif "READY" in raw_st or "IDLE" in raw_st:
        state = "idle"
    else:
        state = "idle"
    m_fn = re.search(r"CurrentFile:[ \t]*([^\r\n]+)", s, flags=re.IGNORECASE)
    fname = m_fn.group(1).strip()[:180] if m_fn else ""
    return state, fname


def _tcp_command_session_live(host: str, port: int, commands: list[str], timeout: float = 5.0) -> list[str]:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    responses: list[str] = []
    try:
        for cmd in commands:
            line = cmd if cmd.endswith("\n") else (cmd + "\r\n")
            sock.sendall(line.encode("ascii", errors="ignore"))
            buf = b""
            deadline = time.monotonic() + min(timeout, 2.5)
            while time.monotonic() < deadline:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
                if len(buf) > 64 * 1024:
                    raise OSError("the printer sends more than an answer")
                if b"ok\r\n" in buf or b"ok\n" in buf:
                    break
            responses.append(buf.decode("utf-8", errors="replace"))
        return responses
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Numeric Helpers
# ---------------------------------------------------------------------------


def _safe_float(val: Any, default: float | None = None) -> float | None:
    if val is None or isinstance(val, bool):
        return default
    try:
        f = float(val)
        return round(f, 2) if math.isfinite(f) else default
    except (ValueError, TypeError, OverflowError):
        return default


def _safe_int(val: Any, default: int | None = None) -> int | None:
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(float(val))
    except (ValueError, TypeError, OverflowError):
        return default


def _fraction(val: Any) -> float | None:
    """A share between 0 and 1, not rounded."""
    try:
        f = float(val) if not isinstance(val, bool) else math.nan
    except (ValueError, TypeError, OverflowError):
        return None
    return min(1.0, max(0.0, f)) if math.isfinite(f) else None


def _seconds_left(elapsed: float, done: float, estimate: float | None, done_is_time: bool) -> float | None:
    """How long a print still takes. None if that would be a guess.

    `done` is the finished share (0 to 1): of the time if `done_is_time`, else of the file's bytes, which small
    details use up faster than long lines. At first the slicer's estimate counts more, later the printer's own pace.
    """
    own_pace = elapsed * (1.0 - done) / done if done >= 0.05 and elapsed >= 60 else None
    if not estimate or estimate <= 0:
        return own_pace
    planned = estimate * (1.0 - done) if done_is_time else max(0.0, estimate - elapsed)
    return planned if own_pace is None else (1.0 - done) * planned + done * own_pace


def _said(word: Any) -> str:
    """The printer's word for its state. Without one nobody knows whether it prints, and "idle" would be a dangerous guess."""
    text = str(word or "").strip()
    if not text:
        raise OSError("the printer answered, but did not say what it is doing")
    return text


def _add_progress(telemetry: dict[str, Any], raw_state: Any, elapsed: Any, remaining: Any) -> dict[str, Any]:
    """Add the printer's own word for its state, and the seconds the print took and still takes."""
    state = telemetry["state"]
    took = _safe_int(elapsed)
    left = _safe_int(remaining)
    took = took if took is not None and took >= 0 else None
    left = left if left is not None and left >= 0 else None
    if state == "complete":
        left = 0
        telemetry["progress_pct"] = 100.0
    elif state not in {"printing", "paused"}:
        left = None
    elif left is None and took is not None:
        left = _safe_int(_seconds_left(took, (telemetry.get("progress_pct") or 0.0) / 100.0, None, False))
    telemetry["raw_state"] = str(raw_state or "").strip().lower()[:40]
    telemetry["elapsed_sec"] = telemetry["print_duration_sec"] = took
    telemetry["remaining_sec"] = telemetry["time_remaining_sec"] = left
    return telemetry


def _printer_base_url(printer: dict[str, Any], default_port: int) -> str:
    explicit = str(printer.get("url") or "").strip().rstrip("/")
    if explicit:
        return explicit
    host = str(printer.get("host") or "").strip()
    port = int(printer.get("port") or default_port)
    scheme = "https" if bool(printer.get("use_tls", False)) else "http"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _printer_host_port(printer: dict[str, Any], default_port: int) -> tuple[str, int]:
    host = str(printer.get("host") or "").strip()
    port = int(printer.get("port") or default_port)
    if not host and printer.get("url"):
        parsed = urllib.parse.urlsplit(str(printer["url"]))
        host = str(parsed.hostname or "").strip()
        if parsed.port:
            port = int(parsed.port)
    return host, port


def _printer_secrets(printer: dict[str, Any]) -> tuple[str, ...]:
    out: list[str] = []
    for k in ("api_key", "access_code", "password", "token"):
        v = str(printer.get(k) or "").strip()
        if v and v != REDACTED_VALUE:
            out.append(v)
    return tuple(out)


class _KeptConnections:
    """At most one open HTTP connection per printer, so that polls do not connect (and do TLS) anew each time.

    A connection is taken out while it is used. It comes back only if no one asked to forget the printer meanwhile.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._idle: dict[str, tuple[tuple[Any, ...], http.client.HTTPConnection]] = {}
        self._users: dict[str, object] = {}

    def take(self, printer_id: str, target: tuple[Any, ...]) -> tuple[object, http.client.HTTPConnection | None]:
        """A ticket for `give_back`, and the open connection to `target` if there is one."""
        ticket = object()
        with self._lock:
            self._users[printer_id] = ticket
            kept = self._idle.pop(printer_id, None)
        if kept is None:
            return ticket, None
        if kept[0] == target:
            return ticket, kept[1]
        kept[1].close()  # the printer has another address now
        return ticket, None

    def give_back(self, printer_id: str, ticket: object, target: tuple[Any, ...], conn: http.client.HTTPConnection | None) -> None:
        """`conn` is None if the connection cannot be used again."""
        with self._lock:
            wanted = self._users.get(printer_id) is ticket
            if wanted:
                del self._users[printer_id]
                if conn is not None:
                    self._idle[printer_id] = (target, conn)
        if conn is not None and not wanted:
            conn.close()

    def forget(self, printer_id: str) -> None:
        with self._lock:
            self._users.pop(printer_id, None)
            kept = self._idle.pop(printer_id, None)
        if kept is not None:
            kept[1].close()


# ---------------------------------------------------------------------------
# 8 Multi-Vendor Printer Drivers
# ---------------------------------------------------------------------------


class BaseDriver:
    name: str = "base"
    default_port: int = 80

    def __init__(self, hub: PrintFarmHub) -> None:
        self.hub = hub

    def forget(self, printer_id: str) -> None:
        """Drop what is kept for a printer that was removed or changed."""
        self.hub._kept_connections.forget(printer_id)

    def poll(self, printer: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def command(self, printer: dict[str, Any], action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        raise NotImplementedError

    def upload(
        self,
        printer: dict[str, Any],
        filename: str,
        data: bytes | _StoredFile,
        *,
        start_print: bool = False,
    ) -> dict[str, Any]:
        raise NotImplementedError


class MoonrakerDriver(BaseDriver):
    """Klipper / Moonraker driver (Snapmaker U1, Voron, Sovol, Elegoo Neptune 4, Creality K1/K2, QIDI, Anycubic Rinkhals)."""

    name = "moonraker"
    default_port = 7125

    def __init__(self, hub: PrintFarmHub) -> None:
        super().__init__(hub)
        # What the slicer wrote into the file that is printed: (file, ask again at, estimated seconds, first and last G-code byte)
        self._files: dict[str, tuple[tuple[Any, ...], float, float | None, int, int]] = {}

    def forget(self, printer_id: str) -> None:
        super().forget(printer_id)
        self._files.pop(printer_id, None)

    def _file_details(self, printer: dict[str, Any], filename: str, size: int) -> tuple[float | None, int, int]:
        """Asked once per print: Moonraker has read the file's comments already."""
        pid = str(printer["id"])
        base = _printer_base_url(printer, self.default_port)
        key = (base, filename, size)
        known = self._files.get(pid)
        if known is None or known[0] != key or time.monotonic() >= known[1]:
            ok, code, txt = self.hub._http_call(
                f"{base}/server/files/metadata?filename={urllib.parse.quote(filename)}",
                headers=self._headers(printer),
                timeout=5.0,
                keep=pid,
            )
            try:
                parsed = json.loads(txt) if ok else {}
            except ValueError:
                parsed = {}
            res = parsed.get("result") if isinstance(parsed, dict) else None
            res = res if isinstance(res, dict) else {}
            again = math.inf if res else time.monotonic() + 300.0  # Moonraker may still be reading a new file
            known = (key, again, _safe_float(res.get("estimated_time")),
                     _safe_int(res.get("gcode_start_byte"), 0) or 0, _safe_int(res.get("gcode_end_byte"), 0) or 0)
            self._files[pid] = known
        return known[2:]

    def _headers(self, printer: dict[str, Any], content_type: str = "") -> dict[str, str]:
        hdrs: dict[str, str] = {}
        if content_type:
            hdrs["Content-Type"] = content_type
        key = str(printer.get("api_key") or "").strip()
        if key:
            hdrs["X-Api-Key"] = key
        return hdrs

    def poll(self, printer: dict[str, Any]) -> dict[str, Any]:
        base = _printer_base_url(printer, self.default_port)
        query = (
            "print_stats=state,filename,print_duration,filament_used,info&heater_bed=temperature,target"
            "&extruder=temperature,target&extruder1=temperature,target&extruder2=temperature,target&extruder3=temperature,target"
            "&heater_generic%20chamber=temperature,target&temperature_sensor%20chamber=temperature"
            "&display_status=progress&virtual_sdcard=progress,file_position,file_size&webhooks=state"
        )
        ok, code, txt = self.hub._http_call(
            f"{base}/printer/objects/query?{query}",
            method="GET",
            headers=self._headers(printer),
            timeout=5.0,
            keep=str(printer["id"]),
        )
        if not ok:
            raise OSError(f"Moonraker poll failed (HTTP {code}): {txt[:140]}")
        payload = json.loads(txt)
        st = payload.get("result", {}).get("status", {}) if isinstance(payload, dict) else {}
        ps = st.get("print_stats") if isinstance(st.get("print_stats"), dict) else {}
        hb = st.get("heater_bed") if isinstance(st.get("heater_bed"), dict) else {}
        ch_h = st.get("heater_generic chamber") if isinstance(st.get("heater_generic chamber"), dict) else {}
        ch_s = st.get("temperature_sensor chamber") if isinstance(st.get("temperature_sensor chamber"), dict) else {}
        ds = st.get("display_status") if isinstance(st.get("display_status"), dict) else {}
        vsd = st.get("virtual_sdcard") if isinstance(st.get("virtual_sdcard"), dict) else {}
        wh = st.get("webhooks") if isinstance(st.get("webhooks"), dict) else {}

        toolheads: list[dict[str, Any]] = []
        for idx, ek in enumerate(("extruder", "extruder1", "extruder2", "extruder3")):
            ex = st.get(ek)
            if isinstance(ex, dict) and (ex.get("temperature") is not None or ex.get("target") is not None):
                toolheads.append(
                    {
                        "id": f"T{idx}",
                        "temp": _safe_float(ex.get("temperature")),
                        "target": _safe_float(ex.get("target")),
                    }
                )
        primary = toolheads[0] if toolheads else {"temp": None, "target": None}
        chamber_temp = _safe_float(ch_h.get("temperature"))
        if chamber_temp is None:
            chamber_temp = _safe_float(ch_s.get("temperature"))
        chamber_target = _safe_float(ch_h.get("target"))

        wh_state = str(wh.get("state") or "ready").strip().lower()
        if wh_state in {"shutdown", "error"}:
            state, raw_state = "failed", wh_state
        else:
            raw_state = _said(ps.get("state")).lower()
            state = {"printing": "printing", "paused": "paused", "complete": "complete", "error": "failed"}.get(raw_state, "idle")

        # display_status holds the slicer's M73 progress, which is a share of the time, or else a copy of virtual_sdcard's
        # share of the file's bytes.
        filename = str(ps.get("filename") or "")
        elapsed = _safe_float(ps.get("print_duration"), 0.0) or 0.0
        shown = _fraction(ds.get("progress"))
        done = _fraction(vsd.get("progress"))
        done_is_time = shown is not None and shown != done
        if shown is not None and done_is_time:
            done = shown
        left: float | None = None
        if state in {"printing", "paused"} and filename:
            estimate, first, last = self._file_details(printer, filename, _safe_int(vsd.get("file_size"), 0) or 0)
            position = _safe_float(vsd.get("file_position"))
            if not done_is_time and position is not None and last > first:
                done = _fraction((position - first) / (last - first))  # without the pictures and settings around the G-code
            left = _seconds_left(elapsed, done or 0.0, estimate, done_is_time)
            if estimate and left is not None and not done_is_time and elapsed + left > 0:
                done = elapsed / (elapsed + left)
        progress_pct = round((done or 0.0) * 100.0, 1)
        info = ps.get("info") if isinstance(ps.get("info"), dict) else {}

        telemetry = {
            "online": True,
            "state": state,
            "nozzle_temp": primary["temp"],
            "nozzle_target": primary["target"],
            "bed_temp": _safe_float(hb.get("temperature")),
            "bed_target": _safe_float(hb.get("target")),
            "chamber_temp": chamber_temp,
            "chamber_target": chamber_target,
            "toolheads": toolheads,
            "progress_pct": progress_pct,
            "filename": filename[:180],
            "layer": _safe_int(info.get("current_layer")),
            "total_layers": _safe_int(info.get("total_layer")),
            "filament_used_mm": _safe_float(ps.get("filament_used")),
            "updated_at": int(time.time()),
            "error": "",
        }
        return _add_progress(telemetry, raw_state, ps.get("print_duration"), left)

    def command(self, printer: dict[str, Any], action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        base = _printer_base_url(printer, self.default_port)
        act = str(action or "").strip().lower()
        p = params or {}
        if act == "pause":
            ok, code, txt = self.hub._http_call(
                f"{base}/printer/print/pause", method="POST", headers=self._headers(printer, "application/json"), body=b"{}"
            )
        elif act == "resume":
            ok, code, txt = self.hub._http_call(
                f"{base}/printer/print/resume", method="POST", headers=self._headers(printer, "application/json"), body=b"{}"
            )
        elif act == "cancel":
            ok, code, txt = self.hub._http_call(
                f"{base}/printer/print/cancel", method="POST", headers=self._headers(printer, "application/json"), body=b"{}"
            )
        elif act == "estop":
            ok, code, txt = self.hub._http_call(
                f"{base}/printer/emergency_stop", method="POST", headers=self._headers(printer, "application/json"), body=b"{}"
            )
        elif act == "home":
            ok, code, txt = self.hub._http_call(
                f"{base}/printer/gcode/script",
                method="POST",
                headers=self._headers(printer, "application/json"),
                body=json.dumps({"script": "G28"}).encode("utf-8"),
            )
        elif act == "preheat":
            lines: list[str] = []
            if p.get("nozzle") is not None:
                lines.append(f"M104 S{_validate_temp(p['nozzle'], name='nozzle', max_c=MAX_NOZZLE_C)}")
            if p.get("bed") is not None:
                lines.append(f"M140 S{_validate_temp(p['bed'], name='bed', max_c=MAX_BED_C)}")
            if not lines:
                lines = ["M104 S200", "M140 S60"]
            ok, code, txt = self.hub._http_call(
                f"{base}/printer/gcode/script",
                method="POST",
                headers=self._headers(printer, "application/json"),
                body=json.dumps({"script": "\n".join(lines)}).encode("utf-8"),
            )
        elif act == "gcode":
            line = validate_gcode_line(str(p.get("gcode") or p.get("line") or ""))
            ok, code, txt = self.hub._http_call(
                f"{base}/printer/gcode/script",
                method="POST",
                headers=self._headers(printer, "application/json"),
                body=json.dumps({"script": line}).encode("utf-8"),
            )
        else:
            raise ValueError(f"Unsupported Moonraker action '{act}'")
        return {"ok": ok, "driver": self.name, "action": act, "status_code": code, "detail": txt[:200]}

    def upload(
        self,
        printer: dict[str, Any],
        filename: str,
        data: bytes | _StoredFile,
        *,
        start_print: bool = False,
    ) -> dict[str, Any]:
        safe_fn = printer_filename(filename)
        base = _printer_base_url(printer, self.default_port)
        ctype, body = _multipart_body(
            {"print": "true" if start_print else "false"},
            [("file", safe_fn, data, "application/octet-stream")],
        )
        ok, code, txt = self.hub._http_call(
            f"{base}/server/files/upload",
            method="POST",
            headers=self._headers(printer, ctype),
            body=body,
            timeout=30.0,
        )
        return {
            "ok": ok,
            "driver": self.name,
            "filename": safe_fn,
            "print_started": bool(start_print and ok),
            "status_code": code,
            "detail": txt[:200],
        }


class OctoPrintDriver(BaseDriver):
    """OctoPrint REST driver (Prusa MK3S+, Marlin Ender-3, Neptune 3, Sovol SV06, generic USB hosts)."""

    name = "octoprint"
    default_port = 5000

    def _headers(self, printer: dict[str, Any], content_type: str = "") -> dict[str, str]:
        hdrs: dict[str, str] = {}
        if content_type:
            hdrs["Content-Type"] = content_type
        key = str(printer.get("api_key") or "").strip()
        if key:
            hdrs["X-Api-Key"] = key
        return hdrs

    def poll(self, printer: dict[str, Any]) -> dict[str, Any]:
        base = _printer_base_url(printer, self.default_port)
        ok_p, code_p, txt_p = self.hub._http_call(
            f"{base}/api/printer", method="GET", headers=self._headers(printer), timeout=5.0, keep=str(printer["id"])
        )
        ok_j, code_j, txt_j = self.hub._http_call(
            f"{base}/api/job", method="GET", headers=self._headers(printer), timeout=5.0, keep=str(printer["id"])
        )
        if not ok_p and not ok_j:
            raise OSError(f"OctoPrint poll failed (HTTP {code_p}/{code_j})")

        p_obj = json.loads(txt_p) if ok_p and txt_p.strip() else {}
        j_obj = json.loads(txt_j) if ok_j and txt_j.strip() else {}
        temps = p_obj.get("temperature") if isinstance(p_obj.get("temperature"), dict) else {}
        toolheads: list[dict[str, Any]] = []
        for idx in range(5):
            tk = f"tool{idx}"
            if isinstance(temps.get(tk), dict):
                toolheads.append(
                    {
                        "id": f"T{idx}",
                        "temp": _safe_float(temps[tk].get("actual")),
                        "target": _safe_float(temps[tk].get("target")),
                    }
                )
        primary = toolheads[0] if toolheads else {"temp": None, "target": None}
        bed = temps.get("bed") if isinstance(temps.get("bed"), dict) else {}
        chamber = temps.get("chamber") if isinstance(temps.get("chamber"), dict) else {}

        raw_st = _said(j_obj.get("state") or (p_obj.get("state") or {}).get("text")).lower()
        prog = j_obj.get("progress") if isinstance(j_obj.get("progress"), dict) else {}
        completion = _safe_float(prog.get("completion"), 0.0) or 0.0
        if "error" in raw_st:
            state = "failed"
        elif "offline" in raw_st or "connecti" in raw_st or "detecting" in raw_st:  # OctoPrint runs, but has no printer
            state = "offline"
        elif "paus" in raw_st:
            state = "paused"
        elif any(word in raw_st for word in ("printing", "starting", "resuming", "finishing", "cancelling")):
            state = "printing"
        elif completion >= 100.0:  # stays until the next file is chosen; a cancelled print has no completion at all
            state = "complete"
        else:
            state = "idle"

        jfile = (j_obj.get("job") or {}).get("file") if isinstance(j_obj.get("job"), dict) else {}
        telemetry = {
            "online": state != "offline",
            "state": state,
            "nozzle_temp": primary["temp"],
            "nozzle_target": primary["target"],
            "bed_temp": _safe_float(bed.get("actual")),
            "bed_target": _safe_float(bed.get("target")),
            "chamber_temp": _safe_float(chamber.get("actual")),
            "toolheads": toolheads,
            "progress_pct": completion,
            "filename": str((jfile or {}).get("name") or "")[:180],
            "updated_at": int(time.time()),
            "error": "",
        }
        return _add_progress(telemetry, raw_st, prog.get("printTime"), prog.get("printTimeLeft"))

    def command(self, printer: dict[str, Any], action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        base = _printer_base_url(printer, self.default_port)
        act = str(action or "").strip().lower()
        p = params or {}
        hdrs = self._headers(printer, "application/json")
        if act == "pause":
            ok, code, txt = self.hub._http_call(
                f"{base}/api/job", method="POST", headers=hdrs, body=json.dumps({"command": "pause", "action": "pause"}).encode("utf-8")
            )
        elif act == "resume":
            ok, code, txt = self.hub._http_call(
                f"{base}/api/job", method="POST", headers=hdrs, body=json.dumps({"command": "pause", "action": "resume"}).encode("utf-8")
            )
        elif act == "cancel":
            ok, code, txt = self.hub._http_call(
                f"{base}/api/job", method="POST", headers=hdrs, body=json.dumps({"command": "cancel"}).encode("utf-8")
            )
        elif act == "estop":
            ok, code, txt = self.hub._http_call(
                f"{base}/api/printer/command", method="POST", headers=hdrs, body=json.dumps({"command": "M112"}).encode("utf-8")
            )
        elif act == "home":
            ok, code, txt = self.hub._http_call(
                f"{base}/api/printer/command", method="POST", headers=hdrs, body=json.dumps({"command": "G28"}).encode("utf-8")
            )
        elif act == "preheat":
            details: list[str] = []
            overall_ok = True
            last_code = 200
            if p.get("nozzle") is not None:
                nt = _validate_temp(p["nozzle"], name="nozzle", max_c=MAX_NOZZLE_C)
                ok1, c1, t1 = self.hub._http_call(
                    f"{base}/api/printer/tool",
                    method="POST",
                    headers=hdrs,
                    body=json.dumps({"command": "target", "targets": {"tool0": nt}}).encode("utf-8"),
                )
                overall_ok = overall_ok and ok1
                last_code = c1
                details.append(f"tool:{c1}")
            if p.get("bed") is not None:
                bt = _validate_temp(p["bed"], name="bed", max_c=MAX_BED_C)
                ok2, c2, t2 = self.hub._http_call(
                    f"{base}/api/printer/bed",
                    method="POST",
                    headers=hdrs,
                    body=json.dumps({"command": "target", "target": bt}).encode("utf-8"),
                )
                overall_ok = overall_ok and ok2
                last_code = c2
                details.append(f"bed:{c2}")
            if not details:
                ok1, c1, _ = self.hub._http_call(
                    f"{base}/api/printer/tool",
                    method="POST",
                    headers=hdrs,
                    body=json.dumps({"command": "target", "targets": {"tool0": 200}}).encode("utf-8"),
                )
                ok2, c2, _ = self.hub._http_call(
                    f"{base}/api/printer/bed",
                    method="POST",
                    headers=hdrs,
                    body=json.dumps({"command": "target", "target": 60}).encode("utf-8"),
                )
                overall_ok = ok1 and ok2
                last_code = c2
                details = [f"tool:{c1}", f"bed:{c2}"]
            return {"ok": overall_ok, "driver": self.name, "action": act, "status_code": last_code, "detail": ", ".join(details)}
        elif act == "gcode":
            line = validate_gcode_line(str(p.get("gcode") or p.get("line") or ""))
            ok, code, txt = self.hub._http_call(
                f"{base}/api/printer/command", method="POST", headers=hdrs, body=json.dumps({"command": line}).encode("utf-8")
            )
        else:
            raise ValueError(f"Unsupported OctoPrint action '{act}'")
        return {"ok": ok, "driver": self.name, "action": act, "status_code": code, "detail": txt[:200]}

    def upload(
        self,
        printer: dict[str, Any],
        filename: str,
        data: bytes | _StoredFile,
        *,
        start_print: bool = False,
    ) -> dict[str, Any]:
        safe_fn = printer_filename(filename)
        base = _printer_base_url(printer, self.default_port)
        ctype, body = _multipart_body(
            {"select": "true", "print": "true" if start_print else "false"},
            [("file", safe_fn, data, "application/octet-stream")],
        )
        ok, code, txt = self.hub._http_call(
            f"{base}/api/files/local",
            method="POST",
            headers=self._headers(printer, ctype),
            body=body,
            timeout=30.0,
        )
        return {
            "ok": ok,
            "driver": self.name,
            "filename": safe_fn,
            "print_started": bool(start_print and ok),
            "status_code": code,
            "detail": txt[:200],
        }


class PrusaLinkDriver(BaseDriver):
    """PrusaLink API v1 driver (Prusa CORE One, MK4/MK4S, XL, MINI+, MK3.5/3.9)."""

    name = "prusalink"
    default_port = 80

    def __init__(self, hub: PrintFarmHub) -> None:
        super().__init__(hub)
        self._job_names: dict[str, tuple[tuple[Any, ...], str]] = {}  # the file name of each printer's current or last job

    def forget(self, printer_id: str) -> None:
        super().forget(printer_id)
        self._job_names.pop(printer_id, None)

    def _headers(self, printer: dict[str, Any], extra: dict[str, str] | None = None) -> dict[str, str]:
        hdrs: dict[str, str] = {}
        key = str(printer.get("api_key") or "").strip()
        if key:
            hdrs["X-Api-Key"] = key
        if extra:
            hdrs.update(extra)
        return hdrs

    def _digest_creds(self, printer: dict[str, Any]) -> tuple[str, str]:
        user = str(printer.get("username") or "maker").strip() or "maker"
        pwd = str(printer.get("api_key") or printer.get("access_code") or "").strip()
        return user, pwd

    def _resolve_job_id(self, printer: dict[str, Any]) -> int | None:
        base = _printer_base_url(printer, self.default_port)
        d_user, d_pass = self._digest_creds(printer)
        ok, code, txt = self.hub._http_call(
            f"{base}/api/v1/job",
            method="GET",
            headers=self._headers(printer),
            timeout=5.0,
            digest_user=d_user,
            digest_pass=d_pass,
        )
        if ok:
            if code == 204 or not txt.strip():
                return None
            try:
                j = json.loads(txt)
                if isinstance(j, dict):
                    live_id = _safe_int(j.get("id"))
                    if live_id is not None:
                        return live_id
            except ValueError:
                pass
        telem = printer.get("telemetry") if isinstance(printer.get("telemetry"), dict) else {}
        return _safe_int(telem.get("job_id"))

    def poll(self, printer: dict[str, Any]) -> dict[str, Any]:
        base = _printer_base_url(printer, self.default_port)
        d_user, d_pass = self._digest_creds(printer)
        pid = str(printer["id"])
        ok_s, code_s, txt_s = self.hub._http_call(
            f"{base}/api/v1/status",
            method="GET",
            headers=self._headers(printer),
            timeout=5.0,
            digest_user=d_user,
            digest_pass=d_pass,
            keep=pid,
        )
        if not ok_s:
            raise OSError(f"PrusaLink status failed (HTTP {code_s}): {txt_s[:140]}")
        st_obj = json.loads(txt_s) if txt_s.strip() else {}
        pr = st_obj.get("printer") if isinstance(st_obj.get("printer"), dict) else {}
        job_inline = st_obj.get("job") if isinstance(st_obj.get("job"), dict) else {}

        raw_st = _said(pr.get("state")).upper()
        # BUSY with a job is a part of the print (heating, a filament change), without one it is a menu or a self-test.
        has_job = bool(job_inline)
        st_map = {
            "PRINTING": "printing",
            "PAUSED": "paused",
            "FINISHED": "complete",
            "STOPPED": "idle",
            "ERROR": "failed",
            "ATTENTION": "paused",
            "IDLE": "idle",
            "READY": "idle",
            "BUSY": "printing" if has_job else "idle",
        }
        state = st_map.get(raw_st, "idle")

        # The status has the job's progress. Only its file name takes another request: one per job.
        job_obj = job_inline
        job_key = (base, _safe_int(job_inline.get("id")))
        last_key, filename = self._job_names.get(pid, (None, ""))
        if (has_job and (job_key[1] is None or job_key != last_key)) or (not has_job and state in {"printing", "paused"}):
            ok_j, _code_j, txt_j = self.hub._http_call(
                f"{base}/api/v1/job",
                method="GET",
                headers=self._headers(printer),
                timeout=5.0,
                digest_user=d_user,
                digest_pass=d_pass,
                keep=pid,
            )
            filename = ""
            job_now = json.loads(txt_j) if ok_j and txt_j.strip() else {}
            if isinstance(job_now, dict) and job_now:
                job_obj = {**job_inline, **job_now}
                jfile = job_obj.get("file") if isinstance(job_obj.get("file"), dict) else {}
                filename = str(jfile.get("display_name") or jfile.get("name") or "")[:180]
                self._job_names[pid] = ((base, _safe_int(job_obj.get("id"))), filename)
        elif not has_job and raw_st not in {"FINISHED", "STOPPED"}:  # these are still about the last job
            filename = ""
        nozzle = _safe_float(pr.get("temp_nozzle"))
        nozzle_t = _safe_float(pr.get("target_nozzle"))
        telemetry = {
            "online": True,
            "state": state,
            "nozzle_temp": nozzle,
            "nozzle_target": nozzle_t,
            "bed_temp": _safe_float(pr.get("temp_bed")),
            "bed_target": _safe_float(pr.get("target_bed")),
            "chamber_temp": _safe_float(pr.get("temp_chamber")),
            "toolheads": [{"id": "T0", "temp": nozzle, "target": nozzle_t}] if nozzle is not None else [],
            "progress_pct": _safe_float(job_obj.get("progress"), 0.0),
            "filename": filename,
            "job_id": _safe_int(job_obj.get("id")),
            "updated_at": int(time.time()),
            "error": "",
        }
        return _add_progress(telemetry, raw_st, job_obj.get("time_printing"), job_obj.get("time_remaining"))

    def command(self, printer: dict[str, Any], action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        base = _printer_base_url(printer, self.default_port)
        act = str(action or "").strip().lower()
        d_user, d_pass = self._digest_creds(printer)
        if act in {"pause", "resume", "cancel", "estop"}:
            jid = self._resolve_job_id(printer)
            if jid is None:
                return {"ok": False, "driver": self.name, "action": act, "status_code": 0, "detail": "No active PrusaLink job ID"}
            if act == "pause":
                ok, code, txt = self.hub._http_call(
                    f"{base}/api/v1/job/{jid}/pause",
                    method="PUT",
                    headers=self._headers(printer),
                    digest_user=d_user,
                    digest_pass=d_pass,
                )
            elif act == "resume":
                ok, code, txt = self.hub._http_call(
                    f"{base}/api/v1/job/{jid}/resume",
                    method="PUT",
                    headers=self._headers(printer),
                    digest_user=d_user,
                    digest_pass=d_pass,
                )
            else:
                ok, code, txt = self.hub._http_call(
                    f"{base}/api/v1/job/{jid}",
                    method="DELETE",
                    headers=self._headers(printer),
                    digest_user=d_user,
                    digest_pass=d_pass,
                )
            return {"ok": ok, "driver": self.name, "action": act, "job_id": jid, "status_code": code, "detail": txt[:200]}
        raise ValueError(f"PrusaLink v1 REST API does not support action '{act}'")

    def upload(
        self,
        printer: dict[str, Any],
        filename: str,
        data: bytes | _StoredFile,
        *,
        start_print: bool = False,
    ) -> dict[str, Any]:
        safe_fn = printer_filename(filename)
        base = _printer_base_url(printer, self.default_port)
        d_user, d_pass = self._digest_creds(printer)
        storage = str(printer.get("storage") or "usb").strip().strip("/") or "usb"
        quoted = urllib.parse.quote(safe_fn)
        hdrs = self._headers(
            printer,
            {
                "Content-Type": "application/octet-stream",
                "Overwrite": "?1",
                "Print-After-Upload": "?1" if start_print else "?0",
            },
        )
        # A small request first: a login that is refused would otherwise cost sending the whole file a second time.
        self.hub._http_call(
            f"{base}/api/v1/status", headers=self._headers(printer), timeout=5.0, digest_user=d_user, digest_pass=d_pass
        )
        ok, code, txt = self.hub._http_call(
            f"{base}/api/v1/files/{storage}/{quoted}",
            method="PUT",
            headers=hdrs,
            body=_UploadBody([data]),
            timeout=30.0,
            digest_user=d_user,
            digest_pass=d_pass,
        )
        return {
            "ok": ok,
            "driver": self.name,
            "filename": safe_fn,
            "storage": storage,
            "print_started": bool(start_print and ok),
            "status_code": code,
            "detail": txt[:200],
        }


class BambuLanDriver(BaseDriver):
    """Bambu Lab LAN-Only / Developer Mode driver (100% stdlib MQTTS :8883 + Implicit FTPS :990)."""

    name = "bambu_lan"
    default_port = 8883

    def _validate_target(self, printer: dict[str, Any]) -> tuple[str, int, str, str]:
        host, port = _printer_host_port(printer, self.default_port)
        ok_h, err_h = is_host_safe(host, port, allow_public=self.hub.allow_public_urls, allow_loopback=self.hub.allow_loopback_urls)
        if not ok_h:
            raise ValueError(f"Bambu target rejected by SSRF guard: {err_h}")
        serial = str(printer.get("serial") or "").strip()
        access_code = str(printer.get("access_code") or printer.get("api_key") or "").strip()
        if not serial:
            raise ValueError("Bambu Lab printer requires 'serial'")
        if not access_code:
            raise ValueError("Bambu Lab printer requires 'access_code'")
        return host, port, serial, access_code

    def __init__(self, hub: PrintFarmHub) -> None:
        super().__init__(hub)
        self._sessions: dict[str, _BambuSession] = {}
        self._sessions_lock = threading.Lock()

    def forget(self, printer_id: str) -> None:
        super().forget(printer_id)
        with self._sessions_lock:
            session = self._sessions.pop(printer_id, None)
        if session is not None:
            session.forget()

    def poll(self, printer: dict[str, Any]) -> dict[str, Any]:
        host, port, serial, access_code = self._validate_target(printer)
        if self.hub._bambu_mqtt_override is not None:
            topic, payload = bambu_build_mqtt_command("pushall", {}, serial)
            return bambu_parse_report(self.hub._bambu_mqtt_override(printer, "poll", {"topic": topic, "payload": payload}))
        target = (host, port, serial, access_code, bool(printer.get("tls_insecure", True)))
        pid = str(printer["id"])
        with self._sessions_lock:
            session = self._sessions.get(pid)
            outdated = session if session is not None and session.target != target else None
            if session is None or outdated is not None:
                session = _BambuSession(target, keepalive=max(60, int(self.hub.poll_interval_sec * 4)))
                self._sessions[pid] = session
        if outdated is not None:
            outdated.forget()
        return session.poll(timeout=6.0)

    def command(self, printer: dict[str, Any], action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        host, port, serial, access_code = self._validate_target(printer)
        eff_params = dict(params or {})
        eff_params.setdefault("preset_id", printer.get("preset_id") or "")
        eff_params.setdefault("model", printer.get("model") or "")
        topic, payload = bambu_build_mqtt_command(action, eff_params, serial)
        if self.hub._bambu_mqtt_override is not None:
            res = self.hub._bambu_mqtt_override(printer, "command", {"topic": topic, "payload": payload})
            return {"ok": bool(res.get("ok", True)), "driver": self.name, "action": action, "topic": topic, "detail": str(res.get("detail", "ok"))[:200]}
        conn = _BambuMqtt(host, port, access_code, tls_insecure=bool(printer.get("tls_insecure", True)), timeout=6.0)
        try:
            conn.send(mqtt_encode_publish(topic, json.dumps(payload), qos=0))
        finally:
            conn.close()
        return {"ok": True, "driver": self.name, "action": action, "topic": topic, "detail": "MQTTS command published"}

    def upload(
        self,
        printer: dict[str, Any],
        filename: str,
        data: bytes | _StoredFile,
        *,
        start_print: bool = False,
    ) -> dict[str, Any]:
        safe_fn = printer_filename(filename)
        host, _mqtt_port, serial, access_code = self._validate_target(printer)
        ftps_port = int(printer.get("ftps_port") or 990)
        ok_f, err_f = is_host_safe(host, ftps_port, allow_public=self.hub.allow_public_urls, allow_loopback=self.hub.allow_loopback_urls)
        if not ok_f:
            raise ValueError(f"Bambu FTPS target rejected by SSRF guard: {err_f}")

        if self.hub._bambu_ftps_override is not None:
            up_res = self.hub._bambu_ftps_override(printer, safe_fn, data)
            if not up_res.get("ok", True):
                return {"ok": False, "driver": self.name, "filename": safe_fn, "print_started": False, "detail": str(up_res.get("detail", "FTPS failed"))}
        else:
            pieces = iter(_UploadBody([data], self.hub.check_start))
            source = types.SimpleNamespace(read=lambda _size: next(pieces, b""))
            ftp = _ImplicitFTPTLS(tls_insecure=bool(printer.get("tls_insecure", True)), timeout=20.0)
            try:
                ftp.connect(host, ftps_port)
                ftp.login("bblp", access_code)
                ftp.prot_p()
                remote_path = f"/{safe_fn}"
                ftp.storbinary(f"STOR {remote_path}", source)
                ftp.quit()
            finally:
                try:
                    ftp.close()
                except Exception:
                    pass

        started = False
        detail = "FTPS upload complete"
        if start_print:
            self.hub.check_start()
            cmd_res = self.command(
                printer,
                "project_file",
                {
                    "filename": safe_fn,
                    "preset_id": printer.get("preset_id") or "",
                    "model": printer.get("model") or "",
                },
            )
            started = bool(cmd_res.get("ok"))
            detail = f"FTPS uploaded + MQTTS start ({cmd_res.get('detail', '')})"
        return {"ok": True, "driver": self.name, "filename": safe_fn, "print_started": started, "detail": detail[:200]}


class ElegooSdcpDriver(BaseDriver):
    """Elegoo Centauri Carbon & Chitu SDCP v3 driver (stdlib RFC 6455 WS + chunked HTTP upload)."""

    name = "elegoo_sdcp"
    default_port = 3030

    def _mainboard_id(self, printer: dict[str, Any]) -> str:
        return str(printer.get("mainboard_id") or printer.get("serial") or "").strip()

    def _ws_exchange(
        self,
        printer: dict[str, Any],
        payload: dict[str, Any],
        *,
        accept_fn: Callable[[dict[str, Any]], bool] | None = None,
    ) -> dict[str, Any]:
        host, port = _printer_host_port(printer, self.default_port)
        ok_h, err_h = is_host_safe(host, port, allow_public=self.hub.allow_public_urls, allow_loopback=self.hub.allow_loopback_urls)
        if not ok_h:
            raise ValueError(f"SDCP target rejected by SSRF guard: {err_h}")
        if self.hub._sdcp_ws_override is not None:
            return self.hub._sdcp_ws_override(printer, payload)
        raw_reply = ws_send_recv(host, port, "/websocket", json.dumps(payload), timeout=5.0, accept_fn=accept_fn)
        try:
            parsed = json.loads(raw_reply)
            return parsed if isinstance(parsed, dict) else {"raw": raw_reply}
        except ValueError:
            return {"raw": raw_reply}

    def poll(self, printer: dict[str, Any]) -> dict[str, Any]:
        mb_id = self._mainboard_id(printer)
        env = sdcp_build_command(0, {}, mb_id)
        reply = self._ws_exchange(
            printer,
            env,
            accept_fn=lambda m: isinstance(m.get("Status"), dict) or str(m.get("Topic", "")).startswith("sdcp/status"),
        )
        return sdcp_parse_status(reply)

    def command(self, printer: dict[str, Any], action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        act = str(action or "").strip().lower()
        p = params or {}
        mb_id = self._mainboard_id(printer)
        if act == "pause":
            env = sdcp_build_command(129, {}, mb_id)
        elif act == "resume":
            env = sdcp_build_command(131, {}, mb_id)
        elif act in {"cancel", "stop", "estop"}:
            env = sdcp_build_command(130, {}, mb_id)
        elif act == "start_print":
            fn = validate_upload_filename(str(p.get("filename") or ""))
            env = sdcp_build_command(128, {"Filename": f"/local/{fn}", "StartLayer": int(p.get("start_layer") or 0)}, mb_id)
        elif act == "video_stream":
            env = sdcp_build_command(386, {"Enable": 1 if p.get("enable", True) else 0}, mb_id)
        else:
            raise ValueError(f"Unsupported Elegoo SDCP action '{act}'")
        reply = self._ws_exchange(
            printer,
            env,
            accept_fn=lambda m: (
                str(m.get("Topic", "")).startswith("sdcp/response")
                or (isinstance(m.get("Data"), dict) and "Ack" in (m["Data"].get("Data") or {}))
            ),
        )
        ack: Any = None
        if isinstance(reply.get("Data"), dict):
            inner = reply["Data"].get("Data")
            if isinstance(inner, dict) and "Ack" in inner:
                ack = inner.get("Ack")
            elif "Ack" in reply["Data"]:
                ack = reply["Data"].get("Ack")
        elif "Ack" in reply:
            ack = reply.get("Ack")
        ok = (ack == 0) and not isinstance(ack, bool)
        return {"ok": ok, "driver": self.name, "action": act, "cmd": env["Data"]["Cmd"], "ack": ack, "detail": json.dumps(reply)[:200]}

    def upload(
        self,
        printer: dict[str, Any],
        filename: str,
        data: bytes | _StoredFile,
        *,
        start_print: bool = False,
    ) -> dict[str, Any]:
        safe_fn = printer_filename(filename)
        base = _printer_base_url(printer, self.default_port)
        file_md5 = _digest_of("md5", data)
        file_uuid = uuid.uuid4().hex
        total_size = len(data)
        chunks_sent = 0

        offset = 0
        while offset < total_size or (total_size == 0 and chunks_sent == 0):
            chunk = data[offset : offset + SDCP_UPLOAD_CHUNK_BYTES]
            ctype, body = _multipart_body(
                {
                    "S-File-MD5": file_md5,
                    "Check": "1",
                    "Offset": str(offset),
                    "Uuid": file_uuid,
                    "TotalSize": str(total_size),
                    "Filename": safe_fn,
                },
                [("File", safe_fn, chunk, "application/octet-stream")],
            )
            ok, code, txt = self.hub._http_call(
                f"{base}/uploadFile/upload",
                method="POST",
                headers={"Content-Type": ctype},
                body=body,
                timeout=30.0,
            )
            chunk_ok = ok
            if chunk_ok and txt.strip():
                try:
                    robj = json.loads(txt)
                    if isinstance(robj, dict):
                        if robj.get("success") is False:
                            chunk_ok = False
                        elif "code" in robj:
                            chunk_ok = str(robj.get("code") or "") == "000000"
                        elif "success" in robj:
                            chunk_ok = robj.get("success") is True
                        elif "ok" in robj:
                            chunk_ok = bool(robj.get("ok"))
                        else:
                            chunk_ok = False
                except ValueError:
                    pass
            if not chunk_ok:
                return {
                    "ok": False,
                    "driver": self.name,
                    "filename": safe_fn,
                    "print_started": False,
                    "status_code": code,
                    "detail": f"Chunk offset {offset} failed: {txt[:140]}",
                }
            chunks_sent += 1
            offset += len(chunk)

        started = False
        detail = f"Uploaded in {chunks_sent} chunk(s)"
        if start_print:
            self.hub.check_start()
            cmd_res = self.command(printer, "start_print", {"filename": safe_fn})
            started = bool(cmd_res.get("ok"))
            detail = f"{detail}; start_print={'ok' if started else 'failed'}"
        return {"ok": True, "driver": self.name, "filename": safe_fn, "chunks": chunks_sent, "print_started": started, "detail": detail}


class SnapmakerV1Driver(BaseDriver):
    """Snapmaker 2.0 / Artisan / J1 / J1s HTTP v1 driver (port 8080)."""

    name = "snapmaker_v1"
    default_port = 8080

    def _token(self, printer: dict[str, Any]) -> str:
        return str(printer.get("api_key") or printer.get("token") or "").strip()

    def poll(self, printer: dict[str, Any]) -> dict[str, Any]:
        base = _printer_base_url(printer, self.default_port)
        tok = self._token(printer)
        q = f"?token={urllib.parse.quote(tok)}" if tok else ""
        ok, code, txt = self.hub._http_call(f"{base}/api/v1/status{q}", method="GET", timeout=5.0, keep=str(printer["id"]))
        if not ok:
            raise OSError(f"Snapmaker v1 status failed (HTTP {code}): {txt[:140]}")
        obj = json.loads(txt) if txt.strip() else {}
        raw_st = _said(obj.get("status")).upper()
        st_map = {"RUNNING": "printing", "PAUSED": "paused", "PAUSING": "paused", "STOPPING": "printing", "IDLE": "idle", "STOPPED": "idle"}
        nozzle = _safe_float(obj.get("nozzleTemperature"))
        nozzle_t = _safe_float(obj.get("nozzleTargetTemperature"))
        toolheads: list[dict[str, Any]] = []
        if nozzle is not None:
            toolheads.append({"id": "T0", "temp": nozzle, "target": nozzle_t})
        if obj.get("nozzle1Temperature") is not None:
            toolheads.append(
                {
                    "id": "T1",
                    "temp": _safe_float(obj.get("nozzle1Temperature")),
                    "target": _safe_float(obj.get("nozzle1TargetTemperature")),
                }
            )
        prog = _safe_float(obj.get("progress"), 0.0) or 0.0
        if prog <= 1.0:
            prog = round(prog * 100.0, 1)
        telemetry = {
            "online": True,
            "state": st_map.get(raw_st, "idle"),
            "nozzle_temp": nozzle,
            "nozzle_target": nozzle_t,
            "bed_temp": _safe_float(obj.get("heatedBedTemperature")),
            "bed_target": _safe_float(obj.get("heatedBedTargetTemperature")),
            "chamber_temp": None,
            "toolheads": toolheads,
            "progress_pct": round(min(100.0, max(0.0, prog)), 1),
            "filename": str(obj.get("fileName") or "")[:180],
            "updated_at": int(time.time()),
            "error": "",
        }
        return _add_progress(telemetry, raw_st, obj.get("elapsedTime"), obj.get("remainingTime"))

    def command(self, printer: dict[str, Any], action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        base = _printer_base_url(printer, self.default_port)
        act = str(action or "").strip().lower()
        tok = self._token(printer)
        body = urllib.parse.urlencode({"token": tok}).encode("utf-8") if tok else b""
        hdrs = {"Content-Type": "application/x-www-form-urlencoded"}
        ep_map = {
            "connect": "/api/v1/connect",
            "pause": "/api/v1/pause",
            "resume": "/api/v1/resume",
            "cancel": "/api/v1/stop",
            "stop": "/api/v1/stop",
            "estop": "/api/v1/stop",
        }
        if act not in ep_map:
            raise ValueError(f"Unsupported Snapmaker v1 action '{act}'")
        ok, code, txt = self.hub._http_call(f"{base}{ep_map[act]}", method="POST", headers=hdrs, body=body, timeout=6.0)
        return {"ok": ok, "driver": self.name, "action": act, "status_code": code, "detail": scrub_text(txt, _printer_secrets(printer))[:200]}

    def upload(
        self,
        printer: dict[str, Any],
        filename: str,
        data: bytes | _StoredFile,
        *,
        start_print: bool = False,
    ) -> dict[str, Any]:
        safe_fn = printer_filename(filename)
        base = _printer_base_url(printer, self.default_port)
        tok = self._token(printer)
        q = f"?token={urllib.parse.quote(tok)}" if tok else ""
        fields = {"token": tok} if tok else {}
        ctype, body = _multipart_body(fields, [("file", safe_fn, data, "application/octet-stream")])
        ok, code, txt = self.hub._http_call(
            f"{base}/api/v1/upload{q}",
            method="POST",
            headers={"Content-Type": ctype},
            body=body,
            timeout=30.0,
        )
        started = False
        if ok and start_print:
            self.hub.check_start()
            s_body = urllib.parse.urlencode({"token": tok, "filename": safe_fn}).encode("utf-8")
            ok_s, _cs, _ts = self.hub._http_call(
                f"{base}/api/v1/start_print",
                method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=s_body,
                timeout=10.0,
            )
            started = ok_s
        return {
            "ok": ok,
            "driver": self.name,
            "filename": safe_fn,
            "print_started": started,
            "status_code": code,
            "detail": scrub_text(txt, _printer_secrets(printer))[:200],
        }


class FlashForgeDriver(BaseDriver):
    """FlashForge Adventurer 5M / 5M Pro / AD5X driver (TCP :8899 + HTTP :8898 upload)."""

    name = "flashforge"
    default_port = 8899

    def _tcp(self, printer: dict[str, Any], commands: list[str]) -> list[str]:
        host, port = _printer_host_port(printer, self.default_port)
        ok_h, err_h = is_host_safe(host, port, allow_public=self.hub.allow_public_urls, allow_loopback=self.hub.allow_loopback_urls)
        if not ok_h:
            raise ValueError(f"FlashForge target rejected by SSRF guard: {err_h}")
        if self.hub._tcp_line_override is not None:
            return self.hub._tcp_line_override(host, port, commands, 5.0)
        return _tcp_command_session_live(host, port, commands, timeout=5.0)

    def poll(self, printer: dict[str, Any]) -> dict[str, Any]:
        resps = self._tcp(printer, ["~M601 S1", "~M105", "~M27", "~M119"])
        combined_temps = resps[1] if len(resps) > 1 else ""
        combined_prog = resps[2] if len(resps) > 2 else ""
        combined_stat = resps[3] if len(resps) > 3 else ""
        temps = flashforge_parse_temps(combined_temps)
        prog = flashforge_parse_progress(combined_prog)
        state, fname = flashforge_parse_status(combined_stat)
        word = re.search(r"MachineStatus:[ \t]*([A-Z0-9_]+)", str(combined_stat or ""), flags=re.IGNORECASE)
        _said(word and word.group(1))
        layers = re.search(r"Layer:\s*(\d+)\s*/\s*(\d+)", str(combined_prog or ""), flags=re.IGNORECASE)
        telemetry = {
            "online": True,
            "state": state,
            "nozzle_temp": temps["nozzle_temp"],
            "nozzle_target": temps["nozzle_target"],
            "bed_temp": temps["bed_temp"],
            "bed_target": temps["bed_target"],
            "chamber_temp": None,
            "toolheads": [{"id": "T0", "temp": temps["nozzle_temp"], "target": temps["nozzle_target"]}]
            if temps["nozzle_temp"] is not None
            else [],
            "progress_pct": prog,
            "filename": fname,
            "layer": int(layers.group(1)) if layers else None,
            "total_layers": int(layers.group(2)) if layers else None,
            "updated_at": int(time.time()),
            "error": "",
        }
        return _add_progress(telemetry, word.group(1), None, None)

    def command(self, printer: dict[str, Any], action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        act = str(action or "").strip().lower()
        p = params or {}
        cmds: list[str] = ["~M601 S1"]
        if act == "pause":
            cmds.append("~M25")
        elif act == "resume":
            cmds.append("~M24")
        elif act == "cancel":
            cmds.append("~M26")
        elif act == "estop":
            cmds.append("~M112")
        elif act == "home":
            cmds.append("~G28")
        elif act == "preheat":
            if p.get("nozzle") is not None:
                cmds.append(f"~M104 S{_validate_temp(p['nozzle'], name='nozzle', max_c=MAX_NOZZLE_C)}")
            if p.get("bed") is not None:
                cmds.append(f"~M140 S{_validate_temp(p['bed'], name='bed', max_c=MAX_BED_C)}")
            if len(cmds) == 1:
                cmds.extend(["~M104 S200", "~M140 S60"])
        elif act == "gcode":
            line = validate_gcode_line(str(p.get("gcode") or p.get("line") or ""))
            cmds.append(f"~{line}")
        else:
            raise ValueError(f"Unsupported FlashForge action '{act}'")
        resps = self._tcp(printer, cmds)
        joined = "\n".join(str(r or "") for r in resps)
        low = joined.lower()
        ok = bool(resps) and ("ok" in low) and ("error" not in low) and ("fail" not in low)
        return {"ok": ok, "driver": self.name, "action": act, "detail": " | ".join(r.strip()[:80] for r in resps)[-200:]}

    def upload(
        self,
        printer: dict[str, Any],
        filename: str,
        data: bytes | _StoredFile,
        *,
        start_print: bool = False,
    ) -> dict[str, Any]:
        safe_fn = printer_filename(filename)
        host, _tcp_port = _printer_host_port(printer, self.default_port)
        up_port = int(printer.get("upload_port") or 8898)
        url_host = f"[{host}]" if (":" in host and not host.startswith("[")) else host
        ctype, body = _multipart_body(
            {},
            [("gcodeFile", safe_fn, data, "application/octet-stream")],
        )
        hdrs: dict[str, str] = {
            "Content-Type": ctype,
            "fileSize": str(len(data)),
            "fileName": safe_fn,
            "printNow": "true" if start_print else "false",
            "levelingBeforePrint": "false",
        }
        serial = str(printer.get("serial") or "").strip()
        check_code = str(printer.get("access_code") or printer.get("api_key") or "").strip()
        if serial:
            hdrs["serialNumber"] = serial
        if check_code:
            hdrs["checkCode"] = check_code
        ok, code, txt = self.hub._http_call(
            f"http://{url_host}:{up_port}/uploadGcode",
            method="POST",
            headers=hdrs,
            body=body,
            timeout=30.0,
        )
        if ok and txt.strip():
            try:
                robj = json.loads(txt)
                if isinstance(robj, dict):
                    if "code" in robj:
                        ok = (robj.get("code") == 0) and not isinstance(robj.get("code"), bool)
                    elif "ok" in robj:
                        ok = bool(robj.get("ok"))
                    elif robj.get("error"):
                        ok = False
            except ValueError:
                pass
        return {
            "ok": ok,
            "driver": self.name,
            "filename": safe_fn,
            "print_started": bool(start_print and ok),
            "status_code": code,
            "detail": scrub_text(txt, _printer_secrets(printer))[:200],
        }


class DuetRrfDriver(BaseDriver):
    """Duet 2/3 / RepRapFirmware HTTP driver (rr_connect, rr_model, rr_gcode, rr_upload)."""

    name = "duet_rrf"
    default_port = 80

    def __init__(self, hub: PrintFarmHub) -> None:
        super().__init__(hub)
        self._sess_lock = threading.Lock()
        # (address, password hash) -> session key, seconds it lasts unused, last use
        self._sessions: dict[tuple[str, str], tuple[str, float, float]] = {}
        self._files: dict[str, tuple[tuple[Any, ...], dict[str, Any]]] = {}  # the file each printer prints

    def forget(self, printer_id: str) -> None:
        super().forget(printer_id)
        self._files.pop(printer_id, None)

    def _ensure_session(self, printer: dict[str, Any], *, force_refresh: bool = False) -> dict[str, str]:
        pwd = str(printer.get("api_key") or printer.get("access_code") or "").strip()
        if not pwd:
            return {}
        base = _printer_base_url(printer, self.default_port)
        cache_key = (base, hashlib.sha256(pwd.encode("utf-8")).hexdigest()[:16])
        if not force_refresh:
            with self._sess_lock:
                cached = self._sessions.get(cache_key)
                # A session ends when it was not used for some seconds, 8 by default: as long as the time between two polls.
                if cached and time.monotonic() - cached[2] < cached[1]:
                    self._sessions[cache_key] = (cached[0], cached[1], time.monotonic())
                    return {"X-Session-Key": cached[0]}
        q_pwd = urllib.parse.quote(pwd, safe="")
        ok, code, txt = self.hub._http_call(
            f"{base}/rr_connect?password={q_pwd}&sessionKey=yes",
            method="GET",
            timeout=5.0,
        )
        if not ok:
            raise OSError(f"Duet RRF session auth failed (HTTP {code}): {scrub_text(txt, _printer_secrets(printer))[:120]}")
        sess_key = ""
        lasts = 8.0
        if txt.strip():
            try:
                robj = json.loads(txt)
                if isinstance(robj, dict):
                    err_code = robj.get("err")
                    if err_code not in (None, 0):
                        raise OSError(f"Duet RRF login rejected (err={err_code})")
                    if robj.get("sessionKey") is not None:
                        sess_key = str(robj["sessionKey"]).strip()
                    lasts = (_safe_float(robj.get("sessionTimeout")) or 8000.0) / 1000.0
            except ValueError:
                pass
        if sess_key:
            with self._sess_lock:
                if len(self._sessions) >= MAX_PRINTERS:
                    self._sessions.clear()
                self._sessions[cache_key] = (sess_key, max(1.0, lasts - 0.5), time.monotonic())
            return {"X-Session-Key": sess_key}
        return {}

    def _rrf_http(
        self,
        printer: dict[str, Any],
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: Any = b"",
        timeout: float = 6.0,
        keep: str = "",
    ) -> tuple[bool, int, str]:
        sess_hdrs = self._ensure_session(printer)
        req_hdrs = {**(headers or {}), **sess_hdrs}
        ok, code, txt = self.hub._http_call(url, method=method, headers=req_hdrs, body=body, timeout=timeout, keep=keep)
        if code in (401, 403) and (printer.get("api_key") or printer.get("access_code")):
            sess_hdrs = self._ensure_session(printer, force_refresh=True)
            req_hdrs = {**(headers or {}), **sess_hdrs}
            ok, code, txt = self.hub._http_call(url, method=method, headers=req_hdrs, body=body, timeout=timeout, keep=keep)
        return ok, code, txt

    def _file_details(self, printer: dict[str, Any], job: dict[str, Any], seqs: Any) -> dict[str, Any]:
        """Name and size of the file being printed. The answer to a poll has only what changes all the time, and a
        number ("seqs") that is another one when the rest of the job has changed."""
        if isinstance(job.get("file"), dict) and job["file"].get("fileName"):
            return dict(job["file"])
        pid = str(printer["id"])
        base = _printer_base_url(printer, self.default_port)
        key = (base, seqs.get("job") if isinstance(seqs, dict) else None)
        known = self._files.get(pid)
        if known is None or known[0] != key:
            ok, _code, txt = self._rrf_http(printer, f"{base}/rr_model?key=job&flags=d5vn", timeout=5.0, keep=pid)
            try:
                parsed = json.loads(txt) if ok else {}
            except ValueError:
                parsed = {}
            result = parsed.get("result") if isinstance(parsed, dict) else None
            details = result.get("file") if isinstance(result, dict) else None
            if not isinstance(details, dict):
                return {}
            known = (key, details)
            self._files[pid] = known
        return known[1]

    def poll(self, printer: dict[str, Any]) -> dict[str, Any]:
        base = _printer_base_url(printer, self.default_port)
        ok, code, txt = self._rrf_http(printer, f"{base}/rr_model?flags=d99fn", method="GET", timeout=5.0, keep=str(printer["id"]))
        if not ok:
            raise OSError(f"Duet RRF poll failed (HTTP {code}): {txt[:140]}")
        obj = json.loads(txt) if txt.strip() else {}
        res = obj.get("result") if isinstance(obj.get("result"), dict) else obj
        heat = res.get("heat") if isinstance(res.get("heat"), dict) else {}
        heaters = heat.get("heaters") if isinstance(heat.get("heaters"), list) else []
        bed_h = heaters[0] if len(heaters) > 0 and isinstance(heaters[0], dict) else {}
        toolheads: list[dict[str, Any]] = []
        for idx, h in enumerate(heaters[1:5]):
            if isinstance(h, dict):
                toolheads.append({"id": f"T{idx}", "temp": _safe_float(h.get("current")), "target": _safe_float(h.get("active"))})
        primary = toolheads[0] if toolheads else {"temp": None, "target": None}

        st_obj = res.get("state") if isinstance(res.get("state"), dict) else {}
        raw_st = _said(st_obj.get("status")).lower()
        job = res.get("job") if isinstance(res.get("job"), dict) else {}
        st_map = {
            "processing": "printing",
            "resuming": "printing",
            "cancelling": "printing",
            "pausing": "paused",
            "paused": "paused",
            "held": "paused",
            "halted": "failed",
        }
        if job.get("duration") is not None:  # also said outside of a print: a tool change, a macro, a move by hand
            st_map.update(changingtool="printing", busy="printing")
        state = st_map.get(raw_st, "idle")
        if state in {"printing", "paused"}:
            jfile = self._file_details(printer, job, res.get("seqs"))
        else:
            jfile = {}
            self._files.pop(str(printer["id"]), None)
        fsize = _safe_float(jfile.get("size"), 0.0) or 0.0
        fpos = _safe_float(job.get("filePosition"), 0.0) or 0.0
        prog = round(min(100.0, (fpos / fsize) * 100.0), 1) if fsize > 0 else 0.0
        tleft = job.get("timesLeft") if isinstance(job.get("timesLeft"), dict) else {}
        left = next((tleft[k] for k in ("slicer", "file", "filament") if tleft.get(k) is not None), None)
        telemetry = {
            "online": True,
            "state": state,
            "nozzle_temp": primary["temp"],
            "nozzle_target": primary["target"],
            "bed_temp": _safe_float(bed_h.get("current")),
            "bed_target": _safe_float(bed_h.get("active")),
            "chamber_temp": None,
            "toolheads": toolheads,
            "progress_pct": prog,
            "filename": str(jfile.get("fileName") or "")[:180],
            "layer": _safe_int(job.get("layer")),
            "updated_at": int(time.time()),
            "error": "",
        }
        return _add_progress(telemetry, raw_st, job.get("duration"), left)

    def command(self, printer: dict[str, Any], action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        base = _printer_base_url(printer, self.default_port)
        act = str(action or "").strip().lower()
        p = params or {}
        if act == "cancel":
            ok1, c1, _t1 = self._rrf_http(printer, f"{base}/rr_gcode?gcode={urllib.parse.quote('M25')}", method="GET", timeout=6.0)
            ok2, c2, t2 = self._rrf_http(printer, f"{base}/rr_gcode?gcode={urllib.parse.quote('M0')}", method="GET", timeout=6.0)
            return {
                "ok": bool(ok1 and ok2),
                "driver": self.name,
                "action": act,
                "status_code": c2 if ok1 else c1,
                "detail": f"M25:{c1} M0:{c2} {t2[:140]}".strip()[:200],
            }
        if act == "pause":
            gcode = "M25"
        elif act == "resume":
            gcode = "M24"
        elif act == "estop":
            gcode = "M112"
        elif act == "home":
            gcode = "G28"
        elif act == "preheat":
            nozzle = _validate_temp(p.get("nozzle", 200), name="nozzle", max_c=MAX_NOZZLE_C)
            bed = _validate_temp(p.get("bed", 60), name="bed", max_c=MAX_BED_C)
            gcode = f"M104 S{nozzle}\nM140 S{bed}"
        elif act == "gcode":
            gcode = validate_gcode_line(str(p.get("gcode") or p.get("line") or ""))
        else:
            raise ValueError(f"Unsupported Duet RRF action '{act}'")
        ok, code, txt = self._rrf_http(
            printer,
            f"{base}/rr_gcode?gcode={urllib.parse.quote(gcode)}",
            method="GET",
            timeout=6.0,
        )
        return {"ok": ok, "driver": self.name, "action": act, "status_code": code, "detail": txt[:200]}

    def upload(
        self,
        printer: dict[str, Any],
        filename: str,
        data: bytes | _StoredFile,
        *,
        start_print: bool = False,
    ) -> dict[str, Any]:
        safe_fn = printer_filename(filename)
        base = _printer_base_url(printer, self.default_port)
        dest = urllib.parse.quote(f"0:/gcodes/{safe_fn}", safe="/:")
        ok, code, txt = self._rrf_http(
            printer,
            f"{base}/rr_upload?name={dest}",
            method="POST",
            headers={"Content-Type": "application/octet-stream"},
            body=_UploadBody([data]),
            timeout=30.0,
        )
        try:
            answer = json.loads(txt) if ok else None
        except ValueError:
            answer = None
        if isinstance(answer, dict) and answer.get("err") not in (None, 0):  # no card or no room: said with HTTP 200
            ok = False
        started = False
        if ok and start_print:
            self.hub.check_start()
            cmd = urllib.parse.quote(f'M32 "0:/gcodes/{safe_fn}"')
            ok_s, _cs, _ts = self._rrf_http(printer, f"{base}/rr_gcode?gcode={cmd}", method="GET", timeout=6.0)
            started = ok_s
        return {"ok": ok, "driver": self.name, "filename": safe_fn, "print_started": started, "status_code": code, "detail": txt[:200]}


DRIVER_CLASSES: dict[str, type[BaseDriver]] = {
    "moonraker": MoonrakerDriver,
    "octoprint": OctoPrintDriver,
    "prusalink": PrusaLinkDriver,
    "bambu_lan": BambuLanDriver,
    "elegoo_sdcp": ElegooSdcpDriver,
    "snapmaker_v1": SnapmakerV1Driver,
    "flashforge": FlashForgeDriver,
    "duet_rrf": DuetRrfDriver,
}


# ---------------------------------------------------------------------------
# The hub's own look at the camera pictures (no AI model)
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Core Hub Orchestrator: Fleet, OrcaSlicer Gateway, Distributed AI & Integrations
# ---------------------------------------------------------------------------

_PRINTING_STATES = frozenset({"printing", "running", "heating", "active"})
_ACTIVE_STATES = _PRINTING_STATES | {"paused"}
# The printer's own word for its state (`raw_state`), where the driver gives it.
_BUSY_WORDS = frozenset(
    {"busy", "changingtool", "simulating", "starting", "resuming", "pausing", "held", "cancelling", "finishing", "stopping", "prepare", "slicing"}
)
_FREE_WORDS = frozenset(
    {"", "idle", "standby", "ready", "operational", "complete", "finish", "finished", "building_completed", "cancelled", "stopped"}
)
_START_STOPPED = "The start was stopped before the print began"
_SILENT_DRIVERS = frozenset({"duet_rrf", "snapmaker_v1", "flashforge"})  # "idle" after a good and after a bad end
OFFLINE_ALERT_SEC = 120.0  # a printer that prints and does not answer: Wi-Fi comes and goes, tell a person after this time
OFFLINE_GIVE_UP_SEC = 24 * 3600.0  # on top of the time the print still needed
START_GRACE_SEC = 180.0  # a printer may show its last print for a while after the hub started a new one
IDLE_CONFIRM_SEC = 5.0  # some printers say "idle" for a moment during a tool change or while they resume
CANCEL_VALID_SEC = 600.0
MAX_HISTORY_ITEMS = 1000
HISTORY_SPARE_LINES = 250  # the file is only written anew after so many more lines
MAX_SPOOL_BOOKINGS = 50  # that wait for Spoolman
_DONE_JOBS = frozenset({"finished", "cancelled", "failed", "unknown", "uploaded", "upload_failed"})
_GRAMS_PER_CM3 = {"PLA": 1.24, "PETG": 1.27, "TPU": 1.21, "ABS": 1.04, "ASA": 1.07, "NYLON": 1.14, "PC": 1.2, "OTHER": 1.24}
_MM2_OF_FILAMENT = math.pi * (1.75 / 2) ** 2


def _num(val: Any, default: float = 0.0, top: float = 1e9) -> float:
    """A number from a printer or a file, between 0 and `top`; anything else becomes the default."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    try:
        fv = float(val)
    except OverflowError:
        return default
    return min(fv, top) if math.isfinite(fv) and fv >= 0.0 else default


def _print_name(raw: Any) -> str:
    """The file name as a printer reports it, without its folder."""
    return str(raw or "").replace("\\", "/").rsplit("/", 1)[-1].strip()[:180]


def _name_stem(raw: Any) -> str:
    """The name as a printer has it, without the ending."""
    name = _plain_name(_print_name(raw))
    return next((name[: -len(ext)] for ext in ALLOWED_UPLOAD_EXTENSIONS if name.lower().endswith(ext)), name)


def _name_key(raw: Any) -> str:
    """To compare names: printers leave out the ending, or change its case."""
    return _name_stem(raw).lower()


def _first_num(telem: dict[str, Any], *keys: str) -> float | None:
    """The first of these values that the printer reports as a number."""
    for key in keys:
        val = _num(telem.get(key), -1.0, 60 * 86400.0)
        if val >= 0.0:
            return val
    return None


def _material_key(raw: Any) -> str:
    """PLA+ is PLA, but HIPS and PVA are not the same only because the hub has no name for them."""
    base = normalize_material(str(raw or ""))
    return base if base != "OTHER" else str(raw or "").strip().upper()[:24]


def _model_key(raw: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", re.sub(r"\s*\d+(\.\d+)?\s*(mm)?\s*nozzle.*$", "", str(raw or "").lower()))


def _printer_model_keys(printer: dict[str, Any]) -> set[str]:
    """The names a slicer may use for this printer. One preset stands for several: "Prusa MK4 / MK4S"."""
    brand, model = _model_key(printer.get("brand")), str(printer.get("model") or "")
    keys = {_model_key(x) for x in (model, *re.sub(r"\(.*?\)", "", model).split("/"))}
    keys |= {key[len(brand) :] if key.startswith(brand) else brand + key for key in keys}
    return (keys | {_model_key(printer.get("preset_id"))}) - {"", brand}


_KNOWN_MODELS = frozenset(key for x in PRINTER_PRESETS.values() if x["brand"] != "Generic" for key in _printer_model_keys({**x, "preset_id": x["id"]}))


@functools.lru_cache(maxsize=512)
def _made_for_another(brand: str, model: str, preset_id: str, made_for: str) -> bool:
    """Whether a file was sliced for a printer that the hub knows and that is not this one."""
    models = _printer_model_keys({"brand": brand, "model": model, "preset_id": preset_id})
    return _model_key(made_for) in _KNOWN_MODELS - models and bool(models & _KNOWN_MODELS)


def _other_model(printer: dict[str, Any] | None, job: dict[str, Any]) -> str:
    """The model this file was sliced for, if that is not the printer it is meant to run on."""
    meta = job.get("metadata") if isinstance(job.get("metadata"), dict) else {}
    made_for = str(meta.get("printer_model") or "")
    if printer is None or not made_for:
        return ""
    return made_for if _made_for_another(*(str(printer.get(k) or "") for k in ("brand", "model", "preset_id")), made_for) else ""


_HISTORY_FIELDS = (
    "id", "printer_id", "printer_name", "filename", "started_at", "ended_at", "duration_sec", "result",
    "material", "filament_grams", "cost", "source",
)


def _csv_cell(val: Any) -> Any:
    """A spreadsheet runs a text that begins like a formula; names come from printers and slicers."""
    return f"'{val}" if isinstance(val, str) and val.lstrip()[:1] in {"=", "+", "-", "@"} else val


ARRIVING_PIECE_BYTES = 64 * 1024
UPLOAD_HEAD_BYTES = 4 * 1024 * 1024  # slicers write pictures and settings at the start of a file
UPLOAD_TAIL_BYTES = 256 * 1024  # or at its end
MAX_THUMBNAILS = 300
_THUMBNAIL_TYPES = {"image/png": ".png", "image/jpeg": ".jpg"}


class _UploadToDisk:
    """Takes the body of an upload piece by piece and writes the file in it to the disk: a phone has little memory."""

    def __init__(self, folder: Path, content_type: str) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        self.fields: dict[str, str] = {}
        self.filename = ""
        self.size = 0
        self._hash = hashlib.sha256()
        self._content_type = content_type
        main, params = _parse_header_params(content_type)
        self._form = main == "multipart/form-data"
        boundary = params.get("boundary", "").strip()
        if self._form and not boundary:
            raise ValueError("Missing multipart boundary")
        self._mark = b"\n--" + boundary.encode("latin-1")
        self._rest = b"\n" if self._form else b""  # so that the first mark looks like the others
        self._part = "before"  # before, line, head, field, file, skip, end
        self._name = self._file_field = ""
        self._value = b""
        fd, name = tempfile.mkstemp(dir=str(folder), prefix=".upload.", suffix=".tmp")
        self.path = Path(name)
        self._out = os.fdopen(fd, "wb")

    @property
    def sha256(self) -> str:
        return self._hash.hexdigest()

    def write(self, piece: bytes) -> None:
        if not self._form:
            self._keep(piece)
            return
        self._rest += piece
        while self._part != "end" and self._step():
            pass
        if self._part == "end":
            self._rest = b""

    def _keep(self, data: bytes) -> None:
        self._out.write(data)
        self._hash.update(data)
        self.size += len(data)

    def _step(self) -> bool:
        """Use what can be used of the bytes at hand. False: more must come first."""
        if self._part == "line":  # what follows a mark: "--" at the very end, else a new line
            if self._rest[:2] == b"--":
                self._part = "end"
                return True
            line_end = self._rest.find(b"\n")
            if line_end == -1:
                if len(self._rest) > 1024:
                    raise ValueError("Malformed multipart body")
                return False
            self._rest = self._rest[line_end + 1 :]
            self._part = "head"
            return True
        if self._part == "head":
            ends = [(at, len(gap)) for gap in (b"\r\n\r\n", b"\n\n") for at in [self._rest.find(gap)] if at != -1]
            if not ends:
                if len(self._rest) > 16 * 1024:
                    raise ValueError("Malformed multipart body: the head of a part is too long")
                return False
            at, gap_len = min(ends)
            self._begin_part(self._rest[:at])
            self._rest = self._rest[at + gap_len :]
            return True
        at = self._rest.find(self._mark)
        if at == -1:  # the end of these bytes may be the beginning of a mark
            keep = len(self._mark)
            data, self._rest = self._rest[:-keep], self._rest[-keep:]
        else:
            data, self._rest = self._rest[:at], self._rest[at + len(self._mark) :]
            if data.endswith(b"\r"):
                data = data[:-1]
        if self._part == "file":
            self._keep(data)
        elif self._part == "field":
            self._value += data
            if len(self._value) > 64 * 1024:
                raise ValueError("A field of the upload is too long")
            if at != -1:
                self.fields[self._name] = self._value.decode("utf-8", errors="replace")
        if at != -1:
            self._part = "line"
        return at != -1

    def _begin_part(self, head: bytes) -> None:
        mark = self._mark[1:]
        fields, files = parse_multipart_form_data(self._content_type, b"\r\n".join((mark, head, b"", b"", mark + b"--")))
        self._part, self._value = "skip", b""
        for self._name in fields:
            self._part = "field"
        for name, item in files.items():
            if not self._file_field or (name == "file" and self._file_field != "file"):
                self._part, self._file_field, self.filename = "file", name, str(item["filename"])
                self._out.seek(0)
                self._out.truncate()
                self._hash, self.size = hashlib.sha256(), 0

    def finish(self) -> None:
        if self._form and self._part != "end":
            raise ValueError("The upload is cut off")
        if self._form and not self._file_field:
            raise ValueError("Missing multipart 'file' field")
        self._out.flush()
        os.fsync(self._out.fileno())
        self._out.close()

    def discard(self) -> None:
        """Nothing is left behind, unless the file was moved to its place."""
        for step in (self._out.close, self.path.unlink):  # closing writes the rest, which fails again on a full disk
            try:
                step()
            except OSError:
                pass


def _file_for_details(filename: str, path: Path) -> bytes | _StoredFile:
    """As much of a sliced file as its details need: the start and the end, but all of an archive."""
    stored = _StoredFile(path)
    if len(stored) <= UPLOAD_HEAD_BYTES + UPLOAD_TAIL_BYTES:
        return stored[:]
    if filename.lower().endswith(".3mf") or stored[:4] == b"PK\x03\x04":
        return stored
    return stored[:UPLOAD_HEAD_BYTES] + stored[-UPLOAD_TAIL_BYTES:]


def _digest_of(kind: str, data: bytes | _StoredFile) -> str:
    digest = hashlib.new(kind)
    for start in range(0, len(data), UPLOAD_PIECE_BYTES):
        digest.update(data[start : start + UPLOAD_PIECE_BYTES])
    return digest.hexdigest()


def _in_words(seconds: float) -> str:
    minutes = int(seconds // 60)
    return f"{minutes // 60} h {minutes % 60} min" if minutes >= 60 else f"{minutes} min"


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


class _AiPhoneLink:
    """How it went with one AI phone since the hub started. Not saved."""

    def __init__(self) -> None:
        self.turn = threading.Lock()  # one picture at a time, to not flood a phone that runs a large model
        self.rest_until = 0.0
        self.failures = 0
        self.proven = False  # its last answer was a good one
        self.plain = False  # it does not know how to be bound to an answer format


class _PrintCheck:
    """What the picture checks remember about one print. Not saved."""

    def __init__(self, print_id: str) -> None:
        self.print_id = print_id
        self.due = 0.0
        self.calm = 0
        self.no_answer = 0
        self.dark = 0
        self.digest = b""
        self.same = 0
        self.same_since = 0.0
        self.told: set[str] = set()
        self.alerted_at = -math.inf


class _SnapshotTurn:
    """One fetch at a time from one camera, and how the last one failed."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.failed_at = -math.inf
        self.error = ""


class PrintFarmHub:
    """Thread-safe Multi-Vendor 3D Print Farm Hub, OrcaSlicer Gateway & Distributed AI Orchestrator."""

    def __init__(
        self,
        *,
        data_dir: Path | None = None,
        auto_pause: bool = False,
        streak_threshold: int = 3,
        score_threshold: float = 0.65,
        poll_interval_sec: float = 8.0,
        ai_check_interval_sec: float = 15.0,
        allow_public_urls: bool = False,
        allow_loopback_urls: bool = False,
        ai_vision_workers: str = "",
        ai_vision_token: str = "",
        ai_watcher_token: str = "",
        air_quality_hub_url: str = "",
        air_quality_hub_token: str = "",
        spoolman_url: str = "",
        go2rtc_url: str = "",
        go2rtc_username: str = "phonecluster",
        go2rtc_password: str = "",
        ai_supervisor_url: str = "",
        ai_supervisor_model: str = "local-model",
        alert_webhook_url: str = "",
        mqtt_host: str = "",
        mqtt_port: int = 1883,
        mqtt_username: str = "",
        mqtt_password: str = "",
        ha_mqtt_discovery: bool = True,
        services_env: str | None = None,
        http_client_fn: Callable[[str, str, dict[str, str], bytes, float], tuple[int, str]] | None = None,
        http_bytes_fn: Callable[[str, str, dict[str, str], bytes, float], tuple[int, bytes, str]] | None = None,
        bambu_mqtt_fn: Callable[[dict[str, Any], str, dict[str, Any]], dict[str, Any]] | None = None,
        bambu_ftps_fn: Callable[[dict[str, Any], str, bytes], dict[str, Any]] | None = None,
        sdcp_ws_fn: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None = None,
        tcp_line_fn: Callable[[str, int, list[str], float], list[str]] | None = None,
    ) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else None
        self.auto_pause = bool(auto_pause)
        self.streak_threshold = max(1, int(streak_threshold))
        self.score_threshold = max(0.1, min(0.99, float(score_threshold)))
        self.poll_interval_sec = max(1.0, float(poll_interval_sec))
        self.ai_check_interval_sec = max(2.0, float(ai_check_interval_sec))
        self.allow_public_urls = bool(allow_public_urls)
        self.allow_loopback_urls = bool(allow_loopback_urls)

        self.ai_vision_token = resolve_api_token(ai_vision_token, env_key="AI_VISION_TOKEN")
        self.ai_watcher_token = resolve_api_token(ai_watcher_token, env_key="AI_WATCHER_TOKEN")
        self.air_quality_hub_url = discover_service_url(air_quality_hub_url, _AIR_HUB_SERVICE_KEYS, services_env=services_env)
        self.air_quality_hub_token = resolve_api_token(air_quality_hub_token, env_key="AIR_QUALITY_HUB_TOKEN")
        self.spoolman_url = discover_service_url(spoolman_url, _SPOOLMAN_SERVICE_KEYS, services_env=services_env)
        self.go2rtc_url = discover_service_url(go2rtc_url, _GO2RTC_SERVICE_KEYS, services_env=services_env)
        self.go2rtc_username = str(go2rtc_username or "phonecluster").strip() or "phonecluster"
        self.go2rtc_password = resolve_api_token(go2rtc_password, env_key="GO2RTC_PASSWORD")
        self.ai_supervisor_url = str(ai_supervisor_url or "").strip().rstrip("/")
        self.ai_supervisor_model = str(ai_supervisor_model or "local-model").strip()
        self.alert_webhook_url = str(alert_webhook_url or "").strip()

        raw_mh = str(mqtt_host or "").strip()
        self.mqtt_host = raw_mh if (raw_mh and not raw_mh.startswith("-") and _MQTT_HOST_RE.fullmatch(raw_mh)) else ""
        self.mqtt_port = max(1, min(65535, int(mqtt_port)))
        self.mqtt_username = str(mqtt_username or "").strip()
        self.mqtt_password = str(mqtt_password or "")

        # Injectable transport hooks for deterministic offline unit tests
        self._http_client_override = http_client_fn
        self._http_bytes_override = http_bytes_fn
        self._bambu_mqtt_override = bambu_mqtt_fn
        self._bambu_ftps_override = bambu_ftps_fn
        self._sdcp_ws_override = sdcp_ws_fn
        self._tcp_line_override = tcp_line_fn

        self._kept_connections = _KeptConnections()
        self._digest_lock = threading.Lock()
        self._digest_logins: collections.OrderedDict[tuple[str, ...], list[Any]] = collections.OrderedDict()
        self.drivers: dict[str, BaseDriver] = {name: cls(self) for name, cls in DRIVER_CLASSES.items()}

        self._lock = threading.RLock()
        self._hub_push_lock = threading.Lock()
        self.printers: dict[str, dict[str, Any]] = {}
        self.queue: list[dict[str, Any]] = []
        self.ai_workers: dict[str, dict[str, Any]] = {}
        self._picture_watch = PictureWatch()
        self._ai_checks: dict[str, _PrintCheck] = {}
        self._ai_links: dict[str, _AiPhoneLink] = {}
        self._snapshot_cache: dict[str, tuple[float, bytes, str]] = {}
        self._snapshot_turns: dict[str, _SnapshotTurn] = {}
        self.alerts: collections.deque[dict[str, Any]] = collections.deque(maxlen=150)
        self.ai_history: collections.deque[dict[str, Any]] = collections.deque(maxlen=200)
        self.material_grams: dict[str, float] = {m: 0.0 for m in _CANONICAL_MATERIALS}
        self._last_fleet_summary: dict[str, Any] = {
            "online_count": 0,
            "printing_count": 0,
            "paused_or_failed": 0,
            "active_materials": [],
        }
        self._last_hub_push_result = ""
        self._next_air_push = 0.0
        self._last_batch_alert: dict[str, Any] | None = None
        self._last_ai_briefing: dict[str, Any] | None = None
        self.pause_triggered_count = 0

        self._stop = threading.Event()
        self._poll_slots = threading.BoundedSemaphore(PARALLEL_POLLS)
        self._ai_slots = threading.BoundedSemaphore(PARALLEL_AI_CHECKS)
        self._starting_jobs: set[str] = set()
        self._starting_printers: set[str] = set()
        self._stoppable: dict[str, str] = {}  # printers whose start can still be called off -> "cancel", "stop" or "estop" if it was
        self._sending = threading.local()
        self._poll_thread: threading.Thread | None = None
        self._ai_thread: threading.Thread | None = None
        self._poll_wake = threading.Event()
        self._polled_at: dict[str, float] = {}
        self._poll_soon: dict[str, float] = {}
        self._quiet_since: dict[str, tuple[str, float]] = {}
        self._watched_until = 0.0

        self.prints: dict[str, dict[str, Any]] = {}  # the print each printer works on, by printer
        self.printer_state: dict[str, dict[str, Any]] = {}  # bed and counters, by printer
        self.history: collections.deque[dict[str, Any]] = collections.deque(maxlen=MAX_HISTORY_ITEMS)
        self.spool_bookings: list[dict[str, Any]] = []  # what Spoolman has not been told yet
        self.settings: dict[str, Any] = {"currency": "EUR", "price_per_kg": {}, "price_per_kwh": 0.0}
        self._history_lines = 0
        self._live: dict[str, dict[str, float]] = {}  # when a printer was last seen; not worth a write to the disk
        self._poll_number = 0
        self._batch_running = False
        self._spool_turn = threading.Lock()
        self._spool_retry_at = 0.0
        self._spool_wait_sec = 60.0

        self._load_state()
        self._outbox = _AlertOutbox(self)
        self._mqtt = _MqttLink(self, discovery=ha_mqtt_discovery)
        self._load_prints()
        if self.data_dir is not None:
            for path in (self.data_dir / "uploads" / "_incoming").glob("*"):  # from before a power cut
                try:
                    path.unlink()
                except OSError:
                    pass
        for entry in discover_service_entries(ai_vision_workers, _AI_WORKER_SERVICE_KEYS, services_env=services_env):
            try:
                worker_payload: dict[str, Any] = {
                    "url": entry["url"],
                    "kind": entry["kind"],
                    "source": "auto-discovered",
                }
                if entry.get("api_key"):
                    worker_payload["api_key"] = entry["api_key"]
                self.register_ai_worker(worker_payload, persist=False)
            except ValueError:
                pass

    # ------------------------------------------------------------------
    # State Persistence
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
        q_file = self.data_dir / "queue.json"
        if q_file.is_file():
            try:
                raw_q = json.loads(q_file.read_text(encoding="utf-8"))
                if isinstance(raw_q, list):
                    self.queue = [x for x in raw_q if isinstance(x, dict)][:MAX_QUEUE_ITEMS]
            except (OSError, ValueError) as exc:
                _keep_damaged(q_file, exc)
        w_file = self.data_dir / "ai_workers.json"
        if w_file.is_file():
            try:
                raw_w = json.loads(w_file.read_text(encoding="utf-8"))
                if isinstance(raw_w, dict):
                    self.ai_workers = {str(k): v for k, v in raw_w.items() if isinstance(v, dict)}
            except (OSError, ValueError) as exc:
                _keep_damaged(w_file, exc)
        s_file = self.data_dir / "hub_state.json"
        if s_file.is_file():
            try:
                raw_s = json.loads(s_file.read_text(encoding="utf-8"))
                if isinstance(raw_s, dict):
                    self._load_tracking(raw_s)
                if isinstance(raw_s, dict) and isinstance(raw_s.get("material_grams"), dict):
                    for m in _CANONICAL_MATERIALS:
                        v = raw_s["material_grams"].get(m)
                        if v is not None and not isinstance(v, bool):
                            fv = float(v)
                            if math.isfinite(fv) and fv >= 0.0:
                                self.material_grams[m] = fv
            except (OSError, ValueError, TypeError) as exc:
                _keep_damaged(s_file, exc)

    def _save_printers_locked(self, without: str = "") -> None:
        if self.data_dir is None:
            return
        _atomic_write_json(self.data_dir / "printers.json", {k: v for k, v in self.printers.items() if k != without}, mode=0o600)

    def _save_queue_locked(self) -> None:
        if self.data_dir is None:
            return
        _atomic_write_json(self.data_dir / "queue.json", self.queue, mode=0o644)

    def _change_queue_locked(self, new: list[dict[str, Any]]) -> None:
        """What could not be saved did not happen: else a job would be there although an error was answered."""
        old, self.queue = self.queue, new
        try:
            self._save_queue_locked()
        except OSError:
            self.queue = old
            raise

    def _add_job_locked(self, job: dict[str, Any]) -> None:
        self._change_queue_locked([*self._queue_with_room_locked(), job])

    def _save_workers_locked(self) -> None:
        if self.data_dir is None:
            return
        _atomic_write_json(self.data_dir / "ai_workers.json", self.ai_workers, mode=0o600)

    def _save_hub_state_locked(self) -> None:
        if self.data_dir is None:
            return
        # One file, so that a power cut never leaves a print that is booked but still open, or the other way round.
        _atomic_write_json(
            self.data_dir / "hub_state.json",
            {
                "material_grams": self.material_grams,
                "prints": self.prints,
                "printer_state": self.printer_state,
                "spool_bookings": self.spool_bookings,
            },
            mode=0o644,
        )

    def _save_tracking_locked(self, *, queue: bool = False) -> None:
        """A full disk must not stop the hub from following the printers."""
        try:
            self._save_hub_state_locked()
            if queue:
                self._save_queue_locked()
        except OSError as exc:
            print(f"WARN: the state of the prints could not be saved: {exc}", flush=True)

    def _load_tracking(self, raw: dict[str, Any]) -> None:
        for pid, job in (raw.get("prints") if isinstance(raw.get("prints"), dict) else {}).items():
            if pid in self.printers and isinstance(job, dict) and job.get("id") and _num(job.get("started_at"), top=1e11) > 0:
                self.prints[pid] = {
                    **{k: str(job.get(k) or "") for k in ("id", "job_id", "filename", "seen_name", "material", "source", "thumb")},
                    **{k: _num(job.get(k)) for k in ("grams", "progress", "used_mm", "elapsed")},
                    **{k: _num(job.get(k), top=1e11) for k in ("started_at", "seen_at", "cancel_at")},
                    **{k: bool(job.get(k)) for k in ("confirmed", "offline_alerted", "was_away")},
                    "remaining": None if job.get("remaining") is None else _num(job.get("remaining")),
                }
        for pid, state in (raw.get("printer_state") if isinstance(raw.get("printer_state"), dict) else {}).items():
            if pid in self.printers and isinstance(state, dict):
                self.printer_state[pid] = {
                    "bed_clear": state.get("bed_clear") is not False,
                    "last_print_id": str(state.get("last_print_id") or ""),
                    "prints": int(_num(state.get("prints"))),
                    "hours": _num(state.get("hours")),
                    "serviced_at_hours": _num(state.get("serviced_at_hours")),
                    "service_alerted": bool(state.get("service_alerted")),
                }
        waiting = raw.get("spool_bookings")
        for item in waiting if isinstance(waiting, list) else []:
            if isinstance(item, dict) and _num(item.get("spool_id")) >= 1 and _num(item.get("grams")) > 0:
                before = item.get("before")
                self.spool_bookings.append(
                    {
                        "spool_id": int(item["spool_id"]),
                        "grams": _num(item["grams"]),
                        "before": None if before is None else _num(before),
                        "tries": int(_num(item.get("tries"))),
                    }
                )

    def _load_prints(self) -> None:
        """Read the history and bring the open prints and the queue in line with it after a restart."""
        if self.data_dir is None:
            return
        s_file = self.data_dir / "settings.json"
        if s_file.is_file():
            try:
                self.settings = self._clean_settings(json.loads(s_file.read_text(encoding="utf-8")))
            except (OSError, ValueError) as exc:
                _keep_damaged(s_file, exc)
        path = self.data_dir / "history.jsonl"
        if path.is_file():
            damaged = False
            try:
                lines = path.read_bytes().splitlines()
            except OSError as exc:
                print(f"WARN: the print history cannot be read: {exc}", flush=True)
                lines = []
            for line in lines:
                try:
                    rec = json.loads(line)
                except (ValueError, RecursionError):
                    rec = None
                if isinstance(rec, dict) and rec.get("id"):
                    self.history.append(self._clean_history_record(rec))
                elif line.strip():
                    damaged = True
            self._history_lines = len(lines)
            if damaged:
                _keep_damaged(path, "some lines are no JSON; the others are used")
                self._rewrite_history_locked()
        ended = {rec["id"]: rec for rec in self.history}
        changed = False
        for pid, job in list(self.prints.items()):
            if job["id"] in ended:  # the power went away between the two writes at the end of a print
                self._settle_print_locked(pid, job, ended[job["id"]])
                changed = True
        results = {rec["job_id"]: rec["result"] for rec in self.history if rec["job_id"]}
        running = {job["job_id"] for job in self.prints.values() if job["job_id"]}
        for item in self.queue:
            jid = str(item.get("id") or "")
            # Still waiting, but sent to a printer: the hub stopped during the start. It may have been printed, so it must not
            # start by itself again.
            seen = item.get("status") == "printing" or (item.get("status") == "queued" and item.get("tried_on"))
            wanted = "printing" if jid in running else results.get(jid, "unknown") if seen else item.get("status")
            if wanted != item.get("status"):
                item["status"] = wanted
                changed = True
        self._batch_running = any(job["confirmed"] for job in self.prints.values())
        if changed:
            self._save_tracking_locked(queue=True)

    @staticmethod
    def _clean_history_record(rec: dict[str, Any]) -> dict[str, Any]:
        result = str(rec.get("result") or "")
        return {
            **{k: str(rec.get(k) or "")[:200] for k in ("id", "job_id", "printer_id", "printer_name", "filename", "material", "source", "thumb")},
            "result": result if result in {"finished", "cancelled", "failed"} else "unknown",
            "started_at": int(_num(rec.get("started_at"), top=1e11)),
            "ended_at": int(_num(rec.get("ended_at"), top=1e11)),
            "duration_sec": int(_num(rec.get("duration_sec"))),
            "filament_grams": round(_num(rec.get("filament_grams")), 2),
            "cost": round(_num(rec.get("cost")), 2),
        }

    def _rewrite_history_locked(self) -> None:
        assert self.data_dir is not None
        raw = b"".join(json.dumps(rec).encode("utf-8") + b"\n" for rec in self.history)
        try:
            _atomic_write_bytes(self.data_dir / "history.jsonl", raw, mode=0o644)
            self._history_lines = len(self.history)
        except OSError as exc:
            print(f"WARN: the print history could not be saved: {exc}", flush=True)

    def _append_history_locked(self, rec: dict[str, Any]) -> None:
        self.history.append(rec)
        if self.data_dir is None:
            return
        path = self.data_dir / "history.jsonl"
        if self._history_lines >= MAX_HISTORY_ITEMS + HISTORY_SPARE_LINES:
            self._rewrite_history_locked()
            return
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            with path.open("ab+") as fh:
                if fh.tell() > 0:
                    fh.seek(-1, os.SEEK_END)
                    if fh.read(1) != b"\n":  # the last line was cut off by a power cut
                        fh.write(b"\n")
                fh.write(json.dumps(rec).encode("utf-8") + b"\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._history_lines += 1
        except OSError as exc:
            print(f"WARN: the print history could not be saved: {exc}", flush=True)

    # ------------------------------------------------------------------
    # Low-Level SSRF-Guarded HTTP & MQTT Transport
    # ------------------------------------------------------------------

    def _http_call(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: Any = b"",
        timeout: float = 6.0,
        max_bytes: int = MAX_RESP_BYTES,
        digest_user: str = "",
        digest_pass: str = "",
        keep: str = "",
    ) -> tuple[bool, int, str]:
        """One request. `keep` is the printer whose connection stays open for its next poll: only for a GET that changes
        nothing on the printer, because it is sent a second time when the kept connection turns out to be closed."""
        if method != "GET" or self._http_client_override is not None:
            keep = ""
        if not keep:  # else checked for each new connection
            ok_u, err_u = is_url_safe(
                url,
                allow_public=self.allow_public_urls,
                allow_loopback=self.allow_loopback_urls,
            )
            if not ok_u:
                return False, 0, f"SSRF blocked: {err_u}"
        try:
            clean_url, basic_hdr = split_basic_auth(url)
        except ValueError:
            return False, 0, "SSRF blocked: invalid URL syntax"
        hdrs = dict(headers or {})
        if basic_hdr and "Authorization" not in hdrs:
            hdrs["Authorization"] = basic_hdr
        if isinstance(body, _UploadBody):
            hdrs["Content-Length"] = str(len(body))
            body.check = self.check_start
        extra_sec = (digest_pass,) if digest_pass else ()
        if self._http_client_override is not None:
            try:
                raw_body = bytes(body) if isinstance(body, _UploadBody) else body
                code, txt = self._http_client_override(method, clean_url, hdrs, raw_body, timeout)
                return (200 <= int(code) < 300), int(code), str(txt)
            except Exception as exc:
                return False, 0, scrub_text(str(exc), extra_sec)[:200]

        def _do_open(req_hdrs: dict[str, str]) -> tuple[int, list[str], bytes]:
            if keep:
                return self._kept_get(keep, clean_url, req_hdrs, timeout, max_bytes)
            req = urllib.request.Request(
                clean_url,
                data=body if method not in {"GET", "HEAD"} else None,
                headers=req_hdrs,
                method=method,
            )
            try:
                with _DIRECT_HTTP_OPENER.open(req, timeout=timeout) as resp:
                    return int(resp.status), [], resp.read(max_bytes)
            except urllib.error.HTTPError as exc:
                with exc:
                    try:
                        err_body = exc.read(2048)
                    except (http.client.HTTPException, OSError, ValueError):
                        err_body = str(exc).encode("utf-8")
                    return int(exc.code), (exc.headers.get_all("WWW-Authenticate") if exc.headers else None) or [], err_body

        try:
            may_login = bool(digest_user and digest_pass and "Authorization" not in hdrs)
            login = self._digest_header(method, clean_url, digest_user, digest_pass) if may_login else ""
            code, www_auths, raw = _do_open({**hdrs, "Authorization": login} if login else hdrs)
            challenge = next((h for h in www_auths if "digest " in h.lower()), "")
            if code == 401 and challenge and digest_user and digest_pass:  # refused, so nothing was done yet
                login = self._digest_header(method, clean_url, digest_user, digest_pass, challenge)
                code, www_auths, raw = _do_open({**hdrs, "Authorization": login})
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            return False, 0, scrub_text(str(exc), extra_sec)[:200]
        txt = raw.decode("utf-8", errors="replace")
        if 200 <= code < 300:
            return True, code, txt
        return False, code, scrub_text(txt[:2048], extra_sec)[:200]

    def _digest_header(self, method: str, url: str, user: str, password: str, challenge: str = "") -> str:
        """The digest login for a request. Without a new `challenge` the server's last one is used again, counted up;
        "" if there is none yet."""
        parsed = urllib.parse.urlsplit(url)
        who = (parsed.scheme, parsed.netloc, user, hashlib.sha256(password.encode("utf-8")).hexdigest())
        with self._digest_lock:
            if challenge:
                self._digest_logins[who] = [challenge, 0]
                while len(self._digest_logins) > MAX_PRINTERS:
                    self._digest_logins.popitem(last=False)
            known = self._digest_logins.get(who)
            if known is None:
                return ""
            known[1] += 1
            last_challenge, count = known
        uri = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        return build_digest_auth_header(method, uri, user, password, last_challenge, nc=count)

    def _kept_get(self, printer_id: str, url: str, headers: dict[str, str], timeout: float, max_bytes: int) -> tuple[int, list[str], bytes]:
        """GET over the printer's open connection, or over a new one that stays open if the printer allows it."""
        parts = urllib.parse.urlsplit(url)
        target = (parts.scheme.lower(), parts.netloc, self.allow_public_urls, self.allow_loopback_urls)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        ticket, conn = self._kept_connections.take(printer_id, target)
        reused = conn is not None
        usable = False
        try:
            while True:
                try:
                    if conn is None:
                        conn = self._open_checked(url, timeout)
                    conn.sock.settimeout(timeout)
                    conn.request("GET", path, headers={"User-Agent": "PhoneCluster-PrintFarmHub/1.0", "Connection": "keep-alive", **headers})
                    resp = conn.getresponse()
                    if resp.status in {301, 302, 303, 307, 308}:
                        raise OSError(f"HTTP redirect blocked by SSRF guard ({resp.status})")
                    raw = resp.read(max_bytes)
                    usable = resp.isclosed() and not resp.will_close  # isclosed: the whole answer was read
                    return int(resp.status), resp.headers.get_all("WWW-Authenticate") or [], raw
                except (http.client.HTTPException, OSError):
                    if not reused:
                        raise
                    # Printers close a connection that was idle for too long, or were restarted: once more on a new one.
                    reused = False
                    if conn is not None:
                        conn.close()
                    conn = None
        finally:
            if conn is not None and not usable:
                conn.close()
            self._kept_connections.give_back(printer_id, ticket, target, conn if usable else None)

    def _open_checked(self, url: str, timeout: float) -> http.client.HTTPConnection:
        ok_u, err_u = is_url_safe(url, allow_public=self.allow_public_urls, allow_loopback=self.allow_loopback_urls)
        if not ok_u:
            raise ValueError(f"SSRF blocked: {err_u}")
        parts = urllib.parse.urlsplit(url)
        kind = http.client.HTTPSConnection if parts.scheme.lower() == "https" else http.client.HTTPConnection
        conn = kind(str(parts.hostname), parts.port or kind.default_port, timeout=timeout)
        conn.response_class = _LimitedResponse
        conn.auto_open = 0  # it must never connect by itself, without these checks
        try:
            conn.connect()
            # The name may have led elsewhere by now: this is the address that everything on this connection goes to.
            peer = conn.sock.getpeername()
            ok_h, err_h = is_host_safe(peer[0], peer[1], allow_public=self.allow_public_urls, allow_loopback=self.allow_loopback_urls)
            if not ok_h:
                raise ValueError(f"SSRF blocked: {err_h}")
        except BaseException:
            conn.close()
            raise
        return conn

    def _http_fetch_bytes(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 8.0,
        max_bytes: int = MAX_SNAPSHOT_BYTES,
        digest_user: str = "",
        digest_pass: str = "",
    ) -> tuple[bytes, str]:
        ok_u, err_u = is_url_safe(
            url,
            allow_public=self.allow_public_urls,
            allow_loopback=self.allow_loopback_urls,
        )
        if not ok_u:
            raise ValueError(f"Camera URL rejected by SSRF guard: {err_u}")
        clean_url, basic_hdr = split_basic_auth(url)
        hdrs = {"User-Agent": "PhoneCluster-PrintFarmHub/1.0", **(headers or {})}
        if basic_hdr and "Authorization" not in hdrs:
            hdrs["Authorization"] = basic_hdr

        if self._http_bytes_override is not None:
            code, raw, ctype = self._http_bytes_override("GET", clean_url, hdrs, b"", timeout)
            if not (200 <= int(code) < 300):
                raise OSError(f"Snapshot fetch failed (HTTP {code})")
            raw_ct = str(ctype or "image/jpeg")
            if "multipart/x-mixed-replace" in raw_ct.lower():
                bounded = raw[:max_bytes]
                soi = bounded.find(b"\xff\xd8")
                eoi = bounded.find(b"\xff\xd9", soi + 2) if soi != -1 else -1
                if soi == -1 or eoi == -1:
                    raise ValueError("No complete JPEG frame found in MJPEG stream")
                return bounded[soi : eoi + 2], "image/jpeg"
            if len(raw) > max_bytes:
                raise ValueError("Snapshot exceeds 4 MB limit")
            return raw, raw_ct.split(";", 1)[0].strip() or "image/jpeg"

        def _read_resp(resp: Any) -> tuple[bytes, str]:
            raw_ctype = str(resp.headers.get("Content-Type") or "image/jpeg")
            if "multipart/x-mixed-replace" in raw_ctype.lower():
                buf = bytearray()
                soi = -1
                while len(buf) < max_bytes:
                    chunk = resp.read(min(8192, max_bytes - len(buf)))
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if soi == -1:
                        soi = buf.find(b"\xff\xd8")
                    if soi != -1:
                        eoi = buf.find(b"\xff\xd9", soi + 2)
                        if eoi != -1:
                            return bytes(buf[soi : eoi + 2]), "image/jpeg"
                raise ValueError("No complete JPEG frame found in MJPEG stream within limit")
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError("Snapshot exceeds 4 MB limit")
            ctype = raw_ctype.split(";", 1)[0].strip() or "image/jpeg"
            return raw, ctype

        def _open_once(req_hdrs: dict[str, str]) -> tuple[bytes, str]:
            req = urllib.request.Request(clean_url, headers=req_hdrs, method="GET")
            with _DIRECT_HTTP_OPENER.open(req, timeout=timeout) as resp:
                return _read_resp(resp)

        try:
            return _open_once(hdrs)
        except urllib.error.HTTPError as exc:
            www_auths = exc.headers.get_all("WWW-Authenticate") if exc.headers else []
            digest_chal = next((h for h in (www_auths or []) if "digest " in h.lower()), "")
            if int(exc.code) == 401 and digest_chal and digest_user and digest_pass:
                try:
                    exc.close()
                except Exception:
                    pass
                parsed = urllib.parse.urlsplit(clean_url)
                uri = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
                auth_hdr = build_digest_auth_header("GET", uri, digest_user, digest_pass, digest_chal, nc=1)
                hdrs2 = dict(hdrs)
                hdrs2["Authorization"] = auth_hdr
                return _open_once(hdrs2)
            try:
                exc.close()
            except Exception:
                pass
            raise

    def _emit_alert(
        self,
        kind: str,
        message: str,
        extra: dict[str, Any] | None = None,
        *,
        webhook_url: str = "",
    ) -> dict[str, Any]:
        """List an alert and hand it to the threads that deliver it: the printers' polls do not wait for that."""
        rec = {
            "ts": int(time.time()),
            "kind": kind,
            "message": redact_url(message),
            **redact_secrets(extra or {}),
        }
        if self._outbox.add(rec, webhook_url or self.alert_webhook_url):
            self._mqtt.alert(rec)
        return rec

    # ------------------------------------------------------------------
    # Fleet Summary, Air Quality Hub Sync & Batch Safe-To-Enter
    # ------------------------------------------------------------------

    def _compute_fleet_summary_locked(self) -> dict[str, Any]:
        online = 0
        printing = 0
        paused_failed = 0
        materials: set[str] = set()
        for pid, p in self.printers.items():
            telem = p.get("telemetry") if isinstance(p.get("telemetry"), dict) else {}
            st = str(telem.get("state") or p.get("state") or "offline").strip().lower()
            if st == "offline" and pid in self.prints:
                st = "printing"  # out of reach, which does not stop a print: the fans must go on
                telem = {"online": False}
            is_online = bool(telem.get("online", st != "offline"))
            if is_online and st != "offline":
                online += 1
            if st in _PRINTING_STATES:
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

    def _push_fleet_to_air_hub(self) -> str:
        if not self.air_quality_hub_url:
            return "not-configured"
        with self._hub_push_lock:
            with self._lock:
                latest_summary = {**self._last_fleet_summary, "repeat_sec": AIR_HUB_REPEAT_SEC}
            hdrs = {"Content-Type": "application/json"}
            if self.air_quality_hub_token:
                hdrs["Authorization"] = f"Bearer {self.air_quality_hub_token}"
            ok, code, txt = self._http_call(
                f"{self.air_quality_hub_url}/api/fleet",
                method="POST",
                headers=hdrs,
                body=json.dumps(latest_summary).encode("utf-8"),
                timeout=4.0,
            )
            res = f"HTTP {code}" if ok else f"err({txt[:120]})"
            with self._lock:
                self._last_hub_push_result = res
            return res

    def _check_batch_finished_air_safety(self) -> dict[str, Any]:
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
                raise ValueError("malformed air hub response")
            # A missing value or "not a number" is no measurement: it must not lose this alert or break the status page.
            target_pct = int(hub_st.get("target_pct", hub_st.get("recommended_fan_duty_pct", 100)))
            severity = float(hub_st.get("severity", 1.0))
            if not math.isfinite(severity):
                raise ValueError("malformed air hub severity")
        except (ValueError, TypeError, OverflowError):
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
            {"safe_to_enter": is_clean, "hub_target_pct": target_pct, "hub_severity": severity, "dominant_pollutant": dominant},
        )
        with self._lock:
            self._last_batch_alert = alert
        return alert

    def _sync_fleet_transitions(self) -> tuple[bool, bool]:
        with self._lock:
            prev = dict(self._last_fleet_summary)
            cur = self._compute_fleet_summary_locked()
            changed = cur != prev
            # A paused print, or one on a printer that does not answer, is not finished.
            batch_finished = self._batch_running and int(cur.get("printing_count", 0)) == 0 and not self.prints
            self._batch_running = not batch_finished and (self._batch_running or int(cur.get("printing_count", 0)) > 0)
            self._last_fleet_summary = cur
            tell_air = changed or time.monotonic() >= self._next_air_push
            if tell_air:
                self._next_air_push = time.monotonic() + AIR_HUB_REPEAT_SEC
        if tell_air and self._push_fleet_to_air_hub().startswith("err"):
            self._next_air_push = time.monotonic() + AIR_HUB_RETRY_SEC  # it may be starting: a lost message left the fan off
        if batch_finished:
            batch_alert = self._check_batch_finished_air_safety()
            if self.ai_supervisor_url:
                self.request_ai_briefing({"event": "batch_complete", "fleet": cur, "batch_alert": batch_alert}, trigger="batch_complete")
        return changed, batch_finished

    # ------------------------------------------------------------------
    # Printer Registry CRUD & Telemetry Polling
    # ------------------------------------------------------------------

    def _resolve_camera_url(self, printer: dict[str, Any]) -> str:
        explicit = str(printer.get("camera_url") or "").strip()
        if explicit:
            return explicit
        preset = PRINTER_PRESETS.get(str(printer.get("preset_id") or ""))
        tmpl = str(preset.get("camera_template") or "") if preset else ""
        if not tmpl:
            return ""
        host, _ = _printer_host_port(printer, int(preset.get("default_port", 80)) if preset else 80)
        if not host:
            return ""
        access_code = str(printer.get("access_code") or "")
        return tmpl.replace("{host}", host).replace("{access_code}", access_code)

    def _redact_printer_view(self, printer: dict[str, Any]) -> dict[str, Any]:
        safe = redact_secrets(printer)
        pid = str(printer.get("id") or "")
        safe["orcaslicer_octoprint_path"] = f"/slicer/{pid}"
        safe["orcaslicer_moonraker_path"] = f"/slicer/{pid}"
        safe["snapshot_path"] = f"/api/printers/{pid}/snapshot"
        safe.update(self._print_view(pid))
        return safe

    def upsert_printer(self, raw: dict[str, Any], *, explicit_id: str | None = None) -> dict[str, Any]:
        """Add or update a printer in the multi-vendor fleet registry."""
        if not isinstance(raw, dict):
            raise ValueError("Printer payload must be a JSON object")
        if len(json.dumps(raw).encode("utf-8")) > 24 * 1024:
            raise ValueError("Printer payload exceeds 24 KB limit")

        pid = str(explicit_id or raw.get("id") or raw.get("printer_id") or "").strip().lower()
        if not _PRINTER_ID_RE.fullmatch(pid):
            raise ValueError("Printer 'id' must match ^[a-z0-9][a-z0-9_-]{0,47}$")
        if pid == "any" and pid not in self.printers:
            raise ValueError("Printer 'id' cannot be 'any': the queue uses this word for jobs that any printer may take")

        with self._lock:
            existing = dict(self.printers.get(pid) or {})
            if not existing and len(self.printers) >= MAX_PRINTERS:
                raise ValueError(f"Printer registry limit reached (max {MAX_PRINTERS})")

        merged_in = _merge_preserved_secrets(dict(raw), existing) if existing else dict(raw)
        for key in ("url", "camera_url"):  # as the hub shows them, without the password
            if REDACTED_VALUE in str(merged_in.get(key) or ""):
                if redact_url(str(existing.get(key) or "")) != str(merged_in[key]).strip():
                    raise ValueError(f"Enter the whole {key} again, with its password: the hub does not show the saved one")
                merged_in[key] = existing[key]

        preset_id = str(merged_in.get("preset_id") or merged_in.get("preset") or existing.get("preset_id") or "").strip().lower()
        preset = PRINTER_PRESETS.get(preset_id) if preset_id else None
        if preset_id and preset is None:
            raise ValueError(f"Unknown preset_id '{preset_id}'")

        driver = str(
            merged_in.get("driver")
            or (preset["driver"] if preset else "")
            or existing.get("driver")
            or "moonraker"
        ).strip().lower()
        if driver not in DRIVER_CLASSES:
            raise ValueError(f"Unsupported driver '{driver}' (allowed: {', '.join(sorted(DRIVER_CLASSES.keys()))})")

        default_port = int(preset["default_port"]) if preset else DRIVER_CLASSES[driver].default_port
        raw_port = merged_in.get("port", existing.get("port", default_port))
        if isinstance(raw_port, bool):
            raise ValueError("port must be an integer")
        port = int(raw_port) if raw_port not in (None, "") else default_port
        if not (1 <= port <= 65535):
            raise ValueError("port must be between 1 and 65535")

        url_val = str(merged_in.get("url") or existing.get("url") or "").strip().rstrip("/")
        host_val = str(merged_in.get("host") or existing.get("host") or "").strip()

        if url_val:
            ok_u, err_u = is_url_safe(url_val, allow_public=self.allow_public_urls, allow_loopback=self.allow_loopback_urls)
            if not ok_u:
                raise ValueError(f"Printer '{pid}' url rejected: {err_u}")
            if not host_val:
                host_val = str(urllib.parse.urlsplit(url_val).hostname or "")
        elif host_val:
            ok_h, err_h = is_host_safe(host_val, port, allow_public=self.allow_public_urls, allow_loopback=self.allow_loopback_urls)
            if not ok_h:
                raise ValueError(f"Printer '{pid}' host rejected: {err_h}")
        else:
            raise ValueError("Printer requires either 'host' or 'url'")

        cam_url = str(merged_in.get("camera_url") if "camera_url" in merged_in else existing.get("camera_url", "")).strip()
        if cam_url:
            ok_c, err_c = is_url_safe(
                cam_url,
                allow_public=self.allow_public_urls,
                allow_loopback=self.allow_loopback_urls,
                allowed_schemes=("http", "https", "rtsp", "rtsps"),
            )
            if not ok_c:
                raise ValueError(f"Printer '{pid}' camera_url rejected: {err_c}")

        raw_spool = merged_in.get("spool_id") if "spool_id" in merged_in else existing.get("spool_id", 0)
        if isinstance(raw_spool, bool):
            raise ValueError("spool_id must be a non-negative integer")
        spool_id = int(raw_spool) if raw_spool not in (None, "") else 0
        if spool_id < 0:
            raise ValueError("spool_id must be a non-negative integer")

        now = int(time.time())
        record: dict[str, Any] = {
            "id": pid,
            "name": str(merged_in.get("name") or existing.get("name") or (preset["model"] if preset else pid)).strip()[:64],
            "preset_id": preset_id,
            "brand": str(merged_in.get("brand") or (preset["brand"] if preset else existing.get("brand") or "Custom")).strip()[:40],
            "model": str(merged_in.get("model") or (preset["model"] if preset else existing.get("model") or driver)).strip()[:80],
            "driver": driver,
            "host": host_val,
            "port": port,
            "url": url_val,
            "camera_url": cam_url,
            "username": str(merged_in.get("username") if "username" in merged_in else existing.get("username", "")).strip()[:64],
            "api_key": str(merged_in.get("api_key") if "api_key" in merged_in else existing.get("api_key", "")).strip(),
            "access_code": str(merged_in.get("access_code") if "access_code" in merged_in else existing.get("access_code", "")).strip(),
            "serial": str(merged_in.get("serial") if "serial" in merged_in else existing.get("serial", "")).strip()[:64],
            "mainboard_id": str(merged_in.get("mainboard_id") if "mainboard_id" in merged_in else existing.get("mainboard_id", "")).strip()[:64],
            "storage": str(merged_in.get("storage") or existing.get("storage") or "usb").strip()[:32],
            "spool_id": spool_id,
            "ftps_port": int(merged_in.get("ftps_port") or (preset.get("ftps_port") if preset else None) or existing.get("ftps_port") or 990),
            "upload_port": int(merged_in.get("upload_port") or (preset.get("upload_port") if preset else None) or existing.get("upload_port") or 8898),
            "tls_insecure": bool(merged_in.get("tls_insecure", existing.get("tls_insecure", True))),
            "material": str(merged_in.get("material") or existing.get("material") or "PLA").strip().upper()[:24],
            "toolheads_count": int(merged_in.get("toolheads_count") or (preset["toolheads"] if preset else existing.get("toolheads_count") or 1)),
            "ams_supported": bool(merged_in.get("ams_supported", preset["ams_supported"] if preset else existing.get("ams_supported", False))),
            "auto_pause": bool(merged_in.get("auto_pause", existing.get("auto_pause", False))),
            "auto_next": _truthy_flag(merged_in.get("auto_next", existing.get("auto_next", False))),
            "service_every_hours": int(self._setting_number(merged_in, existing, "service_every_hours", 100000)),
            "watts": self._setting_number(merged_in, existing, "watts", 20000),
            "state": str(merged_in.get("state") or existing.get("state") or "idle").strip().lower()[:24],
            "telemetry": existing.get("telemetry") or {
                "online": False,
                "state": str(merged_in.get("state") or "idle").strip().lower()[:24],
                "nozzle_temp": None,
                "nozzle_target": None,
                "bed_temp": None,
                "bed_target": None,
                "chamber_temp": None,
                "toolheads": [],
                "progress_pct": 0.0,
                "filename": "",
                "updated_at": 0,
                "error": "",
            },
            "ai": existing.get("ai") or {
                "score": 0.0,
                "is_failure": False,
                "label": "idle",
                "confidence": 0.0,
                "worker_url": "",
                "backend": "",
                "latency_ms": 0.0,
                "failure_streak": 0,
                "pause_latched": False,
                "last_check_ts": 0,
                "last_pause_detail": "",
            },
            "created_at": int(existing.get("created_at") or now),
            "updated_at": now,
        }

        if "state" in merged_in and merged_in["state"]:
            record["telemetry"]["state"] = record["state"]
            record["telemetry"]["online"] = record["state"] != "offline"

        with self._lock:
            before = self.printers.get(pid)
            self.printers[pid] = record
            try:
                self._save_printers_locked()
            except OSError:
                if before is None:
                    del self.printers[pid]
                else:
                    self.printers[pid] = before
                raise
            if bool(existing.get("auto_next")) != record["auto_next"]:
                # Nobody has said yet that the bed is free. While something prints, its end will ask for that.
                self._printer_state_locked(pid)["bed_clear"] = not record["auto_next"] or pid in self.prints
                self._save_tracking_locked()
            view = self._redact_printer_view(record)
        self._poll_wake.set()  # ask a new printer at once

        if existing and existing.get("driver") != driver:
            self._forget_connections(pid)
        self._sync_fleet_transitions()
        return view

    def _forget_connections(self, printer_id: str) -> None:
        for driver in self.drivers.values():
            driver.forget(printer_id)

    def delete_printer(self, printer_id: str) -> bool:
        pid = str(printer_id or "").strip().lower()
        with self._lock:
            if pid not in self.printers:
                return False
            self._save_printers_locked(without=pid)
            if pid in self.prints:
                self._end_print_locked(pid, "unknown")
            del self.printers[pid]
            self._live.pop(pid, None)
            if self.printer_state.pop(pid, None) is not None:
                self._save_tracking_locked()
            self._ai_checks.pop(pid, None)
            self._picture_watch.forget(pid)
            self._snapshot_cache.pop(pid, None)
            self._snapshot_turns.pop(pid, None)
        self._forget_connections(pid)
        self._sync_fleet_transitions()
        return True

    def list_printers(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._redact_printer_view(self.printers[k]) for k in sorted(self.printers.keys())]

    def get_printer(self, printer_id: str) -> dict[str, Any] | None:
        pid = str(printer_id or "").strip().lower()
        with self._lock:
            p = self.printers.get(pid)
            return self._redact_printer_view(p) if p else None

    def _get_printer_internal(self, printer_id: str) -> dict[str, Any]:
        pid = str(printer_id or "").strip().lower()
        with self._lock:
            p = self.printers.get(pid)
            if p is None:
                raise KeyError(f"Unknown printer '{pid}'")
            return dict(p)

    def poll_printer(self, printer_id: str, *, settle: bool = False) -> dict[str, Any]:
        """Poll live status & temperatures from a printer using its native driver.

        `settle`: a new print is about to start, so an idle printer has ended its last one.
        """
        printer = self._get_printer_internal(printer_id)
        pid = str(printer["id"])
        driver = self.drivers[printer["driver"]]
        with self._lock:
            self._poll_number += 1
            number = self._poll_number
        err_msg = ""
        telem: dict[str, Any] = {}
        try:
            telem = driver.poll(printer)
        except Exception as exc:
            err_msg = scrub_text(str(exc), _printer_secrets(printer))[:200] or type(exc).__name__
        events: list[dict[str, Any]] = []
        view: dict[str, Any] = {} if err_msg else redact_secrets(telem)
        with self._lock:
            cur = self.printers.get(pid)
            if cur is not None:
                live = self._live.setdefault(pid, {})
                # Several polls of a printer may run at once: one that was asked earlier must not undo a later answer.
                if number > live.get("poll", 0):
                    live["poll"] = number
                    if err_msg:
                        telem = dict(cur.get("telemetry") or {})
                        telem.update({"online": False, "state": "offline", "error": err_msg, "updated_at": int(time.time())})
                        for key in ("raw_state", "remaining_sec", "time_remaining_sec"):
                            if key in telem:  # known no longer; the last progress and file name still help a person
                                telem[key] = None
                    else:
                        cur["updated_at"] = int(time.time())
                    cur["telemetry"] = telem
                    cur["state"] = telem.get("state", "idle")
                    events = self._track_print_locked(cur, telem, settle)
                view = self._redact_printer_view(cur)
        for event in events:
            if "kind" in event:
                self._emit_alert(event["kind"], event["message"], event["extra"])
        self._sync_fleet_transitions()
        for event in events:
            if "look_up" in event:
                self._look_up_print(event["printer_id"], event["look_up"])
        self._book_at_spoolman()
        if err_msg:
            return {"ok": False, "error": err_msg, "printer": view}
        return {"ok": True, "printer": view, "telemetry": telem}

    # ------------------------------------------------------------------
    # The Life of a Print: from the First to the Last Poll That Sees It
    # ------------------------------------------------------------------

    def _printer_state_locked(self, pid: str) -> dict[str, Any]:
        return self.printer_state.setdefault(
            pid,
            {"bed_clear": True, "last_print_id": "", "prints": 0, "hours": 0.0, "serviced_at_hours": 0.0, "service_alerted": False},
        )

    def _print_view(self, pid: str) -> dict[str, Any]:
        """What the hub itself knows about a printer, for its answers."""
        with self._lock:
            state = self.printer_state.get(pid) or {}
            job = self.prints.get(pid)
            hours = float(state.get("hours", 0.0))
            return {
                "bed_clear": bool(state.get("bed_clear", True)),
                "last_print_id": str(state.get("last_print_id", "")),
                "next_job_id": str((self._next_job_locked(self.printers[pid]) or {}).get("id") or "") if pid in self.printers else "",
                "stats": {
                    "prints": int(state.get("prints", 0)),
                    "hours": round(hours, 1),
                    "hours_since_service": round(max(0.0, hours - float(state.get("serviced_at_hours", 0.0))), 1),
                },
                "current_print": {
                    "id": job["id"], "job_id": job["job_id"], "filename": job["filename"],
                    "source": job["source"], "started_at": int(job["started_at"]),
                } if job else None,
            }

    @staticmethod
    def _setting_number(new: dict[str, Any], old: dict[str, Any], key: str, top: float) -> float:
        raw = new.get(key, old.get(key, 0))
        if raw in (None, ""):
            return 0
        try:
            val = float("nan") if isinstance(raw, bool) else float(raw)
        except (TypeError, ValueError):
            val = float("nan")
        if not 0.0 <= val <= top:
            raise ValueError(f"{key} must be a number from 0 to {int(top)}")
        return val

    def _open_print_locked(self, printer: dict[str, Any], name: str, *, source: str, started_at: float) -> dict[str, Any]:
        pid = str(printer["id"])
        job: dict[str, Any] = {
            "id": f"print-{secrets.token_hex(6)}",
            "job_id": "",
            "filename": name,
            "seen_name": name,
            "material": str(printer.get("material") or ""),
            "source": source,
            "thumb": "",
            "grams": 0.0,
            "progress": 0.0,
            "used_mm": 0.0,
            "elapsed": 0.0,
            "remaining": None,
            "started_at": started_at,
            "seen_at": time.time(),
            "cancel_at": 0.0,
            "confirmed": True,
            "offline_alerted": False,
            "was_away": False,
        }
        self.prints[pid] = job
        self._printer_state_locked(pid)["bed_clear"] = True  # whoever started it has seen the bed
        live = self._live.setdefault(pid, {})
        for key in ("offline_at", "idle_at", "step"):
            live.pop(key, None)
        live["began_at"] = live["seen_at"] = time.monotonic()
        return job

    def _print_was_started(self, printer: dict[str, Any], rec: dict[str, Any], *, queued: bool) -> None:
        """The hub sent a print to a printer, which may show its last print for some more seconds."""
        pid = str(printer["id"])
        meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
        with self._lock:
            if pid not in self.printers:
                return
            job = self.prints.get(pid)
            if job is None:
                job = self._open_print_locked(printer, "", source="", started_at=time.time())
                job["confirmed"] = False
            # else a poll saw it begin before the printer had answered to the upload
            job["filename"] = str(rec["filename"])
            job["source"] = str(rec.get("source") or "")
            job["job_id"] = str(rec["id"]) if queued else ""
            self._describe_print_locked(job, meta, str(rec.get("thumb") or ""))
            for item in self.queue:
                if queued and item.get("id") == rec["id"]:
                    item["status"] = "printing"
            self._save_tracking_locked(queue=queued)

    @staticmethod
    def _describe_print_locked(job: dict[str, Any], meta: dict[str, Any], thumb: str) -> None:
        job["grams"] = _num(meta.get("filament_grams"), 0.0, 1e6)
        job["material"] = str(meta.get("filament_type") or job["material"])
        job["thumb"] = thumb

    def _track_print_locked(self, printer: dict[str, Any], telem: dict[str, Any], settle: bool) -> list[dict[str, Any]]:
        """Compare what a printer says now with the print that the hub follows on it. Returns what is to be told."""
        pid = str(printer["id"])
        state = str(telem.get("state") or "idle").lower()
        raw = str(telem.get("raw_state") or "").strip().lower()
        job = self.prints.get(pid)
        live = self._live.setdefault(pid, {})
        now, mono = time.time(), time.monotonic()
        if state == "offline":
            return self._track_offline_locked(pid, printer, job, live, mono) if job else []
        live.pop("offline_at", None)
        if job is not None:
            job["offline_alerted"] = False
        name = _print_name(telem.get("filename"))
        elapsed = _first_num(telem, "elapsed_sec", "print_duration_sec")
        progress = _num(telem.get("progress_pct"), 0.0, 100.0)

        if state not in _ACTIVE_STATES:
            if job is None:
                return []
            if state == "idle" and raw in _BUSY_WORDS:
                live.pop("idle_at", None)  # a tool change or a macro, not an end
                return []
            asked = 0.0 <= now - job["cancel_at"] <= CANCEL_VALID_SEC
            if not job["confirmed"]:
                if asked:
                    return self._end_print_locked(pid, "cancelled")
                if mono - live.get("began_at", mono) < START_GRACE_SEC:
                    return []
                return self._end_print_locked(pid, "unknown" if job["was_away"] else "failed", note="did not start")
            result, sure = self._result_of(printer, job, live, state, raw, name, progress, asked)
            if not sure and not settle:
                if mono - live.setdefault("idle_at", mono) < IDLE_CONFIRM_SEC:
                    return []
            if not job["seen_name"] and not job["job_id"] and not job["progress"] and not job["elapsed"]:
                self.prints.pop(pid)  # it only moved or heated: a print has a name or gets on
                self._save_tracking_locked()
                return []
            if _name_key(name) == _name_key(job["seen_name"]):
                job["used_mm"] = max(job["used_mm"], _num(telem.get("filament_used_mm")))
            return self._end_print_locked(pid, result)

        events: list[dict[str, Any]] = []
        save = False
        live.pop("idle_at", None)
        if job is not None and job["confirmed"] and self._is_another_print(job, now, name, elapsed, progress):
            asked = 0.0 <= now - job["cancel_at"] <= CANCEL_VALID_SEC
            result, _sure = self._result_of(printer, job, live, "idle", "", job["seen_name"], 0.0, asked)
            events += self._end_print_locked(pid, result, replaced=True)
            job = None
        if job is None:
            job = self._open_print_locked(printer, name, source="printer", started_at=now - (elapsed or 0.0))
            self._link_queued_job_locked(pid, job)
            events.append({"look_up": job["id"], "printer_id": pid})
            save = True
        elif not job["confirmed"]:
            job["confirmed"] = save = True
            job["seen_name"] = name
        elif name and name != job["seen_name"]:
            if job["source"] == "printer":
                job["filename"] = name
                events.append({"look_up": job["id"], "printer_id": pid})
            job["seen_name"] = name
            save = True
        job["progress"] = progress
        job["used_mm"] = _num(telem.get("filament_used_mm"), job["used_mm"])
        job["elapsed"] = elapsed or 0.0
        job["remaining"] = _first_num(telem, "remaining_sec", "time_remaining_sec")
        job["seen_at"] = now
        live["seen_at"] = mono
        step, saved = int(progress // 10), live.get("step", 0)
        if save or step > saved or step < saved - 3:  # about ten writes for a whole print, also if the progress jitters
            live["step"] = step
            self._save_tracking_locked(queue=save and bool(job["job_id"]))
        return events

    def _track_offline_locked(
        self, pid: str, printer: dict[str, Any], job: dict[str, Any], live: dict[str, float], mono: float
    ) -> list[dict[str, Any]]:
        """A lost connection is not a finished print: it stays open, and a person hears of it once."""
        job["was_away"] = True
        away = mono - live.setdefault("offline_at", mono)
        if away >= OFFLINE_GIVE_UP_SEC + (job["remaining"] or 0.0):
            return self._end_print_locked(pid, "unknown")
        if away < OFFLINE_ALERT_SEC or job["offline_alerted"]:
            return []
        job["offline_alerted"] = True
        self._save_tracking_locked()
        return [
            {
                "kind": "printer_offline_while_printing",
                "message": f"{printer.get('name') or pid} does not answer while it prints {job['filename'] or 'a file'}"
                f" ({job['progress']:.0f}% at last). The print may still be running: please look at the printer.",
                "extra": {"printer_id": pid, "print_id": job["id"], "filename": job["filename"], "progress_pct": job["progress"]},
            }
        ]

    @staticmethod
    def _is_another_print(job: dict[str, Any], now: float, name: str, elapsed: float | None, progress: float) -> bool:
        """True if the printer has begun something else since the last poll."""
        if now - job["started_at"] <= 120.0:
            return False  # some printers show the name and progress of their last print at first
        if name and job["seen_name"] and _name_key(name) != _name_key(job["seen_name"]):
            return True
        if elapsed is not None and job["elapsed"] > 0.0:
            return elapsed < job["elapsed"] - 30.0
        return elapsed is None and job["progress"] >= 20.0 and progress <= job["progress"] - 20.0

    def _away_sec(self, job: dict[str, Any], live: dict[str, float]) -> float:
        """How long the hub has not seen this print; after a restart only the saved time tells."""
        if "seen_at" in live:
            return max(0.0, time.monotonic() - live["seen_at"])
        return max(0.0, time.time() - job["seen_at"])

    def _result_of(
        self, printer: dict[str, Any], job: dict[str, Any], live: dict[str, float], state: str, raw: str, name: str, progress: float, asked: bool
    ) -> tuple[str, bool]:
        """How a print ended that is no longer running, and whether one poll is enough to believe it."""
        named = bool(name and job["seen_name"])
        same = not named or _name_key(name) == _name_key(job["seen_name"])
        driver = str(printer.get("driver") or "")
        if state == "complete":
            return ("finished" if same else "unknown"), True
        if asked:
            return "cancelled", True  # some printers call this "failed"
        if state == "failed":
            return "failed", True
        if same and progress >= 99.5:
            return "finished", True
        away = self._away_sec(job, live) > max(60.0, 4 * self.poll_interval_sec)
        if raw in {"cancelled", "stopped"} and driver not in _SILENT_DRIVERS:
            return ("cancelled" if same else "unknown"), True
        if raw == "operational" and driver == "octoprint":  # it says "complete" after a good end, until it is restarted
            return ("cancelled" if same and (named or not away) else "unknown"), True
        if away:
            return "unknown", False
        if job["progress"] >= 85.0:  # before that, no poll is so rare that it misses the rest
            unseen = self._away_sec(job, live)
            lasted = max(1.0, job["seen_at"] - job["started_at"])
            nearly_done = job["remaining"] is not None and job["remaining"] <= unseen + 30.0
            if nearly_done or job["progress"] * (1.0 + 1.5 * unseen / lasted) >= 97.0:
                return "finished", False
        return ("unknown" if driver in _SILENT_DRIVERS else "cancelled"), False

    def _end_print_locked(self, pid: str, result: str, *, note: str = "", replaced: bool = False) -> list[dict[str, Any]]:
        """Close the open print of a printer: history first, then everything that is booked for it in one write."""
        job = self.prints[pid]
        printer = self.printers.get(pid) or {}
        now = time.time()
        live = self._live.setdefault(pid, {})
        ended = now
        if self._away_sec(job, live) > max(60.0, 4 * self.poll_interval_sec):
            ended = min(now, job["seen_at"] + (job["remaining"] or 0.0 if result == "finished" else 0.0))
        lasted = max(0.0, ended - job["started_at"]) if job["confirmed"] else 0.0
        if lasted > 30 * 86400.0:  # the phone had no right time yet when the print began
            lasted = job["elapsed"]
        material = normalize_material(job["material"])
        measured = job["used_mm"] * _MM2_OF_FILAMENT / 1000.0 * _GRAMS_PER_CM3[material]
        if result == "finished":
            grams = job["grams"] or measured
        elif measured > 0.0:
            grams = min(measured, job["grams"] or measured)
        else:
            grams = job["grams"] * job["progress"] / 100.0
        price = _num(self.settings["price_per_kg"].get(material)) * grams / 1000.0
        power = _num(printer.get("watts")) / 1000.0 * lasted / 3600.0 * _num(self.settings["price_per_kwh"])
        rec = {
            "id": job["id"],
            "job_id": job["job_id"],
            "printer_id": pid,
            "printer_name": str(printer.get("name") or pid),
            "filename": job["filename"],
            "started_at": int(job["started_at"]),
            "ended_at": int(ended),
            "duration_sec": int(lasted),
            "result": result,
            "material": material,
            "filament_grams": round(grams, 2),
            "cost": round(price + power, 2),
            "source": job["source"],
            "thumb": job["thumb"],
        }
        self._append_history_locked(rec)
        self._settle_print_locked(pid, job, rec, bed_clear=replaced)
        self._save_tracking_locked(queue=bool(job["job_id"]))
        self._spool_retry_at = 0.0

        what, where = rec["filename"] or "A print", rec["printer_name"]
        extra = {"printer_id": pid, "print_id": rec["id"], "filename": rec["filename"], "result": result, "duration_sec": rec["duration_sec"]}
        kind = {"finished": "print_finished", "cancelled": "print_cancelled"}.get(result, "print_failed")
        if note:
            message = f"{what} {note} on {where}. Please look at the printer."
        elif result == "unknown":
            message = f"{what} on {where} has ended, but the hub cannot tell how: please check the result."
        else:
            message = f"{what} {result} on {where} after {_in_words(lasted)}."
            if result != "finished":
                message = f"{what} {'was ' if result == 'cancelled' else ''}{result} on {where} at {job['progress']:.0f}%."
        events: list[dict[str, Any]] = [{"kind": kind, "message": message, "extra": extra}]
        state = self._printer_state_locked(pid)
        every = _num(printer.get("service_every_hours"))
        since = state["hours"] - state["serviced_at_hours"]
        if every > 0 and since >= every and not state["service_alerted"]:
            state["service_alerted"] = True
            self._save_tracking_locked()
            text = f"{where} has printed for {since:.0f} hours since its last service (every {every:.0f} hours)."
            events.append({"kind": "service_due", "message": text, "extra": {"printer_id": pid, "hours_since_service": round(since, 1)}})
        return events

    def _settle_print_locked(self, pid: str, job: dict[str, Any], rec: dict[str, Any], *, bed_clear: bool = False) -> None:
        """Book an ended print. The caller saves all of it at once, so nothing is lost or booked twice."""
        self.prints.pop(pid, None)
        printer = self.printers.get(pid) or {}
        state = self._printer_state_locked(pid)
        state["last_print_id"] = rec["id"]
        if job["confirmed"]:
            state["prints"] += 1
            state["hours"] = round(state["hours"] + rec["duration_sec"] / 3600.0, 4)
        if printer.get("auto_next") and not bed_clear:
            state["bed_clear"] = False
        grams = rec["filament_grams"]
        if grams > 0.0:
            self.material_grams[rec["material"]] = round(self.material_grams.get(rec["material"], 0.0) + grams, 2)
            spool = int(_num(printer.get("spool_id")))
            if self.spoolman_url and spool > 0:
                self.spool_bookings.append({"spool_id": spool, "grams": grams, "before": None, "tries": 0})
                while len(self.spool_bookings) > MAX_SPOOL_BOOKINGS:
                    lost = self.spool_bookings.pop(0)
                    print(f"WARN: Spoolman was away for too long: {lost['grams']} g of spool {lost['spool_id']} are not booked", flush=True)
        for item in self.queue:
            if job["job_id"] and item.get("id") == job["job_id"]:
                item["status"] = rec["result"]
                item["ended_at"] = rec["ended_at"]

    def _link_queued_job_locked(self, pid: str, job: dict[str, Any]) -> None:
        """A print that began at the printer may be a file the hub sent there, or one whose start was not confirmed."""
        for item in reversed(self.queue):
            tried = item.get("tried_on") == pid and -120 <= job["started_at"] - _num(item.get("tried_at"), top=1e11) < 900
            sent = item.get("status") == "uploaded" and item.get("printer_id") == pid
            if (sent or (tried and item.get("status") != "printing")) and _name_key(item.get("filename")) == _name_key(job["seen_name"]):
                item["status"] = "printing"
                item["started_at"] = int(job["started_at"])
                job["job_id"] = str(item["id"])
                job["filename"] = str(item["filename"])
                job["source"] = str(item.get("source") or "")
                self._describe_print_locked(job, item.get("metadata") or {}, str(item.get("thumb") or ""))
                return

    def _look_up_print(self, pid: str, print_id: str) -> None:
        """Weight and picture of a print that began at the printer, if its file once came through the hub."""
        with self._lock:
            job = self.prints.get(pid)
            if job is None or job["id"] != print_id or job["job_id"]:
                return
            name = job["filename"]
        if self.data_dir is None or not name:
            return
        try:
            stored = [path for path in (self.data_dir / "uploads" / pid).glob("*") if _name_stem(path.name) == _name_stem(name) and path.is_file()]
            path = max(stored, key=lambda x: (x.name == name, x.stat().st_mtime), default=None)
            data = _file_for_details(path.name, path) if path is not None else b""
        except OSError:
            return
        if path is None or not data:
            return
        meta = parse_gcode_metadata(path.name, data)
        thumb = self._keep_thumbnail(path.name, data)
        with self._lock:
            if self.prints.get(pid) is job:
                self._describe_print_locked(job, meta, thumb)
                self._save_tracking_locked()

    # ------------------------------------------------------------------
    # Print History & Settings for Its Costs
    # ------------------------------------------------------------------

    def _history_view(self, rec: dict[str, Any]) -> dict[str, Any]:
        return {**{k: rec[k] for k in _HISTORY_FIELDS}, "has_thumbnail": bool(rec["thumb"])}

    def list_history(self, limit: int = 50, printer_id: str = "") -> dict[str, Any]:
        """The newest prints first; the totals count all that are kept, not only those in the list."""
        pid = str(printer_id or "").strip().lower()
        with self._lock:
            recs = [rec for rec in self.history if not pid or rec["printer_id"] == pid]
        results = collections.Counter(rec["result"] for rec in recs)
        shown = recs[-max(1, min(int(limit), MAX_HISTORY_ITEMS)) :]
        return {
            "items": [self._history_view(rec) for rec in reversed(shown)],
            "totals": {
                "prints": len(recs),
                **{k: results[k] for k in ("finished", "failed", "cancelled")},
                "hours": round(sum(rec["duration_sec"] for rec in recs) / 3600.0, 1),
                "filament_grams": round(sum(rec["filament_grams"] for rec in recs), 1),
                "cost": round(sum(rec["cost"] for rec in recs), 2),
            },
        }

    def history_csv(self) -> bytes:
        with self._lock:
            recs = list(self.history)
            currency = self.settings["currency"]
        out = io.StringIO()
        table = csv.writer(out)
        names = {"started_at": "started_at_utc", "ended_at": "ended_at_utc", "cost": f"cost_{currency}" if currency else "cost"}
        table.writerow([_csv_cell(names.get(k, k)) for k in _HISTORY_FIELDS])
        for rec in reversed(recs):
            row = dict(rec)
            for key in ("started_at", "ended_at"):
                row[key] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(rec[key]))
            table.writerow([_csv_cell(row[k]) for k in _HISTORY_FIELDS])
        return out.getvalue().encode("utf-8-sig")  # without this mark, Excel spoils every name with an accent

    def _clean_settings(self, raw: Any) -> dict[str, Any]:
        """The current settings with the given ones in their place."""
        if not isinstance(raw, dict):
            raise ValueError("Settings must be a JSON object")
        new = {**self.settings, "price_per_kg": dict(self.settings["price_per_kg"])}
        if "currency" in raw:
            currency = str(raw["currency"] or "").strip()
            if len(currency) > 8 or not currency.isprintable():
                raise ValueError("currency must be a short name or sign, such as EUR")
            new["currency"] = currency
        if "price_per_kwh" in raw:
            new["price_per_kwh"] = float(self._setting_number(raw, {}, "price_per_kwh", 1000000))
        prices = raw.get("price_per_kg", {})
        if not isinstance(prices, dict):
            raise ValueError("price_per_kg must be an object with a price for each material")
        for key in prices:
            material = str(key).strip().upper()
            if material not in _CANONICAL_MATERIALS:
                raise ValueError(f"Unknown material in price_per_kg; use {', '.join(_CANONICAL_MATERIALS)}")
            new["price_per_kg"][material] = float(self._setting_number(prices, {}, key, 1000000))
        return new

    def get_settings(self) -> dict[str, Any]:
        with self._lock:
            prices = self.settings["price_per_kg"]
            return {**self.settings, "price_per_kg": {m: prices.get(m, 0.0) for m in _CANONICAL_MATERIALS}}

    def update_settings(self, raw: Any) -> dict[str, Any]:
        with self._lock:
            new = self._clean_settings(raw)
            if self.data_dir is not None:
                _atomic_write_json(self.data_dir / "settings.json", new, mode=0o644)
            self.settings = new
            return self.get_settings()

    def command_printer(self, printer_id: str, action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute a native brand command (`pause`, `resume`, `cancel`, `estop`, `home`, `preheat`, `gcode`)."""
        printer = self._get_printer_internal(printer_id)
        driver = self.drivers[printer["driver"]]
        act = str(action or "").strip().lower()
        with self._lock:
            starting = act in {"cancel", "stop", "estop"} and printer["id"] in self._stoppable
            if starting:  # before the printer is told: the file may be on its way to it, and would be printed then
                self._stoppable[printer["id"]] = act
        try:
            res = driver.command(printer, action, params or {})
        except Exception as exc:
            if not starting or act == "estop":
                raise
            res = {"ok": False, "driver": driver.name, "action": act, "detail": str(exc)}
        if starting and act != "estop":  # there was nothing yet for the printer to cancel
            res.update({"ok": True, "detail": _START_STOPPED})
        res["printer_id"] = printer["id"]
        if res.get("detail"):
            res["detail"] = scrub_text(str(res["detail"]), _printer_secrets(printer))
        if res.get("ok") and act in {"cancel", "stop", "estop"}:
            with self._lock:
                job = self.prints.get(printer["id"])
                if job is not None:
                    job["cancel_at"] = time.time()
                    self._save_tracking_locked()
        return res

    # ------------------------------------------------------------------
    # Uploads, G-code Archiving, Print Queue & Direct OrcaSlicer Gateway
    # ------------------------------------------------------------------

    def handle_upload(
        self,
        printer_id: str,
        filename: str,
        data: bytes | _UploadToDisk,
        *,
        start_print: bool = False,
        enqueue: bool = False,
        source: str = "api",
        needs: Any = None,
        bed_clear: bool = False,
    ) -> dict[str, Any]:
        """Validate, parse metadata, archive file, and push via native driver or enqueue.

        The printer "any" is for the queue: `needs` then says which printers may take the job. `bed_clear`: the person who
        starts this print has looked at the bed. A slicer cannot say so: on a printer whose last print nobody has removed yet,
        its file waits in the queue, where "Bed is clear" on the page starts it.
        """
        if str(printer_id or "").strip().lower() == "any" and "any" not in self.printers:
            if not enqueue:
                raise ValueError("Choose a printer, or add the file to the queue for any printer")
            printer: dict[str, Any] = {"id": "any"}
        else:
            printer = self._get_printer_internal(printer_id)
        safe_fn = validate_upload_filename(filename)
        waits = False
        if start_print and not enqueue and not bed_clear:
            with self._lock:
                waits = enqueue = not self._printer_state_locked(printer["id"])["bed_clear"]
        on_disk = data if isinstance(data, _UploadToDisk) else None
        size = on_disk.size if on_disk is not None else len(data)
        if size > MAX_UPLOAD_BYTES:
            raise ValueError(f"Upload exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit")
        if not size:
            raise ValueError("Uploaded file is empty")

        sha256 = on_disk.sha256 if on_disk is not None else hashlib.sha256(data).hexdigest()
        details = _file_for_details(safe_fn, on_disk.path) if on_disk is not None else data
        meta = parse_gcode_metadata(safe_fn, details)
        thumb = self._keep_thumbnail(safe_fn, details)
        del details

        archived_path = ""
        if self.data_dir is not None:
            up_dir = (self.data_dir / "uploads" / printer["id"]).resolve()
            up_dir.mkdir(parents=True, exist_ok=True)
            dest = (up_dir / safe_fn).resolve()
            if dest.parent != up_dir:
                raise ValueError("Unsafe archive destination path")
            if on_disk is not None:
                os.chmod(on_disk.path, 0o640)
                os.replace(on_disk.path, dest)
            else:
                self._make_room_for_upload(size)
                _atomic_write_bytes(dest, data, mode=0o640)
            archived_path = str(dest)

        job_id = f"job-{secrets.token_hex(6)}"
        job_rec: dict[str, Any] = {
            "id": job_id,
            "printer_id": printer["id"],
            "filename": safe_fn,
            "size_bytes": size,
            "sha256": sha256,
            "source": source,
            "metadata": meta,
            "archived_path": archived_path,
            "thumb": thumb,
            "start_print": bool(start_print),
            "status": "queued" if enqueue else "uploaded",
            "created_at": int(time.time()),
        }
        if printer["id"] == "any":
            job_rec["needs"] = self._clean_needs(needs, meta)

        with self._lock:
            for item in self.queue:  # a job that waits prints the newest file of this name, so it must weigh that one
                if archived_path and item.get("archived_path") == archived_path and item.get("status") == "queued":
                    item.update({"size_bytes": size, "sha256": sha256, "metadata": meta, "thumb": thumb})

        if enqueue:
            with self._lock:
                self._add_job_locked(job_rec)
            if waits:
                name = printer.get("name") or printer["id"]
                self._emit_alert(
                    "bed_not_clear",
                    f"{safe_fn} waits in the queue: nobody has confirmed yet that the bed of {name} is clear. Do that on the page of the hub.",
                    {"printer_id": printer["id"], "job_id": job_id, "filename": safe_fn},
                )
            return {
                "ok": True,
                "queued": True,
                "job": self._job_view(job_rec),
                "printer_id": printer["id"],
                "filename": safe_fn,
                "metadata": meta,
            }

        driver = self.drivers[printer["driver"]]
        busy = self._claim_printer(printer["id"]) if start_print else ""
        claimed = start_print and not busy
        try:
            if on_disk is not None:
                data = _StoredFile(Path(archived_path or on_disk.path))
            driver_res = self._send_and_start(printer, safe_fn, data) if claimed else driver.upload(printer, safe_fn, data, start_print=False)
            driver_res["detail"] = scrub_text(str(driver_res.get("detail") or ""), _printer_secrets(printer))
            if claimed and driver_res.get("ok") and driver_res.get("print_started"):
                self._print_was_started(printer, job_rec, queued=False)
        finally:
            if claimed:
                self._release_printer(printer["id"])
        other = _other_model(printer, job_rec)
        if other and driver_res.get("print_started"):
            self._emit_alert(
                "other_model",
                f"{safe_fn} was sliced for a {other} and now starts on {printer.get('name') or printer['id']}. If that is wrong, stop it now.",
                {"printer_id": printer["id"], "job_id": job_id, "filename": safe_fn},
            )
        if busy and driver_res.get("ok"):
            driver_res["detail"] = f"The file was sent, but not started: {busy}"
        job_rec["status"] = "printing" if driver_res.get("print_started") else ("uploaded" if driver_res.get("ok") else "upload_failed")
        job_rec["driver_result"] = driver_res

        self._note_material(printer["id"], meta)

        return {
            "ok": bool(driver_res.get("ok")),
            "queued": False,
            "printer_id": printer["id"],
            "filename": safe_fn,
            "size_bytes": size,
            "sha256": sha256,
            "print_started": bool(driver_res.get("print_started")),
            "metadata": meta,
            "driver_result": driver_res,
            "job": self._job_view(job_rec),
        }

    def list_queue(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._job_view(item, _other_model(self.printers.get(str(item.get("printer_id"))), item)) for item in self.queue]

    @staticmethod
    def _job_view(item: dict[str, Any], made_for: str = "") -> dict[str, Any]:
        view = {k: v for k, v in item.items() if k not in {"archived_path", "tried_on", "tried_at", "thumb"}}
        view["has_thumbnail"] = bool(item.get("thumb"))
        if made_for:
            view["made_for"] = made_for
        return view

    # ------------------------------------------------------------------
    # Pictures of the Sliced Files
    # ------------------------------------------------------------------

    def _keep_thumbnail(self, filename: str, data: bytes | _StoredFile) -> str:
        """Store the picture that the slicer put into a file. Returns its name, or "" if there is none."""
        extract = globals().get("extract_thumbnail")
        if self.data_dir is None or extract is None:
            return ""
        try:
            found = extract(filename, data)
            if not found or found[1] not in _THUMBNAIL_TYPES or not 0 < len(found[0]) <= 512 * 1024:
                return ""
            name = hashlib.sha256(found[0]).hexdigest()[:24] + _THUMBNAIL_TYPES[found[1]]
            path = self.data_dir / "thumbnails" / name
            if not path.is_file():
                _atomic_write_bytes(path, found[0], mode=0o644)
                self._forget_old_thumbnails(name)
            return name
        except Exception as exc:  # the picture is optional, the print is not
            print(f"WARN: no picture for {filename}: {str(exc)[:120]}", flush=True)
            return ""

    def _forget_old_thumbnails(self, newest: str) -> None:
        assert self.data_dir is not None
        with self._lock:
            used = {str(x.get("thumb") or "") for x in [*self.queue, *self.history, *self.prints.values()]} | {newest}
        ages = {path: path.stat().st_mtime for path in (self.data_dir / "thumbnails").glob("*.*")}
        wanted = [path for path in sorted(ages, key=ages.__getitem__) if path.name in used]
        # A new one may belong to an upload that is still on its way into the queue.
        gone = [path for path, changed in ages.items() if path.name not in used and time.time() - changed > 3600]
        for path in gone + wanted[: max(0, len(wanted) - MAX_THUMBNAILS)]:
            path.unlink()

    def fetch_thumbnail(self, kind: str, item_id: str) -> tuple[bytes, str]:
        with self._lock:
            items = self.queue if kind == "queue" else self.history
            name = next((str(x.get("thumb") or "") for x in items if x.get("id") == item_id), "")
        ctype = next((c for c, ext in _THUMBNAIL_TYPES.items() if name.endswith(ext)), "")
        if self.data_dir is None or not ctype or not re.fullmatch(r"[0-9a-f]{24}\.[a-z]{3}", name):
            raise KeyError("There is no picture")
        try:
            return (self.data_dir / "thumbnails" / name).read_bytes(), ctype
        except OSError:
            raise KeyError("There is no picture") from None

    def receive_upload(self, content_type: str, size: int) -> _UploadToDisk:
        """Where an upload goes while it arrives: next to the others, so that keeping it only renames it."""
        if self.data_dir is None:
            return _UploadToDisk(Path(tempfile.gettempdir()), content_type)
        folder = self.data_dir / "uploads" / "_incoming"  # no printer can have this name
        folder.mkdir(parents=True, exist_ok=True)
        self._make_room_for_upload(max(0, size))
        return _UploadToDisk(folder, content_type)

    def _make_room_for_upload(self, size: int) -> None:
        """Delete the oldest uploads that no job in the queue needs, while the phone is nearly full."""
        assert self.data_dir is not None
        root = self.data_dir / "uploads"
        if shutil.disk_usage(root).free >= KEEP_FREE_BYTES + size:
            return
        with self._lock:
            over = _DONE_JOBS - {"uploaded"}
            needed = {str(item.get("archived_path") or "") for item in self.queue if item.get("status") not in over}
        old: list[tuple[float, Path]] = []
        for path in root.glob("*/*"):
            try:
                changed = path.lstat().st_mtime
            except OSError:
                continue
            being_written = path.name.endswith(".tmp") and time.time() - changed < 3600
            if not being_written and str(path.resolve()) not in needed:
                old.append((changed, path))
        for _changed, path in sorted(old):
            try:
                path.unlink()
            except OSError:
                continue
            if shutil.disk_usage(root).free >= KEEP_FREE_BYTES + size:
                return

    def _queue_with_room_locked(self) -> list[dict[str, Any]]:
        """Jobs that were sent to a printer stay listed, but the oldest of them make room for new ones."""
        queue = list(self.queue)
        while len(queue) >= MAX_QUEUE_ITEMS:
            done = next((item for item in queue if item.get("status") in _DONE_JOBS), None) or next(
                (item for item in queue if item.get("status") == "printing"), None
            )
            if done is None:
                raise ValueError(f"Print queue limit reached (max {MAX_QUEUE_ITEMS})")
            queue.remove(done)
        return queue

    def enqueue_job(self, raw: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise ValueError("Queue payload must be a JSON object")
        pid = str(raw.get("printer_id") or "").strip().lower()
        anywhere = pid == "any" and "any" not in self.printers
        if not anywhere:
            self._get_printer_internal(pid)
        safe_fn = validate_upload_filename(str(raw.get("filename") or ""))
        data_b64 = raw.get("data_b64")
        if data_b64:
            raw_bytes = base64.b64decode(str(data_b64), validate=True)
            return self.handle_upload(
                pid, safe_fn, raw_bytes, start_print=False, enqueue=True, source="queue-api", needs=raw.get("needs")
            )

        archived_path = ""
        size_bytes = 0
        sha256 = thumb = ""
        meta: dict[str, Any] = {}
        if self.data_dir is not None:
            uploads = (self.data_dir / "uploads").resolve()
            found = [p for p in (uploads.glob(f"*/{glob.escape(safe_fn)}") if anywhere else [uploads / pid / safe_fn]) if p.is_file()]
            if found:
                candidate = max(found, key=lambda p: p.stat().st_mtime)
                archived_path = str(candidate)
                size_bytes = candidate.stat().st_size
                sha256 = _digest_of("sha256", _StoredFile(candidate))
                details = _file_for_details(safe_fn, candidate)
                meta = parse_gcode_metadata(safe_fn, details)
                thumb = self._keep_thumbnail(safe_fn, details)
                del details

        job_rec = {
            "id": f"job-{secrets.token_hex(6)}",
            "printer_id": pid,
            "filename": safe_fn,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "source": "queue-api",
            "metadata": meta,
            "archived_path": archived_path,
            "thumb": thumb,
            "start_print": False,
            "status": "queued",
            "created_at": int(time.time()),
        }
        if anywhere:
            job_rec["needs"] = self._clean_needs(raw.get("needs"), meta)
        with self._lock:
            self._add_job_locked(job_rec)
        return {"ok": True, "job": self._job_view(job_rec)}

    @staticmethod
    def _clean_needs(raw: Any, meta: dict[str, Any]) -> dict[str, str]:
        """What a printer must have to take a job for "any" printer. If nobody says it, the material of the file counts."""
        if raw is None:
            raw = {"material": meta.get("filament_type") or ""}
        if not isinstance(raw, dict):
            raise ValueError("needs must be an object with 'material' and 'model'")
        return {"material": _material_key(raw.get("material", meta.get("filament_type"))), "model": str(raw.get("model") or "").strip()[:80]}

    @staticmethod
    def _printer_fits(printer: dict[str, Any], job: dict[str, Any], *, chosen_by_hub: bool) -> bool:
        needs = job.get("needs") if isinstance(job.get("needs"), dict) else {}
        models = _printer_model_keys(printer)
        if needs.get("material") and _material_key(needs["material"]) != _material_key(printer.get("material")):
            return False
        if needs.get("model"):
            return _model_key(needs["model"]) in models
        # A file for a larger printer could run the head into the frame: the hub itself never chooses another known model.
        meta = job.get("metadata") if isinstance(job.get("metadata"), dict) else {}
        made_for = _model_key(meta.get("printer_model"))
        return not chosen_by_hub or made_for in models or made_for not in _KNOWN_MODELS

    def move_job(self, job_id: str, to: Any) -> dict[str, Any]:
        if isinstance(to, bool) or not isinstance(to, int):
            raise ValueError("Provide the new place in the queue as the whole number 'to'")
        with self._lock:
            job = self._find_job_locked(job_id)
            queue = [item for item in self.queue if item is not job]
            queue.insert(max(0, min(to, len(queue))), job)
            self._change_queue_locked(queue)
            return {"ok": True, "queue": self.list_queue()}

    def repeat_job(self, job_id: str) -> dict[str, Any]:
        """Put a copy of a job at the end of the queue."""
        with self._lock:
            old = self._find_job_locked(job_id)
            if not old.get("archived_path") or not Path(str(old["archived_path"])).is_file():
                raise ValueError("The file of this job is no longer on the hub: send it again")
            job = {k: v for k, v in old.items() if k not in {"started_at", "ended_at", "driver_result", "tried_on", "tried_at"}}
            job.update({"id": f"job-{secrets.token_hex(6)}", "status": "queued", "start_print": False, "created_at": int(time.time())})
            if "needs" in job:
                job["printer_id"] = "any"
            self._add_job_locked(job)
            return {"ok": True, "job": self._job_view(job)}

    def _find_job_locked(self, job_id: str) -> dict[str, Any]:
        job = next((item for item in self.queue if item.get("id") == str(job_id or "").strip()), None)
        if job is None:
            raise KeyError(f"Queue job '{job_id}' not found")
        return job

    def _book_at_spoolman(self) -> None:
        """Tell Spoolman what was used. What it does not take now waits, also over a restart of the hub.

        The weight of the spool before a booking is kept: if an answer got lost, it shows whether the booking arrived.
        """
        if not self.spoolman_url or not self.spool_bookings or time.monotonic() < self._spool_retry_at:
            return
        if not self._spool_turn.acquire(blocking=False):
            return
        try:
            while True:
                with self._lock:
                    if not self.spool_bookings:
                        return
                    item = self.spool_bookings[0]
                url = f"{self.spoolman_url}/api/v1/spool/{item['spool_id']}"
                ok, code, txt = self._http_call(url, method="GET", timeout=5.0)
                done = False
                if ok:
                    used = -1.0
                    try:
                        used = _num(json.loads(txt).get("used_weight"), -1.0)
                    except (ValueError, AttributeError, RecursionError):
                        pass
                    done = item["before"] is not None and used >= item["before"] + item["grams"] * 0.99
                    if not done:
                        with self._lock:
                            item["before"] = used if used >= 0.0 else None
                            self._save_tracking_locked()
                        done, code, txt = self._http_call(
                            f"{url}/use",
                            method="PUT",
                            headers={"Content-Type": "application/json"},
                            body=json.dumps({"use_weight": item["grams"]}).encode("utf-8"),
                            timeout=5.0,
                        )
                if not done:
                    item["tries"] += 1 if code else 0  # no answer at all means that Spoolman is off, for however long
                    if code in {400, 404, 422} or item["tries"] >= 20:
                        print(f"WARN: Spoolman refuses {item['grams']} g for spool {item['spool_id']} (HTTP {code}); not booked", flush=True)
                        done = True
                with self._lock:
                    if done:
                        self.spool_bookings = [x for x in self.spool_bookings if x is not item]
                        self._spool_wait_sec = 60.0
                        self._save_tracking_locked()
                    else:
                        if code:  # one spool with a problem must not hold up the others
                            self.spool_bookings.sort(key=lambda x: x is item)
                        self._spool_retry_at = time.monotonic() + self._spool_wait_sec
                        self._spool_wait_sec = min(3600.0, self._spool_wait_sec * 2)
                        return
        finally:
            self._spool_turn.release()

    def list_spoolman_spools(self) -> tuple[bool, dict[str, Any]]:
        """Query configured Spoolman instance for available filament spools."""
        if not self.spoolman_url:
            return True, {"configured": False, "spools": []}
        ok, code, txt = self._http_call(
            f"{self.spoolman_url}/api/v1/spool",
            method="GET",
            timeout=5.0,
        )
        if not ok:
            return False, {
                "configured": True,
                "spools": [],
                "error": f"Spoolman unavailable (HTTP {code}): {txt[:140]}",
            }
        try:
            parsed = json.loads(txt) if txt.strip() else []
        except ValueError:
            return False, {"configured": True, "spools": [], "error": "Invalid JSON from Spoolman"}
        if isinstance(parsed, list):
            spools = redact_secrets(parsed)
        elif isinstance(parsed, dict) and isinstance(parsed.get("spools"), list):
            spools = redact_secrets(parsed["spools"])
        else:
            spools = []
        return True, {"configured": True, "spools": spools}

    def _claim_printer(self, printer_id: str, *, must_be_free: bool = False) -> str:
        """Reserve a printer for the start of one print, after a look at what it does right now.

        Returns why it cannot start, or "" if it is reserved; then `_release_printer` must follow. Nothing starts on a
        printer that does not answer: it may be printing. A person may try one that shows an error; the hub itself
        (`must_be_free`) may not.
        """
        pid = str(printer_id)
        with self._lock:
            if pid in self._starting_printers:
                return "another print is just being started on this printer"
            self._starting_printers.add(pid)
            self._stoppable[pid] = ""
        why = "the printer could not be checked"
        try:
            res = self.poll_printer(pid, settle=True)
            with self._lock:
                job = self.prints.get(pid)
                telem = (self.printers.get(pid) or {}).get("telemetry") or {}
                state = str(telem.get("state") or "offline").lower()
                if job is not None:
                    why = f"the printer still works on {job['filename'] or 'another print'}"
                    why += " (it does not answer now)" if state == "offline" else ""
                elif state in _ACTIVE_STATES:
                    why = "the printer is printing"
                elif not res["ok"] or state == "offline" or not telem.get("online"):
                    why = "the printer does not answer, so nobody knows whether it is free. Check that it is on and in the network"
                elif must_be_free and (state not in {"idle", "complete"} or str(telem.get("raw_state") or "").strip().lower() not in _FREE_WORDS):
                    why = f"the printer says '{telem.get('raw_state') or state}'"
                else:
                    why = ""
        finally:
            if why:
                self._release_printer(pid)
        return why

    def _release_printer(self, printer_id: str) -> None:
        with self._lock:
            self._starting_printers.discard(str(printer_id))
            self._stoppable.pop(str(printer_id), None)

    def check_start(self) -> None:
        """Asked while a file goes to a printer, and right before its start: somebody may have pressed stop meanwhile."""
        pid = getattr(self._sending, "printer_id", "")
        with self._lock:
            if self._stoppable.get(pid):
                raise OSError(_START_STOPPED)

    def _send_and_start(self, printer: dict[str, Any], filename: str, data: Any) -> dict[str, Any]:
        """Send a file to a claimed printer and start it, unless somebody presses stop before that."""
        pid = str(printer["id"])
        driver = self.drivers[printer["driver"]]
        self._sending.printer_id = pid
        try:
            res = driver.upload(printer, filename, data, start_print=True)
        except Exception:
            with self._lock:
                if not self._stoppable.get(pid):
                    raise
            res = {"ok": False}
        finally:
            self._sending.printer_id = ""
        with self._lock:
            action = self._stoppable.pop(pid, "")  # from here on, a stop is the matter of the printer alone
        if action:
            # The start may have reached the printer after the stop did.
            try:
                driver.command(printer, action, {})
            except Exception as exc:
                if res.get("print_started"):
                    raise OSError(f"The print was to be stopped, but that failed. Stop it at the printer now: {exc}") from None
            res = {**res, "ok": False, "print_started": False, "detail": _START_STOPPED}
        return res

    def start_queued_job(self, job_id: str, printer_id: str = "") -> dict[str, Any]:
        """A person starts a job of the queue; one for "any" printer needs a printer, unless only one is possible."""
        jid = str(job_id or "").strip()
        with self._lock:
            if jid in self._starting_jobs:  # a double click, or two open pages
                raise ValueError(f"Queue job '{jid}' is already being started")
            job = self._find_job_locked(jid)
            if job.get("status") == "printing":
                raise ValueError(f"Queue job '{jid}' is already printing")
            pid = self._printer_for_job_locked(job, str(printer_id or "").strip().lower())
            self._starting_jobs.add(jid)
        try:
            busy = self._claim_printer(pid)
            if busy:
                raise ValueError(f"Not started: {busy}")
            try:
                return self._start_queued_job(jid, pid)
            finally:
                self._release_printer(pid)
        finally:
            with self._lock:
                self._starting_jobs.discard(jid)

    def _printer_for_job_locked(self, job: dict[str, Any], wanted: str) -> str:
        pid = str(job.get("printer_id") or "")
        if pid != "any" or "any" in self.printers:
            if wanted and wanted != pid:
                raise ValueError(f"This job is for the printer '{pid}'")
            return str(self._get_printer_internal(pid)["id"])
        if wanted:
            if not self._printer_fits(self._get_printer_internal(wanted), job, chosen_by_hub=False):
                needs = job["needs"]
                raise ValueError(f"The printer '{wanted}' does not have what this job needs: {needs['material']} {needs['model']}".rstrip())
            return wanted
        free = [
            key
            for key, printer in sorted(self.printers.items())
            if key not in self.prints
            and str((printer.get("telemetry") or {}).get("state")) in {"idle", "complete"}
            and self._printer_state_locked(key)["bed_clear"]
            and self._printer_fits(printer, job, chosen_by_hub=True)
        ]
        if len(free) != 1:
            raise ValueError(f"Choose a printer for this job: {', '.join(free)}" if free else "No free printer fits this job")
        return free[0]

    def _note_material(self, pid: str, meta: dict[str, Any]) -> None:
        """What was sent last is what the printer is loaded with. The print is under way: a full disk must not turn it into an error."""
        with self._lock:
            if meta.get("filament_type") and pid in self.printers:
                self.printers[pid]["material"] = normalize_material(str(meta["filament_type"]))
                try:
                    self._save_printers_locked()
                except OSError as exc:
                    print(f"WARN: the printers could not be saved: {exc}", flush=True)

    def _start_queued_job(self, jid: str, pid: str) -> dict[str, Any]:
        """Send a job to a printer that is reserved for it, and start it."""
        with self._lock:
            target = self._find_job_locked(jid)
            job_copy = dict(target)
        fn = str(job_copy["filename"])
        arch = str(job_copy.get("archived_path") or "")
        if not arch or not Path(arch).is_file():
            raise ValueError("Queued job file is not archived on disk")
        data = _StoredFile(Path(arch))
        printer = self._get_printer_internal(pid)
        with self._lock:
            # Kept on the disk first: if the hub stops now, it knows this print again and does not start it twice.
            target.update({"tried_on": pid, "tried_at": int(time.time()), "status": "queued"})
            self._save_queue_locked()
        dres = self._send_and_start(printer, fn, data)
        dres["detail"] = scrub_text(str(dres.get("detail") or ""), _printer_secrets(printer))

        if dres.get("ok") and dres.get("print_started"):
            new_status = "printing"
        elif dres.get("ok"):
            new_status = "uploaded"
        else:
            new_status = "failed"

        meta = job_copy.get("metadata") if isinstance(job_copy.get("metadata"), dict) else {}
        if dres.get("ok"):
            self._note_material(pid, meta)
        with self._lock:
            if dres.get("ok"):
                target["printer_id"] = pid
            target["started_at"] = int(time.time())
            target["driver_result"] = dres
            # A poll may have been quicker and seen the print already, or even its end.
            if new_status == "printing" and target["status"] in {"queued", "printing"}:
                self._print_was_started(printer, target, queued=True)
            elif target["status"] == "queued":
                target["status"] = new_status
            self._save_tracking_locked(queue=True)
        return {
            "ok": bool(dres.get("ok")),
            "status": new_status,
            "print_started": bool(dres.get("ok") and dres.get("print_started")),
            "job_id": jid,
            "printer_id": pid,
            "filename": fn,
            "driver_result": dres,
        }

    # ------------------------------------------------------------------
    # The Next Job: Only After a Person Said That the Bed Is Clear
    # ------------------------------------------------------------------

    def _next_job_locked(self, printer: dict[str, Any]) -> dict[str, Any] | None:
        """The first waiting job that the hub itself may start on this printer."""
        pid = printer["id"]
        return next(
            (
                item
                for item in self.queue
                if item.get("status") == "queued"
                and item.get("archived_path")
                and item.get("id") not in self._starting_jobs
                and (item.get("printer_id") == pid or (item.get("printer_id") == "any" and self._printer_fits(printer, item, chosen_by_hub=True)))
            ),
            None,
        )

    def confirm_bed_clear(self, printer_id: str, print_id: str = "", job_id: str | None = None) -> dict[str, Any]:
        """A person has emptied the bed. With `auto_next` on, this starts the first job of the queue that fits.

        This is the only place where a print begins without a person having chosen it. One confirmation is good for one
        start: a second click, or a second open page, finds the bed already confirmed. `job_id` is the job that the person
        saw as the next one ("" for none): another one does not start in its place.
        """
        pid = str(self._get_printer_internal(printer_id)["id"])
        with self._lock:
            state = self._printer_state_locked(pid)
            waiting, last = not state["bed_clear"], state["last_print_id"]
            if print_id and print_id != last:
                raise ValueError("Another print has ended since then: please look at the bed again")
            automatic = bool(self.printers[pid].get("auto_next"))

        def answer(reason: str, res: dict[str, Any] | None = None) -> dict[str, Any]:
            with self._lock:
                clear = bool(self._printer_state_locked(pid)["bed_clear"])
            started = bool(res and res["print_started"])
            return {"ok": True, "printer_id": pid, "bed_clear": clear, "started": started, "reason": reason, "job_id": res["job_id"] if res else ""}

        if not waiting:
            return answer("nothing was waiting for this")
        if not automatic:
            with self._lock:
                state["bed_clear"] = True
                self._save_tracking_locked()
            return answer("this printer does not start the next job by itself")

        busy = self._claim_printer(pid, must_be_free=True)
        if busy:
            return answer(busy)  # and the bed stays unconfirmed: a print may have been put on it meanwhile
        jid = ""
        try:
            with self._lock:
                if pid not in self.printers or state["last_print_id"] != last or state["bed_clear"]:
                    return answer("something else was printed meanwhile: please look at the bed again")
                printer = self.printers[pid]
                job = self._next_job_locked(printer)
                if job_id is not None and job_id != str((job or {}).get("id") or ""):
                    return answer("the queue has changed: please look at which job is next now")
                state["bed_clear"] = True  # used up now, whatever happens to the start
                self._save_tracking_locked()
                if job is None:
                    return answer("no job in the queue fits this printer")
                jid = str(job["id"])
                self._starting_jobs.add(jid)
            try:
                res = self._start_queued_job(jid, pid)
                detail = str(res["driver_result"].get("detail") or "")
            except Exception as exc:
                res = {"print_started": False, "job_id": jid}
                detail = scrub_text(str(exc), _printer_secrets(printer))[:200]
                with self._lock:
                    if job.get("status") == "queued":
                        job["status"] = "failed"
                        self._save_queue_locked()
        finally:
            self._release_printer(pid)
            with self._lock:
                self._starting_jobs.discard(jid)
        if res["print_started"]:
            return answer("", res)
        self._emit_alert(
            "print_failed",
            f"The next job {job['filename']} did not start on {printer.get('name') or pid}: {detail[:120] or 'the printer refused it'}."
            " No other job starts by itself now.",
            {"printer_id": pid, "job_id": jid, "filename": job["filename"]},
        )
        return answer(f"the start failed: {detail[:120]}", res)

    def mark_serviced(self, printer_id: str) -> dict[str, Any]:
        pid = str(self._get_printer_internal(printer_id)["id"])
        with self._lock:
            state = self._printer_state_locked(pid)
            state["serviced_at_hours"] = state["hours"]
            state["service_alerted"] = False
            self._save_tracking_locked()
            return {"ok": True, "printer": self._redact_printer_view(self.printers[pid])}

    def delete_queued_job(self, job_id: str) -> bool:
        jid = str(job_id or "").strip()
        with self._lock:
            queue = [item for item in self.queue if item.get("id") != jid]
            if len(queue) == len(self.queue):
                return False
            self._change_queue_locked(queue)
            return True

    # ------------------------------------------------------------------
    # Unified Camera Snapshot Proxy (2s Cache, SSRF-Guarded, Zero Secret Leak)
    # ------------------------------------------------------------------

    def fetch_printer_snapshot(self, printer_id: str, *, bypass_cache: bool = False) -> tuple[bytes, str]:
        printer = self._get_printer_internal(printer_id)
        pid = printer["id"]
        asked = time.monotonic()
        with self._lock:
            turn = self._snapshot_turns.setdefault(pid, _SnapshotTurn())
        with turn.lock:  # the page and the AI check at the same moment: the second one gets the picture of the first
            if not bypass_cache:
                with self._lock:
                    cached = self._snapshot_cache.get(pid)
                    if cached is not None and (time.monotonic() - cached[0]) <= SNAPSHOT_CACHE_TTL_SEC:
                        return cached[1], cached[2]
            if turn.failed_at >= asked:  # not one timeout after the other for everybody who waits
                raise OSError(turn.error)
            try:
                return self._fetch_snapshot_now(printer)
            except OSError as exc:
                turn.failed_at, turn.error = time.monotonic(), str(exc)
                raise

    def _fetch_snapshot_now(self, printer: dict[str, Any]) -> tuple[bytes, str]:
        pid = printer["id"]
        cam_url = self._resolve_camera_url(printer)
        if not cam_url:
            raise ValueError(f"Printer '{pid}' has no camera_url configured")

        scheme = urllib.parse.urlsplit(cam_url).scheme.lower()
        fetch_url = cam_url
        hdrs: dict[str, str] = {}
        digest_user = ""
        digest_pass = ""
        routed_go2rtc = False
        if scheme in {"rtsp", "rtsps"}:
            if not self.go2rtc_url:
                raise ValueError(
                    f"Printer '{pid}' uses {scheme.upper()} camera; configure GO2RTC_URL or deploy go2rtc-camera-hub to proxy snapshots"
                )
            fetch_url = f"{self.go2rtc_url}/api/frame.jpeg?src={urllib.parse.quote(pid)}"
            routed_go2rtc = True
        elif printer["driver"] == "prusalink" and (  # another camera must not learn the printer's password
            urllib.parse.urlsplit(cam_url).hostname == _printer_host_port(printer, 80)[0].strip("[]").lower()
        ):
            if printer.get("api_key"):
                hdrs["X-Api-Key"] = str(printer["api_key"])
            digest_user = str(printer.get("username") or "maker").strip() or "maker"
            digest_pass = str(printer.get("api_key") or printer.get("access_code") or "").strip()

        extra_secrets = list(_printer_secrets(printer))
        f_parts = urllib.parse.urlsplit(fetch_url)
        has_url_userinfo = f_parts.username is not None or f_parts.password is not None
        if (
            self.go2rtc_url
            and self.go2rtc_password
            and (routed_go2rtc or _same_origin(fetch_url, self.go2rtc_url))
            and not has_url_userinfo
            and "Authorization" not in hdrs
        ):
            basic_tok = base64.b64encode(f"{self.go2rtc_username}:{self.go2rtc_password}".encode("utf-8")).decode("ascii")
            hdrs["Authorization"] = f"Basic {basic_tok}"
            extra_secrets.extend([self.go2rtc_password, basic_tok])
        elif self.go2rtc_password:
            extra_secrets.append(self.go2rtc_password)

        try:
            raw, ctype = self._http_fetch_bytes(
                fetch_url,
                headers=hdrs,
                timeout=8.0,
                max_bytes=MAX_SNAPSHOT_BYTES,
                digest_user=digest_user,
                digest_pass=digest_pass,
            )
        except Exception as exc:
            raise OSError(scrub_text(str(exc), tuple(extra_secrets))) from None

        if raw[:8] == b"\x89PNG\r\n\x1a\n":
            ctype = "image/png"
        elif ctype.lower() not in _PICTURE_TYPES:
            ctype = "image/jpeg"

        now = time.monotonic()  # when it arrived: a slow camera must not make its picture old at once
        with self._lock:
            # Pictures too old to be served again only take memory: up to 4 MB each.
            for old_pid in [k for k, v in self._snapshot_cache.items() if now - v[0] > SNAPSHOT_CACHE_TTL_SEC]:
                del self._snapshot_cache[old_pid]
            self._snapshot_cache[pid] = (now, raw, ctype)
        return raw, ctype

    # ------------------------------------------------------------------
    # Distributed Local AI Vision Worker Pool & Safe-By-Default Auto-Pause
    # ------------------------------------------------------------------

    def register_ai_worker(self, raw: dict[str, Any], *, persist: bool = True) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise ValueError("AI worker payload must be a JSON object")
        url = str(raw.get("url") or "").strip().rstrip("/")
        ok_u, err_u = is_url_safe(url, allow_public=self.allow_public_urls, allow_loopback=self.allow_loopback_urls)
        if not ok_u:
            raise ValueError(f"AI worker URL rejected by SSRF guard: {err_u}")

        wid = str(raw.get("id") or "").strip().lower()
        if not wid:
            digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:10]
            wid = f"ai-{digest}"
        if not _WORKER_ID_RE.fullmatch(wid):
            raise ValueError("AI worker 'id' must match ^[a-z0-9][a-z0-9_-]{0,47}$")

        with self._lock:
            if wid not in self.ai_workers and len(self.ai_workers) >= MAX_AI_WORKERS:
                raise ValueError(f"AI worker limit reached (max {MAX_AI_WORKERS})")
            prev = dict(self.ai_workers.get(wid) or {})
            kind = str(raw.get("kind") or prev.get("kind") or "printfarm-ai-node").strip().lower()
            if kind not in _AI_WORKER_KINDS:
                raise ValueError(
                    f"Unsupported AI worker kind '{kind}' (allowed: {', '.join(sorted(_AI_WORKER_KINDS))})"
                )
            if "api_key" in raw:
                raw_ak = str(raw.get("api_key") or "").strip()
                api_key = str(prev.get("api_key") or "") if raw_ak == REDACTED_VALUE else raw_ak
            else:
                api_key = str(prev.get("api_key") or "")
            entry = {
                "id": wid,
                "name": str(raw.get("name") or prev.get("name") or wid)[:64],
                "url": url,
                "kind": kind,
                "api_key": api_key,
                "model": str(raw.get("model") if "model" in raw else prev.get("model", "")).strip()[:80],
                "enabled": bool(raw.get("enabled", prev.get("enabled", True))),
                "source": str(raw.get("source") or prev.get("source") or "api")[:32],
                "healthy": bool(prev.get("healthy", True)),
                "requests": int(prev.get("requests", 0)),
                "failures": int(prev.get("failures", 0)),
                "last_latency_ms": float(prev.get("last_latency_ms", 0.0)),
                "last_backend": str(prev.get("last_backend", "")),
                "last_error": str(prev.get("last_error", "")),
                "last_seen": int(prev.get("last_seen", 0)),
            }
            self.ai_workers[wid] = entry
            link = self._ai_links.setdefault(wid, _AiPhoneLink())
            link.rest_until, link.failures, link.plain = 0.0, 0, False  # whoever saves it wants it tried now
            if persist:
                self._save_workers_locked()
            return redact_secrets(entry)

    def delete_ai_worker(self, worker_id: str) -> bool:
        wid = str(worker_id or "").strip().lower()
        with self._lock:
            if wid not in self.ai_workers:
                return False
            del self.ai_workers[wid]
            self._ai_links.pop(wid, None)
            self._save_workers_locked()
            return True

    def list_ai_workers(self) -> list[dict[str, Any]]:
        with self._lock:
            return [redact_secrets(self.ai_workers[k]) for k in sorted(self.ai_workers.keys())]

    def _parse_openai_vlm_verdict(self, txt: str) -> dict[str, Any]:
        outer = json.loads(txt)
        if not isinstance(outer, dict):
            raise ValueError("non-dict OpenAI VLM response")
        choices = outer.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            raise ValueError("OpenAI VLM response missing choices")
        msg = choices[0].get("message") if isinstance(choices[0].get("message"), dict) else {}
        content = msg.get("content", choices[0].get("text", ""))
        if isinstance(content, list):
            content_str = " ".join(
                str(part.get("text") or "") for part in content if isinstance(part, dict) and part.get("text")
            )
        else:
            content_str = str(content or "")
        cleaned = content_str.strip()
        if cleaned.startswith("```"):
            cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
            cleaned = re.sub(r"\s*```$", "", cleaned)
        verdict: Any = None
        try:
            verdict = json.loads(cleaned)
        except ValueError:
            decoder = json.JSONDecoder()
            for idx, ch in enumerate(cleaned):
                if ch == "{":
                    try:
                        cand, _end = decoder.raw_decode(cleaned, idx)
                        if isinstance(cand, dict):
                            verdict = cand
                            break
                    except ValueError:
                        continue
        if not isinstance(verdict, dict):
            raise ValueError("OpenAI VLM reply did not contain JSON verdict")
        return verdict

    def _next_ai_phone(self, printer_id: str, refused: set[str]) -> tuple[str, dict[str, Any], _AiPhoneLink] | None:
        """An AI phone whose turn is taken for the caller, or None. A printer keeps its phone: that one knows its pictures."""
        until = time.monotonic() + AI_ANSWER_SEC
        while True:
            now = time.monotonic()
            busy: _AiPhoneLink | None = None
            with self._lock:
                enabled = [wid for wid in sorted(self.ai_workers) if self.ai_workers[wid].get("enabled", True)]
                start = sorted(self.printers).index(printer_id) % len(enabled) if enabled and printer_id in self.printers else 0
                for wid in enabled[start:] + enabled[:start]:
                    link = self._ai_links.setdefault(wid, _AiPhoneLink())
                    if wid in refused or link.rest_until > now:
                        continue
                    if link.turn.acquire(blocking=False):
                        return wid, dict(self.ai_workers[wid]), link
                    if link.proven and busy is None:
                        busy = link
            if busy is None or now >= until or not busy.turn.acquire(timeout=until - now):
                return None
            busy.turn.release()  # its picture is done: choose again, it may have failed

    def _infer_with_distributed_workers(self, printer: dict[str, Any], raw_bytes: bytes, print_id: str = "") -> dict[str, Any]:
        """Let an AI phone judge the picture; without one that answers the hub compares it with the ones before."""
        own: dict[str, Any] | None = None

        def look() -> dict[str, Any]:
            seen = self._picture_watch.look(printer["id"], raw_bytes, print_id=print_id, threshold=self.score_threshold)
            return {**seen, "worker_url": "local"}

        refused: set[str] = set()
        while True:
            picked = self._next_ai_phone(printer["id"], refused)
            if picked is None:
                return own or look()
            wid, worker, link = picked
            try:
                if worker.get("kind") == "openai-vlm" and own is None:
                    own = look()
                    if own["label"] == "dark":  # a model asked about a black picture makes something up
                        return own
                verdict = self._ask_ai_phone(printer, worker, link, raw_bytes, print_id)
            finally:
                link.turn.release()
            if verdict is not None:
                return verdict
            refused.add(wid)

    def _ask_ai_phone(
        self, printer: dict[str, Any], worker: dict[str, Any], link: _AiPhoneLink, raw_bytes: bytes, print_id: str
    ) -> dict[str, Any] | None:
        w_url = str(worker["url"]).rstrip("/")
        kind = str(worker.get("kind") or "printfarm-ai-node").strip().lower()
        w_key = str(worker.get("api_key") or "").strip()
        tok = w_key or self.ai_vision_token
        limit = AI_ANSWER_SEC
        model = str(worker.get("model") or self.ai_supervisor_model or "local-model").strip()
        if kind == "openai-vlm":
            endpoint = w_url if w_url.endswith("/chat/completions") else f"{w_url}{'' if w_url.endswith('/v1') else '/v1'}/chat/completions"
            hdrs = {"Content-Type": "application/json"}
            body = self._vision_request(printer, model, raw_bytes, bind=not link.plain)
            backend = f"openai-vlm:{model}"
        else:
            about = {
                "Printer-Id": printer["id"],
                "Print-Id": print_id,
                "Printer-State": (printer.get("telemetry") or {}).get("state") or printer.get("state"),
                "Printer-Material": printer.get("material"),
                "Printer-Brand": printer.get("brand"),
                "Printer-Model": printer.get("model"),
            }
            # The picture itself, not as text inside JSON: a quarter less to send, and nothing to unpack.
            hdrs = {"Content-Type": "application/octet-stream"}
            hdrs.update({f"X-{k}": re.sub(r"[^ -~]+", " ", str(v)).strip()[:48] for k, v in about.items() if v})
            body = raw_bytes
            endpoint, backend = f"{w_url}/api/infer", "remote-ai-node"
            if kind == "printfarm-ai-watcher":
                tok = w_key or self.ai_watcher_token or self.ai_vision_token
                endpoint, backend, limit = f"{w_url}/api/analyze", kind, 8.0
        if tok:
            hdrs["Authorization"] = f"Bearer {tok}"

        def ask(content: bytes) -> tuple[bool, int, str]:
            return self._http_call(
                endpoint, method="POST", headers=hdrs, body=content, timeout=limit, max_bytes=MAX_AI_RESP_BYTES
            )

        t0 = time.monotonic()
        ok, code, txt = False, 0, "the AI phone does not answer"
        if link.proven or self._ai_phone_is_there(w_url):
            ok, code, txt = ask(body)
            if kind == "openai-vlm" and code in (400, 422) and not link.plain:
                link.plain = True  # an older server: it gets the question without the answer format
                ok, code, txt = ask(self._vision_request(printer, model, raw_bytes, bind=False))
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        err_txt = f"HTTP {code}: {txt[:120]}" if code else txt[:120]
        verdict: dict[str, Any] = {}
        if ok:
            try:
                verdict = self._read_verdict(self._parse_openai_vlm_verdict(txt) if kind == "openai-vlm" else json.loads(txt), kind)
                verdict["worker_url"] = redact_url(w_url)
                verdict["backend"] = str(verdict["backend"] or backend)[:48]
                verdict["latency_ms"] = round(_safe_float(verdict["latency_ms"], elapsed_ms) or 0.0, 1)
            except (ValueError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
                ok, err_txt = False, f"Invalid AI worker JSON: {exc}"

        with self._lock:
            link.proven = ok
            link.failures = 0 if ok else link.failures + 1
            shortest, longest = AI_PHONE_REST_SEC
            link.rest_until = 0.0 if ok else time.monotonic() + min(longest, shortest * 2 ** min(10, link.failures - 1))
            shown = self.ai_workers.get(worker["id"])
            if shown is not None:
                shown["healthy"] = ok
                if ok:
                    shown["requests"] = int(shown.get("requests", 0)) + 1
                    shown["last_latency_ms"] = verdict["latency_ms"]
                    shown["last_backend"] = verdict["backend"]
                    shown["last_error"] = ""
                    shown["last_seen"] = int(time.time())
                else:
                    shown["failures"] = int(shown.get("failures", 0)) + 1
                    hidden = tuple(x for x in (w_key, tok, self.ai_vision_token, self.ai_watcher_token) if x)
                    shown["last_error"] = scrub_text(err_txt, hidden)[:160]
        return verdict if ok else None

    def _ai_phone_is_there(self, url: str) -> bool:
        """A quick look before the long wait for an answer: a phone that is off must cost seconds, not a minute."""
        if self._http_client_override is not None:
            return True
        if not is_url_safe(url, allow_public=self.allow_public_urls, allow_loopback=self.allow_loopback_urls)[0]:
            return True  # the request itself is refused, with the reason
        parts = urllib.parse.urlsplit(url)
        try:
            address = (str(parts.hostname), parts.port or (443 if parts.scheme.lower() == "https" else 80))
            socket.create_connection(address, timeout=3.0).close()
        except (OSError, ValueError):
            return False
        return True

    @staticmethod
    def _vision_request(printer: dict[str, Any], model: str, raw_bytes: bytes, *, bind: bool) -> bytes:
        mime = "image/png" if raw_bytes[:8] == b"\x89PNG\r\n\x1a\n" else "image/jpeg"
        about = f"Printer: {printer.get('brand') or ''} {printer.get('model') or ''}, material {printer.get('material') or 'PLA'}."
        picture = f"data:{mime};base64,{base64.b64encode(raw_bytes).decode('ascii')}"
        request: dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": "system", "content": VISION_QUESTION},
                {"role": "user", "content": [{"type": "text", "text": about}, {"type": "image_url", "image_url": {"url": picture}}]},
            ],
            "max_tokens": 120,
            "temperature": 0.0,
        }
        if bind:
            request["response_format"] = {
                "type": "json_schema", "json_schema": {"name": "verdict", "strict": True, "schema": VISION_ANSWER},
            }
        return json.dumps(request).encode("utf-8")

    def _read_verdict(self, answer: Any, kind: str) -> dict[str, Any]:
        """Only a complete answer that agrees with itself counts; anything else raises and is no verdict at all."""
        if not isinstance(answer, dict):
            raise ValueError("non-dict AI worker response")
        score = answer.get("score", answer.get("failure_score"))
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 1:
            raise ValueError("no score between 0 and 1")
        failed = answer.get("is_failure", None if kind == "openai-vlm" else score >= self.score_threshold)
        if not isinstance(failed, bool):
            raise ValueError("is_failure is neither true nor false")
        label = str(answer.get("label") or answer.get("class") or ("failure" if failed else "ok")).strip()[:48]
        if kind == "openai-vlm" and (label not in VISION_LABELS or failed != (score >= self.score_threshold) or failed == (label == "ok")):
            raise ValueError("score, is_failure and label contradict each other")
        if failed and label.lower() in {"ok", "good", "none", "normal"}:
            raise ValueError("it reports a failure and says that all is well")
        sure = answer.get("confidence")
        if isinstance(sure, bool) or not isinstance(sure, (int, float)) or not 0 <= sure <= 1:
            sure = score if failed else 1.0 - score
        return {
            "score": round(float(score), 4),
            "is_failure": failed,
            "label": label,
            "reason": str(answer.get("reason") or "")[:200],
            "confidence": round(float(sure), 4),
            "worker_url": "",
            "backend": answer.get("backend") or answer.get("model"),
            "latency_ms": answer.get("latency_ms"),
        }

    def _print_check(self, pid: str) -> _PrintCheck:
        """The memory of the running print. What was found on the last one says nothing about this one."""
        with self._lock:
            print_id = str((self.prints.get(pid) or {}).get("id") or "")
            check = self._ai_checks.get(pid)
            if check is None or check.print_id != print_id:
                printer = self.printers.get(pid)
                if printer is not None and print_id:
                    printer["ai"] = {**(printer.get("ai") or {}), "failure_streak": 0, "pause_latched": False}
                check = self._ai_checks[pid] = _PrintCheck(print_id)
            return check

    def _camera_trouble(self, pid: str, check: _PrintCheck, trouble: str, text: str, *, sure: bool) -> None:
        """Show that nobody can watch this print, and tell it once for each print and kind of trouble."""
        with self._lock:
            cur = self.printers.get(pid)
            if cur is None:
                return
            cur["ai"] = {**(cur.get("ai") or {}), "camera": trouble, "reason": text, "last_check_ts": int(time.time())}
            state = str((cur.get("telemetry") or {}).get("state") or cur.get("state") or "")
            if not sure or trouble in check.told or state != "printing":
                return
            check.told.add(trouble)
            name = str(cur.get("name") or pid)
        self._emit_alert(
            "camera_problem",
            f"{name}: {text}. The print itself may be fine, but its pictures cannot be checked until this is solved.",
            {"printer_id": pid, "camera": trouble, "print_id": check.print_id},
        )

    def _same_picture_again(self, printer: dict[str, Any], check: _PrintCheck) -> dict[str, Any]:
        """The camera sent exactly the bytes of the last check: nothing to judge, and after some time a frozen camera."""
        pid = printer["id"]
        since = time.monotonic() - check.same_since
        check.same += 1
        frozen = check.same >= 3 and since >= FROZEN_AFTER_SEC
        if frozen:
            self._camera_trouble(pid, check, "frozen", f"the camera has sent the very same picture for {round(since / 60)} minutes", sure=True)
        with self._lock:
            streak = int(((self.printers.get(pid) or {}).get("ai") or {}).get("failure_streak", 0))
        return {
            "ts": int(time.time()),
            "printer_id": pid,
            "score": 0.0,
            "is_failure": False,
            "label": "frozen" if frozen else "same_picture",
            "reason": "the camera sent the same picture as before",
            "confidence": 0.0,
            "worker_url": "local",
            "backend": "none",
            "latency_ms": 0.0,
            "failure_streak": streak,
            "streak_threshold": self.streak_threshold,
            "auto_pause_effective": self.auto_pause and bool(printer.get("auto_pause")),
            "pause_triggered": False,
            "pause_detail": "",
            "ai_briefing": None,
        }

    def run_ai_check(self, printer_id: str, *, image_bytes: bytes | None = None) -> dict[str, Any]:
        """Judge the current picture of a printer (or the given one). Tells a person; pauses only if both switches allow it."""
        printer = self._get_printer_internal(printer_id)
        pid = printer["id"]
        check = self._print_check(pid)

        if image_bytes is None:
            raw_bytes, _ctype = self.fetch_printer_snapshot(pid)
            digest = hashlib.sha256(raw_bytes).digest()
            if digest == check.digest:
                return self._same_picture_again(printer, check)
            check.digest, check.same, check.same_since = digest, 0, time.monotonic()
        else:
            if len(image_bytes) > MAX_SNAPSHOT_BYTES:
                raise ValueError("Image exceeds 4 MB limit")
            raw_bytes = image_bytes

        inf = self._infer_with_distributed_workers(printer, raw_bytes, check.print_id)
        dark = inf["label"] == "dark"
        check.dark = check.dark + 1 if dark else 0

        should_incident = False
        per_printer_auto_pause = False
        with self._lock:
            cur = self.printers.get(pid)
            if cur is None:
                raise KeyError(f"Unknown printer '{pid}'")
            ai_state = dict(cur.get("ai") or {})
            streak = int(ai_state.get("failure_streak", 0))
            latched = bool(ai_state.get("pause_latched", False))
            if inf["is_failure"]:
                streak += 1
            else:
                streak = 0
                latched = False

            should_incident = streak >= self.streak_threshold and not latched
            if should_incident:
                latched = True

            per_printer_auto_pause = bool(cur.get("auto_pause", False))
            ai_state.update(
                {
                    "score": inf["score"],
                    "is_failure": inf["is_failure"],
                    "label": inf["label"],
                    "reason": inf["reason"],
                    "camera": "dark" if dark else "ok",
                    "confidence": inf["confidence"],
                    "worker_url": inf["worker_url"],
                    "backend": inf["backend"],
                    "latency_ms": inf["latency_ms"],
                    "failure_streak": streak,
                    "pause_latched": latched,
                    "last_check_ts": int(time.time()),
                }
            )
            cur["ai"] = ai_state
        if dark:
            self._camera_trouble(pid, check, "dark", inf["reason"], sure=check.dark >= 3)

        pause_triggered = False
        pause_detail = ""
        effective_auto_pause = self.auto_pause and per_printer_auto_pause

        # Deterministic hardware safety ALWAYS executes unconditionally BEFORE any optional advisory LLM hook!
        if should_incident:
            if "picture-watch" in inf["backend"]:
                found = (
                    f"the camera picture looks very different: {inf['reason']} ({streak} checks in a row). Please have a look. "
                    "This check only compares pictures, it cannot tell whether the print failed"
                )
            else:
                found = f"the AI model sees a failed print: {inf['label']} (score {inf['score']}, {streak} checks in a row). Please have a look"
            found = f"{printer.get('name') or pid}: {found}"
            extra = {"printer_id": pid, "print_id": check.print_id, "score": inf["score"], "label": inf["label"], "worker_url": inf["worker_url"]}
            if effective_auto_pause:
                try:
                    cmd_res = self.command_printer(pid, "pause")
                    pause_triggered = bool(cmd_res.get("ok"))
                    pause_detail = f"native {printer['driver']} pause: {'ok' if pause_triggered else cmd_res.get('detail', 'failed')}"
                except Exception as exc:
                    pause_detail = f"native pause error: {scrub_text(str(exc), _printer_secrets(printer))[:140]}"
                if pause_triggered:
                    with self._lock:
                        self.pause_triggered_count += 1
                self._emit_alert("print_failure_pause", f"{found}. Auto-pause: {pause_detail}.", extra)
            else:
                why = "global AUTO_PAUSE=FALSE" if not self.auto_pause else "printer auto_pause=false"
                pause_detail = f"alert-only ({why})"
                if time.monotonic() - check.alerted_at >= ALERT_AGAIN_SEC:
                    check.alerted_at = time.monotonic()
                    self._emit_alert("print_failure_alert", f"{found}. The printer was not paused: {pause_detail}.", extra)
            with self._lock:
                if pid in self.printers:
                    self.printers[pid]["ai"]["last_pause_detail"] = pause_detail

        # Strictly advisory LLM hook AFTER deterministic pause/alert has completed!
        ai_briefing = None
        if should_incident and self.ai_supervisor_url:
            ai_briefing = self.request_ai_briefing(
                {
                    "event": "print_failure",
                    "printer_id": pid,
                    "brand": printer.get("brand"),
                    "model": printer.get("model"),
                    "score": inf["score"],
                    "label": inf["label"],
                    "streak": streak,
                    "pause_triggered": pause_triggered,
                },
                trigger="print_failure",
            )

        rec = {
            "ts": int(time.time()),
            "printer_id": pid,
            **inf,
            "failure_streak": streak,
            "streak_threshold": self.streak_threshold,
            "auto_pause_effective": effective_auto_pause,
            "pause_triggered": pause_triggered,
            "pause_detail": pause_detail,
            "ai_briefing": ai_briefing,
        }
        with self._lock:
            self.ai_history.appendleft(rec)
        return rec

    # ------------------------------------------------------------------
    # Material Accounting & Optional Local AI Supervisor Briefing
    # ------------------------------------------------------------------

    def record_material_usage(self, material: str, grams: float) -> dict[str, Any]:
        if isinstance(grams, bool):
            raise ValueError("grams must be numeric")
        gv = float(grams)
        if not math.isfinite(gv) or gv <= 0.0:
            raise ValueError("grams must be a positive finite number")
        mat = normalize_material(material)
        with self._lock:
            self.material_grams[mat] = round(self.material_grams.get(mat, 0.0) + gv, 2)
            self._save_hub_state_locked()
            snap = dict(self.material_grams)
        return {"material": mat, "added_grams": round(gv, 2), "material_grams": snap}

    def request_ai_briefing(self, context: dict[str, Any] | None = None, *, trigger: str = "manual") -> dict[str, Any]:
        with self._lock:
            fleet_snap = dict(self._last_fleet_summary)
            mat_snap = dict(self.material_grams)
            workers_n = len(self.ai_workers)
        ctx = context if context is not None else {
            "fleet": fleet_snap,
            "material_grams": mat_snap,
            "ai_workers": workers_n,
        }
        ctx_json = json.dumps(redact_secrets(ctx))
        if len(ctx_json.encode("utf-8")) > MAX_AI_CTX_BYTES:
            raise ValueError("AI briefing context exceeds 16 KB limit")
        deterministic = (
            f"Fleet: {fleet_snap['printing_count']} printing / {fleet_snap['online_count']} online, "
            f"paused/failed={fleet_snap['paused_or_failed']}, remote_ai_phones={workers_n}."
        )
        if not self.ai_supervisor_url:
            res = {
                "ok": False,
                "trigger": trigger,
                "error": "AI_SUPERVISOR_URL not configured",
                "deterministic_summary": deterministic,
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
                    "content": "You are a concise 3D print farm supervisor. Summarize status and safety recommendations in <= 3 sentences.",
                },
                {"role": "user", "content": ctx_json},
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
            max_bytes=MAX_AI_RESP_BYTES,
        )
        if not ok:
            res = {
                "ok": False,
                "trigger": trigger,
                "error": f"AI supervisor unavailable (HTTP {code}): {txt[:160]}",
                "deterministic_summary": deterministic,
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
            "briefing": briefing_txt or deterministic,
            "deterministic_summary": deterministic,
            "ts": int(time.time()),
        }
        with self._lock:
            self._last_ai_briefing = res
        return res

    # ------------------------------------------------------------------
    # Background Poll & Distributed AI Inspection Threads
    # ------------------------------------------------------------------

    def start_background_threads(self) -> None:
        self._stop.clear()
        self._outbox.start()
        self._mqtt.start()
        if self._poll_thread is None or not self._poll_thread.is_alive():
            self._poll_thread = threading.Thread(target=self._poll_loop, name="printfarm-hub-poll", daemon=True)
            self._poll_thread.start()
        if self._ai_thread is None or not self._ai_thread.is_alive():
            self._ai_thread = threading.Thread(target=self._ai_loop, name="printfarm-hub-ai", daemon=True)
            self._ai_thread.start()

    def stop_background_threads(self) -> None:
        self._stop.set()
        self._poll_wake.set()
        self._outbox.stop()
        self._mqtt.stop()

    def _poll_and_tell(self, printer_id: str) -> None:
        try:
            self.poll_printer(printer_id)
        finally:
            self._mqtt.look_at(printer_id)

    def _in_background(
        self, printer_ids: list[str], busy: set[str], slots: threading.BoundedSemaphore, check: Callable[[str], Any]
    ) -> None:
        """Check each printer in its own thread, so that one that does not answer holds up no other.

        A printer whose last check still runs is left out.
        """

        def run(pid: str) -> None:
            try:
                with slots:
                    if not self._stop.is_set():
                        check(pid)
            except Exception:
                pass
            finally:
                with self._lock:
                    busy.discard(pid)

        with self._lock:
            due = [pid for pid in printer_ids if pid not in busy]
            busy.update(due)
        for pid in due:
            try:
                threading.Thread(target=run, args=(pid,), name=f"printfarm-check-{pid}", daemon=True).start()
            except RuntimeError:  # the phone has no room for another thread now: this printer waits for the next round
                with self._lock:
                    busy.discard(pid)

    def page_in_use(self) -> None:
        """Somebody looks at the printers now: ask all of them at the usual pace, and at once those that rested."""
        rested = time.monotonic() >= self._watched_until
        self._watched_until = time.monotonic() + PAGE_IN_USE_SEC
        if rested:
            self._poll_wake.set()

    def poll_soon(self, printer_id: str = "") -> None:
        """Something was changed or commanded: look at that printer (or all) after it had a moment to react."""
        with self._lock:
            for pid in [printer_id] if printer_id else list(self.printers):
                self._poll_soon[pid] = time.monotonic() + POLL_AFTER_COMMAND_SEC
                self._quiet_since.pop(pid, None)
        self._poll_wake.set()

    def _poll_pace(self, pid: str, now: float) -> float:
        """How long to wait between two polls of a printer. One whose print is still open never rests."""
        printer = self.printers[pid]
        state = str((printer.get("telemetry") or {}).get("state") or printer.get("state") or "").lower()
        if state not in _RESTING_STATES or pid in self.prints:
            self._quiet_since.pop(pid, None)
            return self.poll_interval_sec
        known, since = self._quiet_since.get(pid, ("", now))
        if known != state:
            self._quiet_since[pid] = (state, now)
            since = now
        if now < self._watched_until or now - since < POLL_REST_AFTER_SEC:
            return self.poll_interval_sec
        away = state == "offline" and now - since >= POLL_AWAY_AFTER_SEC
        return max(self.poll_interval_sec, POLL_AWAY_SEC if away else POLL_REST_SEC)

    def _due_polls(self) -> tuple[list[str], float]:
        """The printers to ask now, and how long nothing else is due."""
        now = time.monotonic()
        wait = 60.0
        due: list[str] = []
        together = self.poll_interval_sec / 4  # those nearly due are asked in the same round: one wakeup, not many
        with self._lock:
            for known in (self._polled_at, self._poll_soon, self._quiet_since):
                for pid in [x for x in known if x not in self.printers]:
                    del known[pid]
            for pid in self.printers:
                pace = self._poll_pace(pid, now)
                left = self._polled_at[pid] + pace - now if pid in self._polled_at else 0.0
                soon = self._poll_soon.get(pid)
                if left <= together or (soon is not None and soon <= now):
                    due.append(pid)
                    self._polled_at[pid] = now
                    if soon is not None and soon <= now:
                        del self._poll_soon[pid]
                    left = pace
                if pid in self._poll_soon:
                    left = min(left, self._poll_soon[pid] - now)
                wait = min(wait, left)
        return due, max(0.01, wait)

    def _poll_loop(self) -> None:
        busy: set[str] = set()
        while True:
            self._poll_wake.clear()
            if self._stop.is_set():
                return
            due, wait = self._due_polls()
            self._in_background(due, busy, self._poll_slots, self._poll_and_tell)
            self._poll_wake.wait(wait)

    def _scheduled_ai_check(self, printer_id: str) -> None:
        check = self._print_check(printer_id)
        base = self.ai_check_interval_sec
        wait = longest = max(base, AI_LONGEST_INTERVAL_SEC)
        try:
            result = self.run_ai_check(printer_id)
        except (OSError, ValueError) as exc:
            check.no_answer += 1
            wait = max(base, min(CAMERA_REST_SEC, base * 2 ** min(10, check.no_answer)))
            # Many presets only guess the address of a camera: before the first picture of a print there may be none at all.
            lost = isinstance(exc, OSError) and check.digest != b"" and check.no_answer >= 3
            self._camera_trouble(printer_id, check, "no_answer", f"the camera does not answer ({str(exc)[:120]})", sure=lost)
        else:
            check.no_answer = 0
            if result["label"] in {"frozen", "dark", "not_checked"}:
                check.calm = 0
            elif result["is_failure"] or result["score"] * 2 >= self.score_threshold:
                check.calm = 0
                wait = base
            else:
                check.calm += 1
                wait = min(longest, base * (1 if check.calm < 12 else 2 if check.calm < 24 else 4))
            if result["worker_url"] == "local":  # large pictures on a slow phone: at most a twentieth of its time per printer
                wait = max(wait, min(longest, result["latency_ms"] / 1000.0 * 20.0))
        finally:
            check.due = time.monotonic() + wait

    def _ai_checks_due(self) -> list[str]:
        soon = time.monotonic() + self.ai_check_interval_sec / 2  # half a round early is better than most of a round late
        with self._lock:
            for pid in [p for p in self._ai_checks if p not in self.prints]:
                del self._ai_checks[pid]  # the print is over
            printing = [
                pid
                for pid, p in self.printers.items()
                if str((p.get("telemetry") or {}).get("state") or p.get("state") or "").lower() == "printing" and self._resolve_camera_url(p)
            ]
            return [pid for pid in printing if self._print_check(pid).due <= soon]

    def _ai_loop(self) -> None:
        busy: set[str] = set()
        while not self._stop.is_set():
            self._in_background(self._ai_checks_due(), busy, self._ai_slots, self._scheduled_ai_check)
            self._stop.wait(self.ai_check_interval_sec)

    # ------------------------------------------------------------------
    # Hub Status View (All Secrets Strictly Redacted)
    # ------------------------------------------------------------------

    def status(self, *, brief: bool = False) -> dict[str, Any]:
        """Everything about the hub. `brief` is for the page, which asks again and again: a job without what only its
        own answer needs (`/api/queue` has it), and no `/api/ai/history`. Older alerts are at `/api/alerts`."""
        with self._lock:
            full = {
                "service": "printfarm-hub",
                "preset_count": len(PRINTER_PRESETS),
                "drivers": sorted(DRIVER_CLASSES.keys()),
                "auto_pause": self.auto_pause,
                "streak_threshold": self.streak_threshold,
                "score_threshold": self.score_threshold,
                "pause_triggered_count": self.pause_triggered_count,
                "fleet": dict(self._last_fleet_summary),
                "printers": [self._redact_printer_view(self.printers[k]) for k in sorted(self.printers.keys())],
                "queue": [_brief_job(x) for x in self.list_queue()] if brief else self.list_queue(),
                "ai_workers": [redact_secrets(self.ai_workers[k]) for k in sorted(self.ai_workers.keys())],
                "integrations": {
                    "air_quality_hub": redact_url(self.air_quality_hub_url) if self.air_quality_hub_url else "",
                    "spoolman": redact_url(self.spoolman_url) if self.spoolman_url else "",
                    "go2rtc": redact_url(self.go2rtc_url) if self.go2rtc_url else "",
                    "ai_supervisor": redact_url(self.ai_supervisor_url) if self.ai_supervisor_url else "",
                    "mqtt_configured": bool(self.mqtt_host),
                    "mqtt_connected": self._mqtt.connected,
                    "mqtt_error": self._mqtt.error,
                    "alert_webhook_configured": bool(self.alert_webhook_url),
                    "alert_channel": _alert_channel(self.alert_webhook_url) if self.alert_webhook_url else "",
                    "alerts_waiting": self._outbox.waiting(),
                    "alert_error": self._outbox.last_error,
                },
                "material_grams": dict(self.material_grams),
                "last_hub_push_result": self._last_hub_push_result,
                "last_batch_alert": self._last_batch_alert,
                "last_ai_briefing": self._last_ai_briefing,
                "alerts": list(self.alerts)[:30],
                "alerts_total": len(self.alerts),
            }
            if not brief:
                full["ai_history"] = list(self.ai_history)[:30]
            return full


# Idle, finished and unreachable printers are asked less often while nobody looks at the page.
_RESTING_STATES = frozenset({"idle", "complete", "failed", "offline"})
POLL_REST_AFTER_SEC = 300.0
POLL_REST_SEC = 30.0  # below the 60 seconds after which a Bambu printer closes a silent connection
POLL_AWAY_AFTER_SEC = 1800.0
POLL_AWAY_SEC = 60.0
POLL_AFTER_COMMAND_SEC = 1.5
PAGE_IN_USE_SEC = 20.0
_JOB_DETAILS = frozenset({"archived_path", "driver_result", "sha256"})
_NOISE_KEYS = frozenset({"updated_at", "last_check_ts", "latency_ms", "last_latency_ms", "last_seen", "requests", "filament_used_mm"})


def _brief_job(job: dict[str, Any]) -> dict[str, Any]:
    """A job of the queue as the page lists it. Why it failed is `detail`."""
    out = dict(job)
    for key in _JOB_DETAILS:
        out.pop(key, None)
    meta = job.get("metadata")
    if isinstance(meta, dict):
        out["metadata"] = {k: v[:60] if isinstance(v, str) else v for k, v in meta.items() if v not in (None, "") and not isinstance(v, (dict, list))}
    result = job.get("driver_result")
    if isinstance(result, dict) and not result.get("ok") and result.get("detail"):
        out["detail"] = str(result["detail"])[:160]
    return out


def _without_noise(obj: Any) -> Any:
    """The status as far as a person sees a difference: no "last asked at", whole degrees and minutes.

    Two answers that are the same here count as the same (their ETag), so the browser keeps the one it has.
    """
    if isinstance(obj, dict):
        out = {}
        for key, val in obj.items():
            if key in _NOISE_KEYS:
                continue
            if type(val) is float and key.endswith("temp"):
                val = round(val)
            elif type(val) in (int, float) and key.endswith("_sec"):
                val = val // 60
            elif type(val) in (dict, list):
                val = _without_noise(val)
            out[key] = val
        return out
    if isinstance(obj, list):
        return [_without_noise(x) for x in obj]
    return obj


def _status_answer(status: dict[str, Any]) -> tuple[bytes, bytes]:
    """The status as JSON, and what its ETag is made from. The long queue is turned into JSON only once for both.

    Once a minute the ETag changes anyway, so that no time shown in the page gets older than that.
    """
    noisy = {key: status[key] for key in ("printers", "ai_workers")}
    rest = json.dumps({k: v for k, v in status.items() if k not in noisy}).encode("utf-8")
    tag = b"%d %s %s" % (time.time() // 60, json.dumps(_without_noise(noisy)).encode("utf-8"), rest)
    return b"%s, %s" % (json.dumps(noisy)[:-1].encode("utf-8"), rest[1:]), tag


# ---------------------------------------------------------------------------
# Delivery of Alerts: ntfy, Gotify or a Generic JSON Webhook
# ---------------------------------------------------------------------------

MAX_UNSENT_ALERTS = 50
ALERTS_KEPT = 100  # in server_state.json, for after a restart
ALERT_RETRY_SEC = (5.0, 15.0, 60.0, 300.0, 900.0)  # after the first, second... failure; then every 15 minutes
ALERT_GIVE_UP_SEC = 12 * 3600
ALERT_SAVE_EVERY_SEC = 30.0  # at most one write in this time, to spare the phone's storage
ALERT_REPEAT_SEC = 600.0  # the same alert again within this time is counted, not sent
_ALERT_ONCE_SEC = {"print_finished": 60.0, "print_cancelled": 60.0, "print_failure_pause": 60.0}  # each of these is news
# The text of this one has a new score each time.
_ALERTS_ABOUT_A_PRINTER = frozenset({"print_failure_alert"})
# kind: (title, ntfy priority 1-5, ntfy tags; the first becomes a picture)
_ALERT_LOOKS = {
    "print_finished": ("Print finished", 3, "tada"),
    "print_failed": ("Print failed", 5, "rotating_light"),
    "print_cancelled": ("Print cancelled", 3, "stop_button"),
    "print_failure_alert": ("Print may be failing", 5, "rotating_light"),
    "print_failure_pause": ("Print paused: it may be failing", 5, "rotating_light"),
    "printer_offline_while_printing": ("Printer not reachable while printing", 4, "warning"),
    "camera_problem": ("Camera shows nothing useful", 3, "camera"),
    "service_due": ("Printer needs service", 3, "wrench"),
    "batch_complete": ("All prints are done", 3, "checkered_flag"),
}


def _alert_channel(url: str) -> str:
    """What answers at the address of ALERT_WEBHOOK_URL: "ntfy", "gotify", or "webhook" for anything else."""
    try:
        parts = urllib.parse.urlsplit(url)
        host, port, path = (parts.hostname or "").lower(), parts.port, parts.path.rstrip("/")
    except ValueError:
        return "webhook"
    if path.endswith("/message") and ("gotify" in host or port == 8070 or "token=" in parts.query):
        return "gotify"
    if ("ntfy" in host or port == 8094) and re.fullmatch(r"/[-_A-Za-z0-9]{1,64}", path):  # 8094: apps/ntfy-alerts.json
        return "ntfy"
    return "webhook"


def _header_text(text: str) -> str:
    """Text for an HTTP header, which only holds ASCII. ntfy decodes this form (RFC 2047) again."""
    line = " ".join(text.split())
    return line if line.isascii() else f"=?UTF-8?B?{base64.b64encode(line.encode('utf-8')).decode('ascii')}?="


def _alert_request(url: str, rec: dict[str, Any], printer_name: str = "", *, now: float | None = None) -> tuple[dict[str, str], bytes]:
    """The headers and the body that tell the receiver at `url` about an alert."""
    channel = _alert_channel(url)
    if channel == "webhook":
        return {"Content-Type": "application/json"}, json.dumps(rec).encode("utf-8")
    kind = str(rec.get("kind") or "alert")
    title, priority, tag = _ALERT_LOOKS.get(kind, (kind.replace("_", " ").capitalize(), 3, "printer"))
    if kind == "print_failed" and rec.get("result") == "unknown":
        title, priority, tag = "Print ended, please check it", 4, "question"
    elif kind == "batch_complete" and rec.get("safe_to_enter") is None:
        priority = 2  # without news about the air it only repeats "print finished": no sound
    if printer_name:
        title = f"{title}: {printer_name}"
    text = str(rec.get("message") or title)[:1500]
    ts = float(rec.get("ts") or 0)
    if (time.time() if now is None else now) - ts > 120:
        text += f"\n(From {time.strftime('%H:%M', time.localtime(ts))}. It could not be sent then.)"
    if channel == "gotify":
        answer = {"title": title, "message": text, "priority": {2: 2, 3: 5, 4: 7, 5: 9}[priority]}
        return {"Content-Type": "application/json"}, json.dumps(answer).encode("utf-8")
    return {
        "Content-Type": "text/plain; charset=utf-8",
        "Title": _header_text(title[:120]),
        "Priority": str(priority),
        "Tags": f"{tag},printfarm",
    }, text.encode("utf-8")


class _AlertOutbox:
    """Delivers alerts in a thread of its own, and tries again when that fails.

    The thread is there only while something waits to be sent or written. Everything is guarded by the hub's
    lock, since `add` may be called by somebody who holds it.
    """

    def __init__(self, hub: PrintFarmHub) -> None:
        self._hub = hub
        self._news = threading.Condition(hub._lock)
        self._thread: threading.Thread | None = None
        self._unsent: list[dict[str, Any]] = []
        self._recent: dict[tuple[str, ...], tuple[float, dict[str, Any]]] = {}
        self._failures = 0
        self._next_try = 0.0
        self._save_at: float | None = None
        self._saved_at = -ALERT_SAVE_EVERY_SEC
        self._writing = threading.Lock()
        self.last_error = ""
        self.ha_printers: frozenset[str] = frozenset()  # those that the MQTT broker has entities of
        self._load()

    def keep_ha_printers(self, printer_ids: frozenset[str]) -> None:
        with self._news:
            if printer_ids != self.ha_printers:
                self.ha_printers = printer_ids
                self._save_soon_locked()
                self._start_locked()

    def waiting(self) -> int:
        return len(self._unsent)

    def add(self, rec: dict[str, Any], url: str) -> bool:
        """List an alert and send it. False: the same one was sent a moment ago."""
        kind = str(rec.get("kind"))
        about = str(rec.get("printer_id") or "")
        if rec.get("print_id"):  # of one print: the message has the progress in it, which changes when the Wi-Fi comes and goes
            key: tuple[str, ...] = (kind, about, str(rec["print_id"]), str(rec.get("camera") or ""))
        elif about and kind in _ALERTS_ABOUT_A_PRINTER:
            key = (kind, about)
        else:
            key = (kind, about, str(rec.get("message")))
        now = time.monotonic()
        with self._news:
            self._recent = {k: v for k, v in self._recent.items() if now - v[0] < _ALERT_ONCE_SEC.get(k[0], ALERT_REPEAT_SEC)}
            earlier = self._recent.get(key)
            if earlier is not None:
                told_at, old = earlier
                rec["count"] = int(old.get("count", 1)) + 1
                rec["first_ts"] = old.get("first_ts", old["ts"])
                for place, listed in enumerate(self._hub.alerts):
                    if listed is old:
                        del self._hub.alerts[place]
                        break
                self._hub.alerts.appendleft(rec)
                self._recent[key] = (told_at, rec)
                for item in self._unsent:
                    if item["rec"] is old:
                        item["rec"] = rec
                return False
            self._recent[key] = (now, rec)
            self._hub.alerts.appendleft(rec)
            if url:
                self._unsent.append({"rec": rec, "url": url, "since": now})
                del self._unsent[:-MAX_UNSENT_ALERTS]
            self._save_soon_locked()
            self._start_locked()
            return True

    def start(self) -> None:
        with self._news:
            self._start_locked()

    def stop(self) -> None:
        """What is not written yet is written now; what is not sent yet is sent after the next start."""
        with self._news:
            self._news.notify_all()
            unwritten = self._save_at is not None
        if unwritten:
            self._save(last=True)
        with self._writing:  # a write that has begun is finished, and none begins after this
            pass

    def _save_soon_locked(self) -> None:
        if self._hub.data_dir is not None and self._save_at is None:
            self._save_at = max(time.monotonic() + 0.5, self._saved_at + ALERT_SAVE_EVERY_SEC)

    def _start_locked(self) -> None:
        if self._thread is not None:
            self._news.notify_all()
        elif self._unsent or self._save_at is not None:
            thread = threading.Thread(target=self._run, name="printfarm-hub-alerts", daemon=True)
            try:
                thread.start()
            except RuntimeError:  # the phone has no room for another thread now: the next alert tries again
                return
            self._thread = thread

    def _run(self) -> None:
        while True:
            item = None
            with self._news:
                now = time.monotonic()
                if self._hub._stop.is_set() or not (self._unsent or self._save_at is not None):
                    self._thread = None
                    return
                if self._unsent and self._next_try <= now:
                    item = self._unsent[0]
                elif self._save_at is None or self._save_at > now:
                    waits = [self._next_try] if self._unsent else []
                    waits += [self._save_at] if self._save_at is not None else []
                    self._news.wait(min(waits) - now)
                    continue
            if item is None:
                self._save()
            else:
                self._send(item)

    def _send(self, item: dict[str, Any]) -> None:
        rec = item["rec"]
        with self._hub._lock:
            printer = self._hub.printers.get(str(rec.get("printer_id") or "")) or {}
            name = str(printer.get("name") or rec.get("printer_id") or "")
        # The clock of a phone may jump when it finds the network: it only counts for alerts from before a restart.
        age = time.monotonic() - item["since"] if "since" in item else time.time() - rec["ts"]
        old = age > ALERT_GIVE_UP_SEC
        ok, code, text = False, 0, "it could not be sent for 12 hours"
        if not old:
            try:
                headers, body = _alert_request(item["url"], rec, name)
                ok, code, text = self._hub._http_call(item["url"], method="POST", headers=headers, body=body, timeout=8.0)
            except Exception as exc:  # one odd alert must not end this thread, and with it all later ones
                code, text = 400, f"{type(exc).__name__}: {exc}"
        refused = 400 <= code < 500 and code not in {408, 425, 429}  # trying again would not change that
        with self._news:
            self.last_error = "" if ok else redact_url(f"HTTP {code}: {text}" if code else text)[:200]
            if ok or old or refused:
                self._unsent = [x for x in self._unsent if x is not item]
                self._failures = 0
                self._next_try = 0.0
                self._save_soon_locked()
            else:
                self._next_try = time.monotonic() + ALERT_RETRY_SEC[min(self._failures, len(ALERT_RETRY_SEC) - 1)]
                self._failures += 1

    def _path(self) -> Path | None:
        return None if self._hub.data_dir is None else self._hub.data_dir / "server_state.json"

    def _save(self, *, last: bool = False) -> None:
        path = self._path()
        with self._writing:
            with self._news:
                if self._hub._stop.is_set() and not last:
                    return
                self._save_at = None
                self._saved_at = time.monotonic()
                state = {
                    "alerts": list(self._hub.alerts)[:ALERTS_KEPT],
                    "unsent": [x["rec"] for x in self._unsent if x["url"] == self._hub.alert_webhook_url],
                    "ha_printers": sorted(self.ha_printers),
                }
            if path is not None:
                try:
                    _atomic_write_json(path, state, mode=0o600)
                except (OSError, ValueError, TypeError) as exc:
                    print(f"WARN: {path.name} could not be written: {type(exc).__name__}", flush=True)

    def _load(self) -> None:
        path = self._path()
        if path is None or not path.is_file():
            return

        def usable(alerts: Any) -> list[dict[str, Any]]:
            return [
                a for a in (alerts if isinstance(alerts, list) else [])
                if isinstance(a, dict) and type(a.get("ts")) is int and isinstance(a.get("kind"), str) and isinstance(a.get("message"), str)
            ]

        def no_number(text: str) -> None:
            raise ValueError(f"{text} is no number")

        try:
            state = json.loads(path.read_text(encoding="utf-8"), parse_constant=no_number)
            if not isinstance(state, dict):
                raise ValueError("not an object")
        except (OSError, ValueError, RecursionError) as exc:
            _keep_damaged(path, exc)
            return
        self._hub.alerts.extend(usable(state.get("alerts"))[:ALERTS_KEPT])
        shown = state.get("ha_printers")
        self.ha_printers = frozenset(x for x in (shown if isinstance(shown, list) else []) if isinstance(x, str) and _PRINTER_ID_RE.fullmatch(x))
        if self._hub.alert_webhook_url:
            self._unsent = [
                {"rec": a, "url": self._hub.alert_webhook_url} for a in usable(state.get("unsent"))[-MAX_UNSENT_ALERTS:]
            ]


# ---------------------------------------------------------------------------
# MQTT: Alerts, and the Printers as Home Assistant Devices (Read-Only)
# ---------------------------------------------------------------------------

MQTT_KEEPALIVE_SEC = 45.0
MQTT_RETRY_SEC = (2.0, 300.0)  # the first and the longest wait before another try to connect
MQTT_ALERT_MAX_AGE_SEC = 3600.0  # an automation should not act on something that is long over
_HA_ONLINE_TOPIC = "phonecluster/printfarm/status"
# (key, name, unit, device class, state class, icon)
_HA_SENSORS = (
    ("state", "State", None, None, None, "mdi:printer-3d"),
    ("progress", "Progress", "%", None, "measurement", "mdi:progress-clock"),
    ("time_left", "Time Left", "min", "duration", "measurement", "mdi:timer-sand"),
    ("nozzle_temp", "Nozzle Temperature", "°C", "temperature", "measurement", "mdi:printer-3d-nozzle-heat"),
    ("bed_temp", "Bed Temperature", "°C", "temperature", "measurement", "mdi:radiator"),
    ("file", "File", None, None, None, "mdi:file-outline"),
)


def _ha_discovery(printer: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """The Home Assistant MQTT Discovery topics and configs of one printer."""
    pid = printer["id"]
    node = f"phonecluster_printfarm_{pid}"
    common = {
        "state_topic": f"phonecluster/printfarm/{pid}/state",
        "availability_topic": _HA_ONLINE_TOPIC,
        "device": {
            "identifiers": [node],
            "name": str(printer.get("name") or pid),
            "manufacturer": str(printer.get("brand") or "PhoneCluster"),
            "model": str(printer.get("model") or "3D printer"),
        },
    }
    configs: list[tuple[str, dict[str, Any]]] = []
    for key, name, unit, device_class, state_class, icon in _HA_SENSORS:
        extra = {"unit_of_measurement": unit, "device_class": device_class, "state_class": state_class}
        configs.append((f"homeassistant/sensor/{node}/{key}/config", {
            "name": name,
            "unique_id": f"{node}_{key}",
            "value_template": f"{{{{ value_json.{key} | default(none) }}}}",
            "icon": icon,
            **{k: v for k, v in extra.items() if v is not None},
            **common,
        }))
    configs.append((f"homeassistant/binary_sensor/{node}/online/config", {
        "name": "Online",
        "unique_id": f"{node}_online",
        "value_template": "{{ 'ON' if value_json.online else 'OFF' }}",
        "device_class": "connectivity",
        **common,
    }))
    return configs


def _ha_state(printer: dict[str, Any], before: dict[str, Any], job: dict[str, Any] | None = None) -> dict[str, Any]:
    """What Home Assistant shows of a printer, so rounded that sensor noise is no change.

    `job` is the print that the hub still follows on it. A printer that is out of reach, or idle during a tool change,
    goes on "printing" then: somebody's automation may switch the power off when it no longer does.
    """
    telem = printer.get("telemetry") if isinstance(printer.get("telemetry"), dict) else {}
    state = str(telem.get("state") or printer.get("state") or "offline").lower()
    online = state != "offline" and bool(telem.get("online", True))
    progress = _safe_float(telem.get("progress_pct"), 0.0) or 0.0
    if job is not None and state in {"offline", "idle"}:
        state = "paused" if before.get("state") == "paused" else "printing"
        progress = max(progress, _safe_float(job.get("progress"), 0.0) or 0.0)
    busy = state in {"printing", "paused"}

    def degrees(source: str, key: str) -> int | None:
        now, old = _safe_float(telem.get(source)), before.get(key)
        if now is None or not online:
            return None
        return old if old is not None and abs(now - old) < 0.8 else round(now)

    left = _safe_float(telem.get("remaining_sec", telem.get("time_remaining_sec")))
    return {
        "state": state,
        "online": online,
        "progress": int(progress) if online or busy else None,
        "time_left": max(0, math.ceil(left / 60)) if busy and online and left is not None else None,
        "nozzle_temp": degrees("nozzle_temp", "nozzle_temp"),
        "bed_temp": degrees("bed_temp", "bed_temp"),
        "file": str(telem.get("filename") or (job or {}).get("filename") or "")[:180] or None,
    }


class _MqttLink:
    """The one connection to the MQTT broker. It only sends: nothing that arrives there can command a printer."""

    def __init__(self, hub: PrintFarmHub, *, discovery: bool) -> None:
        self._hub = hub
        self._discovery = discovery
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._bell: socket.socket | None = None
        self._alerts: collections.deque[tuple[float, dict[str, Any]]] = collections.deque(maxlen=MAX_UNSENT_ALERTS)
        self._sent: dict[str, dict[str, Any]] = {}
        self._announced: dict[str, str] = {}
        self._client_id = f"pc-printfarm-hub-{secrets.token_hex(4)}"
        self.connected = False
        self.error = ""

    def start(self) -> None:
        with self._lock:
            if not self._hub.mqtt_host or self._hub._stop.is_set() or (self._thread is not None and self._thread.is_alive()):
                return
            thread = threading.Thread(target=self._run, name="printfarm-hub-mqtt", daemon=True)
            try:
                thread.start()
            except RuntimeError:  # the phone has no room for another thread now: the next alert tries again
                return
            self._thread = thread

    def stop(self) -> None:
        self.wake()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(2.0)  # it says goodbye, so that Home Assistant shows the printers as unavailable

    def alert(self, rec: dict[str, Any]) -> None:
        if self._hub.mqtt_host:
            self._alerts.append((time.monotonic(), rec))
            self.start()
            self.wake()

    def wake(self) -> None:
        with self._lock:
            if self._bell is not None:
                try:
                    self._bell.send(b"x")
                except OSError:  # full: it is about to wake up anyway
                    pass

    def look_at(self, printer_id: str) -> None:
        """Wake the thread if Home Assistant should hear about this printer."""
        if not (self.connected and self._discovery):
            return
        with self._hub._lock:
            printer = self._hub.printers.get(printer_id)
            before = self._sent.get(printer_id)
            news = (printer is None) != (before is None) or (printer is not None and _ha_state(printer, before or {}, self._hub.prints.get(printer_id)) != before)
        if news:
            self.wake()

    def _run(self) -> None:
        stop = self._hub._stop
        ear, bell = socket.socketpair()
        bell.setblocking(False)
        ear.setblocking(False)
        with self._lock:
            self._bell = bell
        wait = MQTT_RETRY_SEC[0]
        try:
            while not stop.is_set():
                started = time.monotonic()
                try:
                    with self._connect() as sock:
                        self.connected, self.error = True, ""
                        self._serve(sock, ear)
                except Exception as exc:
                    self.error = scrub_text(str(exc), (self._hub.mqtt_password,))[:200] or type(exc).__name__
                finally:
                    self.connected = False
                if time.monotonic() - started > 60:
                    wait = MQTT_RETRY_SEC[0]
                stop.wait(wait)
                wait = min(wait * 2, MQTT_RETRY_SEC[1])
        finally:
            with self._lock:
                self._bell = None
            bell.close()
            ear.close()

    def _connect(self) -> socket.socket:
        hub = self._hub
        ok, why = is_host_safe(hub.mqtt_host, hub.mqtt_port, allow_public=hub.allow_public_urls, allow_loopback=True)
        if not ok:
            raise OSError(why)
        # Clean session; the last will, which the broker sends when this connection breaks, is kept there ("retained").
        flags = 0x02 | 0x04 | 0x20
        payload = _mqtt_str(self._client_id) + _mqtt_str(_HA_ONLINE_TOPIC) + _mqtt_str("offline")
        if hub.mqtt_username:
            flags |= 0x80
            payload += _mqtt_str(hub.mqtt_username)
            if hub.mqtt_password:
                flags |= 0x40
                payload += _mqtt_str(hub.mqtt_password)
        body = b"\x00\x04MQTT\x04" + bytes([flags]) + struct.pack("!H", int(MQTT_KEEPALIVE_SEC * 2)) + payload
        sock = socket.create_connection((hub.mqtt_host.strip("[]"), hub.mqtt_port), timeout=5.0)
        try:
            sock.sendall(b"\x10" + mqtt_encode_remaining_length(len(body)) + body)
            code = self._answer(sock, "CONNACK").get("return_code")
            if code != 0:
                raise OSError(f"the MQTT broker refused the login (code {code})")
        except BaseException:
            sock.close()
            raise
        return sock

    @staticmethod
    def _answer(sock: socket.socket, kind: str) -> dict[str, Any]:
        """Wait for one kind of packet. The broker sends nothing else: there is no subscription."""
        deadline = time.monotonic() + 10.0
        buf = b""
        while True:
            sock.settimeout(max(0.01, deadline - time.monotonic()))
            chunk = sock.recv(4096)
            if not chunk:
                raise OSError("the MQTT broker closed the connection")
            packets, buf = mqtt_decode_packets(buf + chunk)
            for packet in packets:
                if packet["type"] == kind:
                    return packet
            if len(buf) > 65536 or time.monotonic() > deadline:
                raise OSError("the MQTT broker sent no usable answer")

    def _serve(self, sock: socket.socket, ear: socket.socket) -> None:
        self._sent = {}  # a broker that was restarted may have lost everything: tell it all again
        self._announced = {}
        online = mqtt_encode_publish(_HA_ONLINE_TOPIC, "online", retain=True)
        next_ping = 0.0
        while not self._hub._stop.is_set():
            if time.monotonic() >= next_ping:
                # "online" each time: the will of an earlier connection may arrive after this one was made.
                self._tell(sock, online)
                next_ping = time.monotonic() + MQTT_KEEPALIVE_SEC
            else:
                self._tell(sock)
            ready, _, _ = select.select([sock, ear], [], [], max(0.0, next_ping - time.monotonic()))
            if ear in ready:
                ear.recv(4096)
            if sock in ready and not sock.recv(4096):
                raise OSError("the MQTT broker closed the connection")
        sock.settimeout(1.0)
        sock.sendall(mqtt_encode_publish(_HA_ONLINE_TOPIC, "offline", retain=True) + mqtt_encode_disconnect())

    def _tell(self, sock: socket.socket, first: bytes = b"") -> None:
        """Send what is new, together with `first`."""
        out = bytearray(first)
        shown = self._hub._outbox.ha_printers
        with self._hub._lock:
            printers = {pid: dict(p) for pid, p in self._hub.printers.items()} if self._discovery else {}
            states = {pid: _ha_state(p, self._sent.get(pid) or {}, self._hub.prints.get(pid)) for pid, p in printers.items()}
        self._hub._outbox.keep_ha_printers(shown | frozenset(printers))
        gone = shown - frozenset(printers)
        for pid in sorted(gone):
            self._announced.pop(pid, None)
            for topic, _config in _ha_discovery({"id": pid}):
                out += mqtt_encode_publish(topic, b"", retain=True)  # empty: Home Assistant removes it
            out += mqtt_encode_publish(f"phonecluster/printfarm/{pid}/state", b"", retain=True)
        for pid, printer in printers.items():
            configs = _ha_discovery(printer)
            about = json.dumps(configs[0][1]["device"])
            if self._announced.get(pid) != about:
                for topic, config in configs:
                    out += mqtt_encode_publish(topic, json.dumps(config), retain=True)
                self._announced[pid] = about
            if states[pid] != self._sent.get(pid):
                out += mqtt_encode_publish(f"phonecluster/printfarm/{pid}/state", json.dumps(states[pid]), retain=True)
        oldest = time.monotonic() - MQTT_ALERT_MAX_AGE_SEC
        alerts = list(self._alerts)
        for made_at, rec in alerts:
            if made_at >= oldest:
                out += mqtt_encode_publish("printfarm/hub/alert", json.dumps(rec), qos=0)
        # The answer to a ping shows that the broker has got everything before it.
        confirm = bool(first or alerts or gone)
        if confirm:
            out += MQTT_PINGREQ
        if out:
            sock.settimeout(10.0)
            sock.sendall(bytes(out))
        if confirm:
            self._answer(sock, "PINGRESP")
            self._hub._outbox.keep_ha_printers(frozenset(printers))
            for item in alerts:
                try:
                    self._alerts.remove(item)
                except ValueError:
                    pass
        self._sent = states


# ---------------------------------------------------------------------------
# Built-In Zero-CDN, 100% XSS-Safe Dark Industrial Web Control Center
# (Strictly document.createElement + textContent only; zero raw HTML injection!)
# ---------------------------------------------------------------------------

_WEB_UI_HTML = """<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>Print lab</title>
<style>
/* Gold is the colour of a print bed, and here it always means: this is for you to do. */
:root{color-scheme:dark;--bg:#14191b;--card:#1d2427;--in:#273034;--line:#3b474c;--edge:#6f7f85;--ink:#eef2f1;--soft:#adb9bc;--key:#e9b84f;--key-ink:#211703;--gold:#f0c566;
--go:#79d2bd;--bad:#ff9c8e;--bad-fill:#c0392b;--room:#39464b;--room2:#2b3539;--frame:#8d9ca1;--plain:#9fb0b5;--grid:rgba(255,255,255,.05);--hot:#ff8a4c;}
[data-theme=light]{color-scheme:light;--bg:#e6ebeb;--card:#fafcfb;--in:#edf1f1;--line:#c6d0d1;--edge:#77878c;--ink:#182022;--soft:#4b5a5f;--key:#e3ad3b;--key-ink:#211703;--gold:#7a5200;
--go:#0b6656;--bad:#a92a1d;--bad-fill:#b3301f;--room:#d3dcdd;--room2:#bfcbcd;--frame:#5b6b70;--plain:#7d8f95;--grid:rgba(20,40,45,.07);--hot:#c94a10;}
*{box-sizing:border-box;}
[hidden]{display:none !important;}
html{-webkit-text-size-adjust:100%;}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;padding-bottom:76px;-webkit-tap-highlight-color:transparent;}
h1,h2,h3,p,ol,ul,figure{margin:0;padding:0;}
ol,ul{list-style:none;}
h2{font-size:1.3rem;line-height:1.25;}
h3{font-size:1.06rem;line-height:1.3;overflow-wrap:anywhere;}
a{color:inherit;}
.soft{color:var(--soft);font-size:.9rem;}
.num{font-variant-numeric:tabular-nums;}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;}
:focus{outline:3px solid var(--gold);outline-offset:2px;}
:focus:not(:focus-visible){outline:none;}
.skip{position:absolute;left:-999px;top:8px;z-index:40;background:var(--key);color:var(--key-ink);padding:11px 16px;border-radius:10px;}
.skip:focus{left:8px;}

button,.btn{font:inherit;font-weight:600;color:var(--ink);background:var(--in);border:1px solid var(--edge);border-radius:10px;min-height:44px;min-width:44px;padding:8px 14px;cursor:pointer;touch-action:manipulation;text-align:center;}
.btn{display:inline-block;text-decoration:none;line-height:1.6;}
button:hover,.btn:hover{border-color:var(--ink);}
button:active{transform:translateY(1px);}
button:disabled{opacity:.55;cursor:default;}
button.main{background:var(--key);border-color:var(--key);color:var(--key-ink);}
button.bad{color:var(--bad);border-color:var(--bad);}
button.bad.sure{background:var(--bad-fill);border-color:var(--bad-fill);color:#fff;}
button.quiet{background:none;}
input,select{font:inherit;color:var(--ink);background:var(--in);border:1px solid var(--edge);border-radius:10px;min-height:44px;width:100%;padding:8px 12px;}
input[type=checkbox]{width:24px;min-height:24px;height:24px;margin:0 10px 0 0;flex:none;accent-color:var(--key);}
input::placeholder{color:var(--soft);opacity:1;}
label.f{display:block;}
label.f>span,.f>label{display:block;font-size:.9rem;color:var(--soft);margin-bottom:4px;}
label.tick{display:flex;align-items:center;min-height:44px;}
.fields{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,210px),1fr));gap:14px;align-items:end;}
.row{display:flex;flex-wrap:wrap;align-items:center;margin:-4px;}
.row>*{margin:4px;}
.row>.grow{flex:1 1 auto;}
.between{display:flex;justify-content:space-between;align-items:baseline;}
.between>*+*{margin-left:12px;}

header{display:flex;align-items:center;justify-content:space-between;max-width:1720px;margin:0 auto;padding:12px 16px 4px;}
.brand{display:flex;align-items:center;min-width:0;flex:1 1 auto;}
.brand svg{width:38px;height:38px;flex:none;margin-right:10px;}
.brand h1{font-size:1.22rem;line-height:1.2;letter-spacing:-.01em;}
.brand p{font-size:.9rem;color:var(--soft);}
#live{background:none;border-color:transparent;font-weight:500;font-size:.9rem;color:var(--soft);padding:8px;}
#live::before{content:"";display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--go);margin-right:8px;}
.lost #live{color:var(--bad);max-width:46%;text-align:right;}
.lost #live::before{background:var(--bad);}
.lost #fleet,.lost #cams{opacity:.5;}
nav{position:fixed;z-index:20;left:0;right:0;bottom:0;background:var(--card);border-top:1px solid var(--line);display:grid;grid-template-columns:repeat(5,1fr);padding-bottom:env(safe-area-inset-bottom,0);}
nav a{display:block;position:relative;text-align:center;text-decoration:none;color:var(--soft);font-size:.8rem;font-weight:600;padding:7px 0 9px;min-height:60px;}
nav svg{display:block;width:26px;height:26px;margin:0 auto 2px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;}
nav a[aria-current]{color:var(--ink);}
nav a[aria-current]::before{content:"";position:absolute;top:-1px;left:22%;right:22%;height:3px;border-radius:0 0 3px 3px;background:var(--key);}
nav b{position:absolute;top:4px;left:50%;margin-left:8px;min-width:19px;height:19px;border-radius:10px;background:var(--key);color:var(--key-ink);font-size:.74rem;line-height:19px;padding:0 5px;}
main{max-width:1720px;margin:0 auto;padding:10px 16px 24px;}
main>section>h2{margin:0 0 12px;}
.box{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:16px;margin-bottom:16px;}
.box>h2,.box>h3{margin-bottom:10px;}
.box>*+*{margin-top:12px;}
.box>.sr+*{margin-top:0;}
.notice{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;border:1px solid var(--gold);background:var(--card);border-radius:14px;padding:8px 14px;margin:0 0 14px;}
.notice>*{margin:4px 0;}
.notice form{display:flex;flex:1 1 280px;max-width:520px;}
.notice form button{margin-left:8px;flex:none;}
.notice p{flex:1 1 240px;margin-right:12px;}
.wants{margin:0 0 12px;}
.wants button{padding:8px 12px;border-color:var(--gold);color:var(--gold);background:var(--card);}

#fleet{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,300px),1fr));gap:16px;}
.card{display:flex;flex-direction:column;background:var(--card);border:1px solid var(--line);border-radius:18px;overflow:hidden;--tone:var(--soft);--fil:var(--plain);scroll-margin-top:12px;contain:content;content-visibility:auto;contain-intrinsic-size:1px 620px;contain-intrinsic-size:auto 620px;}
.card[data-state=printing]{--tone:var(--go);}
.card[data-state=paused],.card[data-state=complete]{--tone:var(--gold);}
.card[data-state=failed]{--tone:var(--bad);}
.card.drop{outline:3px dashed var(--gold);outline-offset:-3px;}
.card .in{padding:12px 16px 14px;flex:1 1 auto;display:flex;flex-direction:column;}
.card .in>*+*{margin-top:10px;}
.top{padding:13px 16px 9px;display:flex;justify-content:space-between;align-items:baseline;}
.state{flex:none;margin-left:10px;font-weight:650;font-size:.92rem;color:var(--tone);}
.state::before{content:"";display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:7px;background:var(--tone);}
.card[data-state=offline] .state::before,.card[data-state=idle] .state::before{background:none;box-shadow:inset 0 0 0 2px var(--tone);}
.stage{position:relative;overflow:hidden;background-color:var(--room2);background-image:linear-gradient(var(--grid) 1px,transparent 1px),linear-gradient(90deg,var(--grid) 1px,transparent 1px);background-size:18px 18px;background-position:center;}
.stage::before{content:"";display:block;padding-top:66%;}
.stage>*{position:absolute;}
.scene{left:0;top:0;width:100%;height:100%;}
.card[data-state=offline] .scene,.card[data-state=offline] .head{opacity:.45;}
.head{left:43.333%;width:13.333%;height:auto;margin-top:0;}
/* The head moves once with every answer of the hub. A movement that never ends cost ten times as much power. */
.card[data-state=printing] .head{transition:transform 1.3s ease-in-out;will-change:transform;}
.stage .cam{left:0;top:0;width:100%;height:100%;object-fit:cover;background:#0b0e0f;}
.stage .none{left:0;right:0;top:44%;text-align:center;color:#c4ced0;}
.stage .swap{right:6px;bottom:6px;padding:9px;background:var(--card);border-color:var(--line);}
.swap svg{display:block;width:24px;height:24px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linejoin:round;stroke-linecap:round;}
.fr{fill:none;stroke:var(--frame);stroke-width:5;stroke-linejoin:round;stroke-linecap:round;}
.thin{fill:none;stroke:var(--frame);stroke-width:1.6;}
.room{fill:var(--room);}
.bed{fill:#d9a441;stroke:#6b4a10;stroke-width:.8;}
.glow{fill:var(--hot);}
.rows path{fill:none;stroke-width:3.1;stroke-linecap:round;}
.rows .rim{stroke:var(--frame);stroke-width:4.4;opacity:.55;}
.ghost{fill:none;stroke:var(--frame);stroke-width:1.2;stroke-linecap:round;opacity:.5;}
.tool{fill:var(--frame);}
.tool.lit{fill:var(--ink);}
.pct{font-size:3.1rem;line-height:1;font-weight:700;letter-spacing:-.045em;font-variant-numeric:tabular-nums;}
.pct small{font-size:1.4rem;letter-spacing:0;margin-left:2px;font-weight:600;}
.when{text-align:right;line-height:1.3;}
.when b{display:block;font-size:1.06rem;}
.strand{height:10px;border-radius:6px;background:var(--in);box-shadow:inset 0 0 0 1px var(--edge);overflow:hidden;}
.strand i{display:block;height:100%;width:100%;border-radius:6px;background:var(--fil);box-shadow:inset 0 0 0 1px var(--edge);transform:translateX(-100%);}
.file{overflow-wrap:anywhere;font-weight:600;}
.file .soft{font-weight:400;display:block;}
.bigkey{display:block;width:100%;min-height:72px;border-radius:14px;font-size:1.24rem;line-height:1.25;padding:10px 14px;}
.bigkey span{display:block;font-size:.92rem;font-weight:500;overflow-wrap:anywhere;margin-top:2px;}
.temps{display:flex;flex-wrap:wrap;margin:0 -14px -4px 0;}
.temps>span{margin:0 14px 4px 0;white-space:nowrap;}
.temps b{font-variant-numeric:tabular-nums;}
.temps i{display:inline-block;width:12px;height:12px;border-radius:50%;box-shadow:0 0 0 1px var(--edge);margin-right:6px;vertical-align:-1px;}
.warn{color:var(--bad);overflow-wrap:anywhere;}
.keys{display:grid;grid-auto-flow:column;grid-auto-columns:1fr;gap:8px;}
.keys button{padding:6px;line-height:1.2;}
.card>.in>.keys{grid-auto-columns:auto;}
.keys.armed{display:block;}
.keys.armed button{display:none;}
.keys.armed button.sure{display:block;width:100%;min-height:56px;}
.sureq{border:1px solid var(--bad);border-radius:12px;padding:12px;}
.sureq .keys{margin-top:10px;}
details>summary{cursor:pointer;min-height:44px;display:flex;align-items:center;font-weight:600;list-style:none;}
details>summary::-webkit-details-marker{display:none;}
details>summary::after{content:"";width:9px;height:9px;border:solid var(--soft);border-width:0 2px 2px 0;transform:rotate(45deg);margin:-4px 5px 0 auto;flex:none;}
details[open]>summary::after{transform:rotate(-135deg);margin-top:4px;}
.card .in>details{border-top:1px solid var(--line);margin-top:auto;margin-bottom:-8px;}
.card .in>.last{flex:1 1 12px;min-height:12px;margin:0;}
.card details>*+*{margin-top:10px;}
.card details .soft{overflow-wrap:anywhere;}
@media (min-width:760px){
.solo #fleet{grid-template-columns:minmax(0,1100px);justify-content:center;}
.solo .card{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(300px,1fr);}
.solo .top{grid-column:1/-1;}
.solo .stage{align-self:start;}
.solo .pct{font-size:4.4rem;}
}

.file-drop{display:block;border:2px dashed var(--edge);border-radius:14px;text-align:center;padding:22px 14px;cursor:pointer;overflow-wrap:anywhere;}
.file-drop b{display:block;font-size:1.06rem;}
.over .file-drop,.file-drop:hover{border-color:var(--gold);}
input:focus+.file-drop{outline:3px solid var(--gold);outline-offset:2px;}
.job{display:grid;grid-template-columns:auto 56px minmax(0,1fr);gap:4px 12px;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:10px 12px;margin-bottom:8px;position:relative;}
.job.still{grid-template-columns:56px minmax(0,1fr);}
.job.up{z-index:5;box-shadow:0 10px 30px rgba(0,0,0,.45);border-color:var(--gold);}
.job .acts{grid-column:1/-1;}
.grip{touch-action:none;cursor:grab;width:44px;min-height:56px;padding:0;background:none;border:0;margin:0 -8px 0 -8px;}
.grip::before{content:"";display:block;width:18px;height:14px;margin:auto;background:linear-gradient(var(--soft) 2px,transparent 2px) 0 0/100% 6px;}
.pic{width:56px;height:56px;border-radius:10px;background:var(--room);overflow:hidden;}
.pic img,.pic svg{display:block;width:100%;height:100%;object-fit:contain;}
.name{font-weight:600;overflow-wrap:anywhere;line-height:1.3;}
.res{font-weight:650;}
.res.finished{color:var(--go);}
.res.failed{color:var(--bad);}
@media (min-width:860px){
.job{grid-template-columns:auto 56px minmax(0,1fr) auto;}
.job.still{grid-template-columns:56px minmax(0,1fr) auto;}
.job .acts{grid-column:auto;}
}
.sect{margin:22px 0 10px;}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));background:var(--card);border:1px solid var(--line);border-radius:16px;overflow:hidden;margin-bottom:16px;}
.tiles div{box-shadow:1px 1px 0 var(--line);padding:12px 14px;}
.tiles b{display:block;font-size:1.6rem;line-height:1.2;font-variant-numeric:tabular-nums;letter-spacing:-.02em;}
.lines>li{border-top:1px solid var(--line);padding:9px 0;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;}
.lines>li>:first-child{flex:1 1 200px;min-width:0;overflow-wrap:anywhere;margin-right:12px;}
.code{font-family:ui-monospace,Consolas,monospace;font-size:.86rem;overflow-wrap:anywhere;}
.say{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--in);border-radius:12px;padding:12px;}
#cams{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,320px),1fr));gap:12px;}
.shot{display:block;width:100%;padding:0;position:relative;overflow:hidden;border-radius:14px;background:#0b0e0f;border-color:var(--line);text-align:left;}
.shot::before{content:"";display:block;padding-top:56.25%;}
.shot img{position:absolute;left:0;top:0;width:100%;height:100%;object-fit:cover;}
.shot .cap{position:absolute;left:0;right:0;bottom:0;padding:24px 12px 9px;color:#fff;background:linear-gradient(transparent,rgba(0,0,0,.82));display:flex;justify-content:space-between;}
.shot .none{position:absolute;left:0;right:0;top:42%;text-align:center;color:#c4ced0;}
.noimg{visibility:hidden;}
#full{position:fixed;z-index:50;left:0;top:0;right:0;bottom:0;background:#000;color:#fff;}
#full img{width:100%;height:100%;object-fit:contain;}
#full .bar{position:absolute;left:0;right:0;bottom:0;padding:30px 14px 14px;background:linear-gradient(transparent,rgba(0,0,0,.85));display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;}
#full button{background:#1d2427;color:#eef2f1;border-color:#6f7f85;}
#full .none{position:absolute;left:0;right:0;top:46%;text-align:center;}
#toast{position:fixed;z-index:60;left:12px;right:12px;bottom:80px;margin:auto;max-width:520px;background:var(--ink);color:var(--bg);border-radius:12px;padding:12px 16px;overflow-wrap:anywhere;box-shadow:0 8px 30px rgba(0,0,0,.4);}
#toast:empty{display:none;}
@media (max-width:859px){.wants{display:grid;grid-template-columns:1fr 1fr;}.wants button{font-size:.92rem;line-height:1.25;overflow-wrap:anywhere;}body:not(.lost) #live-say{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);}#live::before{margin:0 6px;}}
@media (min-width:860px){
body{padding-bottom:0;}
header{padding-top:16px;}
nav{position:static;max-width:1720px;margin:0 auto;padding:0 16px;background:none;border:0;display:flex;}
nav a{display:flex;align-items:center;min-height:48px;padding:6px 14px;font-size:1rem;border-radius:10px;}
nav a:hover{color:var(--ink);}
nav svg{width:22px;height:22px;margin:0 8px 0 0;}
nav a[aria-current]::before{top:auto;bottom:0;left:14px;right:14px;border-radius:3px;}
nav b{position:static;margin-left:8px;}
main{padding-top:16px;}
#toast{bottom:20px;}
}
@media (prefers-reduced-motion:reduce){*{transition:none !important;}.head{transform:none !important;}}
</style>
</head>
<body>
<a class="skip" href="#main">Skip to the content</a>
<header>
  <div class="brand"><svg viewBox="0 0 38 38" aria-hidden="true"><path d="M12 3h14v9l-5 6h-4l-5-6z" fill="var(--frame)"/><path d="M7 24h24M5 29.5h28M7 35h24" stroke="var(--key)" stroke-width="3.6" stroke-linecap="round"/></svg>
    <div><h1>Print lab</h1><p id="sum">Asking the printers</p></div></div>
  <button id="live" type="button" title="Ask again now"><span id="live-say">Live</span></button>
</header>
<nav aria-label="Main">
  <a href="#printers"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 3h16v18H4zM4 8h16M12 8v3M8 18h8M9.5 15h5"/></svg>Printers</a>
  <a href="#queue"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 5h16v5H4zM4 14h16M4 19h16"/></svg>Queue<b id="q-badge" hidden></b></a>
  <a href="#history"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/></svg>History</a>
  <a href="#cameras"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 7h4l2-3h6l2 3h4v13H3z"/><circle cx="12" cy="13" r="4"/></svg>Cameras</a>
  <a href="#settings"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/></svg>Settings</a>
</nav>
<main id="main" tabindex="-1">
  <div class="notice" id="lock" hidden>
    <p id="lock-say">You can look. To control printers, enter the access token. It is the APP_API_TOKEN that "pc apps credentials printfarm-hub" shows on the Master, or the dashboard under Logs &amp; logins.</p>
    <form id="lock-form"><input type="text" name="username" value="printlab" autocomplete="username" hidden>
      <input id="lock-token" type="password" aria-label="Access token" autocomplete="current-password" placeholder="Access token"><button class="main">Unlock</button></form>
  </div>

  <section id="v-printers" hidden>
    <h2 class="sr">Printers</h2>
    <div class="row wants" id="wants"></div>
    <div id="fleet"></div>
    <div class="box" id="empty" hidden><h2>No printers yet</h2>
      <p>Add your first printer: choose its model, type its address in your network, done.</p>
      <a class="btn" href="#settings" id="empty-add">Add a printer</a></div>
    <div class="box" style="margin-top:16px"><div class="row"><h2 class="grow">Messages</h2><button type="button" id="brief">Sum up the workshop</button></div>
      <p class="say" id="brief-out" hidden></p>
      <ol class="lines" id="alerts"></ol><button type="button" id="alerts-all" class="quiet" hidden>Show all</button></div>
  </section>

  <section id="v-queue" hidden>
    <h2>Queue</h2>
    <form class="box" id="up">
      <input class="sr" id="up-file" type="file" multiple accept=".gcode,.bgcode,.3mf,.gco">
      <label class="file-drop" for="up-file"><b id="up-name">Choose sliced files, or drop them here</b><span class="soft">.gcode, .bgcode, .3mf or .gcode.3mf, up to 64 MB each</span></label>
      <div class="fields">
        <label class="f"><span>For</span><select id="up-printer"></select></label>
        <label class="f" id="up-mode-f"><span>Then</span><select id="up-mode"><option value="queue=1">Add to the queue</option><option value="print=0">Only send it to the printer</option><option value="print=1">Send it and start printing now</option></select></label>
        <label class="f" id="up-mat-f"><span>Needs material</span><select id="up-mat"></select></label>
        <label class="f" id="up-model-f"><span>Needs printer model</span><select id="up-model"></select></label>
      </div>
      <label class="tick" id="up-clear-f" hidden><input type="checkbox" id="up-clear">The bed is clear and nobody is reaching into the printer</label>
      <div class="row"><button class="main" id="up-go">Add to the queue</button><button type="button" id="up-stop" hidden>Stop sending</button></div>
      <div id="up-prog" hidden><div class="strand" id="up-bar" role="progressbar" aria-label="Sending" aria-valuemin="0" aria-valuemax="100"><i></i></div><p class="soft num" id="up-say"></p></div>
    </form>
    <div id="q-wait-w"><h3 class="sect">Waiting</h3><ol id="q-wait"></ol><p class="soft" id="q-none">Nothing is waiting. Add a file above, or send one from OrcaSlicer.</p></div>
    <div id="q-now-w"><h3 class="sect">On the printers</h3><ol id="q-now"></ol></div>
    <div id="q-done-w"><h3 class="sect">Done</h3><ol id="q-done"></ol><button type="button" class="quiet" id="q-more" hidden>Show all</button></div>
  </section>

  <section id="v-history" hidden>
    <div class="row" style="margin-bottom:12px"><h2 class="grow">History</h2><label class="sr" for="h-who">Printer</label><select id="h-who" style="width:auto;max-width:200px"></select><a class="btn" id="h-csv" href="/api/history.csv" download>Download CSV</a></div>
    <p class="box" id="h-say">Reading the history</p>
    <div class="tiles" id="h-sum" hidden></div>
    <ol id="h-list"></ol><button type="button" id="h-more" hidden>Show more</button>
  </section>

  <section id="v-cameras" hidden>
    <h2 class="sr">Cameras</h2>
    <div id="cams"></div><p class="box" id="cams-none" hidden>No printers yet. Add one in Settings.</p>
  </section>

  <section id="v-settings" hidden>
    <h2>Settings</h2>
    <details class="box" id="s-printers" open><summary><h3>Printers</h3></summary>
      <ul class="lines" id="s-list"></ul><button type="button" id="p-new">Add a printer</button>
      <form id="p-form" hidden>
        <h3 id="p-title">Add a printer</h3><p class="soft" id="p-hint">Choose the model first: it fills in the rest.</p>
        <div class="fields" style="margin-top:12px">
          <label class="f"><span>Model</span><select id="p-preset"></select></label>
          <label class="f"><span>Name</span><input id="p-name" maxlength="64" autocomplete="off"></label>
          <label class="f"><span>Address in your network</span><input id="p-host" placeholder="192.168.1.50" autocomplete="off" autocapitalize="none" spellcheck="false"></label>
          <label class="f"><span>Material on it now</span><select id="p-mat"></select></label>
          <label class="f" data-for="moonraker octoprint prusalink duet_rrf snapmaker_v1"><span>API key, password or token</span><input id="p-apikey" type="password" autocomplete="off"></label>
          <label class="f" data-for="bambu_lan flashforge"><span>Access code (on the printer's screen)</span><input id="p-access" type="password" autocomplete="off"></label>
          <label class="f" data-for="bambu_lan flashforge elegoo_sdcp"><span>Serial or mainboard number</span><input id="p-serial" autocomplete="off"></label>
        </div>
        <label class="tick" data-new><input type="checkbox" id="p-auto">Start the next job by itself once somebody said the bed is clear</label>
        <details><summary>More for this printer</summary><div class="fields">
          <label class="f"><span>Short id (a-z, 0-9, - and _)</span><input id="p-id" maxlength="48" autocapitalize="none" autocomplete="off" spellcheck="false"></label>
          <label class="f"><span>Protocol</span><select id="p-driver"></select></label>
          <label class="f"><span>Port</span><input id="p-port" type="number" min="1" max="65535" inputmode="numeric"></label>
          <label class="f"><span>Camera address, if it is another one</span><input id="p-cam" autocomplete="off" autocapitalize="none" spellcheck="false"></label>
          <label class="f" data-new><span>Service every (print hours, 0 = never)</span><input id="p-service" type="number" min="0" step="1" inputmode="numeric"></label>
          <label class="f" data-new><span>Power while printing (watts, 0 = not known)</span><input id="p-watts" type="number" min="0" step="any" inputmode="decimal"></label></div>
          <label class="tick"><input type="checkbox" id="p-pause">Let the AI pause this printer (works only if the hub runs with AUTO_PAUSE on)</label></details>
        <div class="row" style="margin-top:12px"><button class="main">Save printer</button><button type="button" id="p-stop">Close without saving</button></div>
      </form></details>
    <details class="box" id="s-orca"><summary><h3>Print from OrcaSlicer</h3></summary>
      <p>In OrcaSlicer open the printer's settings, then the connection (the Wi-Fi symbol). Choose OctoPrint or Klipper as host type, paste the address below, and use your APP_API_TOKEN as API key.</p><ul class="lines" id="s-urls"></ul></details>
    <details class="box" id="s-prices"><summary><h3>Prices</h3></summary>
      <p class="soft" id="c-say">With these the history shows what each print cost.</p>
      <form id="c-form"><div class="fields" id="c-fields"><label class="f"><span>Currency</span><input id="c-cur" maxlength="8" placeholder="€"></label><label class="f"><span>Electricity per kWh</span><input id="c-kwh" type="number" min="0" step="any" inputmode="decimal"></label></div>
      <div class="row" style="margin-top:12px"><button class="main">Save prices</button></div></form></details>
    <details class="box" id="s-ai"><summary><h3>AI phones</h3></summary>
      <p>Old phones that look at the camera pictures and tell you when a print goes wrong. <span id="s-ap"></span></p><ul class="lines" id="s-workers"></ul>
      <form id="a-form"><div class="fields"><label class="f"><span>Address of the phone</span><input id="a-url" placeholder="http://10.77.2.2:8181" autocomplete="off" autocapitalize="none" spellcheck="false"></label>
        <label class="f"><span>Name</span><input id="a-name" autocomplete="off"></label>
        <label class="f"><span>Program on it</span><select id="a-kind"><option value="printfarm-ai-node">PrintFarm AI node</option><option value="printfarm-ai-watcher">PrintFarm AI watcher</option><option value="openai-vlm">Vision model with an OpenAI-like API</option></select></label>
        <label class="f"><span>Its key, if it has its own</span><input id="a-key" type="password" autocomplete="off"></label></div>
        <div class="row" style="margin-top:12px"><button class="main">Add AI phone</button></div></form></details>
    <details class="box" id="s-look"><summary><h3>This device</h3></summary>
      <div class="fields"><label class="f"><span>Colours</span><select id="l-theme"><option value="">Like the device</option><option value="dark">Dark</option><option value="light">Light</option></select></label>
      <label class="f"><span>Printer cards show</span><select id="l-stage"><option value="">The drawing</option><option value="cam">The camera</option></select></label></div>
      <form id="t-form" style="margin-top:12px"><input type="text" name="username" value="printlab" autocomplete="username" hidden><label class="f"><span>Access token (kept until this tab is closed)</span><input id="token" type="password" autocomplete="current-password"></label>
      <div class="row" style="margin-top:12px"><button class="main">Use token</button><button type="button" id="t-clear">Forget it</button></div></form></details>
  </section>
</main>
<div id="full" role="dialog" aria-modal="true" aria-label="Camera" hidden><img id="full-img" alt=""><p class="none" id="full-none" hidden>No picture from this camera</p>
  <div class="bar"><div><h2 id="full-name"></h2><p id="full-say" class="num"></p></div><div class="row"><button type="button" id="full-prev">Previous</button><button type="button" id="full-next">Next</button><button type="button" id="full-close">Close</button></div></div></div>
<div id="toast" role="status" aria-live="polite"></div><div id="aloud" class="sr" aria-live="assertive"></div>
<script>
(function(){
  "use strict";
  var $ = function(id){ return document.getElementById(id); };
  var S = { status: null, text: "", modern: false, view: "", presets: {}, presetList: [], since: 0, wait: 5000 };
  var LIVE = { printing: 1, paused: 1 };
  var WORDS = { printing: "Printing", paused: "Paused", complete: "Finished", failed: "Stopped by a fault", offline: "Not reachable", idle: "Ready" };
  var FILE_OK = /[.](gcode|bgcode|3mf|gco)$/i;
  var MATERIALS = ["PLA", "PETG", "TPU", "ABS", "ASA", "NYLON", "PC", "OTHER"];
  var DRIVERS = ["moonraker", "octoprint", "prusalink", "bambu_lan", "elegoo_sdcp", "snapmaker_v1", "flashforge", "duet_rrf"];

  // ---- What this browser remembers ----
  function keep(store, key, val) {
    try {
      if (val === undefined) { return window[store].getItem(key) || ""; }
      if (val) { window[store].setItem(key, val); } else { window[store].removeItem(key); }
    } catch (e) {}
    return val || "";
  }
  var token = keep("sessionStorage", "pc_hub_token");
  var look = { theme: keep("localStorage", "pc_hub_theme"), stage: keep("localStorage", "pc_hub_stage") };
  var lightNow = window.matchMedia("(prefers-color-scheme: light)");
  function paintTheme() { document.documentElement.setAttribute("data-theme", look.theme || (lightNow.matches ? "light" : "dark")); }
  paintTheme();
  if (lightNow.addEventListener) { lightNow.addEventListener("change", paintTheme); } else { lightNow.addListener(paintTheme); }

  // ---- Making and changing elements. Nothing is written that is already there. ----
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) { if (arguments[i]) { parent.appendChild(arguments[i]); } }
    return parent;
  }
  function svg(tag, attrs, parent) {
    var node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (var k in attrs) { node.setAttribute(k, attrs[k]); }
    if (parent) { parent.appendChild(node); }
    return node;
  }
  function put(node, text) { text = String(text); if (node._t !== text) { node._t = text; node.textContent = text; } }
  function attr(node, name, val) {
    var had = node._a || (node._a = {});
    if (had[name] === val) { return; }
    had[name] = val;
    if (val === null) { node.removeAttribute(name); } else { node.setAttribute(name, val); }
  }
  function show(node, yes) { if (node.hidden === !!yes) { node.hidden = !yes; } }
  function css(node, name, val) { var k = "s" + name; if (node[k] !== val) { node[k] = val; node.style.setProperty(name, val); } }
  function key(text, cls, fn) {
    var b = el("button", cls || "", text);
    b.type = "button";
    b.addEventListener("click", fn);
    return b;
  }
  function empty(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  // One element per item, made once and kept: focus, open parts and scroll position survive every update.
  function sync(box, items, make, fill) {
    var old = box._by || {}, by = {}, had = document.activeElement;
    items.forEach(function(item){
      var node = old["k" + item.id] || make(item);
      by["k" + item.id] = node;
      node.item = item;
    });
    for (var k in old) { if (!by[k]) { gone(old[k]); box.removeChild(old[k]); } }
    items.forEach(function(item, i){
      var node = by["k" + item.id];
      if (box.children[i] !== node) { box.insertBefore(node, box.children[i] || null); }
      fill(node, item, i);
    });
    box._by = by;
    if (had && had !== document.activeElement && box.contains(had)) { had.focus(); }
  }
  function options(sel, pairs) {
    var sig = JSON.stringify(pairs), was = sel.value;
    if (sel._sig === sig) { return; }
    sel._sig = sig;
    empty(sel);
    pairs.forEach(function(p){ var o = el("option", "", p[1]); o.value = p[0]; sel.appendChild(o); });
    if (pairs.some(function(p){ return p[0] === was; })) { sel.value = was; }
  }

  // ---- Words and numbers ----
  function num(v) { return typeof v === "number" && isFinite(v) ? v : null; }
  var NB = String.fromCharCode(160);  // keeps "1 h 30 min" on one line
  function span(sec) {
    var m = Math.round(sec / 60), h = Math.floor(m / 60);
    if (m < 1) { return "under a minute"; }
    if (h >= 48) { return Math.floor(h / 24) + " days " + (h % 24) + NB + "h"; }
    return h ? h + NB + "h" + (m % 60 ? NB + (m % 60) + NB + "min" : "") : m + NB + "min";
  }
  function ending(sec) { return clock(Math.round((Date.now() + sec * 1000) / 6e4) * 6e4); }
  var clockFmt = new Intl.DateTimeFormat([], { hour: "2-digit", minute: "2-digit" });
  var dayFmt = new Intl.DateTimeFormat([], { weekday: "short", day: "numeric", month: "short" });
  function clock(ms) {
    var d = new Date(ms), day = d.toDateString();
    if (day === new Date().toDateString()) { return clockFmt.format(d); }
    if (day === new Date(Date.now() + 864e5).toDateString()) { return "tomorrow " + clockFmt.format(d); }
    if (day === new Date(Date.now() - 864e5).toDateString()) { return "yesterday " + clockFmt.format(d); }
    return dayFmt.format(d) + ", " + clockFmt.format(d);
  }
  function weight(g) { return g >= 1000 ? (g / 1000).toFixed(2) + NB + "kg" : Math.round(g * 10) / 10 + NB + "g"; }
  function money(v) { return Number(v).toFixed(2) + (S.currency ? NB + S.currency : ""); }
  function title(name) { return String(name || "").split("/").pop().replace(/([.]gcode)?[.](gcode|bgcode|3mf|gco)$/i, "") || "Print"; }
  function up(v) { return String(v || "").trim().toUpperCase(); }
  function dots(list) { return list.filter(Boolean).join(" · "); }

  var toastTimer = 0;
  function toast(msg) {
    var box = $("toast");
    box.textContent = String(msg);
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function(){ box.textContent = ""; }, Math.max(5000, String(msg).length * 80));
  }
  function aloud(msg) { $("aloud").textContent = msg; }

  // ---- Talking to the hub ----
  function lockSay(text) {
    if (text) { $("lock-say").textContent = text; }
    show($("lock"), !!text || !token);
  }
  var WHERE = 'It is the APP_API_TOKEN that "pc apps credentials printfarm-hub" shows on the Master, or the dashboard under Logs & logins.';
  function setToken(val) {
    token = keep("sessionStorage", "pc_hub_token", String(val || "").trim());
    $("token").value = token;
    $("lock-token").value = "";
    $("lock-say").textContent = "You can look. To control printers, enter the access token. " + WHERE;
    show($("lock"), !token);
    toast(token ? "Token set. It is kept until this tab is closed." : "Token forgotten.");
  }
  function refused(code) {
    if (code !== 401 && code !== 403) { return; }
    lockSay((token ? "The hub did not accept this token. Nothing was changed. " : "Nothing was changed: this needs the access token. ") + WHERE);
    $("lock-token").focus();
  }
  function answer(code, text) {
    var data = {};
    try { data = text ? JSON.parse(text) : {}; } catch (e) { data = { raw: text }; }
    if (code >= 200 && code < 300) { return data; }
    var err = new Error(code === 401 ? "Nothing was changed: the access token is missing or wrong" : data.error || ("The hub answered with error " + code));
    err.code = code;
    throw err;
  }
  function auth() { return token ? { Authorization: "Bearer " + token } : {}; }
  function ask(url) { return fetch(url, { headers: auth() }).then(function(r){ return r.text().then(function(t){ return answer(r.status, t); }); }); }
  function send(method, url, body) {
    var h = auth();
    if (body !== undefined) { h["Content-Type"] = "application/json"; }
    return fetch(url, { method: method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) }).then(function(r){
      return r.text().then(function(t){ refused(r.status); return answer(r.status, t); });
    });
  }
  // A press: the key rests while the hub works, then says what came of it.
  function press(btn, method, url, body, done) {
    if (btn) { btn.disabled = true; }
    var had = btn && document.activeElement === btn;
    return send(method, url, body).then(function(r){
      if (r.ok === false) { throw new Error(r.detail || r.error || (r.driver_result && r.driver_result.detail) || "The printer refused"); }
      if (done) { toast(typeof done === "function" ? done(r) : done); }
      return r;
    }).catch(function(e){ toast(e.message === "Failed to fetch" ? "The hub does not answer. Nothing was changed." : e.message); return null; }).then(function(r){
      if (btn) { btn.disabled = false; if (had && document.activeElement === document.body) { btn.focus(); } }
      refresh();
      return r;
    });
  }
  function pUrl(p, rest) { return "/api/printers/" + encodeURIComponent(p.id) + (rest || ""); }
  function jUrl(j, rest) { return "/api/queue/" + encodeURIComponent(j.id) + (rest || ""); }

  // ---- Camera pictures: only those in sight, never two at once for one printer ----
  var pics = [];
  var sight = new IntersectionObserver(function(list){
    list.forEach(function(e){
      e.target._seen = e.isIntersecting;
      e.target.classList.toggle("seen", e.isIntersecting);
    });
    loadPics();
  }, { rootMargin: "60px" });
  function picture(cls, none) {
    var img = el("img", cls + " noimg");
    img._bad = 0; img._at = -1e9;
    img._none = function(){ img._busy = false; img._bad += 1; if (img._bad > 1 || img.classList.contains("noimg")) { img.classList.add("noimg"); show(none, true); } };
    img.addEventListener("load", function(){ img._busy = false; img._bad = 0; img.classList.remove("noimg"); show(none, false); loadPics(); });
    img.addEventListener("error", function(){ img._none(); loadPics(); });
    show(none, false);
    return img;
  }
  function load(img, pid, every) {
    var now = Date.now();
    if (img._busy) { return; }
    if (now - img._at < (img._bad ? 30000 : every)) { return; }
    img._busy = true; img._at = now;
    img.src = "/api/printers/" + encodeURIComponent(pid) + "/snapshot?t=" + now;
  }
  function loadPics() {
    if (document.hidden || !$("full").hidden) { return; }
    var now = Date.now(), busy = 0;
    pics.forEach(function(c){
      if (c.img._busy && now - c.img._at >= 30000) { c.img.removeAttribute("src"); c.img._none(); }
      busy += c.img._busy ? 1 : 0;
    });
    // A browser opens only 6 connections to one hub. Cameras that hang must leave some for the emergency stop.
    pics.slice().sort(function(a, b){ return a.img._at - b.img._at; }).forEach(function(c){
      if (busy < 3 && c._seen && c.shows()) { load(c.img, c.item.id, 4500); busy += c.img._busy && c.img._at >= now ? 1 : 0; }
    });
  }
  function gone(node) {
    sight.unobserve(node);
    if (node.img) { node.img.removeAttribute("src"); }
    pics = pics.filter(function(c){ return c !== node; });
  }

  // ---- The machine ----
  var STEPS = 40, HIGH = 86, ROWS = 24;
  function kindOf(p) {
    var id = String(p.preset_id || p.id);
    if (/flsun|delta|kossel/.test(id)) { return "delta"; }
    return /mk3|mk4|mini|bambu-a1|neptune|sv0[67]|ender|kobra|sidewinder|artisan|giga/.test(id) ? "gantry" : "box";
  }
  // Every file gets its own pot: its name decides the curve, so the same job always looks the same.
  var shapes = {};
  function shapeOf(name) {
    if (shapes[name]) { return shapes[name]; }
    var h = 2166136261, out = [];
    for (var i = 0; i < name.length; i++) { h = Math.imul(h ^ name.charCodeAt(i), 16777619) >>> 0; }
    var a = 14 + h % 9, b = 8 + (h >> 5) % 13, f = 2.2 + (h >> 10) % 30 / 10, ph = (h >> 16) % 62 / 10, neck = (h >> 22) % 3;
    for (var r = 0; r < ROWS; r++) {
      var v = r / (ROWS - 1);
      out.push(Math.max(9, Math.min(38, a + 6 + b * Math.sin(v * f + ph) - (neck === 0 ? v * 7 : 0))));
    }
    return (shapes[name] = out);
  }
  function rowsPath(shape, from, to, bed, pick) {
    var d = "";
    for (var r = from; r < to; r++) {
      if (pick && !pick(r)) { continue; }
      var w = shape[r].toFixed(1);
      d += "M" + (120 - w) + " " + (bed - 2 - r * HIGH / ROWS).toFixed(1) + "h" + (2 * w);
    }
    return d;
  }
  function colourOf(v) {
    if (Array.isArray(v)) { v = v[0]; }
    var m = /^#?([0-9a-f]{6})([0-9a-f]{2})?$/i.exec(String(v || "").trim());
    return m && m[2] !== "00" ? "#" + m[1].toLowerCase() : "";
  }
  function spoolsOf(p, t) {
    var slots = Array.isArray(t.ams_slots) ? t.ams_slots : [], heads = Array.isArray(t.toolheads) ? t.toolheads : [], out;
    if (slots.length) {
      out = slots.map(function(s){ return { c: colourOf(s.color || s.colour), left: num(s.remain_pct), on: s.active === true, m: s.material || "" }; });
    } else {
      out = heads.map(function(x){ return { c: colourOf(x.color || x.colour), left: num(x.remain_pct), on: x.active === true || (heads.length > 1 && x.target > 0), m: x.material || "" }; });
    }
    if (!out.length) { out = [{ c: "", left: null, on: true, m: "" }]; }
    if (out.length === 1) { out[0].on = true; out[0].c = out[0].c || colourOf(p.filament_color || p.color); }
    return out.slice(0, 6);
  }
  function Machine(stage) {
    this.root = svg("svg", { viewBox: "0 0 240 158", "class": "scene", "aria-hidden": "true" }, stage);
    this.root.setAttribute("focusable", "false");
    this.head = svg("svg", { viewBox: "0 0 32 26", "class": "head", "aria-hidden": "true" }, stage);
    this.head.setAttribute("focusable", "false");
    svg("rect", { x: 6, y: 1, width: 20, height: 15, rx: 3, "class": "tool lit" }, this.head);
    this.tip = svg("path", { d: "M11 17h10l-3.6 6h-2.8z" }, this.head);
    this.led = svg("rect", { x: 10, y: 5, width: 12, height: 4, rx: 2 }, this.head);
    this.sig = "";
  }
  Machine.prototype.build = function(kind, spools, heads) {
    var g = this.root, i;
    empty(g);
    if (kind === "box") {
      svg("rect", { x: 48, y: 32, width: 144, height: 120, rx: 7, "class": "room" }, g);
      svg("path", { d: "M62 60v90M178 60v90", "class": "thin" }, g);
    } else if (kind === "delta") {
      svg("path", { d: "M62 146V30h116v116M120 30v110", "class": "fr" }, g);
    } else {
      svg("path", { d: "M58 146V32h124v114", "class": "fr" }, g);
    }
    if (kind !== "box") { svg("rect", { x: 46, y: 143, width: 148, height: 10, rx: 4, "class": "tool" }, g); }
    this.spools = [];
    var n = spools.length, step = Math.min(30, 150 / n), x0 = 120 - step * (n - 1) / 2;
    for (i = 0; i < n; i++) {
      svg("circle", { cx: x0 + i * step, cy: 16, r: 11.5, "class": "room" }, g);
      this.spools.push(svg("circle", { cx: x0 + i * step, cy: 16, r: 10 }, g));
      svg("circle", { cx: x0 + i * step, cy: 16, r: 11.5, "class": "thin" }, g);
      svg("circle", { cx: x0 + i * step, cy: 16, r: 3.4, "class": "tool" }, g);
    }
    if (kind === "box") { svg("rect", { x: 48, y: 32, width: 144, height: 120, rx: 7, "class": "fr" }, g); }
    this.docks = [];
    if (heads > 1) {
      for (i = 0; i < Math.min(heads, 5); i++) { this.docks.push(svg("rect", { x: 56 + i * 15, y: kind === "box" ? 37 : 36, width: 11, height: 9, rx: 2, "class": "tool" }, g)); }
    }
    this.beam = svg("path", { "class": kind === "delta" ? "thin" : "fr" }, g);
    this.ghost = svg("path", { "class": "ghost", "stroke-dasharray": "1 4" }, g);
    this.rows = svg("g", { "class": "rows" }, g);
    this.crop = svg("svg", { x: 74, width: 92, preserveAspectRatio: "none" }, g);
    this.img = null;
    this.glow = svg("rect", { x: 72, width: 96, height: 5, rx: 2.5, "class": "glow" }, g);
    this.bed = svg("rect", { x: kind === "delta" ? 78 : 66, width: kind === "delta" ? 84 : 108, height: 4.5, rx: 1.5, "class": "bed" }, g);
  };
  Machine.prototype.draw = function(p, t, state, spools, pct, pic) {
    var kind = kindOf(p), heads = Math.max(Array.isArray(t.toolheads) ? t.toolheads.length : 0, 1);
    var step = Math.round(pct / 100 * STEPS), has = t.filename && pct > 0 && state !== "offline" && state !== "idle";
    if (!has) { step = 0; }
    var hot = Math.round(Math.max(0, Math.min(1, ((num(t.nozzle_temp) || 0) - 45) / 150)) * 5) / 5;
    var warm = Math.round(Math.max(0, Math.min(1, ((num(t.bed_temp) || 0) - 38) / 25)) * 5) / 5;
    var sig = [kind, step, hot, warm, has ? t.filename : "", pic, state === "offline", heads,
      spools.map(function(s){ return s.c + s.on + Math.round((s.left === null ? 100 : s.left) / 10); }).join()].join("|");
    if (sig === this.sig) { return; }
    this.sig = sig;
    var made = kind + spools.length + "/" + heads;
    if (made !== this.made) { this.made = made; this.build(kind, spools, heads); }
    var part = step / STEPS, shape = shapeOf(String(t.filename || "")), done = Math.round(part * ROWS);
    if (has && step && !done) { done = 1; }
    var box = kind === "box", tall = part * HIGH, bed = box ? 56 + tall : 140, tip = bed - tall - 2;
    svgSet(this.bed, "y", bed); svgSet(this.glow, "y", bed + 3); this.glow.style.opacity = warm;
    var by = tip - 15;
    svgSet(this.beam, "d", kind === "delta" ? "M62 " + Math.max(34, by - 34) + "L114 " + (by + 6) + "M178 " + Math.max(34, by - 34) + "L126 " + (by + 6) + "M120 " + Math.max(32, by - 40) + "V" + (by + 4)
      : (box ? "M52 " : "M58 ") + (by + 3) + (box ? "H188" : "H182"));
    this.beam.style.strokeWidth = kind === "delta" ? 2.4 : 3.4;
    this.head.style.top = ((tip - 23) / 158 * 100) + "%";
    this.wide = kind === "delta" ? 0 : Math.round((has ? shape[Math.max(0, done - 1)] : 20) / 32 * 100);
    this.tip.setAttribute("fill", hot > 0 ? "var(--hot)" : "var(--frame)");
    this.tip.style.opacity = hot > 0 ? 0.4 + hot * 0.6 : 1;
    var used = spools.filter(function(s){ return s.on && s.c; });
    this.led.setAttribute("fill", used.length ? used[0].c : "var(--frame)");
    this.spools.forEach(function(c, i){
      var s = spools[i];
      c.setAttribute("r", s.left === null ? 10 : 4.5 + 5.5 * Math.max(0, Math.min(100, s.left)) / 100);
      c.setAttribute("fill", s.c || "var(--plain)");
      c.style.opacity = s.c ? 1 : 0.45;
    });
    this.docks.forEach(function(r, i){ if (spools[i] && spools[i].c) { r.setAttribute("style", "fill:" + spools[i].c); } else { r.removeAttribute("style"); } });
    empty(this.rows);
    svgSet(this.ghost, "d", has && !box && !pic ? rowsPath(shape, done, ROWS, bed) : "");
    if (this.img) { this.crop.removeChild(this.img); this.img = null; }
    if (!has) { this.crop.setAttribute("height", 0); return; }
    if (pic) {
      // The slicer's own picture of the part, uncovered from the bed upwards.
      this.crop.setAttribute("y", tip); this.crop.setAttribute("height", Math.max(0.1, bed - tip));
      this.img = svg("image", { x: 0, y: bed - 84 - tip, width: 92, height: 92, preserveAspectRatio: "xMidYMax meet", href: pic }, this.crop);
      return;
    }
    this.crop.setAttribute("height", 0);
    svg("path", { "class": "rim", d: rowsPath(shape, 0, done, bed) }, this.rows);
    var n = Math.max(1, used.length), rows = this.rows;
    for (var i = 0; i < n; i++) {
      svg("path", { stroke: used.length ? used[i].c : "var(--plain)", d: rowsPath(shape, 0, done, bed, function(r){ return Math.floor(r / 3) % n === i; }) }, rows);
    }
  };
  function svgSet(node, name, val) { node.setAttribute(name, val); }

  // ---- Which job is next for whom ----
  function plastic(v) {
    v = up(v);
    var base = MATERIALS.filter(function(m){ return v === m || v.indexOf(m + "-") === 0 || v.indexOf(m + " ") === 0 || v.indexOf(m + "+") === 0; })[0];
    return base || (v.indexOf("PA") === 0 ? "NYLON" : v);
  }
  function plain(v) { return String(v || "").toLowerCase().replace(/[^a-z0-9]/g, ""); }
  function isModel(p, want) {
    var brand = plain(p.brand);
    return [p.preset_id, p.model].concat(String(p.model || "").replace(/[(].*?[)]/g, "").split("/")).some(function(m){ m = plain(m); return m && (m === want || brand + m === want || m === brand + want); });
  }
  function fits(p, j) {
    var n = j.needs || {}, made = plain((j.metadata || {}).printer_model);
    if (n.material && plastic(n.material) !== plastic(p.material)) { return false; }
    if (n.model) { return isModel(p, plain(n.model)); }
    // A file sliced for another printer of this workshop belongs there.
    return !made || isModel(p, made) || !S.status.printers.some(function(x){ return isModel(x, made); });
  }
  // The hub only waits for a look at the bed where the next job starts by itself. Elsewhere its "clear" was never confirmed.
  function madeFor(j) { return j.made_for ? title(j.filename) + " was sliced for another printer: " + j.made_for + ". " : ""; }
  function sureClear(p) { return p.auto_next === true && p.bed_clear === true; }
  function plan(st) {
    var by = {};
    S.next = {}; S.running = {};
    (st.queue || []).forEach(function(j){
      by["k" + j.id] = j;
      if (j.status === "queued") {
        st.printers.forEach(function(p){ if (p.next_job_id === undefined && !S.next[p.id] && (j.printer_id === p.id || (j.printer_id === "any" && fits(p, j)))) { S.next[p.id] = j; } });
      } else if (j.status === "printing") { S.running[j.printer_id] = j; }
      // A hub that says itself which job is next knows better.
      st.printers.forEach(function(p){ if (p.next_job_id === j.id) { S.next[p.id] = j; } });
    });
    st.printers.forEach(function(p){ if (p.current_print !== undefined) { S.running[p.id] = p.current_print ? by["k" + p.current_print.job_id] : undefined; } });
  }
  function secondsOf(j) { return num((j.metadata || {}).estimated_time_sec); }
  function gramsOf(j) { return num((j.metadata || {}).filament_grams); }
  function stateOf(p) {
    var t = p.telemetry || {};
    var s = String(t.state || p.state || "offline");
    return t.online === false && t.updated_at ? "offline" : s;
  }
  function leftOf(t, state, job) {
    var left = num(t.remaining_sec), pct = num(t.progress_pct) || 0, ran = num(t.elapsed_sec);
    if (left === null) { left = num(t.time_remaining_sec); }
    if (left !== null) { return { sec: left, about: false }; }
    if (ran === null) { ran = num(t.print_duration_sec); }
    if (ran && pct >= 3) { return { sec: ran * (100 - pct) / pct, about: true }; }
    if (job && secondsOf(job)) { return { sec: secondsOf(job) * (100 - pct) / 100, about: true }; }
    return null;
  }

  // ---- Printer cards ----
  function command(btn, p, action, params, done) {
    return press(btn, "POST", pUrl(p, "/command"), Object.assign({ action: action }, params || {}), done);
  }
  function makeCard(p0) {
    var c = el("article", "card"), h = {};
    c.h = h;
    c.id = "p-" + p0.id;
    c.tabIndex = -1;
    var now = function(){ return c.item; };
    h.name = el("h3"); h.state = el("span", "state");
    add(c, add(el("div", "top"), h.name, h.state));
    h.stage = add(c, el("div", "stage")).lastChild;
    c.machine = new Machine(h.stage);
    h.none = el("p", "none", "No picture from this camera");
    c.img = picture("cam", h.none);
    add(h.stage, c.img, h.none);
    c.mode = look.stage;
    c.shows = function(){ return c.mode === "cam"; };
    h.swap = key("", "swap", function(){ c.mode = c.mode === "cam" ? "" : "cam"; stageMode(c); loadPics(); });
    h.swapI = svg("path", {}, svg("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, h.swap));
    add(h.stage, h.swap);
    stageMode(c);

    var box = add(c, el("div", "in")).lastChild;
    h.pct = el("div", "pct"); h.pctN = add(h.pct, el("span")).lastChild; add(h.pct, el("small", "", "%"));
    h.left = el("b"); h.end = el("span", "soft");
    h.when = add(el("div", "when num"), h.left, h.end);
    h.nums = add(el("div", "between"), h.pct, h.when);
    h.bar = add(el("div", "strand"), el("i"));
    h.bar.setAttribute("role", "progressbar"); h.bar.setAttribute("aria-valuemin", "0"); h.bar.setAttribute("aria-valuemax", "100");
    h.file = el("p", "file"); h.fileN = add(h.file, el("span")).lastChild; h.fileS = add(h.file, el("span", "soft num")).lastChild;
    h.warn = el("p", "warn");
    h.act = el("div");
    h.big = key("", "main bigkey", function(){ bigPress(c); });
    h.bigT = add(h.big, el("b")).lastChild; h.bigS = add(h.big, el("span")).lastChild;
    h.sure = el("div", "sureq"); h.sureT = add(h.sure, el("p")).lastChild; h.sureK = add(h.sure, el("div", "keys")).lastChild;
    add(h.act, h.big, h.sure);
    show(h.sure, false);
    h.next = el("p", "soft");
    h.temps = el("div", "temps");
    h.keys = el("div", "keys");
    h.pause = key("Pause", "", function(){ command(h.pause, now(), "pause", null, now().name + " pauses"); });
    h.resume = key("Resume", "main", function(){ command(h.resume, now(), "resume", null, now().name + " goes on"); });
    h.cancel = key("Cancel", "", function(){
      sure(c, h.cancel, "Cancel " + title((now().telemetry || {}).filename) + "? It cannot be continued afterwards.", "Keep printing", "Cancel the print",
        function(b){ command(b, now(), "cancel", null, now().name + ": print cancelled"); });
    });
    h.stop = stopKey(c);
    add(h.keys, h.pause, h.resume, h.cancel, h.stop);
    add(box, h.nums, h.bar, h.file, h.warn, h.act, h.next, h.temps, h.keys, el("div", "last"), moreOf(c));
    sight.observe(c);
    pics.push(c);
    ["dragover", "dragleave", "drop"].forEach(function(ev){ c.addEventListener(ev, function(e){
      if (!hasFiles(e)) { return; }
      c.classList.toggle("drop", ev === "dragover");
      if (ev === "drop") { S.dropOn = now().id; }
    }); });
    return c;
  }
  function stageMode(c) {
    var cam = c.mode === "cam", h = c.h;
    c.machine.root.style.display = c.machine.head.style.display = cam ? "none" : "";
    c.img.style.display = cam ? "" : "none";
    h.none.style.display = cam ? "" : "none";
    attr(h.swapI, "d", cam ? "M6 4h12v6l-3.5 4h-5L6 10zM4 18h16M4 21h16" : "M3 7h4l2-3h6l2 3h4v13H3zM12 9a4 4 0 1 0 .01 0");
  }
  // Question in place: the harmless answer comes first and gets the focus.
  function sure(c, from, text, no, yes, go) {
    var h = c.h;
    c.asking = true;
    h.sureT.textContent = text;
    empty(h.sureK);
    function close() { c.asking = false; fillCard(c, c.item); if (from) { from.focus(); } }
    var stay = key(no, "", close);
    add(h.sureK, stay, key(yes, "bad sure", function(){ close(); go(from); }));
    h.sure.onkeydown = function(e){ if (e.key === "Escape") { close(); } };
    fillCard(c, c.item);
    stay.focus();
    aloud(text);
  }
  // Two presses on the same spot. The second counts after 0.3 s, so a double click by mistake does nothing, but hammering works.
  function stopKey(c) {
    var timer = 0, at = 0, b;
    function rest() { at = 0; clearTimeout(timer); b.className = "bad"; b.textContent = "Emergency stop"; b.parentNode.classList.remove("armed"); }
    b = key("Emergency stop", "bad", function(){
      if (!at) {
        at = Date.now();
        b.className = "bad sure";
        b.textContent = "Press again to stop now: heaters and motors off";
        b.parentNode.classList.add("armed");
        aloud(b.textContent);
        timer = setTimeout(rest, 8000);
      } else if (Date.now() - at > 300) {
        rest();
        command(null, c.item, "estop", null, c.item.name + ": emergency stop sent");
      }
    });
    b.addEventListener("keydown", function(e){ if (e.key === "Escape" && at) { rest(); } });
    return b;
  }
  function bigPress(c) {
    var p = c.item, j = S.next[p.id], h = c.h;
    // Sending a large file to the printer takes a while: the key says so until the hub has answered.
    function busy(text) { c.busy = true; put(h.bigT, text); put(h.bigS, j ? title(j.filename) : ""); }
    function rested() { c.busy = false; fillCard(c, c.item); }
    if (c.big === "clear" && p.auto_next && j && j.made_for && !c.meant) {
      sure(c, h.big, madeFor(j) + "Start it on " + p.name + " all the same?", "Do not start", "Yes, the bed is clear, start", function(){ c.meant = true; bigPress(c); });
      return;
    }
    c.meant = false;
    if (c.big === "clear") {
      // The ended print and the job this key named go along, so the hub can refuse if either has changed meanwhile.
      busy(p.auto_next && j ? "Starting, please wait" : "One moment");
      press(h.big, "POST", pUrl(p, "/bed-clear"), { print_id: p.last_print_id || "", job_id: j ? j.id : "" }, function(r){
        var is = (S.status.queue || []).filter(function(x){ return x.id === r.job_id; })[0] || j;
        return !p.auto_next ? "Noted: the bed of " + p.name + " is clear" : r.started === false ? (j || !/^no job/.test(r.reason) ? "Nothing starts on " + p.name + ": " + (/^nothing was waiting/.test(r.reason) ? "the bed was already noted as clear. Start the job yourself." : r.reason || "no job fits") : "Noted: the bed of " + p.name + " is clear") : is ? title(is.filename) + " starts on " + p.name : "Noted: the bed of " + p.name + " is clear";
      }).then(rested);
      return;
    }
    if (!j) { return; }
    var go = function(btn){ busy("Starting, please wait"); startJob(btn, j, p).then(rested); };
    if (sureClear(p) && !j.made_for) { go(h.big); return; }
    sure(c, h.big, madeFor(j) + "Is the bed of " + p.name + " clear? " + title(j.filename) + " starts right away.", "Not yet", "Yes, start", go);
  }
  function startJob(btn, j, p) {
    return press(btn, "POST", jUrl(j, "/start"), j.printer_id === "any" ? { printer_id: p.id } : undefined, function(r){
      return r.status === "printing" || r.print_started ? title(j.filename) + " starts on " + p.name : title(j.filename) + " is on " + p.name + ", but it did not start printing";
    });
  }
  function moreOf(c) {
    var d = el("details"), h = c.h, now = function(){ return c.item; };
    add(d, el("summary", "", "More"));
    // Made at the first opening: most cards are never opened.
    d.addEventListener("toggle", function(){
      if (!d.open || h.more) { return; }
      h.more = true;
      h.heat = el("div", "row");
      [["Heat for PLA", 210, 60], ["Heat for PETG", 240, 80], ["Cool down", 0, 0]].forEach(function(x){
        add(h.heat, key(x[0], "", function(e){ command(e.currentTarget, now(), "preheat", { nozzle: x[1], bed: x[2] }, now().name + ": " + x[0].toLowerCase()); }));
      });
      add(h.heat, key("Home", "", function(e){ command(e.currentTarget, now(), "home", null, now().name + " moves to its home position"); }));
      h.auto = el("input"); h.auto.type = "checkbox";
      h.auto.addEventListener("change", function(){
        press(h.auto, "PUT", pUrl(now()), { auto_next: h.auto.checked }, h.auto.checked ? "The next job starts once somebody said the bed is clear" : "Jobs start only when you start them");
      });
      h.autoL = add(el("label", "tick"), h.auto, el("span", "", "Start the next job by itself once the bed is clear"));
      h.stats = el("p", "soft num");
      h.served = key("Service done", "", function(){ press(h.served, "POST", pUrl(now(), "/serviced"), undefined, "Service noted for " + now().name); });
      h.ai = el("p", "soft"); h.where = el("p", "soft");
      var tools = add(el("div", "row"),
        key("Check the picture", "", function(e){ press(e.currentTarget, "POST", pUrl(now(), "/ai-check"), undefined, aiSay); }),
        key("Ask the printer now", "", function(e){ press(e.currentTarget, "POST", pUrl(now(), "/poll"), undefined, function(){ return now().name + " answered"; }); }),
        key("OrcaSlicer address", "", function(){ copy(location.origin + "/slicer/" + now().id); }),
        key("Edit", "", function(){ editPrinter(now()); }), h.served);
      add(d, h.heat, h.autoL, h.stats, h.ai, h.where, tools);
      fillCard(c, now());
    });
    h.moreBox = d;
    return d;
  }
  var SEEN = { ok: "nothing unusual", learning: "still learning what this printer looks like", dark: "too dark to see anything", frozen: "the camera sends the same picture again and again",
    same_picture: "the same picture as before", not_checked: "could not check the picture", looks_different: "the picture looks very different", spaghetti: "loose strands", detached: "the object came loose",
    blob: "a lump at the nozzle", layer_shift: "shifted layers" };
  // Only a model can recognise a failure; the hub itself just compares pictures, and the words must not promise more.
  function aiSay(r) {
    var said = SEEN[r.label] || r.label || "ok", own = r.worker_url === "local";
    return (own ? "Picture check: " : "AI: ") + said + (r.reason && r.label !== "learning" && r.label !== "same_picture" ? " (" + r.reason + ")" : "") + (own || !num(r.score) ? "" : ", score " + Number(r.score).toFixed(2));
  }

  function fillCard(c, p) {
    var h = c.h, t = p.telemetry || {}, ai = p.ai || {}, state = stateOf(p), live = !!LIVE[state], job = S.running[p.id], next = S.next[p.id];
    var pct = Math.max(0, Math.min(100, num(t.progress_pct) || 0)), spools = spoolsOf(p, t), modern = "bed_clear" in p;
    attr(c, "data-state", state);
    attr(c, "aria-label", p.name || p.id);
    put(h.name, p.name || p.id);
    put(h.state, WORDS[state] || state);
    if (state === "complete") { pct = 100; }
    var pic = job && job.has_thumbnail && (!t.filename || title(t.filename) === title(job.filename)) ? jUrl(job, "/thumbnail") : "";
    if (c.mode !== "cam") {
      c.machine.draw(p, t, state, spools, pct, pic);
      if (state !== "printing") { css(c.machine.head, "transform", "none"); }
    }
    attr(h.swap, "title", c.mode === "cam" ? "Drawing" : "Camera");
    attr(h.swap, "aria-label", (c.mode === "cam" ? "Show the drawing of " : "Show the camera of ") + (p.name || p.id));
    if (c.img._alt !== p.name) { c.img._alt = p.name; c.img.alt = "Camera of " + (p.name || p.id); }

    show(h.nums, live); show(h.bar, live);
    if (live) {
      var left = leftOf(t, state, job);
      put(h.pctN, Math.floor(pct));
      put(h.left, left ? (left.about ? "about " : "") + span(left.sec) + " left" : "Time not known yet");
      put(h.end, left && state === "printing" ? "ends " + ending(left.sec) : state === "paused" ? "waits for you" : "");
      css(h.bar.firstChild, "transform", "translateX(" + (pct - 100).toFixed(1) + "%)");
      attr(h.bar, "aria-valuenow", String(Math.floor(pct)));
      attr(h.bar, "aria-label", "Progress of " + (p.name || p.id));
      var used = spools.filter(function(s){ return s.on && s.c; })[0];
      css(c, "--fil", used ? used.c : "var(--plain)");
    }
    var named = t.filename && state !== "idle" && state !== "offline";
    show(h.file, named);
    if (named) {
      put(h.fileN, title((p.current_print || {}).filename || t.filename));
      put(h.fileS, dots([live && num(t.layer) !== null ? "Layer " + t.layer + (t.total_layers ? " of " + t.total_layers : "") : "", state === "failed" && pct ? "stopped at " + Math.floor(pct) + " %" : "", p.material]));
      attr(h.file, "title", t.filename);
    }
    var st = p.stats || {}, due = num(p.service_every_hours) > 0 && num(st.hours_since_service) >= p.service_every_hours;
    var warn = state === "offline" ? (/HTTP 40[13]\b|CONNACK rejected/.test(t.error || "") ? "It answers, but does not accept the hub. Check its key, password or access code: Settings, Edit." : t.error ? "The hub cannot reach it: " + t.error : "The hub cannot reach it. Is it switched on?")
      : state === "failed" && t.error ? "The printer says: " + t.error : ai.is_failure && live ? aiSay(ai) + ". Please look at the camera." : due ? "Service is due: " + Math.round(st.hours_since_service) + " hours since the last one." : "";
    put(h.warn, warn); show(h.warn, !!warn);

    // The one thing to do now
    var big = "", head = "", sub = "", rest = !live && state !== "offline", bedT = num(t.bed_temp);
    var hotBed = bedT !== null && bedT >= 45 ? " Careful, the bed still has " + Math.round(bedT) + " °C." : "";
    var nextSay = next ? title(next.filename) + (secondsOf(next) ? ", " + span(secondsOf(next)) : "") : "";
    if (rest && modern && !p.bed_clear && (next || state === "complete" || state === "failed")) {
      big = "clear"; head = "Bed is clear";
      sub = next ? (p.auto_next ? "Then starts: " : "Next in line, you start it: ") + nextSay : "Nothing is waiting for this printer";
      sub += hotBed;
    } else if (rest && next) {
      big = "start"; head = "Start " + title(next.filename);
      sub = dots([secondsOf(next) ? span(secondsOf(next)) : "", sureClear(p) ? "the bed is clear" : "asks first if the bed is clear"]);
    }
    c.big = big;
    show(h.act, !!big || c.asking || c.busy); show(h.big, (!!big || c.busy) && !c.asking); show(h.sure, !!c.asking);
    if (!c.busy) { put(h.bigT, head); put(h.bigS, sub); }
    show(h.next, live && !!next);
    if (live && next) { put(h.next, "Next: " + nextSay + (next.printer_id === "any" ? ", if no other printer takes it first" : "")); }

    fillTemps(h.temps, p, t, state, spools);
    var heats = num(t.nozzle_target) > 0 || num(t.bed_target) > 0;
    show(h.keys, (live || heats || !!h.more && h.moreBox.open) && state !== "offline" && !c.asking);
    show(h.pause, state === "printing"); show(h.resume, state === "paused"); show(h.cancel, live);
    show(h.moreBox, !c.asking);
    if (h.more) {
      show(h.heat, !live && state !== "offline" && !/prusalink|elegoo_sdcp/.test(p.driver));
      show(h.autoL, modern);
      if (document.activeElement !== h.auto) { h.auto.checked = p.auto_next === true; }
      put(h.stats, dots([num(st.prints) !== null ? st.prints + " prints" : "", num(st.hours) !== null ? Math.round(st.hours) + " hours" : "", num(st.hours_since_service) !== null && num(p.service_every_hours) > 0 ? "service in " + Math.max(0, Math.round(p.service_every_hours - st.hours_since_service)) + " hours" : ""]));
      show(h.served, modern && num(p.service_every_hours) > 0);
      put(h.ai, ai.camera && ai.camera !== "ok" && ai.reason ? "Camera: " + ai.reason : ai.worker_url ? aiSay(ai) + (ai.failure_streak ? ", " + ai.failure_streak + " in a row" : "") + (ai.worker_url === "local" ? "" : ", by " + ai.worker_url) : "No picture check yet");
      put(h.where, dots([p.brand === p.model || String(p.model).indexOf(p.brand) === 0 ? p.model : p.brand + " " + p.model, p.driver, p.host || p.url]));
    }
  }
  function deg(v, goal) { return Math.round(v) + (goal > 0 && Math.abs(goal - v) >= 2 ? " → " + Math.round(goal) : "") + " °C"; }
  function fillTemps(box, p, t, state, spools) {
    var list = [], heads = Array.isArray(t.toolheads) ? t.toolheads : [], slots = !!(t.ams_slots || []).length;
    if (state !== "offline") {
      if (heads.length > 1) {
        heads.forEach(function(x, i){ if (num(x.temp) !== null) { list.push([/^T[0-9]+$/.test(x.id) ? "Head " + (Number(x.id.slice(1)) + 1) : x.id || "Head " + (i + 1), deg(x.temp, x.target), !slots && spools[i] ? spools[i].c : ""]); } });
      } else if (num(t.nozzle_temp) !== null) { list.push(["Nozzle", deg(t.nozzle_temp, t.nozzle_target), ""]); }
      if (num(t.bed_temp) !== null) { list.push(["Bed", deg(t.bed_temp, t.bed_target), ""]); }
      if (num(t.chamber_temp) !== null) { list.push(["Chamber", deg(t.chamber_temp, t.chamber_target), ""]); }
    }
    while (box.children.length > list.length) { box.removeChild(box.lastChild); }
    list.forEach(function(x, i){
      var s = box.children[i];
      if (!s) { s = add(el("span"), el("i"), el("span", "soft"), el("b")); box.appendChild(s); }
      show(s.children[0], !!x[2]); if (x[2]) { css(s.children[0], "background-color", x[2]); }
      put(s.children[1], x[0] + " "); put(s.children[2], x[1]);
    });
    show(box, list.length > 0);
  }
  function wantsOf(p) {
    var s = stateOf(p), next = S.next[p.id];
    if (s === "paused") { return "paused"; }
    if (s === "failed") { return "fault"; }
    if ((p.ai || {}).is_failure && s === "printing") { return "looks wrong"; }
    if ("bed_clear" in p && !p.bed_clear && (s === "complete" || (s === "idle" && !!next))) { return "clear bed"; }
    if ((s === "idle" || s === "complete") && next) { return "can start"; }
    return "";
  }
  function renderPrinters(st) {
    var wants = [];
    sync($("fleet"), st.printers, makeCard, fillCard);
    document.body.classList.toggle("solo", st.printers.length === 1);
    show($("empty"), !st.printers.length);
    if (st.printers.length > 2) { st.printers.forEach(function(p){ var w = wantsOf(p); if (w) { wants.push({ id: p.id, say: (p.name || p.id) + ": " + w }); } }); }
    sync($("wants"), wants.slice(0, 8), function(){
      var b = key("", "", function(){ var c = $("p-" + b.item.id); if (c) { c.scrollIntoView({ block: "start" }); c.focus({ preventScroll: true }); } });
      return b;
    }, function(b, w){ put(b, w.say); });
    show($("wants"), wants.length > 0);
    renderAlerts(st);
  }
  function renderAlerts(st) {
    var list = (st.alerts || []).map(function(a, i){ return { id: a.ts + "/" + a.kind + "/" + a.message, a: a }; });
    var seen = {};
    list = list.filter(function(x){ if (seen["k" + x.id]) { return false; } seen["k" + x.id] = 1; return true; });
    var newest = list.length ? list[0].a.ts : 0;
    if (S.lastAlert !== undefined && newest > S.lastAlert) { toast(list[0].a.message); }
    S.lastAlert = newest;
    show($("alerts-all"), list.length > 4 && !S.allAlerts);
    if (!list.length) { list = [{ id: "none", a: { message: "Nothing has happened yet. Finished and failed prints show up here." } }]; }
    sync($("alerts"), S.allAlerts ? list : list.slice(0, 4), function(x){
      var li = el("li"), bad = /fail|offline|spaghetti|error|pause|camera_problem/i.test(x.a.kind || "");
      return add(li, el("span", bad ? "warn" : "", x.a.message || x.a.kind), el("span", "soft num", x.a.ts ? clock(x.a.ts * 1000) : ""));
    }, function(){});
  }

  // ---- Queue ----
  function thumbOf(box, name, has, url) {
    var sig = has ? url : "~" + name;
    if (box._sig === sig) { return; }
    box._sig = sig;
    empty(box);
    if (has) {
      var img = el("img"); img.alt = ""; img.loading = "lazy";
      img.addEventListener("error", function(){ thumbOf(box, name, false); });
      img.src = url;
      box.appendChild(img);
    } else {
      var s = svg("svg", { viewBox: "68 40 104 104", "aria-hidden": "true" }, box);
      svg("path", { d: rowsPath(shapeOf(name), 0, ROWS, 138), fill: "none", stroke: "var(--plain)", "stroke-width": 3, "stroke-linecap": "round" }, s);
    }
  }
  function printerName(id) {
    if (id === "any") { return "Any printer"; }
    var p = S.status && S.status.printers.filter(function(x){ return x.id === id; })[0];
    return p ? p.name || id : id;
  }
  function jobRow(waits) {
    return function(){
      var li = el("li", waits ? "job" : "job still"), r = {}, now = function(){ return li.item; };
      li.r = r;
      if (waits) { r.grip = key("", "grip", function(){}); r.grip.tabIndex = -1; r.grip.setAttribute("aria-hidden", "true"); li.appendChild(r.grip); dragging(li, r.grip); }
      r.pic = el("div", "pic"); r.name = el("p", "name"); r.sub = el("p", "soft num"); r.acts = el("div", "acts row");
      add(li, r.pic, add(el("div"), r.name, r.sub), r.acts);
      if (waits) {
        r.up = key("Up", "", function(){ moveJob(now(), -1, r.up); });
        r.down = key("Down", "", function(){ moveJob(now(), 1, r.down); });
        r.go = key("Start", "", function(){ startFromQueue(li, r.go); });
        add(r.acts, r.up, r.down, r.go);
      } else {
        r.again = key("Print again", "", function(){ press(r.again, "POST", jUrl(now(), "/again"), undefined, title(now().filename) + " waits at the end of the queue"); });
        add(r.acts, r.again);
      }
      r.del = key("Remove", "", function(){
        if (r.del._sure) { r.del._sure = false; press(r.del, "DELETE", jUrl(now()), undefined, title(now().filename) + " removed"); return; }
        if (!waits && now().status !== "printing") { press(r.del, "DELETE", jUrl(now()), undefined, title(now().filename) + " removed"); return; }
        r.del._sure = true; r.del.textContent = "Really remove?"; r.del.className = "bad sure"; aloud("Press again to remove");
        setTimeout(function(){ r.del._sure = false; r.del.textContent = "Remove"; r.del.className = ""; }, 5000);
      });
      add(r.acts, r.del);
      return li;
    };
  }
  var RESULT = { printing: "Printing", uploaded: "On the printer, not started", finished: "Finished", failed: "Failed", upload_failed: "Could not be sent", cancelled: "Cancelled", unknown: "Result not known" };
  function fillJob(li, j, i) {
    var r = li.r, md = j.metadata || {}, n = j.needs || {}, waits = j.status === "queued", count = S.waiting.length;
    put(r.name, title(j.filename));
    attr(r.name, "title", j.filename);
    var who = printerName(j.printer_id);
    if (j.printer_id === "any" && (n.material || n.model)) { who += " with " + [n.material, n.model].filter(Boolean).join(", "); }
    put(r.sub, dots([waits ? "" : RESULT[j.status] || j.status, who, secondsOf(j) ? span(secondsOf(j)) : "", gramsOf(j) ? weight(gramsOf(j)) : "", md.filament_type, waits && j.made_for ? "sliced for " + j.made_for : ""]));
    thumbOf(r.pic, j.filename, j.has_thumbnail, jUrl(j, "/thumbnail"));
    if (waits) {
      var movable = S.modern && count > 1;
      show(r.up, movable); show(r.down, movable); r.grip.style.visibility = movable ? "" : "hidden";
      attr(r.up, "aria-disabled", i === 0 ? "true" : null); attr(r.down, "aria-disabled", i === count - 1 ? "true" : null);
      css(r.up, "opacity", i === 0 ? "0.45" : "1"); css(r.down, "opacity", i === count - 1 ? "0.45" : "1");
      attr(r.up, "aria-label", "Move " + title(j.filename) + " up"); attr(r.down, "aria-label", "Move " + title(j.filename) + " down");
      attr(r.go, "aria-label", "Start " + title(j.filename));
    } else { show(r.again, S.modern && j.status !== "printing"); attr(r.again, "aria-label", "Print " + title(j.filename) + " again"); }
  }
  // Asks in the row itself which bed is clear: one key for each free printer that fits.
  function startFromQueue(li, btn) {
    var j = li.item, r = li.r;
    var fit = S.status.printers.filter(function(p){ var s = stateOf(p); return !LIVE[s] && s !== "offline" && (j.printer_id === p.id || (j.printer_id === "any" && fits(p, j))); });
    function go(p, from) { from.textContent = "Starting"; startJob(from, j, p).then(function(){ from.textContent = from === btn ? "Start" : p.name; close(); }); }
    function close() { if (r.ask) { var had = r.ask.contains(document.activeElement); li.removeChild(r.ask); r.ask = null; show(r.acts, true); if (had) { btn.focus(); } } }
    if (!fit.length) { toast(j.printer_id === "any" ? "No free printer fits this job" : printerName(j.printer_id) + " is busy or not reachable"); return; }
    if (fit.length === 1 && sureClear(fit[0]) && !j.made_for) { go(fit[0], btn); return; }
    var one = fit.length === 1, text = one ? madeFor(j) + "Is the bed of " + (fit[0].name || fit[0].id) + " clear? " + title(j.filename) + " starts right away." : "Which bed is clear? " + title(j.filename) + " starts there right away.";
    r.ask = add(el("div", "acts"), el("p", "", text));
    var keys = add(r.ask, el("div", "row")).lastChild, no = key("Not now", "", close);
    keys.appendChild(no);
    fit.forEach(function(p){ keys.appendChild(key(one ? "Yes, start" : p.name || p.id, "main", function(e){ go(p, e.currentTarget); })); });
    r.ask.addEventListener("keydown", function(e){ if (e.key === "Escape") { close(); } });
    show(r.acts, false);
    li.appendChild(r.ask);
    no.focus();
    aloud(text);
  }
  function moveTo(j, place) {
    // `to` is a place in the whole list, which also holds jobs that are printing or done.
    var all = S.status.queue, target = S.waiting[place];
    if (!target || target.id === j.id) { return; }
    var to = all.indexOf(target);
    all.splice(all.indexOf(j), 1);
    all.splice(to, 0, j);
    S.text = "";
    plan(S.status); renderQueue(S.status);
    aloud(title(j.filename) + " is now number " + (place + 1) + " of " + S.waiting.length);
    press(null, "POST", jUrl(j, "/move"), { to: to });
  }
  function moveJob(j, by, btn) { moveTo(j, S.waiting.indexOf(j) + by); btn.focus(); }
  function dragging(li, grip) {
    var y0 = 0, place = -1;
    grip.addEventListener("pointerdown", function(e){
      if (e.button || !S.modern) { return; }
      y0 = e.clientY; place = S.waiting.indexOf(li.item); S.drag = true;
      li._mid = Array.prototype.map.call(li.parentNode.children, function(x){ var r = x.getBoundingClientRect(); return r.top + r.height / 2; });
      grip.setPointerCapture(e.pointerId);
      li.classList.add("up");
    });
    grip.addEventListener("pointermove", function(e){
      if (place < 0) { return; }
      var dy = e.clientY - y0, from = S.waiting.indexOf(li.item), mid = li._mid[from] + dy, to = 0, tall = li.offsetHeight + 8;
      li._mid.forEach(function(m, i){ if (i !== from && mid > m) { to += 1; } });
      place = to;
      Array.prototype.forEach.call(li.parentNode.children, function(x, i){
        x.style.transform = x === li ? "translateY(" + dy + "px)" : i > from && i <= to ? "translateY(" + -tall + "px)" : i < from && i >= to ? "translateY(" + tall + "px)" : "";
      });
    });
    function end(ok) {
      return function(){
        if (place < 0) { return; }
        var to = place;
        place = -1; S.drag = false;
        li.classList.remove("up");
        Array.prototype.forEach.call(li.parentNode.children, function(x){ x.style.transform = ""; });
        if (ok) { moveTo(li.item, to); }
        S.text = "";
      };
    }
    grip.addEventListener("pointerup", end(true));
    grip.addEventListener("pointercancel", end(false));
  }
  function renderQueue(st) {
    if (S.drag) { return; }
    var q = st.queue || [], now = q.filter(function(j){ return j.status === "printing" || j.status === "uploaded"; });
    var done = q.filter(function(j){ return j.status !== "queued" && j.status !== "printing" && j.status !== "uploaded"; }).reverse();
    sync($("q-wait"), S.waiting, jobRow(true), fillJob);
    sync($("q-now"), now, jobRow(false), fillJob);
    sync($("q-done"), S.allDone ? done : done.slice(0, 8), jobRow(false), fillJob);
    show($("q-none"), !S.waiting.length); show($("q-now-w"), now.length > 0); show($("q-done-w"), done.length > 0); show($("q-more"), done.length > 8 && !S.allDone);
    options($("up-printer"), st.printers.map(function(p){ return [p.id, p.name || p.id]; }).concat(S.modern && st.printers.length > 1 ? [["any", "Any printer that fits"]] : []));
    var models = {};
    st.printers.forEach(function(p){ if (p.preset_id) { models[p.preset_id] = p.model; } });
    options($("up-model"), [["", "Any that fits the file"]].concat(Object.keys(models).map(function(k){ return [k, models[k]]; })));
    upForm();
  }

  // ---- Sending files ----
  var files = [], xhr = null;
  function hasFiles(e) { return !!e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types || [], "Files") >= 0; }
  function take(list) {
    var good = [], bad = "";
    Array.prototype.forEach.call(list, function(f){
      if (!FILE_OK.test(f.name)) { bad = f.name + " is not a sliced file (.gcode, .bgcode, .3mf)"; }
      else if (f.size > 64 * 1048576) { bad = f.name + " is larger than 64 MB"; }
      else { good.push(f); }
    });
    if (bad) { toast(bad); }
    files = good;
    upForm();
  }
  function upForm() {
    var any = $("up-printer").value === "any", mode = any ? "queue=1" : $("up-mode").value;
    put($("up-name"), files.length ? files.map(function(f){ return f.name; }).join(", ") : "Choose sliced files, or drop them here");
    show($("up-mode-f"), !any); show($("up-mat-f"), any); show($("up-model-f"), any);
    show($("up-clear-f"), mode === "print=1");
    if (mode !== "print=1") { $("up-clear").checked = false; }
    put($("up-go"), mode === "queue=1" ? "Add to the queue" : mode === "print=1" ? "Send and start printing" : "Send to the printer");
  }
  function sendFile(file, url) {
    return new Promise(function(done, fail){
      xhr = new XMLHttpRequest();
      xhr.open("POST", url);
      if (token) { xhr.setRequestHeader("Authorization", "Bearer " + token); }
      xhr.upload.onprogress = function(e){
        var pct = e.lengthComputable ? e.loaded / e.total * 100 : 0;
        css($("up-bar").firstChild, "transform", "translateX(" + (pct - 100).toFixed(1) + "%)");
        attr($("up-bar"), "aria-valuenow", String(Math.round(pct)));
        put($("up-say"), pct >= 100 ? file.name + " has arrived at the hub. One moment" : file.name + ": " + Math.round(pct) + " % of " + (file.size / 1048576).toFixed(1) + " MB");
      };
      xhr.onload = function(){ var c = xhr.status, t = xhr.responseText; refused(c); try { done(answer(c, t)); } catch (e) { fail(e); } };
      xhr.onerror = function(){ fail(new Error("The connection to the hub broke while sending " + file.name)); };
      xhr.onabort = function(){ fail(new Error("Stopped. " + file.name + " was not sent.")); };
      var fd = new FormData();
      fd.append("file", file, file.name);
      xhr.send(fd);
    });
  }
  $("up").addEventListener("submit", function(e){
    e.preventDefault();
    var pid = $("up-printer").value, any = pid === "any", mode = any ? "queue=1" : $("up-mode").value;
    if (xhr) { return; }
    if (!pid) { toast("Add a printer first, in Settings"); return; }
    if (!files.length) { $("up-file").click(); return; }
    if (mode === "print=1" && !$("up-clear").checked) { toast("Say first that the bed is clear"); $("up-clear").focus(); return; }
    if (mode === "print=1" && files.length > 1) { toast("Only one file can start at once. Add the others to the queue."); return; }
    var url = "/api/printers/" + encodeURIComponent(pid) + "/upload?" + mode;
    if (mode === "print=1") { url += "&bed_clear=1"; }
    if (any && $("up-mat").value) { url += "&material=" + encodeURIComponent($("up-mat").value); }
    if (any && $("up-model").value) { url += "&model=" + encodeURIComponent($("up-model").value); }
    show($("up-prog"), true); show($("up-stop"), true); $("up-go").disabled = true;
    var said = "";
    files.reduce(function(before, f){
      return before.then(function(){ return sendFile(f, url); }).then(function(r){
        if (r.ok === false) { throw new Error(r.error || (r.driver_result && r.driver_result.detail) || "The printer refused " + f.name); }
        said = title(r.filename || f.name) + (r.queued ? " waits in the queue" : r.print_started ? " starts printing" : " is on the printer" + (mode === "print=1" ? ", but does not print. " + ((r.driver_result || {}).detail || "") : ""));
        files = files.filter(function(x){ return x !== f; });
      });
    }, Promise.resolve()).then(function(){ toast(said); $("up-file").value = ""; $("up-clear").checked = false; }).catch(function(err){ toast(err.message); }).then(function(){
      xhr = null;
      show($("up-prog"), false); show($("up-stop"), false); $("up-go").disabled = false;
      upForm(); refresh();
    });
  });
  $("up-stop").addEventListener("click", function(){ if (xhr) { xhr.abort(); } });
  $("up-file").addEventListener("change", function(){ take($("up-file").files); });
  $("up-printer").addEventListener("change", upForm);
  $("up-mode").addEventListener("change", upForm);
  document.addEventListener("dragover", function(e){ if (hasFiles(e)) { e.preventDefault(); $("up").classList.add("over"); } });
  document.addEventListener("dragleave", function(e){ if (!e.relatedTarget) { $("up").classList.remove("over"); } });
  document.addEventListener("drop", function(e){
    if (!hasFiles(e)) { return; }
    e.preventDefault();
    $("up").classList.remove("over");
    take(e.dataTransfer.files);
    var on = S.dropOn;
    S.dropOn = "";
    location.hash = "queue";
    showView();
    if (on) { $("up-printer").value = on; upForm(); }
    $("up-go").focus();
  });

  // ---- History ----
  var hist = { limit: 50, at: 0, mark: "" };
  function loadHistory(force) {
    var mark = JSON.stringify([hist.limit, $("h-who").value, (S.status.queue || []).map(function(j){ return j.status; }), S.lastAlert]);
    if (!force && hist.mark === mark && Date.now() - hist.at < 60000) { return; }
    hist.mark = mark; hist.at = Date.now();
    ask("/api/history?limit=" + hist.limit + "&printer_id=" + encodeURIComponent($("h-who").value)).then(renderHistory).catch(function(e){
      $("h-say").textContent = e.code === 404 ? "This hub does not keep a history yet. Update it to see past prints here." : "The history could not be read: " + e.message;
      show($("h-say"), true); show($("h-csv"), e.code !== 404);
    });
  }
  function renderHistory(d) {
    var items = d.items || [], t = d.totals || {}, box = $("h-sum");
    show($("h-csv"), true);
    $("h-say").textContent = "No prints yet. Every print that ends shows up here.";
    show($("h-say"), !items.length); show(box, items.length > 0);
    var tiles = [["prints", "Prints", t.prints], ["ok", "Finished", t.prints ? Math.round((t.finished || 0) / t.prints * 100) + " %" : ""], ["hours", "Hours", num(t.hours) !== null ? (t.hours < 10 ? Math.round(t.hours * 10) / 10 : Math.round(t.hours)) : ""],
      ["fil", "Filament", num(t.filament_grams) ? weight(t.filament_grams) : ""], ["cost", "Cost", num(t.cost) ? money(t.cost) : ""]];
    sync(box, tiles.filter(function(x){ return x[2] !== "" && x[2] !== undefined; }).map(function(x){ return { id: x[0], n: x[1], v: x[2] }; }), function(){ return add(el("div"), el("b"), el("span", "soft")); },
      function(n, x){ put(n.children[0], x.v); put(n.children[1], x.n); });
    sync($("h-list"), items, function(){
      var li = el("li", "job still"), r = li.r = { pic: el("div", "pic"), name: el("p", "name"), sub: el("p", "soft num"), res: el("b", "res") };
      return add(li, r.pic, add(el("div"), r.name, r.sub), add(el("div", "acts"), r.res));
    }, function(li, x){
      var r = li.r;
      put(r.name, title(x.filename)); attr(r.name, "title", x.filename);
      put(r.sub, dots([x.printer_name || printerName(x.printer_id), x.ended_at ? clock(x.ended_at * 1000) : "", num(x.duration_sec) ? span(x.duration_sec) : "", num(x.filament_grams) ? weight(x.filament_grams) : "", x.material, num(x.cost) ? money(x.cost) : ""]));
      put(r.res, RESULT[x.result] || x.result); attr(r.res, "class", "res " + x.result);
      thumbOf(r.pic, x.filename, x.has_thumbnail, "/api/history/" + encodeURIComponent(x.id) + "/thumbnail");
    });
    show($("h-more"), items.length >= hist.limit && (num(t.prints) || 0) > items.length);
  }
  $("h-more").addEventListener("click", function(){ hist.limit += 100; loadHistory(true); });
  $("h-who").addEventListener("change", function(){ hist.limit = 50; loadHistory(true); });

  // ---- Cameras ----
  function camSay(p) {
    var s = stateOf(p), t = p.telemetry || {};
    return (WORDS[s] || s) + (LIVE[s] ? " " + Math.floor(num(t.progress_pct) || 0) + " %" : "");
  }
  function renderCams(st) {
    show($("cams-none"), !st.printers.length);
    sync($("cams"), st.printers, function(){
      var b = key("", "shot", function(){ openFull(b.item.id, b); }), none = el("span", "none", "No picture");
      b.img = picture("", none); b.img.alt = "";
      b.nm = el("b"); b.st = el("span", "num");
      add(b, b.img, none, add(el("span", "cap"), b.nm, b.st));
      b.shows = function(){ return true; };
      pics.push(b); sight.observe(b);
      return b;
    }, function(b, p){ put(b.nm, p.name || p.id); put(b.st, (p.ai || {}).is_failure && LIVE[stateOf(p)] ? "Looks wrong" : camSay(p)); attr(b, "aria-label", "Camera of " + (p.name || p.id) + ", " + camSay(p) + ". Show large"); });
  }
  var full = { id: "", from: null, timer: 0 };
  var fullImg = $("full-img");
  fullImg.addEventListener("load", function(){ fullImg._busy = false; show($("full-none"), false); fullImg.style.visibility = ""; fullNext(); });
  fullImg.addEventListener("error", function(){ fullImg._busy = false; show($("full-none"), true); fullImg.style.visibility = "hidden"; fullNext(6000); });
  function fullNext(ms) { clearTimeout(full.timer); full.timer = setTimeout(fullLoad, ms || 2000); }
  function fullLoad() {
    if (!full.id || document.hidden) { return; }
    fullImg.src = "/api/printers/" + encodeURIComponent(full.id) + "/snapshot?t=" + Date.now();
  }
  function fullSay() {
    var p = S.status.printers.filter(function(x){ return x.id === full.id; })[0];
    if (!p) { closeFull(); return; }
    put($("full-name"), p.name || p.id); put($("full-say"), camSay(p)); fullImg.alt = "Camera of " + (p.name || p.id);
  }
  function openFull(id, from) {
    full.id = id; full.from = from || full.from;
    show($("full"), true); show($("full-prev"), S.status.printers.length > 1); show($("full-next"), S.status.printers.length > 1);
    fullImg.style.visibility = "hidden";
    fullSay(); fullLoad();
    if (from) {
      $("full-close").focus();
      if ($("full").requestFullscreen) { $("full").requestFullscreen().catch(function(){}); }
    }
  }
  function closeFull() {
    if ($("full").hidden) { return; }
    full.id = ""; clearTimeout(full.timer);
    show($("full"), false); fullImg.removeAttribute("src");
    if (document.fullscreenElement) { document.exitFullscreen().catch(function(){}); }
    if (full.from) { full.from.focus(); }
    loadPics();
  }
  function fullStep(by) {
    var list = S.status.printers, i = list.map(function(p){ return p.id; }).indexOf(full.id);
    openFull(list[(i + by + list.length) % list.length].id);
  }
  $("full-close").addEventListener("click", closeFull);
  $("full-prev").addEventListener("click", function(){ fullStep(-1); });
  $("full-next").addEventListener("click", function(){ fullStep(1); });
  document.addEventListener("fullscreenchange", function(){ if (!document.fullscreenElement) { closeFull(); if (full.from) { full.from.focus(); } } });  // before this nothing outside takes the focus
  $("full").addEventListener("keydown", function(e){
    if (e.key === "Escape") { closeFull(); }
    if (e.key === "ArrowLeft") { fullStep(-1); }
    if (e.key === "ArrowRight") { fullStep(1); }
    if (e.key === "Tab") {
      var keys = Array.prototype.filter.call($("full").querySelectorAll("button"), function(b){ return !b.hidden; }), at = keys.indexOf(document.activeElement);
      e.preventDefault();
      keys[(at + (e.shiftKey ? -1 : 1) + keys.length) % keys.length].focus();
    }
  });

  // ---- Settings ----
  function copy(text) {
    function old() {
      var ta = el("textarea"); ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
      var had = document.activeElement;
      document.body.appendChild(ta); ta.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) {}
      document.body.removeChild(ta);
      if (had) { had.focus(); }
      toast(ok ? "Copied: " + text : "Copy this: " + text);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(function(){ toast("Copied: " + text); }, old); } else { old(); }
  }
  function lineWith(cls, buttons) {
    return function(){
      var li = el("li"), keys = el("div", "row");
      li.a = el("b"); li.b = el("span", "soft " + cls);
      add(li, add(el("div"), li.a, el("br"), li.b), keys);
      buttons.forEach(function(x){ keys.appendChild(key(x[0], x[2] || "", function(e){ x[1](li.item, e.currentTarget); })); });
      return li;
    };
  }
  function twice(btn, text, go) {
    if (btn._sure) { btn._sure = false; go(); return; }
    var was = btn.textContent;
    btn._sure = true; btn.textContent = text; btn.classList.add("sure"); aloud(text);
    setTimeout(function(){ btn._sure = false; btn.textContent = was; btn.classList.remove("sure"); }, 6000);
  }
  function renderSettings(st) {
    sync($("s-list"), st.printers, lineWith("", [["Edit", function(p){ editPrinter(p); }], ["Remove", function(p, b){ twice(b, "Really remove?", function(){ press(b, "DELETE", pUrl(p), undefined, p.name + " removed"); }); }, "bad"]]),
      function(li, p){ put(li.a, p.name || p.id); put(li.b, dots([p.model, p.host || p.url, WORDS[stateOf(p)] || stateOf(p)])); });
    sync($("s-urls"), st.printers, lineWith("code", [["Copy", function(p){ copy(location.origin + "/slicer/" + p.id); }]]), function(li, p){ put(li.a, p.name || p.id); put(li.b, location.origin + "/slicer/" + p.id); });
    sync($("s-workers"), st.ai_workers || [], lineWith("num", [["Remove", function(w, b){ twice(b, "Really remove?", function(){ press(b, "DELETE", "/api/ai/workers/" + encodeURIComponent(w.id), undefined, "AI phone removed"); }); }, "bad"]]),
      function(li, w){ put(li.a, w.name || w.id); put(li.b, dots([w.healthy ? "Works" : "Problem: " + (w.last_error || "does not answer"), w.url, w.last_backend, Math.round(w.last_latency_ms || 0) + " ms", (w.requests || 0) + " checks", (w.failures || 0) + " failed"])); });
    put($("s-ap"), ((st.ai_workers || []).length ? "" : "None yet: the hub only compares pictures, which shows a dark camera and some sudden tangles but misses many failures. ") + "Pausing by AI is " + (st.auto_pause ? "ON for printers that allow it." : "off, you only get a message."));
    Array.prototype.forEach.call(document.querySelectorAll("[data-new]"), function(n){ show(n, S.modern || !st.printers.length); });
  }
  function presetNote() {
    var p = S.presets[$("p-preset").value];
    put($("p-hint"), p ? (p.build_volume_mm || []).join(" x ") + " mm. " + (p.notes || "") : "Choose the model first: it fills in the rest.");
  }
  function driverFields() {
    var d = $("p-driver").value;
    Array.prototype.forEach.call(document.querySelectorAll("[data-for]"), function(n){ show(n, n.getAttribute("data-for").split(" ").indexOf(d) >= 0); });
  }
  function openForm(p) {
    var cam = String(p && p.camera_url || ""), secret = cam.indexOf("***REDACTED***") >= 0;
    S.editing = p ? p.id : "";
    put($("p-title"), p ? "Edit " + (p.name || p.id) : "Add a printer");
    $("p-preset").value = p && p.preset_id || "";
    $("p-name").value = p && p.name || "";
    $("p-host").value = p && p.host || "";
    $("p-mat").value = p && MATERIALS.indexOf(up(p.material)) >= 0 ? up(p.material) : "PLA";
    $("p-id").value = p ? p.id : ""; $("p-id").readOnly = !!p; $("p-id")._mine = !!p;
    $("p-driver").value = p && p.driver || "moonraker";
    $("p-port").value = p && p.port || 7125;
    $("p-serial").value = p && (p.mainboard_id || p.serial) || "";
    ["p-apikey", "p-access"].forEach(function(id){ $(id).value = ""; $(id).placeholder = p ? "Leave empty to keep the saved one" : ""; });
    $("p-cam").value = secret ? "" : cam; $("p-cam")._secret = secret; $("p-cam").placeholder = secret ? "Leave empty to keep the saved one" : "http://192.168.1.50/webcam/?action=snapshot";
    $("p-auto").checked = !!(p && p.auto_next); $("p-pause").checked = !!(p && p.auto_pause);
    $("p-service").value = p && p.service_every_hours || 0; $("p-watts").value = p && p.watts || 0;
    presetNote(); driverFields();
    show($("p-form"), true); show($("p-new"), false);
    $("p-form").scrollIntoView({ block: "start" });
    $(p ? "p-name" : "p-preset").focus({ preventScroll: true });
  }
  function closeForm() { show($("p-form"), false); show($("p-new"), true); }
  function editPrinter(p) { location.hash = "settings"; showView(); $("s-printers").open = true; openForm(p); }
  function idFrom(name) {
    var id = String(name).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "printer", n = 2, out = id;
    var used = S.status ? S.status.printers.map(function(p){ return p.id; }) : [];
    while (used.indexOf(out) >= 0 || out === "any") { out = id + "-" + n++; }
    return out;
  }
  $("p-new").addEventListener("click", function(){ openForm(null); });
  $("empty-add").addEventListener("click", function(e){ e.preventDefault(); location.hash = "settings"; showView(); $("s-printers").open = true; openForm(null); });
  $("p-stop").addEventListener("click", function(){ closeForm(); $("p-new").focus(); });
  $("p-preset").addEventListener("change", function(){
    var p = S.presets[$("p-preset").value];
    presetNote();
    if (!p) { return; }
    $("p-driver").value = p.driver; $("p-port").value = p.default_port;
    if (!S.editing) { $("p-name").value = p.model; if (!$("p-id")._mine) { $("p-id").value = idFrom(p.id); } }
    driverFields();
  });
  $("p-id").addEventListener("input", function(){ $("p-id")._mine = !!$("p-id").value; });
  $("p-cam").addEventListener("input", function(){ $("p-cam")._secret = false; });
  $("p-driver").addEventListener("change", driverFields);
  $("p-form").addEventListener("submit", function(e){
    e.preventDefault();
    var drv = $("p-driver").value, ser = $("p-serial").value.trim(), cam = $("p-cam").value.trim();
    var body = { id: ($("p-id").value.trim() || idFrom($("p-name").value)).toLowerCase(), name: $("p-name").value.trim(), preset_id: $("p-preset").value, driver: drv,
      host: $("p-host").value.trim(), port: Number($("p-port").value || 7125), serial: ser, material: $("p-mat").value, auto_pause: $("p-pause").checked };
    if (!body.host) { toast("The printer's address is missing, for example 192.168.1.50"); $("p-host").focus(); return; }
    if ($("p-apikey").value.trim()) { body.api_key = $("p-apikey").value.trim(); }
    if ($("p-access").value.trim()) { body.access_code = $("p-access").value.trim(); }
    if (drv === "elegoo_sdcp" && ser) { body.mainboard_id = ser; }
    if (cam || !$("p-cam")._secret) { body.camera_url = cam; }
    if (S.modern || !S.status.printers.length) { body.auto_next = $("p-auto").checked; body.service_every_hours = Math.max(0, Math.round(Number($("p-service").value) || 0)); body.watts = Math.max(0, Number($("p-watts").value) || 0); }
    press($("p-form").querySelector(".main"), "POST", "/api/printers", body, (body.name || body.id) + " saved").then(function(r){ if (r) { closeForm(); $("p-new").focus(); } });
  });
  function loadPrices() {
    ask("/api/settings").then(function(d){
      S.currency = d.currency || "";
      hist.mark = "";
      if (S.view === "history" && S.status) { loadHistory(); }
      $("c-cur").value = S.currency; $("c-kwh").value = d.price_per_kwh || "";
      MATERIALS.forEach(function(m){ $("c-" + m).value = (d.price_per_kg || {})[m] || ""; });
    }).catch(function(e){
      if (e.code === 404) { put($("c-say"), "This hub does not know prices yet. Update it to use them."); show($("c-form"), false); } else { S.priced = false; }
    });
  }
  MATERIALS.forEach(function(m){
    var i = el("input"); i.id = "c-" + m; i.type = "number"; i.min = "0"; i.step = "any"; i.inputMode = "decimal";
    $("c-fields").appendChild(add(el("label", "f"), el("span", "", (m === "OTHER" ? "Other filament" : m) + " per kg"), i));
  });
  $("c-form").addEventListener("submit", function(e){
    e.preventDefault();
    var per = {};
    MATERIALS.forEach(function(m){ if (Number($("c-" + m).value) > 0) { per[m] = Number($("c-" + m).value); } });
    press($("c-form").querySelector(".main"), "POST", "/api/settings", { currency: $("c-cur").value.trim(), price_per_kwh: Number($("c-kwh").value) || 0, price_per_kg: per }, "Prices saved").then(function(r){ if (r) { S.currency = $("c-cur").value.trim(); hist.mark = ""; } });
  });
  $("a-form").addEventListener("submit", function(e){
    e.preventDefault();
    var body = { url: $("a-url").value.trim(), name: $("a-name").value.trim(), kind: $("a-kind").value };
    if ($("a-key").value.trim()) { body.api_key = $("a-key").value.trim(); }
    press($("a-form").querySelector(".main"), "POST", "/api/ai/workers", body, "AI phone added").then(function(r){ if (r) { $("a-form").reset(); } });
  });
  $("brief").addEventListener("click", function(){
    press($("brief"), "POST", "/api/ai/briefing", {}).then(function(r){ if (r) { $("brief-out").textContent = r.briefing || r.deterministic_summary || r.error || "Done"; show($("brief-out"), true); } });
  });
  $("alerts-all").addEventListener("click", function(){ S.allAlerts = true; renderAlerts(S.status); });
  $("q-more").addEventListener("click", function(){ S.allDone = true; renderQueue(S.status); });
  $("lock-form").addEventListener("submit", function(e){ e.preventDefault(); if ($("lock-token").value.trim()) { setToken($("lock-token").value); } });
  $("t-form").addEventListener("submit", function(e){ e.preventDefault(); setToken($("token").value); });
  $("t-clear").addEventListener("click", function(){ setToken(""); });
  $("l-theme").value = look.theme; $("l-stage").value = look.stage;
  $("l-theme").addEventListener("change", function(){ look.theme = keep("localStorage", "pc_hub_theme", $("l-theme").value); paintTheme(); });
  $("l-stage").addEventListener("change", function(){
    look.stage = keep("localStorage", "pc_hub_stage", $("l-stage").value);
    Array.prototype.forEach.call($("fleet").children, function(c){ c.mode = look.stage; stageMode(c); });
  });
  options($("p-mat"), MATERIALS.map(function(m){ return [m, m === "OTHER" ? "Other" : m]; }));
  options($("up-mat"), [["", "What the file says"]].concat(MATERIALS.map(function(m){ return [m, m]; })));
  options($("p-driver"), DRIVERS.map(function(d){ return [d, d]; }));
  function loadPresets() {
    return ask("/api/presets").then(function(d){
      var sel = $("p-preset"), groups = {}, was = sel.value;
      empty(sel);
      sel.appendChild(el("option", "", "Another one, set up by hand")).value = "";
      (d.presets || []).forEach(function(p){
        S.presets[p.id] = p;
        if (!groups[p.brand]) { groups[p.brand] = el("optgroup"); groups[p.brand].label = p.brand; sel.appendChild(groups[p.brand]); }
        groups[p.brand].appendChild(el("option", "", p.model)).value = p.id;
      });
      sel.value = S.editing ? (S.status.printers.filter(function(p){ return p.id === S.editing; })[0] || {}).preset_id || "" : was;
    });
  }

  // ---- Views and the regular update ----
  var VIEWS = { printers: "Printers", queue: "Queue", history: "History", cameras: "Cameras", settings: "Settings" };
  function showView() {
    var v = location.hash.slice(1);
    if (!VIEWS[v]) { v = "printers"; }
    if (v === S.view) { return; }
    var first = !S.view;
    S.view = v;
    Object.keys(VIEWS).forEach(function(k){ show($("v-" + k), k === v); });
    Array.prototype.forEach.call(document.querySelectorAll("nav a"), function(a){ if (a.getAttribute("href") === "#" + v) { a.setAttribute("aria-current", "page"); } else { a.removeAttribute("aria-current"); } });
    if (!first) { window.scrollTo(0, 0); }
    if (v === "settings" && !S.presetsAsked) { S.presetsAsked = true; loadPresets().catch(function(){ S.presetsAsked = false; }); }
    if ((v === "settings" || v === "history") && !S.priced) { S.priced = true; loadPrices(); }
    if (S.status) { render(S.status); }
  }
  window.addEventListener("hashchange", showView);

  function render(st) {
    plan(st);
    S.modern = st.printers.some(function(p){ return "bed_clear" in p; });
    S.waiting = (st.queue || []).filter(function(j){ return j.status === "queued"; });
    var busy = 0, off = 0, ends = 0;
    st.printers.forEach(function(p){
      var s = stateOf(p), l;
      if (s === "offline") { off += 1; }
      if (s === "printing") { busy += 1; l = leftOf(p.telemetry || {}, s, S.running[p.id]); if (l && (!ends || l.sec < ends)) { ends = l.sec; } }
    });
    put($("sum"), !st.printers.length ? "No printers yet" : dots([busy ? busy + " of " + st.printers.length + " printing" : st.printers.length === 1 ? "Not printing" : "Nothing is printing", ends ? "next done " + ending(ends) : "", off ? off + " not reachable" : ""]));
    var name = (busy ? busy + " printing, " : "") + VIEWS[S.view] + " - Print lab";
    if (document.title !== name) { document.title = name; }
    put($("q-badge"), S.waiting.length); show($("q-badge"), S.waiting.length > 0);
    if (S.view === "printers") { renderPrinters(st); }
    if (S.view === "queue") { renderQueue(st); }
    if (S.view === "cameras") { renderCams(st); }
    if (S.view === "settings") { renderSettings(st); }
    if (S.view === "history") {
      options($("h-who"), [["", "All printers"]].concat(st.printers.map(function(p){ return [p.id, p.name || p.id]; })));
      loadHistory();
    }
    if (full.id) { fullSay(); }
  }
  function beat() {
    S.side = S.side === 1 ? -1 : 1;
    if (S.view !== "printers") { return; }
    Array.prototype.forEach.call($("fleet").children, function(c){
      if (c._seen && c.mode !== "cam" && c.item && stateOf(c.item) === "printing") { css(c.machine.head, "transform", "translateX(" + S.side * c.machine.wide + "%)"); }
    });
  }
  var timer = 0, asking = false, again = false;
  function refresh() {
    clearTimeout(timer);
    if (asking) { again = true; return; }
    asking = true;
    var stop = window.AbortController ? new AbortController() : null;
    var late = setTimeout(function(){ if (stop) { stop.abort(); } }, 20000);
    fetch("/api/status", { headers: auth(), signal: stop ? stop.signal : undefined }).then(function(r){ return r.text().then(function(t){ if (!r.ok) { answer(r.status, t); } return t; }); }).then(function(text){
      S.wait = 5000; S.since = Date.now();
      document.body.classList.remove("lost");
      put($("live-say"), "Live");
      if (text !== S.text) {
        S.text = text;
        S.status = JSON.parse(text);
        S.status.printers = S.status.printers || [];
        S.minute = 0;
      }
      // The same answer still moves the clock: "ends 14:05" is looked at again once a minute.
      var minute = Math.floor(Date.now() / 6e4);
      if (S.minute !== minute) { S.minute = minute; render(S.status); }
      beat();
    }).catch(function(e){
      if (window.console && !(e instanceof TypeError && /fetch/i.test(e.message))) { console.warn(e); }
      S.wait = Math.min(30000, S.wait * 1.6);
      document.body.classList.add("lost");
      put($("live-say"), S.since ? "No answer since " + clock(S.since) : "The hub does not answer");
      if (!S.status) { put($("sum"), e.code === 403 ? e.message : "Waiting for the hub"); }
    }).then(function(){
      clearTimeout(late);
      asking = false;
      loadPics();
      if (again) { again = false; refresh(); return; }
      if (!document.hidden) { timer = setTimeout(refresh, S.wait); }
    });
  }
  $("live").addEventListener("click", function(){ S.text = ""; refresh(); });
  // Nobody looks at a hidden page: it rests until it is shown again.
  document.addEventListener("visibilitychange", function(){
    if (document.hidden) { clearTimeout(timer); } else { refresh(); if (full.id) { fullLoad(); } }
  });
  if (token) { $("token").value = token; }
  lockSay("");
  showView();
  refresh();
})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Hardened HTTP Server & Request Router
# ---------------------------------------------------------------------------


MAX_CONNECTIONS = 64  # each has a thread
BUSY_CONNECTIONS = 32  # from here on a connection is closed after its answer
CLIENT_STALL_SEC = 30.0  # without a byte, or for the head of a request
KEEP_ALIVE_SEC = 15.0  # the page asks every 5 seconds
SLOWEST_BYTES_PER_SEC = 20_000  # a body that arrives more slowly than this for long is given up


def _is_client_gone(exc: BaseException | None) -> bool:
    """Whether an error only says that somebody closed the page, or that the Wi-Fi went away."""
    gone = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ENETDOWN}
    return isinstance(exc, (ConnectionError, socket.timeout)) or (isinstance(exc, OSError) and exc.errno in gone)


class _HardenedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64  # a page with many cameras opens several connections at the same moment

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._places = threading.Lock()
        self.connections = 0
        super().__init__(*args, **kwargs)

    def process_request(self, request: Any, client_address: Any) -> None:
        with self._places:
            full = self.connections >= MAX_CONNECTIONS
            self.connections += not full
        if full:
            try:
                request.settimeout(1.0)
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:  # no thread for it
            self._left()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._left()

    def _left(self) -> None:
        with self._places:
            self.connections -= 1

    def handle_error(self, request: Any, client_address: Any) -> None:
        if not _is_client_gone(sys.exc_info()[1]):
            super().handle_error(request, client_address)


class _PatientReader(io.RawIOBase):
    """Reads from a client until a set time: one byte now and then must not hold a thread for ever."""

    def __init__(self, sock: socket.socket) -> None:
        super().__init__()
        self._sock = sock
        self.until = 0.0

    def readable(self) -> bool:
        return True

    def readinto(self, buf: Any) -> int:
        left = self.until - time.monotonic()
        if left <= 0:
            raise socket.timeout("the client is too slow")
        self._sock.settimeout(min(left, CLIENT_STALL_SEC))
        try:
            return self._sock.recv_into(buf)
        finally:
            self._sock.settimeout(CLIENT_STALL_SEC)


@functools.lru_cache(maxsize=4)
def _pack_once(raw: bytes) -> bytes:
    """For the page and the presets, which stay the same until the hub is updated."""
    return gzip.compress(raw, 6)


def _truthy_flag(val: Any) -> bool:
    return str(val or "").strip().lower() in {"1", "true", "yes", "on"}


def make_handler(hub: PrintFarmHub, api_token: str | None = None) -> type[BaseHTTPRequestHandler]:
    write_token = resolve_api_token(api_token, env_key="APP_API_TOKEN")
    allowed_hosts = tuple(name.strip().lower() for name in os.environ.get("ALLOWED_HOSTS", "").split(",") if name.strip())

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        def setup(self) -> None:
            self.request.settimeout(CLIENT_STALL_SEC)
            super().setup()
            self.rfile.close()
            self._incoming = _PatientReader(self.connection)
            self.rfile = io.BufferedReader(self._incoming, 65536)
            self._patience = CLIENT_STALL_SEC

        def handle_one_request(self) -> None:
            self._incoming.until = time.monotonic() + self._patience
            self._patience = KEEP_ALIVE_SEC
            self._body_read = False
            self.headers = None  # type: ignore[assignment]
            super().handle_one_request()
            if self._body_is_left():
                self.close_connection = True
                self._drop_body()

        def _body_is_left(self) -> bool:
            if self._body_read or self.headers is None:
                return False
            return bool(self.headers.get("Transfer-Encoding")) or str(self.headers.get("Content-Length") or "0").strip() != "0"

        def _drop_body(self) -> None:
            """Closing while the client still sends would destroy the answer ("wrong token") before it is read."""
            try:
                self.connection.shutdown(socket.SHUT_WR)
                self._incoming.until = time.monotonic() + 10.0
                left = MAX_UPLOAD_BYTES
                while left > 0:
                    got = self.rfile.read1(65536)
                    if not got:
                        break
                    left -= len(got)
            except (OSError, ValueError):
                pass

        def handle_expect_100(self) -> bool:
            return True  # the body is asked for in _read_body, after the token was checked

        def end_headers(self) -> None:
            crowded = getattr(self.server, "connections", 0) > BUSY_CONNECTIONS
            if self.close_connection or crowded or self._body_is_left():
                self.send_header("Connection", "close")
            super().end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, ctype: str, raw: bytes, *, extra_headers: dict[str, str] | None = None) -> None:
            self.send_response(int(code))
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)

        def _send_page(self, ctype: str, raw: bytes, *, extra_headers: dict[str, str] | None = None, same_as: bytes = b"") -> None:
            """What browsers ask for again and again: compressed, or only "not modified" (while `same_as` is the same)."""
            headers = {
                "ETag": f'W/"{hashlib.sha256(same_as or raw).hexdigest()[:24]}"',
                "Cache-Control": "no-cache",
                "Vary": "Accept-Encoding",
                **(extra_headers or {}),
            }
            if headers["ETag"] in str(self.headers.get("If-None-Match") or ""):
                self.send_response(HTTPStatus.NOT_MODIFIED)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                return
            if re.search(r"\bgzip\b(?!\s*;\s*q=0(?:\.0*)?\s*(?:,|$))", str(self.headers.get("Accept-Encoding") or "")):
                raw = gzip.compress(raw, 1) if same_as else _pack_once(raw)
                headers["Content-Encoding"] = "gzip"
            self._send(HTTPStatus.OK, ctype, raw, extra_headers=headers)

        def _send_json(self, code: int, obj: Any) -> None:
            self._send(code, "application/json", json.dumps(obj).encode("utf-8"))

        def _require_write_auth(self, *, allow_api_key: bool = False) -> bool:
            if not write_token:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "write API disabled: set APP_API_TOKEN (PhoneCluster generates it at deploy time)"},
                )
                return False
            if bearer_matches(self.headers.get("Authorization"), write_token):
                return True
            if allow_api_key and api_key_matches(self.headers.get("X-Api-Key"), write_token):
                return True
            hint = "Authorization: Bearer <APP_API_TOKEN> or X-Api-Key: <APP_API_TOKEN>" if allow_api_key else "Authorization: Bearer <APP_API_TOKEN>"
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": f"unauthorized: send {hint}"})
            return False

        def _may_read(self) -> bool:
            host = self.headers.get("Host")
            if is_home_address(host, allowed_hosts) or bearer_matches(self.headers.get("Authorization"), write_token):
                return True
            name = re.sub(r"[^A-Za-z0-9.:-]", "", str(host))[:100]
            self._send_json(HTTPStatus.FORBIDDEN, {"error": (
                f"The hub does not know the address {name} and shows nothing there without the access token, because foreign web pages could "
                f"read along. Open the hub by its IP address, or set ALLOWED_HOSTS={name.partition(':')[0]} for it.")})
            return False

        def _send_continue_if_expected(self) -> None:
            if str(self.headers.get("Expect") or "").strip().lower() == "100-continue":
                try:
                    self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                    self.wfile.flush()
                except OSError:
                    pass

        def _read_body(self, max_bytes: int, sink: _UploadToDisk | None = None) -> bytes | None:
            """The body of a request, or b"" if it went to `sink`; None if an error was already answered."""
            collected = bytearray()
            store = collected.extend if sink is None else sink.write
            self._body_started, self._body_bytes = time.monotonic(), 0
            if "chunked" in str(self.headers.get("Transfer-Encoding") or "").lower():
                self._send_continue_if_expected()
                error = self._read_chunks(store, max_bytes)
            else:
                try:
                    clen = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    clen = -1
                error = None
                if clen < 0:
                    error = HTTPStatus.BAD_REQUEST, "invalid Content-Length"
                elif clen > max_bytes:
                    error = HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"payload exceeds {max_bytes} bytes"
                elif clen > 0:
                    self._send_continue_if_expected()
                    if not self._read_to(store, clen):  # the sender is gone: half a G-code file must not be printed
                        error = HTTPStatus.BAD_REQUEST, "truncated body"
            if error:
                self._send_json(error[0], {"error": error[1]})
                return None
            self._body_read = True
            return bytes(collected)

        def _read_chunks(self, store: Callable[[bytes], Any], max_bytes: int) -> tuple[int, str] | None:
            total = 0
            while True:
                self._allow_time()
                size_line = self.rfile.readline(64)
                if not size_line:
                    return HTTPStatus.BAD_REQUEST, "truncated chunked stream"
                try:
                    chunk_len = int(size_line.split(b";", 1)[0].strip(), 16)
                except ValueError:
                    return HTTPStatus.BAD_REQUEST, "invalid chunked encoding"
                if chunk_len < 0:
                    return HTTPStatus.BAD_REQUEST, "invalid chunk size"
                if chunk_len == 0:
                    for _ in range(64):
                        if self.rfile.readline(4096) in (b"", b"\r\n", b"\n"):
                            break
                    return None
                total += chunk_len
                if total > max_bytes:
                    return HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"payload exceeds {max_bytes} bytes"
                if not self._read_to(store, chunk_len):
                    return HTTPStatus.BAD_REQUEST, "truncated chunked body"
                if self.rfile.read(2) != b"\r\n":
                    return HTTPStatus.BAD_REQUEST, "malformed chunk terminator"

        def _read_to(self, store: Callable[[bytes], Any], size: int) -> bool:
            while size > 0:
                self._allow_time()
                piece = self.rfile.read(min(size, ARRIVING_PIECE_BYTES))
                if not piece:
                    return False
                store(piece)
                size -= len(piece)
                self._body_bytes += len(piece)
            return True

        def _allow_time(self) -> None:
            self._incoming.until = self._body_started + 2 * CLIENT_STALL_SEC + self._body_bytes / SLOWEST_BYTES_PER_SEC

        def _parse_path_and_query(self) -> tuple[str, dict[str, str]]:
            raw_path, _, raw_query = str(self.path or "/").partition("?")
            raw_path = raw_path.split("#", 1)[0]
            clean = re.sub(r"/{2,}", "/", raw_path or "/")
            if len(clean) > 1 and clean.endswith("/"):
                clean = clean[:-1]
            qs = {k: v for k, v in urllib.parse.parse_qsl(raw_query, keep_blank_values=True)}
            return clean, qs

        # --------------------------------------------------------------
        # GET Routes
        # --------------------------------------------------------------

        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def do_GET(self) -> None:  # noqa: N802
            path, qs = self._parse_path_and_query()
            if path not in {"/", "/health"} and not self._may_read():
                return
            if path == "/":
                self._send_page(
                    "text/html; charset=utf-8",
                    _WEB_UI_HTML.encode("utf-8"),
                    extra_headers={"Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'"},
                )
                return
            if path == "/health":
                with hub._lock:
                    n = len(hub.printers)
                self._send_json(HTTPStatus.OK, {"ok": True, "service": "printfarm-hub", "printers": n})
                return
            if path == "/api/status":
                hub.page_in_use()
                if _truthy_flag(qs.get("full")):
                    self._send_json(HTTPStatus.OK, hub.status())
                    return
                raw, seen = _status_answer(hub.status(brief=True))
                self._send_page("application/json", raw, same_as=seen)
                return
            if path in {"/api/alerts", "/api/ai/history"}:
                name = "alerts" if path == "/api/alerts" else "ai_history"
                with hub._lock:
                    listed = list(getattr(hub, name))
                raw = json.dumps({name: listed}).encode("utf-8")
                self._send_page("application/json", raw, same_as=raw)
                return
            if path == "/api/presets":
                brand_f = qs.get("brand", "").strip().lower()
                driver_f = qs.get("driver", "").strip().lower()
                items = list(PRINTER_PRESETS.values())
                if brand_f:
                    items = [p for p in items if p["brand"].lower() == brand_f]
                if driver_f:
                    items = [p for p in items if p["driver"].lower() == driver_f]
                self._send_page("application/json", json.dumps({"count": len(items), "presets": items}).encode("utf-8"))
                return
            if path == "/api/printers":
                self._send_json(HTTPStatus.OK, {"printers": hub.list_printers()})
                return
            if path == "/api/queue":
                self._send_json(HTTPStatus.OK, {"queue": hub.list_queue()})
                return
            m_th = re.fullmatch(r"/api/(queue|history)/([a-zA-Z0-9_-]{1,48})/thumbnail", path)
            if m_th:
                try:
                    picture, ctype = hub.fetch_thumbnail(m_th.group(1), m_th.group(2))
                    self._send(HTTPStatus.OK, ctype, picture, extra_headers={"Cache-Control": "private, max-age=3600"})
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "there is no picture"})
                return
            if path == "/api/history":
                try:
                    limit = int(qs.get("limit") or 50)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "limit must be a whole number"})
                    return
                self._send_page("application/json", json.dumps(hub.list_history(limit, qs.get("printer_id", ""))).encode("utf-8"))
                return
            if path == "/api/history.csv":
                save_as = {"Content-Disposition": 'attachment; filename="print-history.csv"'}
                self._send_page("text/csv; charset=utf-8", hub.history_csv(), extra_headers=save_as)
                return
            if path == "/api/settings":
                self._send_json(HTTPStatus.OK, hub.get_settings())
                return
            if path == "/api/ai/workers":
                self._send_json(HTTPStatus.OK, {"workers": hub.list_ai_workers()})
                return
            if path == "/api/spoolman/spools":
                ok_sp, sp_obj = hub.list_spoolman_spools()
                self._send_json(HTTPStatus.OK if ok_sp else HTTPStatus.BAD_GATEWAY, sp_obj)
                return

            # /api/printers/<id> and /api/printers/<id>/snapshot
            m_snap = re.fullmatch(r"/api/printers/([a-z0-9][a-z0-9_-]{0,47})/snapshot", path)
            if m_snap:
                pid = m_snap.group(1)
                try:
                    raw_img, ctype = hub.fetch_printer_snapshot(pid)
                    self._send(HTTPStatus.OK, ctype, raw_img, extra_headers={"Cache-Control": "no-store"})
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"printer '{pid}' not found"})
                except (ValueError, OSError) as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": redact_url(str(exc))[:200]})
                return

            m_pr = re.fullmatch(r"/api/printers/([a-z0-9][a-z0-9_-]{0,47})", path)
            if m_pr:
                p = hub.get_printer(m_pr.group(1))
                if p is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "printer not found"})
                else:
                    self._send_json(HTTPStatus.OK, {"printer": p})
                return

            # OrcaSlicer Gateway GET routes (/slicer/<printer_id>[/...])
            m_slicer = re.fullmatch(r"/slicer/([a-z0-9][a-z0-9_-]{0,47})(/.*)?", path)
            if m_slicer:
                pid = m_slicer.group(1)
                sub = m_slicer.group(2) or ""
                p = hub.get_printer(pid)
                if p is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"printer '{pid}' not found"})
                    return
                telem = p.get("telemetry") if isinstance(p.get("telemetry"), dict) else {}
                pstate = str(telem.get("state") or p.get("state") or "idle")
                if sub in {"", "/"}:
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "printer_id": pid,
                            "driver": p.get("driver"),
                            "api": "0.1",
                            "server": "1.9.0",
                            "text": "PhoneCluster PrintFarm Hub (OrcaSlicer Gateway)",
                        },
                    )
                    return
                if sub == "/api/version":
                    self._send_json(
                        HTTPStatus.OK,
                        {"api": "0.1", "server": "1.9.0", "text": "PhoneCluster PrintFarm Hub (OrcaSlicer Gateway)"},
                    )
                    return
                if sub == "/api/connection":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "current": {
                                "state": "Printing" if pstate == "printing" else ("Paused" if pstate == "paused" else "Operational"),
                                "port": p.get("driver"),
                                "printerProfile": p.get("preset_id") or "_default",
                            },
                            "options": {"ports": [p.get("driver")], "baudrates": [115200]},
                        },
                    )
                    return
                if sub == "/api/job":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "state": "Printing" if pstate == "printing" else ("Paused" if pstate == "paused" else "Operational"),
                            "job": {"file": {"name": telem.get("filename") or None, "origin": "local"}},
                            "progress": {
                                "completion": telem.get("progress_pct", 0.0),
                                "printTime": telem.get("print_duration_sec"),
                                "printTimeLeft": telem.get("time_remaining_sec"),
                            },
                        },
                    )
                    return
                if sub == "/server/info":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "result": {
                                "klippy_connected": True,
                                "klippy_state": "ready",
                                "components": ["file_manager", "machine"],
                                "api_version": [1, 4, 0],
                                "api_version_string": "1.4.0",
                            }
                        },
                    )
                    return
                if sub == "/printer/info":
                    self._send_json(
                        HTTPStatus.OK,
                        {"result": {"state": "ready", "hostname": pid, "state_message": f"Bridged via {p.get('driver')}"}},
                    )
                    return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

        # --------------------------------------------------------------
        # POST Routes
        # --------------------------------------------------------------

        def do_POST(self) -> None:  # noqa: N802
            path, qs = self._parse_path_and_query()
            is_slicer = path.startswith("/slicer/")
            is_upload = (
                path.endswith("/upload")
                or path.endswith("/api/files/local")
                or path.endswith("/server/files/upload")
            )

            # Check auth BEFORE reading large bodies!
            if not self._require_write_auth(allow_api_key=is_slicer):
                return

            if is_upload:
                self._do_upload(path, qs)
                return
            raw = self._read_body(MAX_BODY_BYTES)
            if raw is None:
                return
            ct = str(self.headers.get("Content-Type") or "")

            try:
                # 4. Printer registration: POST /api/printers
                if path == "/api/printers":
                    obj = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                    view = hub.upsert_printer(obj)
                    self._send_json(HTTPStatus.OK, {"ok": True, "printer": view})
                    return

                # 5. Printer poll: POST /api/printers/<id>/poll
                m_poll = re.fullmatch(r"/api/printers/([a-z0-9][a-z0-9_-]{0,47})/poll", path)
                if m_poll:
                    res = hub.poll_printer(m_poll.group(1))
                    self._send_json(HTTPStatus.OK, res)
                    return

                # 6. Printer command: POST /api/printers/<id>/command
                m_cmd = re.fullmatch(r"/api/printers/([a-z0-9][a-z0-9_-]{0,47})/command", path)
                if m_cmd:
                    obj = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                    if not isinstance(obj, dict) or not obj.get("action"):
                        raise ValueError("Provide JSON object with 'action'")
                    res = hub.command_printer(m_cmd.group(1), str(obj["action"]), obj)
                    self._send_json(HTTPStatus.OK, res)
                    return

                # 7. Printer AI check: POST /api/printers/<id>/ai-check
                m_ai = re.fullmatch(r"/api/printers/([a-z0-9][a-z0-9_-]{0,47})/ai-check", path)
                if m_ai:
                    img_bytes: bytes | None = None
                    if raw.strip():
                        if "application/json" in ct.lower():
                            obj = json.loads(raw.decode("utf-8"))
                            if isinstance(obj, dict) and obj.get("image_b64"):
                                img_bytes = base64.b64decode(str(obj["image_b64"]), validate=True)
                        else:
                            img_bytes = raw
                    res = hub.run_ai_check(m_ai.group(1), image_bytes=img_bytes)
                    self._send_json(HTTPStatus.OK, res)
                    return

                # 8. Queue enqueue & start
                if path == "/api/queue":
                    obj = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                    res = hub.enqueue_job(obj)
                    self._send_json(HTTPStatus.CREATED, res)
                    return

                m_qs = re.fullmatch(r"/api/queue/([a-zA-Z0-9_-]{1,48})/start", path)
                if m_qs:
                    obj = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                    res = hub.start_queued_job(m_qs.group(1), str(obj.get("printer_id") or "") if isinstance(obj, dict) else "")
                    self._send_json(HTTPStatus.OK, res)
                    return

                m_qe = re.fullmatch(r"/api/queue/([a-zA-Z0-9_-]{1,48})/(move|again)", path)
                if m_qe:
                    obj = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                    to = obj.get("to") if isinstance(obj, dict) else None
                    res = hub.move_job(m_qe.group(1), to) if m_qe.group(2) == "move" else hub.repeat_job(m_qe.group(1))
                    self._send_json(HTTPStatus.OK if m_qe.group(2) == "move" else HTTPStatus.CREATED, res)
                    return

                m_pj = re.fullmatch(r"/api/printers/([a-z0-9][a-z0-9_-]{0,47})/(bed-clear|serviced)", path)
                if m_pj:
                    obj = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                    print_id = str(obj.get("print_id") or "") if isinstance(obj, dict) else ""
                    job_id = str(obj["job_id"] or "") if isinstance(obj, dict) and "job_id" in obj else None
                    res = hub.confirm_bed_clear(m_pj.group(1), print_id, job_id) if m_pj.group(2) == "bed-clear" else hub.mark_serviced(m_pj.group(1))
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/settings":
                    self._send_json(HTTPStatus.OK, hub.update_settings(json.loads(raw.decode("utf-8")) if raw.strip() else {}))
                    return

                # 9. Remote AI workers & AI briefing & materials
                if path == "/api/ai/workers":
                    obj = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                    w = hub.register_ai_worker(obj)
                    self._send_json(HTTPStatus.OK, {"ok": True, "worker": w})
                    return

                if path == "/api/ai/briefing":
                    obj = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                    res = hub.request_ai_briefing(obj if isinstance(obj, dict) and obj else None, trigger="api")
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/materials/usage":
                    obj = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                    if not isinstance(obj, dict) or "grams" not in obj:
                        raise ValueError("Provide JSON object with numeric 'grams'")
                    res = hub.record_material_usage(str(obj.get("material") or "OTHER"), float(obj["grams"]))
                    self._send_json(HTTPStatus.OK, res)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc).strip("'")})
            except (ValueError, TypeError, OSError, RecursionError, http.client.HTTPException) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": _error_text(exc)})
            finally:
                self._look_again(path)

        def _do_upload(self, path: str, qs: dict[str, str]) -> None:
            """A sliced file from OrcaSlicer (as if to OctoPrint or Moonraker), or from the page of the hub."""
            octo = re.fullmatch(r"/slicer/([a-z0-9][a-z0-9_-]{0,47})/api/files/local", path)
            moon = re.fullmatch(r"/slicer/([a-z0-9][a-z0-9_-]{0,47})/server/files/upload", path)
            page = re.fullmatch(r"/api/printers/([a-z0-9][a-z0-9_-]{0,47})/upload", path)
            match = octo or moon or page
            ct = str(self.headers.get("Content-Type") or "")
            plain = page is not None and not ct.lower().startswith("multipart/form-data")
            incoming: _UploadToDisk | None = None
            try:
                if match is None:
                    self.close_connection = True  # the body was not read
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                    return
                if not plain and _parse_header_params(ct)[0] != "multipart/form-data":
                    raise ValueError("Expected multipart/form-data Content-Type")
                length = str(self.headers.get("Content-Length") or "")
                size = min(int(length), MAX_UPLOAD_BYTES) if length.isdigit() else 0
                incoming = hub.receive_upload("application/octet-stream" if plain else ct, size)
                if self._read_body(MAX_UPLOAD_BYTES, incoming) is None:
                    self.close_connection = True
                    return
                incoming.finish()
                given_name = _utf8_or_latin1(str(self.headers.get("X-Filename") or "").encode("latin-1", errors="replace"))
                fn = (given_name or qs.get("filename") or "") if plain else incoming.filename
                start_p = _truthy_flag(incoming.fields.get("print") or qs.get("print"))
                enq = _truthy_flag(incoming.fields.get("queue") or qs.get("queue"))
                given = {k: str(incoming.fields.get(k) or qs.get(k) or "") for k in ("material", "model") if k in incoming.fields or k in qs}
                source = "orcaslicer-octoprint" if octo else ("orcaslicer-moonraker" if moon else "hub-upload")
                res = hub.handle_upload(match.group(1), fn, incoming, start_print=start_p, enqueue=enq, source=source, needs=given or None,
                                        bed_clear=page is not None and _truthy_flag(qs.get("bed_clear")))
                if not res.get("ok"):
                    dres = res.get("driver_result") if isinstance(res.get("driver_result"), dict) else {}
                    detail = str(dres.get("detail") or res.get("error") or "printer upload failed")
                    self._send_json(HTTPStatus.BAD_GATEWAY, {**({"ok": False} if page else {}), "error": detail, "hub": res})
                    return
                name, stored = res["filename"], incoming.size
                if octo:
                    local = {"name": name, "path": name, "origin": "local", "size": stored}
                    self._send_json(HTTPStatus.CREATED, {"files": {"local": local}, "done": True, "hub": res})
                elif moon:
                    result = {
                        "item": {"path": name, "root": "gcodes", "size": stored},
                        "print_started": bool(res.get("print_started")),
                        "action": "create_file",
                        "hub": res,
                    }
                    self._send_json(HTTPStatus.CREATED, {"result": result})
                else:
                    self._send_json(HTTPStatus.CREATED, res)
            except KeyError as exc:
                self.close_connection = True
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc).strip("'")})
            except (ValueError, TypeError, OSError, urllib.error.URLError, http.client.HTTPException) as exc:
                self.close_connection = True
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": _error_text(exc)})
            finally:
                if incoming is not None:
                    incoming.discard()
                self._look_again(path)

        # --------------------------------------------------------------
        # PUT & DELETE Routes
        # --------------------------------------------------------------

        def _look_again(self, path: str) -> None:
            """After a command, an upload or a change: ask the printer soon, and tell Home Assistant."""
            found = re.match(r"/(?:api/printers|slicer)/([a-z0-9][a-z0-9_-]{0,47})(?:/|$)", path)
            if found and found.group(1) in hub.printers:
                hub.poll_soon(found.group(1))
            elif path == "/api/printers" or path.startswith("/api/queue/"):
                hub.poll_soon()
            hub._mqtt.wake()

        def do_PUT(self) -> None:  # noqa: N802
            path, _qs = self._parse_path_and_query()
            if not self._require_write_auth(allow_api_key=path.startswith("/slicer/")):
                return
            raw = self._read_body(MAX_BODY_BYTES)
            if raw is None:
                return
            m_pr = re.fullmatch(r"/api/printers/([a-z0-9][a-z0-9_-]{0,47})", path)
            if not m_pr:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            try:
                obj = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                view = hub.upsert_printer(obj, explicit_id=m_pr.group(1))
                self._look_again(path)
                self._send_json(HTTPStatus.OK, {"ok": True, "printer": view})
            except (ValueError, TypeError, OSError, RecursionError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": _error_text(exc)})

        def do_DELETE(self) -> None:  # noqa: N802
            path, _qs = self._parse_path_and_query()
            if not self._require_write_auth(allow_api_key=path.startswith("/slicer/")):
                return
            try:
                self._delete(path)
            except OSError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": _error_text(exc)})

        def _delete(self, path: str) -> None:
            m_pr = re.fullmatch(r"/api/printers/([a-z0-9][a-z0-9_-]{0,47})", path)
            if m_pr:
                if hub.delete_printer(m_pr.group(1)):
                    self._look_again(path)
                    self._send_json(HTTPStatus.OK, {"ok": True, "deleted": m_pr.group(1)})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "printer not found"})
                return
            m_q = re.fullmatch(r"/api/queue/([a-zA-Z0-9_-]{1,48})", path)
            if m_q:
                if hub.delete_queued_job(m_q.group(1)):
                    self._send_json(HTTPStatus.OK, {"ok": True, "deleted": m_q.group(1)})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "queue job not found"})
                return
            m_w = re.fullmatch(r"/api/ai/workers/([a-z0-9][a-z0-9_-]{0,47})", path)
            if m_w:
                if hub.delete_ai_worker(m_w.group(1)):
                    self._send_json(HTTPStatus.OK, {"ok": True, "deleted": m_w.group(1)})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "ai worker not found"})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    return Handler


def _claim_folder(data_dir: Path, patience: float = 20.0) -> Any:
    """Two hubs with the same files would start the same jobs. Returns what must stay open as long as this one runs."""
    data_dir.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(data_dir / ".hub.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    until = time.monotonic() + patience  # during an update, the old hub may still be stopping
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= until:
                os.close(fd)
                raise SystemExit(
                    f"Another PrintFarm Hub already uses the folder {data_dir}. Stop that one first, or give this one a folder of its own (DATA_DIR)."
                ) from None
            time.sleep(0.25)
        except OSError as exc:  # some shared folders of Android know no locks
            print(f"WARN: cannot check whether another hub uses {data_dir}: {exc}", flush=True)
            return fd


def main() -> None:
    # Blocked in every thread, and awaited below. With a handler, a signal that another thread happened to get
    # did not wake the main thread, which waits for connections: now and then stopping took 10 seconds.
    stop_signals = {signal.SIGTERM, signal.SIGINT}
    signal.pthread_sigmask(signal.SIG_BLOCK, stop_signals)
    port = int(os.environ.get("PORT", str(DEFAULT_PORT)))
    data_dir = Path(os.environ.get("DATA_DIR", "./data"))
    folder = _claim_folder(data_dir)
    hub = PrintFarmHub(
        data_dir=data_dir,
        auto_pause=_truthy_flag(os.environ.get("AUTO_PAUSE", "FALSE")),
        streak_threshold=int(os.environ.get("FAILURE_STREAK_THRESHOLD", "3")),
        score_threshold=float(os.environ.get("SCORE_THRESHOLD", "0.65")),
        poll_interval_sec=float(os.environ.get("POLL_INTERVAL_SEC", "8")),
        ai_check_interval_sec=float(os.environ.get("AI_CHECK_INTERVAL_SEC", "15")),
        allow_public_urls=_truthy_flag(os.environ.get("ALLOW_PUBLIC_URLS", "FALSE")),
        allow_loopback_urls=_truthy_flag(os.environ.get("ALLOW_LOOPBACK_URLS", "FALSE")),
        ai_vision_workers=os.environ.get("AI_VISION_WORKERS", ""),
        ai_vision_token=os.environ.get("AI_VISION_TOKEN", ""),
        ai_watcher_token=os.environ.get("AI_WATCHER_TOKEN", ""),
        air_quality_hub_url=os.environ.get("AIR_QUALITY_HUB_URL", ""),
        air_quality_hub_token=os.environ.get("AIR_QUALITY_HUB_TOKEN", ""),
        spoolman_url=os.environ.get("SPOOLMAN_URL", ""),
        go2rtc_url=os.environ.get("GO2RTC_URL", ""),
        go2rtc_username=os.environ.get("GO2RTC_USERNAME", "phonecluster"),
        go2rtc_password=os.environ.get("GO2RTC_PASSWORD", ""),
        ai_supervisor_url=os.environ.get("AI_SUPERVISOR_URL", "") or os.environ.get("PHONECLUSTER_LLAMA_API_URL", ""),
        ai_supervisor_model=os.environ.get("AI_SUPERVISOR_MODEL", "local-model"),
        alert_webhook_url=os.environ.get("ALERT_WEBHOOK_URL", ""),
        mqtt_host=os.environ.get("MQTT_HOST") or os.environ.get("PHONECLUSTER_MQTT_HOST", ""),
        mqtt_port=int(os.environ.get("MQTT_PORT") or os.environ.get("PHONECLUSTER_MQTT_PORT") or "1883"),
        mqtt_username=os.environ.get("MQTT_USERNAME") or os.environ.get("PHONECLUSTER_MQTT_USERNAME", ""),
        mqtt_password=os.environ.get("MQTT_PASSWORD") or os.environ.get("PHONECLUSTER_MQTT_PASSWORD", ""),
        ha_mqtt_discovery=os.environ.get("HA_MQTT_DISCOVERY", "TRUE").strip().upper() in {"1", "TRUE", "YES"},
    )
    hub.start_background_threads()
    if not resolve_api_token():
        print("WARN: APP_API_TOKEN is not set; mutating and OrcaSlicer upload endpoints are disabled.", flush=True)
    srv = _HardenedHTTPServer(("0.0.0.0", port), make_handler(hub))
    print(
        f"printfarm_hub listening on 0.0.0.0:{port} "
        f"(presets={len(PRINTER_PRESETS)}, drivers={len(DRIVER_CLASSES)}, "
        f"ai_workers={len(hub.ai_workers)}, AUTO_PAUSE={hub.auto_pause})",
        flush=True,
    )
    # Requests wake it; the default interval wakes the phone twice a second.
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 3600}, name="printfarm-hub-http", daemon=True).start()
    signal.sigwait(stop_signals)
    hub.stop_background_threads()
    os.close(folder)


if __name__ == "__main__":
    main()
