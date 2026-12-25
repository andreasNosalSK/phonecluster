#!/usr/bin/env python3
"""PhoneCluster Distributed Local AI Print-Failure Vision Worker (`:8181`).

Zero-pip edge vision worker designed to run on a dedicated phone in PhoneCluster
to offload 3D print failure (spaghetti / bed detachment / anomaly) detection for
`printfarm-hub`:

- Pluggable 3-tier local AI inference pipeline (`PrintVisionEngine`):
  1. ONNX Runtime (`MODEL_PATH`, e.g. `/models/spaghetti.onnx`) when the model
     file exists and `onnxruntime` + `numpy` are installed.
  2. Local Multimodal Vision LLM (`VLM_URL` or auto-discovered `ollama` /
     `llama-server` via `$PHONECLUSTER_SERVICES` when `ENABLE_VLM=TRUE`),
     supporting both OpenAI-compatible vision chat (`/v1/chat/completions`) and
     native Ollama (`/api/generate`), with SSRF validation, bounded responses,
     strict JSON extraction, and automatic fallback to Tier 3.
  3. Always-available pure-Python stdlib Multi-Zone Computer Vision & Temporal
     Baseline Analyzer (`stdlib-vision-cv`): 4x4 spatial grid (16 zones) entropy
     and edge variation with hotspot localization plus thread-safe per-printer
     rolling EMA baselines (bounded to 64 printers).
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

MAX_BODY_BYTES = 6 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_VLM_RESP_BYTES = 64 * 1024
MAX_PRINTERS = 64
HISTORY_MAXLEN = 200
STATE_SAVE_SEC = 300.0  # counters and baselines go to flash at most this often, not after every frame
STATUS_HISTORY_LIMIT = 50
GRID_SIZE = 4
NUM_ZONES = GRID_SIZE * GRID_SIZE
SIGNATURE_BYTES = 1024
REDACTED_VALUE = "***REDACTED***"

_PRINTER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")
_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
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


_DIRECT_HTTP_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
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


def _sanitize_label(raw: Any, *, is_failure: bool) -> str:
    s = str(raw or "").strip().lower().replace(" ", "_")
    if _LABEL_RE.fullmatch(s):
        return s
    return "spaghetti" if is_failure else "ok"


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
# Pure-Python Stdlib Multi-Zone Computer Vision Primitives
# ---------------------------------------------------------------------------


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


def _uniform_sample(data: bytes, max_len: int) -> bytes:
    if len(data) <= max_len:
        return data
    step = max(1, len(data) // max_len)
    return data[::step][:max_len]


def _signature_diff(cur: bytes, prev: bytes | None) -> float:
    if not cur or not prev:
        return 0.0
    n = min(len(cur), len(prev))
    if n <= 0:
        return 0.0
    diff = sum(map(abs, map(operator.sub, cur[:n], prev[:n])))
    return diff / (n * 255.0)


def _clamp01(val: float) -> float:
    return 0.0 if val < 0.0 else (1.0 if val > 1.0 else val)


def _chaos_index(ent_bits: float, edge_var: float, *, ent_floor: float = 3.2, ent_span: float = 4.1) -> float:
    """Combine normalized entropy and high-frequency edge variation into `[0.0, 1.0]`.

    Smooth gradients (high entropy, near-zero edge) and regular stripes (low entropy,
    high edge) remain below 0.35, whereas true chaotic spaghetti (high entropy AND
    high edge variation) scores >= 0.75.
    """
    e_norm = _clamp01((ent_bits - ent_floor) / ent_span)
    g_norm = _clamp01(edge_var / 0.28)
    return _clamp01(0.20 * e_norm + 0.20 * g_norm + 0.60 * math.sqrt(e_norm * g_norm))


def _extract_zone_features(raw_bytes: bytes) -> dict[str, Any]:
    """Compute global + 4x4 spatial zone metrics (16 zones) in bounded time."""
    total_len = len(raw_bytes)
    if total_len == 0:
        return {
            "entropy_bits": 0.0,
            "edge_variation": 0.0,
            "zone_scores": [0.0] * NUM_ZONES,
            "mean_zone_score": 0.0,
            "zone_variance": 0.0,
            "localized_clump": 0.0,
            "global_chaos": 0.0,
            "hotspots": [],
            "signature": b"",
        }

    global_sample = _uniform_sample(raw_bytes, 16384)
    g_ent = _shannon_entropy(global_sample)
    g_edge = _edge_variation(global_sample)
    g_chaos = _chaos_index(g_ent, g_edge, ent_floor=3.2, ent_span=4.2)

    zone_scores: list[float] = []
    for z in range(NUM_ZONES):
        start = (z * total_len) // NUM_ZONES
        end = ((z + 1) * total_len) // NUM_ZONES
        chunk = raw_bytes[start:end]
        if not chunk:
            zone_scores.append(0.0)
            continue
        z_sample = _uniform_sample(chunk, 2048)
        z_ent = _shannon_entropy(z_sample)
        z_edge = _edge_variation(z_sample)
        # Finite-sample random chunks (e.g. 256B) saturate ~7.15 bits, so span=3.85 calibrates cleanly.
        zone_scores.append(_chaos_index(z_ent, z_edge, ent_floor=3.1, ent_span=3.85))

    mean_z = sum(zone_scores) / float(NUM_ZONES)
    z_var = sum((s - mean_z) ** 2 for s in zone_scores) / float(NUM_ZONES)

    top4 = sorted(zone_scores, reverse=True)[:4]
    top4_mean = sum(top4) / float(len(top4))
    localized_clump = _clamp01((top4_mean - mean_z) * 1.4) * top4_mean

    # Identify anomalous zones (0..15) with elevated chaos
    hotspot_cutoff = max(0.35, mean_z + 0.10) if mean_z < 0.55 else 0.50
    hotspots = [
        {"zone": idx, "score": round(sc, 4)}
        for idx, sc in sorted(enumerate(zone_scores), key=lambda item: item[1], reverse=True)
        if sc >= hotspot_cutoff
    ][:4]

    return {
        "entropy_bits": g_ent,
        "edge_variation": g_edge,
        "zone_scores": zone_scores,
        "mean_zone_score": mean_z,
        "zone_variance": z_var,
        "localized_clump": localized_clump,
        "global_chaos": g_chaos,
        "hotspots": hotspots,
        "signature": _uniform_sample(raw_bytes, SIGNATURE_BYTES),
    }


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
        vlm_timeout_sec: float = 12.0,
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

        # Bounded per-printer rolling temporal baselines (LRU OrderedDict, max 64 printers)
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
                        "ema_entropy": float(b.get("ema_entropy", 0.0)),
                        "ema_edge": float(b.get("ema_edge", 0.0)),
                        "ema_zone_score": float(b.get("ema_zone_score", 0.0)),
                        "sample_count": max(0, int(b.get("sample_count", 0))),
                        "calm_count": max(0, int(b.get("calm_count", 0))),
                        "failure_count": max(0, int(b.get("failure_count", 0))),
                        "last_score": float(b.get("last_score", 0.0)),
                        "last_label": str(b.get("last_label", "ok"))[:32],
                        "last_seen": float(b.get("last_seen", 0.0)),
                        "last_signature": None,
                        "calm_signature": None,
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
        return "stdlib-vision-cv"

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
            if flat.size >= 2:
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
                if not math.isfinite(raw_score):
                    raise ValueError("ONNX returned non-finite score")
            score = round(_clamp01(raw_score), 4)
            is_fail = score >= threshold
            margin = abs(score - threshold) / max(threshold, 1.0 - threshold)
            conf = round(_clamp01(0.55 + 0.44 * margin), 4)
            self._set_onnx_fallback("", None)
            return {
                "score": score,
                "is_failure": is_fail,
                "label": "spaghetti" if is_fail else "ok",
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
        printer_id: str,
        threshold: float,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        if not self.is_vlm_configured():
            return None, ""

        endpoint, proto = self._vlm_protocol()
        img_b64 = base64.b64encode(raw_bytes).decode("ascii")
        mime = _detect_image_mime(raw_bytes)

        meta = metadata or {}
        ctx_parts = [f"printer_id={printer_id}"]
        for key in ("printer_state", "material", "brand", "model"):
            val = str(meta.get(key) or "").strip()[:48]
            if val:
                ctx_parts.append(f"{key}={val}")
        ctx_str = ", ".join(ctx_parts)

        sys_prompt = (
            "You are a 3D print-farm failure inspection vision model. "
            "Inspect the camera snapshot for spaghetti filament, print bed detachment, layer shift, or nozzle blobs. "
            'Respond ONLY with a valid JSON object: {"score": 0.0, "is_failure": false, "label": "ok", "reason": "short summary"}. '
            "score must be a number in [0.0, 1.0]."
        )
        user_prompt = f"Analyze this 3D printer snapshot ({ctx_str}). Return strict JSON only."

        if proto == "ollama":
            payload: dict[str, Any] = {
                "model": self.vlm_model,
                "prompt": f"{sys_prompt}\n{user_prompt}",
                "images": [img_b64],
                "stream": False,
                "format": "json",
                "options": {"temperature": 0.1, "num_predict": 180},
            }
            backend_name = "vlm-ollama"
        else:
            payload = {
                "model": self.vlm_model,
                "messages": [
                    {"role": "system", "content": sys_prompt},
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": user_prompt},
                            {"type": "image_url", "image_url": {"url": f"data:{mime};base64,{img_b64}"}},
                        ],
                    },
                ],
                "max_tokens": 180,
                "temperature": 0.1,
            }
            backend_name = "vlm-openai"

        ok, code, raw_resp, err = self._http_call(
            endpoint,
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "PhoneCluster-VisionNode/1.0"},
            body=json.dumps(payload).encode("utf-8"),
            timeout=self.vlm_timeout_sec,
            max_bytes=MAX_VLM_RESP_BYTES,
        )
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
        fv = float(raw_score)
        if not math.isfinite(fv):
            return None, "vlm_non_finite_score"

        score = round(_clamp01(fv), 4)
        raw_fail = inner_obj.get("is_failure")
        if isinstance(raw_fail, bool):
            is_fail = raw_fail
        else:
            is_fail = score >= threshold

        label = _sanitize_label(inner_obj.get("label"), is_failure=is_fail)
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

    # ------------------------------------------------------------------
    # Backend 3: Pure-Python Stdlib Multi-Zone CV & Temporal Baseline
    # ------------------------------------------------------------------

    def _compute_stdlib_cv(
        self,
        features: dict[str, Any],
        prev_baseline: dict[str, Any] | None,
        *,
        threshold: float,
    ) -> dict[str, Any]:
        ent = float(features["entropy_bits"])
        edge = float(features["edge_variation"])
        mean_z = float(features["mean_zone_score"])
        loc_clump = float(features["localized_clump"])
        g_chaos = float(features["global_chaos"])
        cur_sig: bytes = features["signature"]

        prev_sig = prev_baseline.get("last_signature") if prev_baseline else None
        calm_sig = prev_baseline.get("calm_signature") if prev_baseline else None
        calm_count = int(prev_baseline.get("calm_count", 0)) if prev_baseline else 0

        fdiff = _signature_diff(cur_sig, prev_sig)
        diff_norm = _clamp01(fdiff / 0.35)

        baseline_drift = 0.0
        if prev_baseline is not None and calm_count >= 1:
            ema_ent = float(prev_baseline.get("ema_entropy", ent))
            ema_edge = float(prev_baseline.get("ema_edge", edge))
            ent_up = _clamp01(max(0.0, ent - ema_ent) / 3.5)
            edge_up = _clamp01(max(0.0, edge - ema_edge) / 0.22)
            chaos_drift = _clamp01(0.50 * ent_up + 0.50 * edge_up)
            scene_drift = _clamp01(_signature_diff(cur_sig, calm_sig) / 0.45) if calm_sig else 0.0
            baseline_drift = _clamp01(max(chaos_drift, 0.70 * scene_drift))

        spatial_score = max(0.55 * g_chaos + 0.45 * mean_z, 0.80 * loc_clump)

        if calm_count >= 1:
            blended = 0.62 * spatial_score + 0.23 * baseline_drift + 0.15 * diff_norm
            shift_score = (0.75 * diff_norm * baseline_drift + 0.18) if (fdiff >= 0.30 and baseline_drift >= 0.45) else 0.0
            raw_score = max(blended, 0.85 * spatial_score, shift_score)
        else:
            raw_score = spatial_score

        score = round(_clamp01(raw_score), 4)
        is_fail = score >= threshold

        if not is_fail:
            label = "ok"
        elif g_chaos >= 0.55 or mean_z >= 0.55 or loc_clump >= 0.65:
            label = "spaghetti"
        elif fdiff >= 0.30 and baseline_drift >= 0.45:
            label = "detachment_shift"
        else:
            label = "anomaly"

        margin = abs(score - threshold) / max(threshold, 1.0 - threshold)
        maturity_bonus = min(1.0, calm_count / 5.0) * 0.12
        confidence = round(min(0.99, max(0.50, 0.50 + 0.42 * margin + maturity_bonus)), 4)

        return {
            "score": score,
            "is_failure": is_fail,
            "label": label,
            "confidence": confidence,
            "frame_diff": round(fdiff, 4),
            "baseline_drift": round(baseline_drift, 4),
            "backend": "stdlib-vision-cv",
        }

    def _update_baseline_locked(
        self,
        printer_id: str,
        features: dict[str, Any],
        *,
        score: float,
        is_failure: bool,
        label: str,
        now_ts: float,
    ) -> None:
        if printer_id in self._baselines:
            entry = self._baselines[printer_id]
            self._baselines.move_to_end(printer_id)
        else:
            while len(self._baselines) >= MAX_PRINTERS:
                self._baselines.popitem(last=False)
            entry = {
                "ema_entropy": 0.0,
                "ema_edge": 0.0,
                "ema_zone_score": 0.0,
                "sample_count": 0,
                "calm_count": 0,
                "failure_count": 0,
                "last_score": 0.0,
                "last_label": "ok",
                "last_seen": 0.0,
                "last_signature": None,
                "calm_signature": None,
            }
            self._baselines[printer_id] = entry

        ent = float(features["entropy_bits"])
        edge = float(features["edge_variation"])
        mean_z = float(features["mean_zone_score"])
        sig: bytes = features["signature"]

        entry["sample_count"] = int(entry["sample_count"]) + 1
        entry["last_signature"] = sig
        entry["last_score"] = score
        entry["last_label"] = label
        entry["last_seen"] = now_ts

        if is_failure:
            entry["failure_count"] = int(entry["failure_count"]) + 1
        else:
            calm_n = int(entry["calm_count"])
            if calm_n == 0:
                entry["ema_entropy"] = ent
                entry["ema_edge"] = edge
                entry["ema_zone_score"] = mean_z
            else:
                alpha = 0.25
                entry["ema_entropy"] = (1.0 - alpha) * float(entry["ema_entropy"]) + alpha * ent
                entry["ema_edge"] = (1.0 - alpha) * float(entry["ema_edge"]) + alpha * edge
                entry["ema_zone_score"] = (1.0 - alpha) * float(entry["ema_zone_score"]) + alpha * mean_z
            entry["calm_count"] = calm_n + 1
            entry["calm_signature"] = sig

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

        if not raw_bytes:
            latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
            return {
                "ok": True,
                "printer_id": pid,
                "score": 0.0,
                "is_failure": False,
                "label": "ok",
                "confidence": 0.0,
                "hotspots": [],
                "latency_ms": latency_ms,
                "backend": "stdlib-vision-cv",
                "worker_host": self.worker_host,
                "entropy_bits": 0.0,
                "edge_variation": 0.0,
                "zone_variance": 0.0,
                "frame_diff": 0.0,
                "baseline_drift": 0.0,
                "bytes": 0,
                "ts": int(now_ts),
            }

        # Always compute fast spatial & temporal metrics (used both for Tier 3 and telemetry)
        features = _extract_zone_features(raw_bytes)
        with self._lock:
            prev_bl = dict(self._baselines[pid]) if pid in self._baselines else None
        cv_res = self._compute_stdlib_cv(features, prev_bl, threshold=thr)

        # Tier 1: ONNX Runtime
        onnx_fb: list[str] = []
        chosen: dict[str, Any] | None = self._try_onnx_infer(raw_bytes, thr, fallback_out=onnx_fb)
        onnx_fallback_reason = onnx_fb[0] if onnx_fb else ""
        vlm_fallback_reason = ""

        # Tier 2: Local Multimodal VLM
        if chosen is None and self.is_vlm_configured():
            vlm_res, fb_reason = self._try_vlm_infer(
                raw_bytes,
                printer_id=pid,
                threshold=thr,
                metadata=metadata,
            )
            if vlm_res is not None:
                chosen = vlm_res
            else:
                vlm_fallback_reason = fb_reason

        # Tier 3: Pure-Python Stdlib Multi-Zone CV fallback
        if chosen is None:
            chosen = cv_res

        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        record: dict[str, Any] = {
            "ok": True,
            "printer_id": pid,
            "score": float(chosen["score"]),
            "is_failure": bool(chosen["is_failure"]),
            "label": str(chosen["label"]),
            "confidence": float(chosen["confidence"]),
            "hotspots": list(features["hotspots"]),
            "latency_ms": latency_ms,
            "backend": str(chosen["backend"]),
            "worker_host": self.worker_host,
            "entropy_bits": round(float(features["entropy_bits"]), 3),
            "edge_variation": round(float(features["edge_variation"]), 4),
            "zone_variance": round(float(features["zone_variance"]), 5),
            "frame_diff": float(cv_res["frame_diff"]),
            "baseline_drift": float(cv_res["baseline_drift"]),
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
            self._update_baseline_locked(
                pid,
                features,
                score=record["score"],
                is_failure=record["is_failure"],
                label=record["label"],
                now_ts=now_ts,
            )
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
                target = "all"
            else:
                pid = normalize_printer_id(raw_pid)
                cleared = 1 if self._baselines.pop(pid, None) is not None else 0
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
                "calm_count": int(b["calm_count"]),
                "failure_count": int(b["failure_count"]),
                "ema_entropy": round(float(b["ema_entropy"]), 3),
                "ema_edge": round(float(b["ema_edge"]), 4),
                "ema_zone_score": round(float(b["ema_zone_score"]), 4),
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
            f"<td>{float(b['ema_entropy']):.3f}</td>"
            f"<td>{float(b['ema_edge']):.4f}</td>"
            f"<td>{float(b['last_score']):.4f}</td>"
            f"<td><span class='badge {'fail' if b['last_label'] != 'ok' else 'ok'}'>{html.escape(str(b['last_label']))}</span></td>"
            f"</tr>"
            for pid, b in sorted(st["baselines"].items())
        )
        empty_printers = "<tr><td colspan='7'>No printer baselines recorded yet.</td></tr>"

        hist_rows = "".join(
            f"<tr>"
            f"<td>{html.escape(time.strftime('%H:%M:%S', time.localtime(int(h['ts']))))}</td>"
            f"<td><code>{html.escape(str(h['printer_id']))}</code></td>"
            f"<td>{float(h['score']):.4f}</td>"
            f"<td><span class='badge {'fail' if h['is_failure'] else 'ok'}'>{html.escape(str(h['label']))}</span></td>"
            f"<td>{html.escape(str(h['backend']))}</td>"
            f"<td>{float(h['latency_ms']):.2f} ms</td>"
            f"<td>{html.escape(', '.join('z' + str(z['zone']) for z in (h.get('hotspots') or [])) or '-')}</td>"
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
            "<h2>Per-Printer Temporal Baselines</h2>"
            "<table><thead><tr><th>Printer</th><th>Samples</th><th>Failures</th><th>EMA Entropy</th>"
            "<th>EMA Edge</th><th>Last Score</th><th>Last Label</th></tr></thead>"
            f"<tbody>{printer_rows or empty_printers}</tbody></table>"
            "<h2>Recent Inferences</h2>"
            "<table><thead><tr><th>Time</th><th>Printer</th><th>Score</th><th>Label</th>"
            "<th>Backend</th><th>Latency</th><th>Hotspots</th></tr></thead>"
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
                        for k in ("printer_state", "material", "brand", "model")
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
                    meta = {}
                    if self.headers.get("X-Printer-State"):
                        meta["printer_state"] = self.headers.get("X-Printer-State")
                    if self.headers.get("X-Printer-Material"):
                        meta["material"] = self.headers.get("X-Printer-Material")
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
        vlm_timeout_sec=_env_float("VLM_TIMEOUT_SEC", 12.0),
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
