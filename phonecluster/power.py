"""Live Wattage & Energy Cost Telemetry (`pc power` & `/api/power`).

Reuses `phonecluster.battery_guard.extract_battery_details()` (zero duplicate sysfs
readers) and optionally polls a LAN-SSRF-validated Master-side smart plug (Shelly Gen1/Gen2+,
Tasmota, or Home Assistant) to estimate cluster watts, rolling Wh/day, monthly energy cost,
and estimated watts per active service.

Zero pip dependencies (Python 3.9+ stdlib only) and zero MicroSD write churn
(in-memory bounded ring buffer, optional tmpfs `$XDG_RUNTIME_DIR` cache).
"""

from __future__ import annotations

import collections
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .auth import _LateHTTPSHandler, _NoRedirectHandler, _embedded_ipv4s, safe_json_dumps
from .battery_guard import extract_battery_details
from .state_vault import _atomic_write_bytes

DEFAULT_KWH_RATE = 0.20
DEFAULT_RING_SAMPLES = 1440  # 24h at 1 sample/min
_MAX_SMART_PLUG_RESP_BYTES = 64 * 1024
_IPV4_THIS_NET = ipaddress.IPv4Network("0.0.0.0/8")
_RFC1918_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_ULA_IPV6_NET = ipaddress.IPv6Network("fc00::/7")
_LOCAL_LAN_SUFFIXES: tuple[str, ...] = (".local", ".lan", ".home", ".home.arpa", ".internal")
_SINGLE_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ENTITY_ID_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
VALID_SMART_PLUG_TYPES = frozenset({"shelly", "tasmota", "home_assistant"})


def _is_lan_ip_allowed(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool = False,
) -> bool:
    """Return True strictly for RFC1918 / IPv6 ULA LAN targets (and loopback only when explicitly enabled).

    Hard-blocks cloud metadata/link-local (`169.254.0.0/16`, `fe80::/10`), multicast,
    unspecified (`0.0.0.0/8`, `::`), site-local, and public internet IPs.
    """
    if isinstance(addr, ipaddress.IPv6Address):
        if getattr(addr, "is_site_local", False):
            return False
        embedded = _embedded_ipv4s(addr)
        if embedded:
            return all(_is_lan_ip_allowed(v4, allow_loopback=allow_loopback) for v4 in embedded)
        if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            return False
        if addr.is_loopback:
            return bool(allow_loopback)
        return addr in _ULA_IPV6_NET

    # IPv4
    if addr in _IPV4_THIS_NET or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    if addr.is_loopback:
        return bool(allow_loopback)
    return any(addr in net for net in _RFC1918_NETS)


def validate_smart_plug_url(
    url: str,
    *,
    allow_loopback: bool = False,
    resolve_dns: bool = True,
) -> str:
    """Strictly validate a smart-plug HTTP(S) URL against LAN-SSRF, metadata, and userinfo leaks."""
    clean = str(url or "").strip()
    if not clean or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in clean):
        raise ValueError("Smart-plug URL must be non-empty and free of whitespace/control characters")
    try:
        parsed = urllib.parse.urlsplit(clean)
        raw_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Malformed smart-plug URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Smart-plug URL scheme must be http or https (got {scheme!r})")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Smart-plug URL must not embed credentials in userinfo")
    if raw_port is not None and not (1 <= raw_port <= 65535):
        raise ValueError(f"Invalid smart-plug port: {raw_port}")
    if not parsed.hostname:
        raise ValueError("Smart-plug URL is missing a hostname")

    host = parsed.hostname.strip().strip("[]").lower()
    if not host or "%" in host:
        raise ValueError("Invalid smart-plug hostname")
    host_nodot = host.rstrip(".")
    if not host_nodot:
        raise ValueError("Invalid smart-plug hostname")
    if host_nodot == "localhost" and not allow_loopback:
        raise ValueError("Loopback smart-plug target 'localhost' is blocked unless explicitly enabled")

    # Direct IP literal check
    try:
        lit = ipaddress.ip_address(host_nodot)
    except ValueError:
        lit = None

    if lit is not None:
        if not _is_lan_ip_allowed(lit, allow_loopback=allow_loopback):
            raise ValueError(f"Smart-plug IP '{lit}' rejected by LAN-SSRF guard (must be RFC1918/LAN)")
        return clean

    port = raw_port if raw_port is not None else (443 if scheme == "https" else 80)
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host_nodot, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Failed to resolve smart-plug hostname {host_nodot!r}: {exc}") from exc
        if not infos:
            raise ValueError(f"Smart-plug hostname {host_nodot!r} resolved to no addresses")
        for _fam, _st, _pr, _cn, sa in infos:
            ip_raw = str(sa[0])
            if "%" in ip_raw:
                raise ValueError(f"Smart-plug resolved IP with zone ID rejected: {ip_raw}")
            try:
                addr = ipaddress.ip_address(ip_raw)
            except ValueError as exc:
                raise ValueError(f"Invalid resolved IP {ip_raw!r}") from exc
            if not _is_lan_ip_allowed(addr, allow_loopback=allow_loopback):
                raise ValueError(f"Smart-plug host {host_nodot!r} resolves to disallowed IP '{addr}'")
    else:
        is_local_name = (
            (host_nodot == "localhost" and allow_loopback)
            or ("." not in host_nodot and bool(_SINGLE_LABEL_RE.fullmatch(host_nodot)))
            or host_nodot.endswith(_LOCAL_LAN_SUFFIXES)
        )
        if not is_local_name:
            raise ValueError(f"Smart-plug hostname {host_nodot!r} is not a valid local LAN hostname")

    return clean


def _connect_lan_socket(
    host: str,
    port: int,
    timeout: Any,
    source_address: Any = None,
    *,
    allow_loopback: bool = False,
) -> socket.socket:
    clean_host = str(host or "").strip().strip("[]").lower().rstrip(".")
    if not clean_host or "%" in clean_host or not (1 <= int(port) <= 65535):
        raise OSError(f"Refused unsafe smart-plug target {host!r}:{port}")
    infos = socket.getaddrinfo(clean_host, int(port), type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"No addresses resolved for smart-plug target {clean_host!r}")
    for _fam, _st, _pr, _cn, sa in infos:
        ip_raw = str(sa[0])
        if "%" in ip_raw:
            raise OSError(f"Refused smart-plug IP with zone ID: {ip_raw}")
        addr = ipaddress.ip_address(ip_raw)
        if not _is_lan_ip_allowed(addr, allow_loopback=allow_loopback):
            raise OSError(f"Blocked non-LAN smart-plug destination IP {ip_raw}")
    last_exc: OSError | None = None
    for fam, socktype, proto, _cn, sa in infos:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(fam, socktype, proto)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:  # type: ignore[attr-defined]
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sa)
            return sock
        except OSError as exc:
            last_exc = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    raise last_exc or OSError(f"Unable to connect to smart plug {clean_host}:{port}")


class _LanHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, _pc_allow_loopback: bool = False, **kwargs: Any) -> None:
        self._pc_allow_loopback = _pc_allow_loopback
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        self.sock = _connect_lan_socket(
            self.host,
            self.port,
            self.timeout,
            self.source_address,
            allow_loopback=self._pc_allow_loopback,
        )


class _LanHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, _pc_allow_loopback: bool = False, **kwargs: Any) -> None:
        self._pc_allow_loopback = _pc_allow_loopback
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        raw_sock = _connect_lan_socket(
            self.host,
            self.port,
            self.timeout,
            self.source_address,
            allow_loopback=self._pc_allow_loopback,
        )
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host.strip("[]"))
        except BaseException:
            try:
                raw_sock.close()
            except OSError:
                pass
            self.sock = None
            raise


def _build_lan_opener(*, allow_loopback: bool = False) -> urllib.request.OpenerDirector:
    class _HTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: Any) -> Any:
            return self.do_open(
                lambda h, **kw: _LanHTTPConnection(h, _pc_allow_loopback=allow_loopback, **kw),
                req,
            )

    class _HTTPSHandler(_LateHTTPSHandler):
        def https_open(self, req: Any) -> Any:
            self._prepare_tls()
            return self.do_open(
                lambda h, **kw: _LanHTTPSConnection(h, _pc_allow_loopback=allow_loopback, **kw),
                req,
                context=self._context,
            )

    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
        _HTTPHandler(),
        _HTTPSHandler(),
    )


def _finite_watts(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(num):
        return None
    return round(abs(num), 3)


def parse_smart_plug_watts(plug_type: str, payload: Any) -> float | None:
    """Parse active wattage (W) from Shelly Gen1/Gen2+, Tasmota, or Home Assistant JSON."""
    kind = str(plug_type or "").strip().lower()
    if kind in {"ha", "homeassistant"}:
        kind = "home_assistant"
    if kind not in VALID_SMART_PLUG_TYPES:
        raise ValueError(f"Unsupported smart-plug type {plug_type!r} (expected shelly, tasmota, home_assistant)")
    if not isinstance(payload, dict):
        return None

    if kind == "shelly":
        # Gen2+ `/rpc/Switch.GetStatus?id=0` -> {"apower": 12.4}
        if "apower" in payload:
            return _finite_watts(payload.get("apower"))
        sw0 = payload.get("switch:0")
        if isinstance(sw0, dict) and "apower" in sw0:
            return _finite_watts(sw0.get("apower"))
        # Gen1 `/status` -> {"meters": [{"power": 12.4}]}
        meters = payload.get("meters") or payload.get("emeters")
        if isinstance(meters, list) and meters and isinstance(meters[0], dict):
            return _finite_watts(meters[0].get("power"))
        if "total_power" in payload:
            return _finite_watts(payload.get("total_power"))
        return None

    if kind == "tasmota":
        # `/cm?cmnd=Status%208` -> {"StatusSNS": {"ENERGY": {"Power": 14.2}}}
        sns = payload.get("StatusSNS")
        if not isinstance(sns, dict):
            return None
        energy = sns.get("ENERGY")
        if not isinstance(energy, dict):
            return None
        power_val = energy.get("Power")
        if isinstance(power_val, list):
            parts = [_finite_watts(p) for p in power_val]
            valid = [p for p in parts if p is not None]
            return round(sum(valid), 3) if valid else None
        return _finite_watts(power_val)

    # home_assistant: `/api/states/<entity>` -> {"state": "15.7", ...}
    return _finite_watts(payload.get("state"))


def _resolve_smart_plug_endpoint(plug_cfg: dict[str, Any]) -> tuple[str, str]:
    raw_type = str(plug_cfg.get("type") or "shelly").strip().lower()
    kind = "home_assistant" if raw_type in {"ha", "homeassistant"} else raw_type
    if kind not in VALID_SMART_PLUG_TYPES:
        raise ValueError(f"Unsupported smart-plug type {raw_type!r}")
    url = str(plug_cfg.get("url") or "").strip()
    if not url:
        raise ValueError("Smart-plug configuration requires a non-empty 'url'")
    parsed = urllib.parse.urlsplit(url)
    if parsed.path in {"", "/"} and not parsed.query:
        base = url.rstrip("/")
        if kind == "home_assistant":
            entity_id = str(plug_cfg.get("entity_id") or "").strip()
            if not _ENTITY_ID_RE.fullmatch(entity_id):
                raise ValueError(
                    "Home Assistant smart plug requires a valid 'entity_id' or full /api/states/<entity> URL"
                )
            url = f"{base}/api/states/{entity_id}"
        elif kind == "tasmota":
            url = f"{base}/cm?cmnd=Status%208"
        elif kind == "shelly":
            gen = int(plug_cfg.get("gen") or 2)
            url = f"{base}/status" if gen == 1 else f"{base}/rpc/Switch.GetStatus?id=0"
    return kind, url


def fetch_smart_plug_watts(
    plug_cfg: dict[str, Any],
    *,
    timeout_sec: float = 3.0,
    allow_loopback: bool = False,
    opener: Any | None = None,
) -> dict[str, Any]:
    """Fetch and parse live wattage from a LAN-SSRF-validated smart plug.

    Optional Home Assistant bearer token is read via `token_env` (environment variable)
    or `headers` and is never written to logs or returned in output dicts.
    """
    kind, raw_url = _resolve_smart_plug_endpoint(plug_cfg)
    safe_url = validate_smart_plug_url(
        raw_url,
        allow_loopback=allow_loopback,
        resolve_dns=(opener is None),
    )

    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "PhoneCluster-Power/1.0",
    }
    extra_hdrs = plug_cfg.get("headers")
    if isinstance(extra_hdrs, dict):
        for k, v in extra_hdrs.items():
            ks, vs = str(k).strip(), str(v).strip()
            if ks and not any(c in ks + vs for c in ("\r", "\n", "\x00")):
                headers[ks] = vs

    token_env = str(plug_cfg.get("token_env") or "").strip()
    if token_env:
        if not _ENV_NAME_RE.fullmatch(token_env):
            raise ValueError(f"Invalid smart-plug token_env variable name: {token_env!r}")
        token_val = os.environ.get(token_env, "").strip()
        if token_val and not any(c in token_val for c in ("\r", "\n", "\x00")):
            headers["Authorization"] = f"Bearer {token_val}"

    req = urllib.request.Request(safe_url, headers=headers, method="GET")
    use_opener = opener if opener is not None else _build_lan_opener(allow_loopback=allow_loopback)
    parsed_clean = urllib.parse.urlsplit(safe_url)
    display_url = urllib.parse.urlunsplit((parsed_clean.scheme, parsed_clean.netloc, parsed_clean.path, "", ""))

    try:
        with use_opener.open(req, timeout=max(0.5, float(timeout_sec))) as resp:
            raw_bytes = resp.read(_MAX_SMART_PLUG_RESP_BYTES + 1)
            if len(raw_bytes) > _MAX_SMART_PLUG_RESP_BYTES:
                return {"ok": False, "type": kind, "url": display_url, "watts": None, "error": "response too large"}
            payload = json.loads(raw_bytes.decode("utf-8"))
        watts = parse_smart_plug_watts(kind, payload)
        if watts is None:
            return {"ok": False, "type": kind, "url": display_url, "watts": None, "error": "power field unavailable"}
        return {"ok": True, "type": kind, "url": display_url, "watts": watts, "error": ""}
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError, json.JSONDecodeError) as exc:
        return {"ok": False, "type": kind, "url": display_url, "watts": None, "error": str(exc)[:180]}


def extract_node_power(node_id: str, health: dict[str, Any] | None, *, online: bool = True) -> dict[str, Any]:
    """Compute normalized wattage for one node via `battery_guard.extract_battery_details`."""
    det = extract_battery_details(health if online else None)
    voltage_mv = det.get("voltage_mv")
    current_ma = det.get("current_ma")

    watts: float | None = None
    available = False
    if online and voltage_mv is not None and current_ma is not None and voltage_mv > 0:
        watts = round(abs(voltage_mv * current_ma) / 1_000_000.0, 3)
        available = True

    return {
        "node_id": str(node_id),
        "online": bool(online),
        "available": available,
        "watts": watts,
        "status": det["status"] if available else "unavailable",
        "battery_status": det["status"],
        "battery_pct": det["battery_pct"],
        "voltage_mv": voltage_mv,
        "current_ma": current_ma,
        "temp_c": det["temp_c"],
        "source": "battery_pmic" if available else "unavailable",
    }


def _is_tmpfs_runtime_path(path: Path) -> bool:
    """Allow optional power cache writes ONLY in `$XDG_RUNTIME_DIR` or `/run` tmpfs (never MicroSD)."""
    resolved = path.resolve()
    allowed_roots: list[Path] = [Path("/run").resolve()]
    xdg_rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_rt:
        allowed_roots.append(Path(xdg_rt).resolve())
    for root in allowed_roots:
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False


class PowerTracker:
    """In-memory bounded rolling power/energy tracker (`Wh/day`, monthly cost, watts/service)."""

    def __init__(
        self,
        *,
        maxlen: int = DEFAULT_RING_SAMPLES,
        kwh_rate: float = DEFAULT_KWH_RATE,
        runtime_cache_path: Path | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._samples: collections.deque[tuple[float, float]] = collections.deque(maxlen=max(1, int(maxlen)))
        self._kwh_rate = self._validate_rate(kwh_rate)
        self._now_fn = now_fn or time.time
        self._runtime_cache_path = runtime_cache_path
        if runtime_cache_path is not None and not _is_tmpfs_runtime_path(runtime_cache_path):
            raise ValueError(
                f"runtime_cache_path '{runtime_cache_path}' must reside under $XDG_RUNTIME_DIR or /run tmpfs"
            )

    @staticmethod
    def _validate_rate(rate: float) -> float:
        if isinstance(rate, bool):
            raise ValueError("kwh_rate must be numeric")
        val = float(rate)
        if not math.isfinite(val) or val < 0.0 or val > 100.0:
            raise ValueError(f"kwh_rate must be between 0.0 and 100.0 (got {rate!r})")
        return val

    def _compute_wh_per_day_locked(self, now_ts: float) -> float | None:
        cutoff = now_ts - 86400.0
        window = [(t, w) for (t, w) in self._samples if t >= cutoff]
        if not window:
            return None
        if len(window) == 1:
            return round(window[0][1] * 24.0, 2)
        dt_total = window[-1][0] - window[0][0]
        if dt_total <= 0.0:
            avg_w = sum(w for _, w in window) / float(len(window))
            return round(avg_w * 24.0, 2)
        energy_wh = 0.0
        for idx in range(1, len(window)):
            t0, w0 = window[idx - 1]
            t1, w1 = window[idx]
            dt = max(0.0, t1 - t0)
            energy_wh += 0.5 * (w0 + w1) * (dt / 3600.0)
        avg_w = energy_wh / (dt_total / 3600.0)
        return round(avg_w * 24.0, 2)

    def sample(
        self,
        snapshots: list[Any],
        *,
        smart_plug_watts: float | None = None,
        active_services_by_node: dict[str, list[str]] | None = None,
        kwh_rate: float | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Record one cluster power sample and compute live wattage, rolling Wh/day, cost, and watts/service."""
        ts = float(self._now_fn() if now is None else now)
        rate = self._validate_rate(kwh_rate) if kwh_rate is not None else self._kwh_rate

        node_rows: list[dict[str, Any]] = []
        pmic_sum = 0.0
        pmic_count = 0
        watts_by_node: dict[str, float | None] = {}

        for snap in snapshots or ():
            if isinstance(snap, dict):
                nid = str(snap.get("node_id") or snap.get("id") or "unknown")
                online = bool(snap.get("online", True))
                health = snap.get("health")
            else:
                node_obj = getattr(snap, "node", None)
                nid = str(getattr(node_obj, "id", None) or getattr(snap, "node_id", "unknown"))
                online = bool(getattr(snap, "online", False))
                health = getattr(snap, "health", None)
            row = extract_node_power(nid, health, online=online)
            node_rows.append(row)
            watts_by_node[nid] = row["watts"]
            if row["watts"] is not None:
                pmic_sum += float(row["watts"])
                pmic_count += 1

        pmic_total = round(pmic_sum, 3) if pmic_count > 0 else None
        plug_w = _finite_watts(smart_plug_watts)

        if plug_w is not None:
            total_watts: float | None = plug_w
            source = "smart_plug"
        elif pmic_total is not None:
            total_watts = pmic_total
            source = "battery_pmic"
        else:
            total_watts = None
            source = "unavailable"

        with self._lock:
            if total_watts is not None:
                self._samples.append((ts, total_watts))
            wh_per_day = self._compute_wh_per_day_locked(ts)
            buffered = len(self._samples)

        kwh_per_day = round(wh_per_day / 1000.0, 4) if wh_per_day is not None else None
        kwh_per_month = round(kwh_per_day * 30.0, 3) if kwh_per_day is not None else None
        monthly_cost = round(kwh_per_month * rate, 2) if kwh_per_month is not None else None

        # Per-service wattage allocation
        svc_map = active_services_by_node or {}
        all_svcs: list[tuple[str, str]] = []
        for nid, svcs in sorted(svc_map.items()):
            for svc_name in svcs or ():
                clean_s = str(svc_name).strip()
                if clean_s:
                    all_svcs.append((str(nid), clean_s))

        watts_per_service: dict[str, dict[str, Any]] = {}
        unallocated_svcs: list[tuple[str, str]] = []
        allocated_watts = 0.0
        by_node_counts: dict[str, int] = {}
        for nid, _sname in all_svcs:
            by_node_counts[nid] = by_node_counts.get(nid, 0) + 1

        for nid, sname in all_svcs:
            nw = watts_by_node.get(nid)
            if nw is not None:
                share = round(nw / float(by_node_counts[nid]), 3)
                watts_per_service[sname] = {"node_id": nid, "estimated_watts": share, "source": "node_pmic"}
                allocated_watts += share
            else:
                unallocated_svcs.append((nid, sname))

        if unallocated_svcs:
            if total_watts is not None:
                rem = max(0.0, total_watts - allocated_watts)
                share = round(rem / float(len(unallocated_svcs)), 3)
                for nid, sname in unallocated_svcs:
                    watts_per_service[sname] = {"node_id": nid, "estimated_watts": share, "source": source}
            else:
                for nid, sname in unallocated_svcs:
                    watts_per_service[sname] = {"node_id": nid, "estimated_watts": None, "source": "unavailable"}

        avg_watts_per_service = (
            round(total_watts / float(len(all_svcs)), 3) if (total_watts is not None and all_svcs) else None
        )

        report = {
            "timestamp": int(ts),
            "nodes": node_rows,
            "pmic_total_watts": pmic_total,
            "smart_plug_watts": plug_w,
            "total_watts": total_watts,
            "measurement_source": source,
            "wh_per_day": wh_per_day,
            "kwh_per_day": kwh_per_day,
            "kwh_per_month": kwh_per_month,
            "kwh_rate": rate,
            "estimated_monthly_cost": monthly_cost,
            "active_services_count": len(all_svcs),
            "avg_watts_per_service": avg_watts_per_service,
            "watts_per_service": watts_per_service,
            "samples_buffered": buffered,
        }

        if self._runtime_cache_path is not None:
            try:
                _atomic_write_bytes(
                    self._runtime_cache_path,
                    (safe_json_dumps(report) + "\n").encode("utf-8"),
                    mode=0o600,
                )
            except OSError:
                pass
        return report

    def history(self) -> list[dict[str, Any]]:
        """Return buffered `(timestamp, total_watts)` samples."""
        with self._lock:
            return [{"timestamp": int(t), "watts": w} for (t, w) in self._samples]


def estimate_cluster_power(
    controller: Any,
    *,
    kwh_rate: float = DEFAULT_KWH_RATE,
    smart_plug_cfg: dict[str, Any] | None = None,
    snapshots: list[Any] | None = None,
    tracker: PowerTracker | None = None,
    active_services_by_node: dict[str, list[str]] | None = None,
    allow_loopback: bool = False,
    smart_plug_opener: Any | None = None,
) -> dict[str, Any]:
    """Convenience entry point for `pc power` CLI and Dashboard `/api/power`."""
    snaps = list(snapshots) if snapshots is not None else list(controller.poll_health())

    svcs_by_node = active_services_by_node
    if svcs_by_node is None:
        svcs_by_node = {}
        apps_mgr = getattr(controller, "apps", None)
        if apps_mgr is not None and callable(getattr(apps_mgr, "list_deployed", None)):
            try:
                for svc in apps_mgr.list_deployed() or ():
                    if isinstance(svc, dict) and svc.get("node_id") and svc.get("name"):
                        state = str(svc.get("status") or svc.get("state") or "running").lower()
                        if state not in {"stopped", "exited", "dead", "removed"}:
                            svcs_by_node.setdefault(str(svc["node_id"]), []).append(str(svc["name"]))
            except Exception:
                svcs_by_node = {}

    plug_result: dict[str, Any] | None = None
    plug_watts: float | None = None
    if smart_plug_cfg:
        plug_result = fetch_smart_plug_watts(
            smart_plug_cfg,
            allow_loopback=allow_loopback,
            opener=smart_plug_opener,
        )
        plug_watts = plug_result.get("watts")

    use_tracker = tracker if tracker is not None else PowerTracker(kwh_rate=kwh_rate)
    report = use_tracker.sample(
        snaps,
        smart_plug_watts=plug_watts,
        active_services_by_node=svcs_by_node,
        kwh_rate=kwh_rate,
    )
    if plug_result is not None:
        report["smart_plug"] = plug_result
    return report
