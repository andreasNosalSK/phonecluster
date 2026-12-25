"""Master-Driven Smart-Plug & `uhubctl` Battery Charge Hysteresis Loop (`pc charge-loop`).

Zero external dependencies (Python 3.9+ stdlib only).
- Reuses `phonecluster.battery_guard.extract_battery_details()` (zero duplicate sysfs readers).
- Enforces configurable battery hysteresis per node (default: turn charging OFF at >= 60%,
  turn charging ON at <= 45%) with `min_toggle_interval_sec` cooldown protection.
- Supports two opt-in actuation backends:
  1. `smart_plug`: LAN-SSRF-validated HTTP control for Shelly Gen1, Shelly Gen2, Tasmota,
     and Home Assistant switches (blocking `169.254.0.0/16` metadata, non-LAN/public targets,
     non-http(s) schemes, loopback SSRF, and URL userinfo credential leaks).
  2. `uhubctl_socket`: Runs `verify_uhubctl_safety(serial)` first (preserving ganged-hub,
     host-Ethernet, and mounted-disk refusal guards) and delegates `uhubctl_off` / `uhubctl_on`
     via `send_socket_recovery_request()` to `/run/phonecluster/usb-recover.sock` (ZERO `sudo`).
- Remembers across a restart of the Master which chargers are off. A phone that cannot be read, and every phone once
  the loop is turned off, gets its charger back.
- Coordinates Dual-Plane Wi-Fi failover during intentional USB/charger off-cycles and exposes
  `is_node_intentionally_off(node_id)` for `UsbFreezeWatchdog` and `ClusterUpsGuard`.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import logging
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

from .auth import is_webhook_address_unsafe, is_webhook_target_unsafe, safe_json_dumps
from .battery_guard import extract_battery_details
from .config import DEFAULT_USB_RECOVER_SOCKET, validate_node_id
from .power import _build_lan_opener
from .state_vault import _atomic_write_bytes, ensure_secure_dir
from .usb_hardening import (
    PROC_MOUNTS_PATH,
    SYS_BUS_USB_DIR,
    node_usb_serial,
    validate_usb_pin_serial,
)
from .usb_watchdog import send_socket_recovery_request, verify_uhubctl_safety

LOG = logging.getLogger("phonecluster.charge_loop")

VALID_CHARGE_BACKENDS: tuple[str, ...] = ("smart_plug", "uhubctl_socket")
VALID_PLUG_TYPES: tuple[str, ...] = ("shelly_gen1", "shelly_gen2", "tasmota", "home_assistant")
_PLUG_TYPE_ALIASES: dict[str, str] = {
    "shelly": "shelly_gen1",
    "shelly1": "shelly_gen1",
    "shelly_gen1": "shelly_gen1",
    "shelly2": "shelly_gen2",
    "shelly_gen2": "shelly_gen2",
    "shelly_plus": "shelly_gen2",
    "tasmota": "tasmota",
    "ha": "home_assistant",
    "home_assistant": "home_assistant",
    "homeassistant": "home_assistant",
}

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_HA_ENTITY_RE = re.compile(r"^[a-z0-9_]{1,40}\.[a-z0-9_]{1,80}$")
_SINGLE_LABEL_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_LAN_HOST_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".lan",
    ".home",
    ".home.arpa",
    ".internal",
    ".cluster",
    ".ts.net",
)
_IPV4_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_IPV4_LINK_LOCAL_NET = ipaddress.IPv4Network("169.254.0.0/16")
_IPV4_THIS_NET = ipaddress.IPv4Network("0.0.0.0/8")

_PLUG_OPENER = _build_lan_opener(allow_loopback=False)
MAX_CHARGE_EVENTS = 80
STATE_FILENAME = "charge_state.json"  # next to cluster.json
# A phone whose charger is off and whose battery cannot be read for this long gets its charger back, and keeps it for a
# while. Otherwise it would run empty unseen. Shorter than the usual grace period of failover.
BLIND_SEC = 120.0
KEEP_ON_SEC = 6 * 3600.0
RESEND_SEC = 3600.0  # a plug may be on again after a power cut: how often a phone that charges anyway is switched off again

HttpRequestFn = Callable[[str, str, dict[str, str], Optional[bytes], float], tuple[bool, int, str]]  # evaluated at import: no `X | None` on 3.9
SocketCallFn = Callable[[str, dict[str, Any], float], dict[str, Any]]


def _parse_int(value: Any, default: int, field_name: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    return int(value)


def _is_lan_private_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool = False) -> bool:
    """Return True iff `addr` is an RFC1918/ULA/CGNAT private LAN IP (never metadata, public, or unexpected loopback)."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_lan_private_ip(addr.ipv4_mapped, allow_loopback=allow_loopback)
        if addr.is_link_local or addr.is_multicast or addr.is_unspecified or getattr(addr, "is_site_local", False):
            return False
        if addr.is_loopback:
            return bool(allow_loopback)
        # RFC 4193 Unique Local Address (fc00::/7)
        return bool(addr.is_private and not addr.is_global)

    if addr in _IPV4_LINK_LOCAL_NET or addr in _IPV4_THIS_NET or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    if addr.is_loopback:
        return bool(allow_loopback)
    if addr in _IPV4_CGNAT_NET:
        return True
    return bool(addr.is_private and not addr.is_reserved)


def validate_smart_plug_url(
    url: str,
    *,
    allow_loopback: bool = False,
    resolve_dns: bool = True,
) -> str:
    """Validate that a smart-plug URL targets a LAN HTTP(S) endpoint without userinfo or SSRF risk."""
    clean = str(url or "").strip()
    if not clean or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in clean):
        raise ValueError("Smart-plug URL must be non-empty and free of whitespace or control characters")
    try:
        parsed = urllib.parse.urlsplit(clean)
        raw_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Malformed smart-plug URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Smart-plug URL scheme must be http or https (got {scheme!r})")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Smart-plug URL must not embed credentials/userinfo; use token_env instead")
    if not parsed.hostname:
        raise ValueError("Smart-plug URL must specify a hostname or LAN IP")
    if raw_port is not None and not (1 <= raw_port <= 65535):
        raise ValueError(f"Smart-plug URL port out of range: {raw_port}")

    host = parsed.hostname.strip().strip("[]").lower().rstrip(".")
    if not host or "%" in host:
        raise ValueError("Smart-plug URL contains invalid host")
    if host == "localhost" or host.endswith(".localhost"):
        if not allow_loopback:
            raise ValueError("Smart-plug URL cannot target loopback/localhost (blocked by SSRF guard)")
        return clean.rstrip("/")

    # Direct IP literal check (works 100% offline with zero DNS queries)
    try:
        lit = ipaddress.ip_address(host)
    except ValueError:
        lit = None

    if lit is not None:
        if not _is_lan_private_ip(lit, allow_loopback=allow_loopback):
            raise ValueError(
                f"Smart-plug URL IP '{lit}' is blocked by LAN-SSRF guard (must be RFC1918/ULA/Tailscale LAN, never 169.254/16 or public)"
            )
        return clean.rstrip("/")

    # Hostname check: only permit local/LAN suffixes or single-label LAN hostnames
    is_lan_name = ("." not in host and bool(_SINGLE_LABEL_HOST_RE.fullmatch(host))) or host.endswith(_LAN_HOST_SUFFIXES)
    if not is_lan_name:
        raise ValueError(
            f"Smart-plug URL host '{host}' is not a LAN IP or local hostname (.local/.lan/.home/.internal)"
        )

    if is_webhook_target_unsafe(clean, resolve_dns=False):
        raise ValueError(f"Smart-plug URL '{host}' blocked by SSRF guard")

    if resolve_dns:
        port = raw_port if raw_port is not None else (443 if scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            infos = []
        for _fam, _st, _pr, _cn, sa in infos:
            ip_raw = str(sa[0])
            if "%" in ip_raw:
                raise ValueError(f"Smart-plug host '{host}' resolved to scoped link-local address")
            try:
                resolved_ip = ipaddress.ip_address(ip_raw)
            except ValueError as exc:
                raise ValueError(f"Smart-plug host '{host}' resolved to invalid IP") from exc
            if is_webhook_address_unsafe(ip_raw):
                raise ValueError(f"Smart-plug URL '{host}' blocked by SSRF guard")
            if not _is_lan_private_ip(resolved_ip, allow_loopback=allow_loopback):
                raise ValueError(
                    f"Smart-plug host '{host}' resolved to non-LAN/blocked IP '{resolved_ip}'"
                )

    return clean.rstrip("/")


def normalize_plug_type(raw_type: str) -> str:
    key = str(raw_type or "").strip().lower().replace("-", "_").replace(" ", "_")
    mapped = _PLUG_TYPE_ALIASES.get(key)
    if not mapped:
        raise ValueError(f"Unsupported smart plug type {raw_type!r} (expected one of {', '.join(VALID_PLUG_TYPES)})")
    return mapped


def build_smart_plug_request(
    plug_cfg: Mapping[str, Any],
    on: bool,
    *,
    environ: Mapping[str, str] | None = None,
    allow_loopback: bool = False,
    resolve_dns: bool = True,
) -> dict[str, Any]:
    """Build a LAN-SSRF-validated HTTP request dict `{method, url, headers, body}` for a smart plug."""
    if not isinstance(plug_cfg, Mapping):
        raise ValueError("Smart plug config must be a JSON object")
    plug_type = normalize_plug_type(str(plug_cfg.get("type") or ""))
    base_url = validate_smart_plug_url(
        str(plug_cfg.get("url") or ""),
        allow_loopback=allow_loopback,
        resolve_dns=resolve_dns,
    )
    env_src = environ if environ is not None else os.environ

    headers: dict[str, str] = {"User-Agent": "PhoneCluster-ChargeLoop/1.0"}
    token_env = str(plug_cfg.get("token_env") or "").strip()
    if token_env:
        if not _ENV_NAME_RE.fullmatch(token_env):
            raise ValueError(f"Invalid smart plug token_env name: {token_env!r}")
        token_val = str(env_src.get(token_env) or "").strip()
        if any(c in token_val for c in ("\r", "\n", "\x00")):
            raise ValueError(f"Environment secret '{token_env}' contains invalid control characters")
        if token_val:
            headers["Authorization"] = f"Bearer {token_val}"

    raw_ch = plug_cfg.get("channel")
    if raw_ch is None or raw_ch == "":
        channel: int | None = None
    elif isinstance(raw_ch, bool) or not isinstance(raw_ch, int) or not (0 <= raw_ch <= 16):
        raise ValueError("Smart plug channel must be an integer between 0 and 16")
    else:
        channel = int(raw_ch)

    if plug_type == "shelly_gen1":
        ch = 0 if channel is None else channel
        state_s = "on" if on else "off"
        return {
            "plug_type": plug_type,
            "method": "GET",
            "url": f"{base_url}/relay/{ch}?turn={state_s}",
            "headers": headers,
            "body": None,
        }

    if plug_type == "shelly_gen2":
        ch = 0 if channel is None else channel
        state_s = "true" if on else "false"
        return {
            "plug_type": plug_type,
            "method": "GET",
            "url": f"{base_url}/rpc/Switch.Set?id={ch}&on={state_s}",
            "headers": headers,
            "body": None,
        }

    if plug_type == "tasmota":
        cmd_prefix = "Power" if (channel is None or channel == 0) else f"Power{channel}"
        state_s = "ON" if on else "OFF"
        return {
            "plug_type": plug_type,
            "method": "GET",
            "url": f"{base_url}/cm?cmnd={cmd_prefix}%20{state_s}",
            "headers": headers,
            "body": None,
        }

    # home_assistant
    entity_id = str(plug_cfg.get("entity_id") or "").strip().lower()
    if not _HA_ENTITY_RE.fullmatch(entity_id):
        raise ValueError(
            f"Home Assistant smart plug requires valid entity_id (e.g. 'switch.phone_1'), got {entity_id!r}"
        )
    if token_env and "Authorization" not in headers:
        raise ValueError(f"Home Assistant token env var '{token_env}' is not set or empty")
    svc_action = "turn_on" if on else "turn_off"
    headers["Content-Type"] = "application/json"
    body = safe_json_dumps({"entity_id": entity_id}).encode("utf-8")
    return {
        "plug_type": plug_type,
        "method": "POST",
        "url": f"{base_url}/api/services/switch/{svc_action}",
        "headers": headers,
        "body": body,
    }


def _default_http_request(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
) -> tuple[bool, int, str]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with _PLUG_OPENER.open(req, timeout=timeout) as resp:
            code = int(getattr(resp, "status", 200))
            return 200 <= code < 300, code, f"HTTP {code}"
    except urllib.error.HTTPError as exc:
        try:
            return False, int(exc.code), f"HTTP {exc.code}"
        finally:
            try:
                exc.close()
            except OSError:
                pass
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return False, 0, str(exc)[:180]


@dataclass
class ChargeLoopConfig:
    """Opt-in Master-driven smart-plug / `uhubctl_socket` battery charge hysteresis policy."""

    enabled: bool = False
    high_pct: int = 60
    low_pct: int = 45
    backend: str = "smart_plug"
    node_plugs: dict[str, dict[str, Any]] = field(default_factory=dict)
    socket_path: str = DEFAULT_USB_RECOVER_SOCKET
    min_toggle_interval_sec: int = 120

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("charge_loop.enabled must be true or false")
        high = _parse_int(self.high_pct, 60, "charge_loop.high_pct")
        low = _parse_int(self.low_pct, 45, "charge_loop.low_pct")
        if not (5 <= low < high <= 100):
            raise ValueError("charge_loop thresholds must satisfy 5 <= low_pct < high_pct <= 100")
        self.high_pct = high
        self.low_pct = low

        be = str(self.backend or "smart_plug").strip().lower()
        if be not in VALID_CHARGE_BACKENDS:
            raise ValueError(f"charge_loop.backend must be one of {', '.join(VALID_CHARGE_BACKENDS)}")
        self.backend = be

        iv = _parse_int(self.min_toggle_interval_sec, 120, "charge_loop.min_toggle_interval_sec")
        if not (0 <= iv <= 86400):
            raise ValueError("charge_loop.min_toggle_interval_sec must be between 0 and 86400")
        self.min_toggle_interval_sec = iv

        if not isinstance(self.socket_path, str):
            raise ValueError("charge_loop.socket_path must be a string")
        sp = self.socket_path.strip() or DEFAULT_USB_RECOVER_SOCKET
        if not sp.startswith("/") or ".." in sp.split("/") or any(c in sp for c in "\x00\n\r"):
            raise ValueError(f"charge_loop.socket_path must be a clean absolute path: {sp!r}")
        self.socket_path = sp

        if not isinstance(self.node_plugs, dict):
            raise ValueError("charge_loop.node_plugs must be a dict keyed by node_id")
        normalized_plugs: dict[str, dict[str, Any]] = {}
        for nid, cfg in self.node_plugs.items():
            clean_nid = validate_node_id(str(nid))
            if not isinstance(cfg, dict):
                raise ValueError(f"charge_loop.node_plugs[{clean_nid!r}] must be an object")
            normalized_plugs[clean_nid] = dict(cfg)
        self.node_plugs = normalized_plugs

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "ChargeLoopConfig":
        if not isinstance(data, dict):
            return cls()
        raw_en = data.get("enabled", False)
        if not isinstance(raw_en, bool):
            raise ValueError("charge_loop.enabled must be true or false")
        raw_plugs = data.get("node_plugs")
        plugs = dict(raw_plugs) if isinstance(raw_plugs, dict) else {}
        return cls(
            enabled=raw_en,
            high_pct=_parse_int(data.get("high_pct"), 60, "charge_loop.high_pct"),
            low_pct=_parse_int(data.get("low_pct"), 45, "charge_loop.low_pct"),
            backend=str(data.get("backend") or "smart_plug"),
            node_plugs=plugs,
            socket_path=str(data.get("socket_path") or DEFAULT_USB_RECOVER_SOCKET),
            min_toggle_interval_sec=_parse_int(
                data.get("min_toggle_interval_sec"), 120, "charge_loop.min_toggle_interval_sec"
            ),
        )


class ChargeLoopController:
    """Master-side battery hysteresis controller with smart-plug and socket-isolated `uhubctl` backends."""

    def __init__(
        self,
        controller: Any,
        config: ChargeLoopConfig | None = None,
        *,
        http_request_fn: HttpRequestFn | None = None,
        socket_call_fn: SocketCallFn | None = None,
        verify_uhubctl_fn: Callable[..., dict[str, Any]] | None = None,
        sys_bus_usb: Path = SYS_BUS_USB_DIR,
        proc_mounts: Path = PROC_MOUNTS_PATH,
        sys_block_dir: Path = Path("/sys/block"),
        environ: Mapping[str, str] | None = None,
        state_path: Path | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.controller = controller
        self._config = config
        self._http_request_fn = http_request_fn or _default_http_request
        self._socket_call_fn = socket_call_fn or send_socket_recovery_request
        self._verify_uhubctl_fn = verify_uhubctl_fn or verify_uhubctl_safety
        self.sys_bus_usb = sys_bus_usb
        self.proc_mounts = proc_mounts
        self.sys_block_dir = sys_block_dir
        self._environ = environ
        self._state_path = Path(state_path) if state_path is not None else None
        self._now_fn = now_fn or time.time
        self._steady_fn = now_fn or time.monotonic  # for waiting times: the time of day of a Raspberry Pi can jump

        self._lock = threading.RLock()
        self._loaded_stamp: tuple[int, int, int] | None = None  # which version of the state file is in memory
        self._node_power_state: dict[str, str] = {}  # node_id -> "on" | "off"
        self._intentionally_off: set[str] = set()
        self._manual_off: set[str] = set()  # part of `_intentionally_off`: by hand, so only the battery level ends it
        self._last_toggle_ts: dict[str, float] = {}
        self._last_toggle_at: dict[str, float] = {}  # the same on the steady clock
        self._blind_since: dict[str, float] = {}
        self._keep_on_until: dict[str, float] = {}
        self._last_telemetry: dict[str, dict[str, Any]] = {}
        self._failover_hints: dict[str, str] = {}
        self._verified_hub_ports: dict[str, tuple[str, int]] = {}
        self._events: list[dict[str, Any]] = []

    def _get_config(self) -> ChargeLoopConfig:
        if self._config is not None:
            return self._config
        lock = getattr(self.controller, "config_lock", None)
        if lock is not None:
            with lock:
                cfg = getattr(self.controller.config, "charge_loop", None)
        else:
            cfg = getattr(getattr(self.controller, "config", None), "charge_loop", None)
        if isinstance(cfg, ChargeLoopConfig):
            return cfg
        if isinstance(cfg, dict):
            return ChargeLoopConfig.from_dict(cfg)
        return ChargeLoopConfig()

    def is_node_intentionally_off(self, node_id: str) -> bool:
        """Return True iff `node_id` currently has USB/charger power intentionally cut by ChargeLoop.

        Consumed by `UsbFreezeWatchdog` (to suppress false freeze resets) and `ClusterUpsGuard`
        (to suppress false blackout detection).
        """
        clean = str(node_id or "").strip()
        if not clean:
            return False
        with self._lock:
            self._load_locked()
            return clean in self._intentionally_off

    def anything_to_do(self) -> bool:
        """Whether a health round needs `tick`: the loop is on, or was turned off while chargers are off."""
        if self._get_config().enabled:
            return True
        with self._lock:
            self._load_locked()
            return bool(self._intentionally_off - self._manual_off)

    def state_path(self) -> Path | None:
        if self._state_path is not None:
            return self._state_path
        src = getattr(getattr(self.controller, "config", None), "_source", None)
        return Path(src[0]).parent / STATE_FILENAME if src else None

    def _stamp(self, path: Path) -> tuple[int, int, int] | None:
        try:
            st = path.stat()
        except OSError:
            return None
        return st.st_ino, st.st_mtime_ns, st.st_size

    def _load_locked(self) -> None:
        """Read the state file when it is new or another process (`pc charge-loop off`) changed it."""
        path = self.state_path()
        stamp = self._stamp(path) if path is not None else None
        if path is None or stamp is None or stamp == self._loaded_stamp:
            return
        self._loaded_stamp = stamp
        try:
            if path.is_symlink():
                raise ValueError("it is a symlink")
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("unexpected content")
        except (OSError, ValueError, RecursionError) as exc:
            LOG.warning("Ignoring unreadable charge loop state %s: %s", path, exc)
            return

        def names(key: str) -> set[str]:
            raw = data.get(key)
            return {n for n in raw if isinstance(n, str)} if isinstance(raw, list) else set()

        def table(key: str) -> dict[str, Any]:
            raw = data.get(key)
            return raw if isinstance(raw, dict) else {}

        self._node_power_state = {n: v for n, v in table("node_power_state").items() if v in ("on", "off")}
        self._intentionally_off = names("intentionally_off")
        self._manual_off = names("manual_off") & self._intentionally_off
        self._failover_hints = {n: v for n, v in table("failover_hints").items() if isinstance(v, str)}
        self._verified_hub_ports = {
            n: (v[0], v[1]) for n, v in table("hub_ports").items()
            if isinstance(v, list) and len(v) == 2 and isinstance(v[0], str) and isinstance(v[1], int) and not isinstance(v[1], bool)
        }
        raw_events = data.get("events")
        self._events = [e for e in raw_events if isinstance(e, dict)][-MAX_CHARGE_EVENTS:] if isinstance(raw_events, list) else []

    def _lookup_node(self, node_id: str) -> Any | None:
        cfg_obj = getattr(self.controller, "config", None)
        if cfg_obj is None:
            return None
        lock = getattr(self.controller, "config_lock", None)
        try:
            if lock is not None:
                with lock:
                    return cfg_obj.get_node(node_id)
            return cfg_obj.get_node(node_id)
        except Exception:
            return None

    def _coordinate_wifi_failover(self, node_id: str, *, power_on: bool) -> dict[str, Any]:
        """Coordinate Dual-Plane Wi-Fi control override while USB/charger power is intentionally off."""
        tr = getattr(self.controller, "transport", None)
        hint = "" if power_on else "wifi"
        applied = False
        method = "hint_only"
        error = ""

        if tr is not None:
            try:
                if power_on:
                    clear_fn = getattr(tr, "clear_plane_override", None)
                    set_fn = getattr(tr, "set_plane_override", None)
                    force_fn = getattr(tr, "force_failover", None)
                    if callable(clear_fn):
                        clear_fn(node_id)
                        applied = True
                        method = "clear_plane_override"
                    elif callable(set_fn):
                        set_fn(node_id, "auto")
                        applied = True
                        method = "set_plane_override(auto)"
                    elif callable(force_fn):
                        force_fn(node_id, "auto")
                        applied = True
                        method = "force_failover(auto)"
                else:
                    set_fn = getattr(tr, "set_plane_override", None)
                    force_fn = getattr(tr, "force_failover", None)
                    if callable(set_fn):
                        set_fn(node_id, "wifi")
                        applied = True
                        method = "set_plane_override(wifi)"
                    elif callable(force_fn):
                        force_fn(node_id, "wifi")
                        applied = True
                        method = "force_failover(wifi)"
            except (KeyError, ValueError) as exc:
                # Single-plane node without Wi-Fi endpoint: record hint cleanly without breaking charge toggle
                error = str(exc)
            except Exception as exc:
                error = str(exc)
                LOG.warning("Dual-Plane Wi-Fi failover coordination error for %s: %s", node_id, exc)

        with self._lock:
            if hint:
                self._failover_hints[node_id] = hint
            else:
                self._failover_hints.pop(node_id, None)
        return {"applied": applied, "method": method, "hint": hint, "error": error}

    def _actuate_smart_plug(self, node_id: str, plug_cfg: Mapping[str, Any], on: bool) -> dict[str, Any]:
        try:
            req = build_smart_plug_request(plug_cfg, on, environ=self._environ)
        except ValueError as exc:
            return {"ok": False, "backend": "smart_plug", "error": str(exc)}
        ok, status_code, detail = self._http_request_fn(
            req["method"],
            req["url"],
            req["headers"],
            req["body"],
            6.0,
        )
        return {
            "ok": bool(ok),
            "backend": "smart_plug",
            "plug_type": req["plug_type"],
            "http_status": status_code,
            "detail": detail,
            "error": "" if ok else f"Smart plug toggle failed ({detail})",
        }

    def _actuate_uhubctl_socket(
        self,
        node_id: str,
        node: Any | None,
        plug_cfg: Mapping[str, Any],
        cfg: ChargeLoopConfig,
        on: bool,
    ) -> dict[str, Any]:
        raw_serial = str(plug_cfg.get("serial") or "").strip()
        if not raw_serial and node is not None:
            try:
                raw_serial = node_usb_serial(node)
            except Exception:
                raw_serial = ""
        if not raw_serial:
            return {
                "ok": False,
                "backend": "uhubctl_socket",
                "error": f"Node '{node_id}' has no enrolled USB serial for uhubctl_socket backend",
            }
        try:
            clean_serial = validate_usb_pin_serial(raw_serial)
        except ValueError as exc:
            return {"ok": False, "backend": "uhubctl_socket", "error": str(exc)}

        safety = self._verify_uhubctl_fn(
            clean_serial,
            sys_bus_usb=self.sys_bus_usb,
            proc_mounts=self.proc_mounts,
            sys_block_dir=self.sys_block_dir,
        )
        hub_loc = str(safety.get("hub_location") or "")
        port_num = int(safety.get("port") or 0)

        if not safety.get("safe"):
            reason = str(safety.get("reason") or "uhubctl safety check failed")
            # When re-enabling a port we intentionally powered off, the phone is expected to be absent from sysfs.
            # NEVER bypass ganged-hub, host-Ethernet, or mounted-disk refusals!
            is_absent = "not present in sysfs" in reason.lower()
            with self._lock:
                cached = self._verified_hub_ports.get(node_id)
            if on and is_absent and cached is not None:
                hub_loc, port_num = cached
            else:
                return {
                    "ok": False,
                    "backend": "uhubctl_socket",
                    "refused": True,
                    "error": reason,
                }
        else:
            with self._lock:
                known = self._verified_hub_ports.get(node_id)
                self._verified_hub_ports[node_id] = (hub_loc, port_num)
                if not on and known != (hub_loc, port_num):
                    # Without power the phone is gone from the hub, and only this says where to switch it on again.
                    self._persist_transition_state_locked()

        action = "uhubctl_on" if on else "uhubctl_off"
        payload = {
            "node_id": node_id,
            "serial": clean_serial,
            "action": action,
            "hub_location": hub_loc,
            "port": port_num,
        }
        resp = self._socket_call_fn(cfg.socket_path, payload, 15.0)
        ok = bool(resp.get("ok"))
        return {
            "ok": ok,
            "backend": "uhubctl_socket",
            "action": action,
            "serial": clean_serial,
            "hub_location": hub_loc,
            "port": port_num,
            "detail": str(resp.get("detail") or resp.get("error") or action),
            "error": "" if ok else str(resp.get("error") or "uhubctl socket request failed"),
        }

    def _persist_transition_state_locked(self) -> None:
        path = self.state_path()
        if path is None:
            return
        payload = {
            "node_power_state": dict(self._node_power_state),
            "intentionally_off": sorted(self._intentionally_off),
            "manual_off": sorted(self._manual_off),
            "hub_ports": {n: list(v) for n, v in self._verified_hub_ports.items()},
            "failover_hints": dict(self._failover_hints),
            "events": list(self._events[-25:]),
        }
        try:
            ensure_secure_dir(path.parent)
            _atomic_write_bytes(
                path,
                (json.dumps(payload, indent=2) + "\n").encode("utf-8"),
                mode=0o600,
            )
            self._loaded_stamp = self._stamp(path)
        except (OSError, ValueError) as exc:
            LOG.warning("Failed persisting charge loop transition state: %s", exc)

    def _execute_power_change(
        self,
        node_id: str,
        on: bool,
        *,
        reason: str,
        ts: float,
        node: Any | None = None,
        cfg: ChargeLoopConfig | None = None,
        steady: float | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._load_locked()
        eff_cfg = cfg if cfg is not None else self._get_config()
        plug_cfg = dict(eff_cfg.node_plugs.get(node_id) or {})
        eff_backend = str(plug_cfg.get("backend") or eff_cfg.backend).strip().lower()
        node_obj = node if node is not None else self._lookup_node(node_id)

        # Coordinate Wi-Fi failover BEFORE cutting USB power so control plane stays reachable
        wifi_coord: dict[str, Any] = {}
        if not on:
            wifi_coord = self._coordinate_wifi_failover(node_id, power_on=False)

        if eff_backend == "uhubctl_socket":
            act_res = self._actuate_uhubctl_socket(node_id, node_obj, plug_cfg, eff_cfg, on)
        elif eff_backend == "smart_plug":
            if not plug_cfg:
                act_res = {
                    "ok": False,
                    "backend": "smart_plug",
                    "error": f"No smart_plug entry configured for node '{node_id}'",
                }
            else:
                act_res = self._actuate_smart_plug(node_id, plug_cfg, on)
        else:
            act_res = {"ok": False, "backend": eff_backend, "error": f"Unknown backend '{eff_backend}'"}

        if act_res.get("ok"):
            if on:
                wifi_coord = self._coordinate_wifi_failover(node_id, power_on=True)
            with self._lock:
                self._node_power_state[node_id] = "on" if on else "off"
                if on:
                    self._intentionally_off.discard(node_id)
                    self._manual_off.discard(node_id)
                else:
                    self._intentionally_off.add(node_id)
                    if reason == "manual_override":
                        self._manual_off.add(node_id)
                self._blind_since.pop(node_id, None)
                self._last_toggle_ts[node_id] = ts
                self._last_toggle_at[node_id] = float(self._steady_fn()) if steady is None else steady
                ev = {
                    "ts": int(ts),
                    "node_id": node_id,
                    "power": "on" if on else "off",
                    "backend": eff_backend,
                    "reason": reason,
                    "ok": True,
                    "detail": str(act_res.get("detail") or ""),
                }
                self._events.append(ev)
                self._events = self._events[-MAX_CHARGE_EVENTS:]
                self._persist_transition_state_locked()
        else:
            # Roll back Wi-Fi override if cutting power failed
            if not on:
                self._coordinate_wifi_failover(node_id, power_on=True)
            with self._lock:
                ev = {
                    "ts": int(ts),
                    "node_id": node_id,
                    "power": "on" if on else "off",
                    "backend": eff_backend,
                    "reason": reason,
                    "ok": False,
                    "error": str(act_res.get("error") or "toggle failed"),
                }
                self._events.append(ev)
                self._events = self._events[-MAX_CHARGE_EVENTS:]
            alerts_mgr = getattr(self.controller, "alerts", None)
            if alerts_mgr is not None:
                try:
                    alerts_mgr.dispatch(
                        f"charge_loop:{node_id}:toggle_failed",
                        f"Charge Loop Toggle Failed on {node_id}",
                        f"Failed setting charge power={'ON' if on else 'OFF'} on {node_id}: {act_res.get('error')}",
                        severity="warning" if not on else "critical",
                        node_id=node_id,
                    )
                except Exception:
                    pass

        return {
            "node_id": node_id,
            "power": "on" if on else "off",
            "reason": reason,
            "wifi_failover": wifi_coord,
            **act_res,
        }

    def set_manual_power(
        self,
        node_id: str,
        on: bool,
        *,
        now: float | None = None,
        node: Any | None = None,
    ) -> dict[str, Any]:
        """Manually switch charging ON or OFF for `node_id` (bypasses hysteresis cooldown)."""
        clean_id = validate_node_id(node_id)
        ts = float(self._now_fn() if now is None else now)
        if not on:
            target = node
            if target is None and self.controller is not None:
                try:
                    with self.controller.config_lock:
                        target = self.controller.config.get_node(clean_id)
                except (KeyError, AttributeError):
                    target = None
            if getattr(target, "no_battery", False):
                raise ValueError(
                    f"{clean_id} runs without a battery: switching its power off would switch the phone off. "
                    "Turn off 'Runs without a battery' first if a battery is back in."
                )
        return self._execute_power_change(
            clean_id,
            bool(on),
            reason="manual_override",
            ts=ts,
            node=node,
            steady=now,
        )

    def _run_switches(
        self, switches: list[tuple[int, Any, bool, str]], actions: list[dict[str, Any]], ts: float, cfg: ChargeLoopConfig,
        steady: float,
    ) -> None:
        """Switch the phones' power and fill in `actions`.

        The Master's health round waits for this, and the power-cut and failover checks come after it. So
        plugs are switched side by side: several that do not answer cost one timeout, not one each. The USB
        helper takes one request at a time.
        """

        def switch(item: tuple[int, Any, bool, str]) -> None:
            pos, node, on, reason = item
            actions[pos].update(self._execute_power_change(node.id, on, reason=reason, ts=ts, node=node, cfg=cfg,
                                                            steady=steady))

        plugs: list[tuple[int, Any, bool, str]] = []
        ports: list[tuple[int, Any, bool, str]] = []
        for item in switches:
            backend = str((cfg.node_plugs.get(item[1].id) or {}).get("backend") or cfg.backend).strip().lower()
            (plugs if backend == "smart_plug" else ports).append(item)
        if len(plugs) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(plugs))) as pool:
                list(pool.map(switch, plugs))
        else:
            ports = plugs + ports
        for item in ports:
            switch(item)

    def _power_back_on(self, snapshots: list[Any], off_by_loop: set[str], cfg: ChargeLoopConfig, steady: float,
                       actions: list[dict[str, Any]], switches: list[tuple[int, Any, bool, str]]) -> None:
        """Plan the chargers this loop switched off and must not leave off: nobody would notice an empty battery."""
        for snap in snapshots or []:
            node = getattr(snap, "node", None)
            nid = str(getattr(node, "id", "") or "")
            if nid not in off_by_loop:
                continue
            health = getattr(snap, "health", None) if getattr(snap, "online", False) else None
            blind = extract_battery_details(health).get("battery_pct") is None
            with self._lock:
                if not blind:
                    self._blind_since.pop(nid, None)
                    since = steady
                else:
                    since = self._blind_since.setdefault(nid, steady)
                if not cfg.enabled:
                    # A plug that does not answer is not asked again in every round.
                    if steady - self._last_toggle_at.get(nid, steady - BLIND_SEC) < BLIND_SEC:
                        continue
                    self._last_toggle_at[nid] = steady
                    reason = "the charge loop was turned off"
                elif steady - since >= BLIND_SEC:
                    self._blind_since[nid] = steady  # if switching fails, the next try is this much later
                    self._keep_on_until[nid] = steady + KEEP_ON_SEC
                    reason = f"its battery could not be read for {int(steady - since)}s while charging was off"
                else:
                    continue
            switches.append((len(actions), node, True, reason))
            actions.append({"action": "turn_on", "battery_pct": None if blind else extract_battery_details(health)["battery_pct"]})

    def _tell_back_on(self, node_id: str) -> None:
        alerts_mgr = getattr(self.controller, "alerts", None)
        if alerts_mgr is None:
            return
        try:
            alerts_mgr.dispatch(
                f"charge_loop:{node_id}:back_on", f"Charging of {node_id} is on again",
                f"The Master had switched the charger of {node_id} off and then could not read its battery any more. The charger "
                f"is on again, so that the phone does not run empty, and stays on for {KEEP_ON_SEC / 3600:g} hours. If this "
                "happens again, the phone may lose its connection without power: then leave it out of the charge loop.",
                severity="warning", node_id=node_id)
        except Exception as exc:
            LOG.warning("Charge loop alert failed: %s", exc)

    def tick(self, snapshots: list[Any], *, now: float | None = None) -> dict[str, Any]:
        """Evaluate one non-blocking charge hysteresis cycle across configured nodes."""
        ts = float(self._now_fn() if now is None else now)
        steady = float(self._steady_fn() if now is None else now)
        cfg = self._get_config()
        actions: list[dict[str, Any]] = []
        switches: list[tuple[int, Any, bool, str]] = []  # position in `actions`, phone, on or off, why
        with self._lock:
            self._load_locked()
            off_by_loop = self._intentionally_off - self._manual_off
        self._power_back_on(snapshots, off_by_loop, cfg, steady, actions, switches)
        n_back_on = len(switches)
        if not cfg.enabled:
            self._run_switches(switches, actions, ts, cfg, steady)
            with self._lock:
                return {"enabled": False, "actions": actions, "intentionally_off": sorted(self._intentionally_off)}

        for snap in snapshots or []:
            node = getattr(snap, "node", None)
            if node is None or not getattr(snap, "online", False):
                continue
            nid = str(getattr(node, "id", "") or "").strip()
            if not nid:
                continue
            health = getattr(snap, "health", None) or {}
            if getattr(node, "no_battery", False) or health.get("has_battery") is False or health.get("no_battery"):
                continue  # no battery: its power must never be switched off

            has_plug = nid in cfg.node_plugs
            has_uhub_serial = cfg.backend == "uhubctl_socket" and bool(node_usb_serial(node))
            if not has_plug and not has_uhub_serial:
                continue

            det = extract_battery_details(getattr(snap, "health", None))
            pct = det.get("battery_pct")
            bstatus = str(det.get("status") or "UNKNOWN").upper()
            if pct is None:
                continue

            with self._lock:
                self._last_telemetry[nid] = {
                    "battery_pct": pct,
                    "status": bstatus,
                    "voltage_mv": det.get("voltage_mv"),
                    "current_ma": det.get("current_ma"),
                    "updated_at": int(ts),
                }
                cur_state = self._node_power_state.get(nid, "")
                is_off = nid in self._intentionally_off
                last_t = self._last_toggle_at.get(nid)
                cooldown_rem = 0.0 if last_t is None else float(cfg.min_toggle_interval_sec) - (steady - last_t)
                keep_on = steady < self._keep_on_until.get(nid, 0.0)

            if pct >= cfg.high_pct:
                if is_off and cur_state == "off" and (
                        bstatus not in {"CHARGING", "FULL"} or (last_t is not None and steady - last_t < RESEND_SEC)):
                    actions.append({"node_id": nid, "action": "hold_off", "battery_pct": pct, "ok": True})
                    continue
                if keep_on:
                    actions.append({"node_id": nid, "action": "hold_on", "battery_pct": pct, "ok": True})
                    continue
                if cooldown_rem > 0.0:
                    actions.append(
                        {
                            "node_id": nid,
                            "action": "cooldown_active",
                            "desired": "off",
                            "battery_pct": pct,
                            "retry_after_sec": int(cooldown_rem) + 1,
                            "ok": True,
                        }
                    )
                    continue
                switches.append((len(actions), node, False, f"battery_pct {pct}% >= high_pct {cfg.high_pct}%"))
                actions.append({"action": "turn_off", "battery_pct": pct})
            elif pct <= cfg.low_pct:
                if (not is_off) and cur_state == "on" and bstatus in {"CHARGING", "FULL"}:
                    actions.append({"node_id": nid, "action": "hold_on", "battery_pct": pct, "ok": True})
                    continue
                if cooldown_rem > 0.0:
                    actions.append(
                        {
                            "node_id": nid,
                            "action": "cooldown_active",
                            "desired": "on",
                            "battery_pct": pct,
                            "retry_after_sec": int(cooldown_rem) + 1,
                            "ok": True,
                        }
                    )
                    continue
                switches.append((len(actions), node, True, f"battery_pct {pct}% <= low_pct {cfg.low_pct}%"))
                actions.append({"action": "turn_on", "battery_pct": pct})
            else:
                actions.append({"node_id": nid, "action": "hold_band", "battery_pct": pct, "ok": True})

        rescued = [switch[0] for switch in switches[:n_back_on]]
        self._run_switches(switches, actions, ts, cfg, steady)
        for act in (actions[pos] for pos in rescued):
            if act.get("ok"):
                self._tell_back_on(act["node_id"])

        with self._lock:
            off_list = sorted(self._intentionally_off)
        return {
            "enabled": True,
            "high_pct": cfg.high_pct,
            "low_pct": cfg.low_pct,
            "backend": cfg.backend,
            "actions": actions,
            "intentionally_off": off_list,
            "evaluated_at": int(ts),
        }

    def status(self) -> dict[str, Any]:
        """Return live charge-loop status, configured nodes (secret-free), and recent transitions."""
        cfg = self._get_config()
        with self._lock:
            self._load_locked()
            nodes_view: dict[str, dict[str, Any]] = {}
            all_nids = sorted(set(cfg.node_plugs.keys()) | set(self._node_power_state.keys()) | set(self._last_telemetry.keys()))
            for nid in all_nids:
                plug = cfg.node_plugs.get(nid, {})
                nodes_view[nid] = {
                    "power_state": self._node_power_state.get(nid, "unknown"),
                    "intentionally_off": nid in self._intentionally_off,
                    "backend": str(plug.get("backend") or cfg.backend),
                    "plug_type": str(plug.get("type") or ""),
                    "url": str(plug.get("url") or ""),
                    "channel": plug.get("channel"),
                    "entity_id": str(plug.get("entity_id") or ""),
                    "token_env": str(plug.get("token_env") or ""),
                    "failover_hint": self._failover_hints.get(nid, ""),
                    "last_toggle_ts": int(self._last_toggle_ts.get(nid, 0.0)),
                    "telemetry": dict(self._last_telemetry.get(nid) or {}),
                }
            return {
                "enabled": bool(cfg.enabled),
                "high_pct": cfg.high_pct,
                "low_pct": cfg.low_pct,
                "backend": cfg.backend,
                "min_toggle_interval_sec": cfg.min_toggle_interval_sec,
                "socket_path": cfg.socket_path,
                "intentionally_off_nodes": sorted(self._intentionally_off),
                "nodes": nodes_view,
                "events": list(reversed(self._events[-25:])),
            }
