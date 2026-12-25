"""Cellular Emergency WAN Failover & Metered-Data Network Guard (`pc wan-failover`).

Zero external dependencies (Python 3.9+ stdlib only).
- Opt-in (`enabled=False` by default) Master-side WAN monitor for clusters with a SIM-equipped
  USB phone node (`sim_node_id`).
- Anti-flap hysteresis: requires `fail_threshold` (default 3) consecutive probe failures across
  at least 2 independent targets before switching `primary -> cellular_failover`, and
  `recover_threshold` (default 3) consecutive primary successes before failback.
- Zero `sudo`: delegates scoped high-metric fallback routing strictly for `sim_node_id` via
  `send_socket_recovery_request()` to `/run/phonecluster/usb-recover.sock`.
- Automatically constructs & applies a strict Tab 5 Network Guard allowlist profile
  (`build_cellular_netguard_policy()`) blocking Docker image pulls & `pc auto-update` while
  permitting only `pc alerts`, WireGuard/Tailscale control, and Home Assistant notifications.
- Tracks cellular TX/RX byte deltas against `data_cap_mb` (default 500 MB) and suspends
  non-critical traffic + alerts when the cap is reached.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import logging
import re
import socket
import threading
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from .config import DEFAULT_USB_RECOVER_SOCKET, GatewayConfig, validate_node_id
from .state_vault import _atomic_write_bytes, ensure_secure_dir
from .usb_hardening import (
    node_pinned_iface,
    node_usb_serial,
    node_usb_subnet_info,
    validate_usb_pin_serial,
)
from .usb_watchdog import send_socket_recovery_request

LOG = logging.getLogger("phonecluster.wan_failover")

DEFAULT_PROBE_TARGETS: tuple[str, ...] = ("1.1.1.1:443", "9.9.9.9:443")
DEFAULT_ALLOWED_CELLULAR_SERVICES: tuple[str, ...] = (
    "alerts",
    "wireguard",
    "tailscale",
    "homeassistant_notify",
)

CELLULAR_SERVICE_DOMAINS: dict[str, tuple[str, ...]] = {
    "alerts": ("ntfy.sh", "api.telegram.org", "discord.com", "discordapp.com"),
    "wireguard": (),  # UDP WireGuard endpoints bypass HTTP proxy; keep HTTP allowlist minimal
    "tailscale": (
        "controlplane.tailscale.com",
        "login.tailscale.com",
        "log.tailscale.io",
        "*.tailscale.com",
    ),
    "homeassistant_notify": (
        "mobile-apps.home-assistant.io",
        "alerts.home-assistant.io",
    ),
}

# Bulk-bandwidth registries & update mirrors explicitly blocked while on metered cellular failover.
CELLULAR_BLOCKED_DOMAINS: tuple[str, ...] = (
    "registry-1.docker.io",
    "auth.docker.io",
    "production.cloudflare.docker.com",
    "*.docker.io",
    "*.docker.com",
    "ghcr.io",
    "quay.io",
    "gcr.io",
    "*.gcr.io",
    "lscr.io",
    "github.com",
    "*.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "api.github.com",
    "deb.debian.org",
    "security.debian.org",
    "packages-cf.termux.dev",
    "pypi.org",
    "files.pythonhosted.org",
)

_IFACE_SAFE_RE = re.compile(r"^[a-zA-Z0-9._-]{1,15}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
MAX_WAN_EVENTS = 60
STATE_FILENAME = "wan_failover_state.json"
_MAX_STATE_BYTES = 512 * 1024
_MAX_RATE_SEC = 300.0  # a longer pause between two samples is a gap or a clock that was set, not traffic
# Network Guard settings that the emergency policy replaces, and that come back afterwards.
_GUARD_FIELDS: tuple[str, ...] = (
    "enabled", "mode", "allowed_domains", "blocked_domains", "allowed_ports", "block_private_ips",
    "inject_proxy_env", "max_requests_per_min_per_node",
)

ProbeFn = Callable[[str, float], bool]
SocketCallFn = Callable[[str, dict[str, Any], float], dict[str, Any]]
ByteReaderFn = Callable[[str], Optional[tuple[int, int]]]  # evaluated at import: no `X | None` on 3.9
ApplyNetguardFn = Callable[[dict[str, Any], bool], Any]


def _parse_int(value: Any, default: int, field_name: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    return int(value)


def _parse_float(value: Any, default: float, field_name: str) -> float:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a number")
    return float(value)


def parse_probe_target(raw: str) -> tuple[str, int]:
    """Parse and validate a `host:port` TCP probe target (supports IPv4, hostname, or `[IPv6]:port`)."""
    clean = str(raw or "").strip()
    if not clean or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in clean):
        raise ValueError(f"Invalid probe target: {raw!r}")
    if clean.startswith("["):
        end = clean.find("]")
        if end == -1 or end + 1 >= len(clean) or clean[end + 1] != ":":
            raise ValueError(f"Invalid IPv6 probe target (expected [host]:port): {raw!r}")
        host = clean[1:end].strip()
        port_s = clean[end + 2 :].strip()
    else:
        if ":" not in clean:
            raise ValueError(f"Probe target must be formatted as host:port (got {raw!r})")
        host, port_s = clean.rsplit(":", 1)
        host = host.strip()
        port_s = port_s.strip()
    if not host or not _HOST_RE.fullmatch(host) or not port_s.isdigit():
        raise ValueError(f"Invalid probe target host/port: {raw!r}")
    port = int(port_s)
    if not (1 <= port <= 65535):
        raise ValueError(f"Probe target port out of range (1..65535): {raw!r}")
    return host, port


def _default_tcp_probe(target: str, timeout_sec: float, cellular_ip: str = "") -> bool:
    """True when `target` answers, but not over the SIM phone (whose cable has `cellular_ip` on this end)."""
    host, port = parse_probe_target(target)
    try:
        with socket.create_connection((host, port), timeout=max(0.5, float(timeout_sec))) as sock:
            return not cellular_ip or sock.getsockname()[0] != cellular_ip
    except OSError:
        return False


def _guard_settings(gateway: Any) -> dict[str, Any]:
    out = {name: getattr(gateway, name) for name in _GUARD_FIELDS}
    return {name: list(value) if isinstance(value, list) else value for name, value in out.items()}


def _policy_settings(policy: dict[str, Any]) -> dict[str, Any]:
    """The Network Guard settings of an emergency policy."""
    return {
        "enabled": bool(policy.get("enabled", True)),
        "mode": str(policy.get("mode") or "allowlist"),
        "allowed_domains": list(policy.get("allowed_domains") or []),
        "blocked_domains": list(policy.get("blocked_domains") or []),
        "allowed_ports": list(policy.get("allowed_ports") or [443]),
        "block_private_ips": bool(policy.get("block_private_ips", True)),
        "inject_proxy_env": bool(policy.get("inject_proxy_env", True)),
        "max_requests_per_min_per_node": int(policy.get("max_requests_per_min_per_node") or 30),
    }


def build_cellular_netguard_policy(
    allowed_cellular_services: list[str] | tuple[str, ...] | None = None,
    *,
    alert_domains: list[str] | tuple[str, ...] | None = None,
    cap_exceeded: bool = False,
) -> dict[str, Any]:
    """Build a strict Tab 5 Network Guard allowlist profile for metered cellular failover.

    Explicitly blocks Docker pulls and `pc auto-update` domains while permitting ONLY
    `alerts`, `wireguard`, `tailscale`, and `homeassistant_notify` (or `block_all` if
    the cellular data cap has been exceeded).
    """
    raw_svcs = list(allowed_cellular_services) if allowed_cellular_services is not None else list(DEFAULT_ALLOWED_CELLULAR_SERVICES)
    services: list[str] = []
    for item in raw_svcs:
        s = str(item or "").strip().lower()
        if s and s not in services:
            services.append(s)

    allowed_domains: list[str] = []
    for svc in services:
        for dom in CELLULAR_SERVICE_DOMAINS.get(svc, ()):
            if dom not in allowed_domains:
                allowed_domains.append(dom)

    if alert_domains:
        for raw_dom in alert_domains:
            dom = str(raw_dom or "").strip().lower().rstrip(".")
            if dom and dom not in allowed_domains and dom not in CELLULAR_BLOCKED_DOMAINS:
                allowed_domains.append(dom)

    if cap_exceeded:
        return {
            "profile_name": "cellular_cap_lockdown",
            "enabled": True,
            "mode": "block_all",
            "allowed_domains": [],
            "blocked_domains": list(CELLULAR_BLOCKED_DOMAINS),
            "allowed_ports": [443],
            "block_private_ips": True,
            "inject_proxy_env": True,
            "max_requests_per_min_per_node": 10,
            "block_docker_pulls": True,
            "block_auto_update": True,
            "allowed_services": [],
            "non_critical_suspended": True,
        }

    return {
        "profile_name": "cellular_emergency",
        "enabled": True,
        "mode": "allowlist",
        "allowed_domains": allowed_domains,
        "blocked_domains": list(CELLULAR_BLOCKED_DOMAINS),
        "allowed_ports": [443],
        "block_private_ips": True,
        "inject_proxy_env": True,
        "max_requests_per_min_per_node": 30,
        "block_docker_pulls": True,
        "block_auto_update": True,
        "allowed_services": services,
        "non_critical_suspended": False,
    }


def generate_wan_failover_setup_script(
    sim_node_id: str,
    iface: str,
    gateway_ip: str,
    *,
    metric: int = 600,
    socket_path: str = DEFAULT_USB_RECOVER_SOCKET,
) -> str:
    """Generate an explicit opt-in POSIX setup script for scoped cellular WAN fallback routing."""
    clean_nid = validate_node_id(sim_node_id)
    clean_iface = str(iface or "").strip()
    if not _IFACE_SAFE_RE.fullmatch(clean_iface):
        raise ValueError(f"Invalid USB interface name: {iface!r}")
    try:
        gw = ipaddress.IPv4Address(str(gateway_ip or "").strip())
    except ValueError as exc:
        raise ValueError(f"Invalid cellular USB gateway IPv4 address: {gateway_ip!r}") from exc
    m = _parse_int(metric, 600, "metric")
    if not (100 <= m <= 65000):
        raise ValueError("fallback_metric must be between 100 and 65000")
    sp = str(socket_path or DEFAULT_USB_RECOVER_SOCKET).strip()
    if not sp.startswith("/") or ".." in sp.split("/") or any(c in sp for c in "\x00\n\r'\""):
        raise ValueError(f"Invalid socket_path: {socket_path!r}")

    return f"""#!/bin/sh
# PhoneCluster Opt-In Cellular Emergency WAN Failover Setup
# Scoped strictly to SIM node '{clean_nid}' via USB interface '{clean_iface}' (metric {m}).
# Run explicitly as root only if you want to enable/verify high-metric cellular fallback routing.
set -eu

SIM_NODE_ID='{clean_nid}'
USB_IFACE='{clean_iface}'
USB_GATEWAY='{gw}'
FALLBACK_METRIC='{m}'
RECOVER_SOCKET='{sp}'

usage() {{
  printf 'Usage: %s [enable|disable|status]\\n' "$0" >&2
}}

ACTION="${{1:-status}}"
case "$ACTION" in
  enable)
    ip route replace default via "$USB_GATEWAY" dev "$USB_IFACE" metric "$FALLBACK_METRIC"
    printf 'Enabled cellular fallback route via %s (%s) metric %s for %s\\n' \\
      "$USB_GATEWAY" "$USB_IFACE" "$FALLBACK_METRIC" "$SIM_NODE_ID"
    ;;
  disable)
    ip route del default via "$USB_GATEWAY" dev "$USB_IFACE" metric "$FALLBACK_METRIC" 2>/dev/null || true
    printf 'Disabled cellular fallback route on %s (metric %s) for %s\\n' \\
      "$USB_IFACE" "$FALLBACK_METRIC" "$SIM_NODE_ID"
    ;;
  status)
    printf 'SIM node: %s | iface: %s | gateway: %s | metric: %s | socket: %s\\n' \\
      "$SIM_NODE_ID" "$USB_IFACE" "$USB_GATEWAY" "$FALLBACK_METRIC" "$RECOVER_SOCKET"
    ip -4 route show default || true
    ;;
  *)
    usage
    exit 2
    ;;
esac
"""


@dataclass
class WanFailoverConfig:
    """Opt-in cellular emergency WAN failover configuration."""

    enabled: bool = False
    sim_node_id: str = ""
    probe_targets: list[str] = field(default_factory=lambda: list(DEFAULT_PROBE_TARGETS))
    fail_threshold: int = 3
    recover_threshold: int = 3
    probe_timeout_sec: float = 3.0
    data_cap_mb: int = 500
    fallback_metric: int = 600
    socket_path: str = DEFAULT_USB_RECOVER_SOCKET
    allowed_cellular_services: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_CELLULAR_SERVICES))

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("wan_failover.enabled must be true or false")
        raw_nid = str(self.sim_node_id or "").strip()
        self.sim_node_id = validate_node_id(raw_nid) if raw_nid else ""

        if not isinstance(self.probe_targets, list):
            raise ValueError("wan_failover.probe_targets must be a list of host:port strings")
        cleaned_targets: list[str] = []
        for t in self.probe_targets:
            host, port = parse_probe_target(str(t))
            norm = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            if norm not in cleaned_targets:
                cleaned_targets.append(norm)
        self.probe_targets = cleaned_targets

        ft = _parse_int(self.fail_threshold, 3, "wan_failover.fail_threshold")
        if not (1 <= ft <= 30):
            raise ValueError("wan_failover.fail_threshold must be between 1 and 30")
        self.fail_threshold = ft

        rt = _parse_int(self.recover_threshold, 3, "wan_failover.recover_threshold")
        if not (1 <= rt <= 30):
            raise ValueError("wan_failover.recover_threshold must be between 1 and 30")
        self.recover_threshold = rt

        pt = _parse_float(self.probe_timeout_sec, 3.0, "wan_failover.probe_timeout_sec")
        if not (0.2 <= pt <= 30.0):
            raise ValueError("wan_failover.probe_timeout_sec must be between 0.2 and 30.0")
        self.probe_timeout_sec = pt

        cap = _parse_int(self.data_cap_mb, 500, "wan_failover.data_cap_mb")
        if not (1 <= cap <= 100000):
            raise ValueError("wan_failover.data_cap_mb must be between 1 and 100000")
        self.data_cap_mb = cap

        fm = _parse_int(self.fallback_metric, 600, "wan_failover.fallback_metric")
        if not (100 <= fm <= 65000):
            raise ValueError("wan_failover.fallback_metric must be between 100 and 65000")
        self.fallback_metric = fm

        if not isinstance(self.socket_path, str):
            raise ValueError("wan_failover.socket_path must be a string")
        sp = self.socket_path.strip() or DEFAULT_USB_RECOVER_SOCKET
        if not sp.startswith("/") or ".." in sp.split("/") or any(c in sp for c in "\x00\n\r"):
            raise ValueError(f"wan_failover.socket_path must be a clean absolute path: {sp!r}")
        self.socket_path = sp

        if not isinstance(self.allowed_cellular_services, list):
            raise ValueError("wan_failover.allowed_cellular_services must be a list")
        svcs: list[str] = []
        for s in self.allowed_cellular_services:
            clean_s = str(s or "").strip().lower()
            if clean_s and clean_s not in svcs:
                svcs.append(clean_s)
        self.allowed_cellular_services = svcs

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "WanFailoverConfig":
        if not isinstance(data, dict):
            return cls()
        raw_en = data.get("enabled", False)
        if not isinstance(raw_en, bool):
            raise ValueError("wan_failover.enabled must be true or false")
        raw_targets = data.get("probe_targets")
        targets = list(raw_targets) if isinstance(raw_targets, list) else list(DEFAULT_PROBE_TARGETS)
        raw_svcs = data.get("allowed_cellular_services")
        svcs = list(raw_svcs) if isinstance(raw_svcs, list) else list(DEFAULT_ALLOWED_CELLULAR_SERVICES)
        return cls(
            enabled=raw_en,
            sim_node_id=str(data.get("sim_node_id") or "").strip(),
            probe_targets=targets,
            fail_threshold=_parse_int(data.get("fail_threshold"), 3, "wan_failover.fail_threshold"),
            recover_threshold=_parse_int(data.get("recover_threshold"), 3, "wan_failover.recover_threshold"),
            probe_timeout_sec=_parse_float(data.get("probe_timeout_sec"), 3.0, "wan_failover.probe_timeout_sec"),
            data_cap_mb=_parse_int(data.get("data_cap_mb"), 500, "wan_failover.data_cap_mb"),
            fallback_metric=_parse_int(data.get("fallback_metric"), 600, "wan_failover.fallback_metric"),
            socket_path=str(data.get("socket_path") or DEFAULT_USB_RECOVER_SOCKET),
            allowed_cellular_services=svcs,
        )


class WanFailoverController:
    """Anti-flap cellular WAN failover controller with socket route delegation and data caps."""

    def __init__(
        self,
        controller: Any,
        config: WanFailoverConfig | None = None,
        *,
        socket_call_fn: SocketCallFn | None = None,
        probe_fn: ProbeFn | None = None,
        byte_reader_fn: ByteReaderFn | None = None,
        apply_netguard_fn: ApplyNetguardFn | None = None,
        state_path: Path | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.controller = controller
        self._config = config
        self._socket_call_fn = socket_call_fn or send_socket_recovery_request
        self._probe_fn = probe_fn or self._probe_primary
        self._byte_reader_fn = byte_reader_fn
        self._apply_netguard_fn = apply_netguard_fn
        self._state_path = Path(state_path) if state_path is not None else None
        self._now_fn = now_fn or time.time

        self._lock = threading.RLock()
        self._state: str = "primary"  # "primary" | "cellular_failover" | "cellular_cap_exceeded"
        self._consecutive_failures: int = 0
        self._consecutive_recoveries: int = 0
        self._cellular_bytes_used: int = 0
        self._last_byte_sample: tuple[int, int] | None = None
        self._last_byte_ts: float = 0.0
        self._cap_exceeded: bool = False
        self._auto_update_paused: bool = False
        self._active_netguard_policy: dict[str, Any] | None = None
        self._saved_gateway_snapshot: dict[str, Any] | None = None
        self._applied_settings: list[dict[str, Any]] = []  # of the emergency policies of this failover
        self._policy_gateway: Any = None  # the settings object that has the policy, and its config
        self._policy_config: Any = None
        self._state_loaded = False
        self._route_unsure = False  # taken over from the state file: a reboot has removed the route
        self._bytes_saved = 0
        self._last_probe_results: dict[str, bool] = {}
        self._last_transition_ts: int = 0
        self._last_tick_ts: int = 0
        self._events: list[dict[str, Any]] = []

    def _get_config(self) -> WanFailoverConfig:
        if self._config is not None:
            return self._config
        lock = getattr(self.controller, "config_lock", None)
        if lock is not None:
            with lock:
                cfg = getattr(self.controller.config, "wan_failover", None)
        else:
            cfg = getattr(getattr(self.controller, "config", None), "wan_failover", None)
        if isinstance(cfg, WanFailoverConfig):
            return cfg
        if isinstance(cfg, dict):
            return WanFailoverConfig.from_dict(cfg)
        return WanFailoverConfig()

    def _probe_primary(self, target: str, timeout_sec: float) -> bool:
        cellular_ip = ""
        try:
            node = self.controller.config.get_node(self._get_config().sim_node_id)
            cellular_ip = node_usb_subnet_info(node, fallback_index=1)[2]
        except Exception:
            pass
        return _default_tcp_probe(target, timeout_sec, cellular_ip)

    def is_auto_update_blocked(self) -> bool:
        """Return True while on metered cellular failover so `AutoUpdateEngine` pauses updates."""
        with self._lock:
            return bool(self._auto_update_paused)

    def _extract_alert_domains(self) -> list[str]:
        cfg_obj = getattr(self.controller, "config", None)
        alerts_cfg = getattr(cfg_obj, "alerts", None) if cfg_obj is not None else None
        if alerts_cfg is None:
            return []
        domains: list[str] = []
        for field_name in ("ntfy_url", "discord_webhook_url", "webhook_url", "deadman_ping_url"):
            raw_u = str(getattr(alerts_cfg, field_name, "") or "").strip()
            if not raw_u:
                continue
            try:
                host = (urllib.parse.urlsplit(raw_u).hostname or "").strip().lower().rstrip(".")
                if host and host not in domains:
                    domains.append(host)
            except ValueError:
                continue
        return domains

    def _resolve_sim_node_metadata(self, sim_node_id: str) -> tuple[str, str]:
        """Resolve `(serial, pinned_iface)` for `sim_node_id` from controller config if present."""
        cfg_obj = getattr(self.controller, "config", None)
        if cfg_obj is None or not sim_node_id:
            return "", ""
        lock = getattr(self.controller, "config_lock", None)
        node = None
        try:
            if lock is not None:
                with lock:
                    node = cfg_obj.get_node(sim_node_id)
            else:
                node = cfg_obj.get_node(sim_node_id)
        except Exception:
            node = None
        if node is None:
            return "", ""
        serial = ""
        try:
            raw_s = node_usb_serial(node)
            if raw_s:
                serial = validate_usb_pin_serial(raw_s)
        except Exception:
            serial = ""
        iface = ""
        try:
            _pref, idx, _host_ip, _phone_ip = node_usb_subnet_info(node, fallback_index=1)
            iface = node_pinned_iface(node, idx)
        except Exception:
            iface = ""
        return serial, iface

    def _apply_netguard(self, policy: dict[str, Any], *, active: bool) -> dict[str, Any]:
        if self._apply_netguard_fn is not None:
            try:
                res = self._apply_netguard_fn(dict(policy), active)
                return {"ok": True, "result": res}
            except Exception as exc:
                LOG.warning("apply_netguard_fn failed: %s", exc)
                return {"ok": False, "error": str(exc)}

        cfg_obj = getattr(self.controller, "config", None)
        gw = getattr(cfg_obj, "gateway", None) if cfg_obj is not None else None
        if gw is None:
            return {"ok": True, "applied": False, "detail": "controller.config.gateway unavailable"}

        lock = getattr(self.controller, "config_lock", None)

        def _mutate() -> None:
            if active:
                settings = _policy_settings(policy)
                if self._saved_gateway_snapshot is None:
                    self._saved_gateway_snapshot = _guard_settings(gw)
                if settings not in self._applied_settings:
                    self._applied_settings.append(settings)
                self._policy_gateway, self._policy_config = gw, cfg_obj
            else:
                settings = self._saved_gateway_snapshot or {}
                self._saved_gateway_snapshot = self._policy_gateway = self._policy_config = None
            for name, value in settings.items():
                setattr(gw, name, list(value) if isinstance(value, list) else value)

        if lock is not None:
            with lock:
                _mutate()
        else:
            _mutate()
        return {"ok": True, "applied": True, "mode": gw.mode}

    def _own_guard_settings(self, gateway: Any) -> dict[str, Any]:
        """The owner's Network Guard settings: whatever in `gateway` does not come from an emergency policy."""
        saved = self._saved_gateway_snapshot or {}
        return {
            name: saved[name] if name in saved and any(p[name] == value for p in self._applied_settings) else value
            for name, value in _guard_settings(gateway).items()
        }

    def _follow_config_locked(self) -> None:
        """During a failover the Network Guard settings may be replaced: by a reload, or by the owner's edit."""
        cfg_obj = getattr(self.controller, "config", None)
        gw = getattr(cfg_obj, "gateway", None)
        if gw is None or gw is self._policy_gateway or not self._active_netguard_policy or self._apply_netguard_fn:
            return
        self._saved_gateway_snapshot = self._own_guard_settings(gw)
        if cfg_obj is self._policy_config:
            self._policy_gateway = gw  # changed in the dashboard: stays in force
        else:
            self._apply_netguard(self._active_netguard_policy, active=True)
        self._persist_transition_state_locked()

    def _load_state_locked(self) -> None:
        """Carry on with a failover that a restart or a power cut interrupted.

        The config on disk may have been saved meanwhile, with the emergency policy in it. Only the state
        file then still knows the owner's own Network Guard settings.
        """
        if self._state_loaded:
            return
        if self._state_path is None:
            if getattr(self.controller, "reliability_daemon", False) is not True:
                return  # a `pc` command, not the Master itself
            self._state_path = Path.home() / ".phonecluster" / STATE_FILENAME
        self._state_loaded = True
        try:
            if self._state_path.stat().st_size > _MAX_STATE_BYTES:
                raise ValueError("file too large")
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
            state = data["state"]
            if state not in {"primary", "cellular_failover", "cellular_cap_exceeded"}:
                raise ValueError("unknown state")
            applied = [_policy_settings(p) for p in data.get("applied_settings") or []]
            saved = data.get("saved_gateway")
            if saved is not None:
                clean = _guard_settings(GatewayConfig.from_dict(saved))
                saved = {name: clean[name] for name in _GUARD_FIELDS if name in saved}
            used = max(0, int(data.get("cellular_bytes_used") or 0))
            events = [e for e in data.get("events") or [] if isinstance(e, dict)]
            changed_at = int(data.get("last_transition_ts") or 0)
        except FileNotFoundError:
            return
        except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError) as exc:
            LOG.warning("Ignoring the unreadable WAN failover state in %s: %s", self._state_path, exc)
            return
        self._events, self._last_transition_ts = events, changed_at
        self._applied_settings, self._saved_gateway_snapshot = applied, saved
        gw = getattr(getattr(self.controller, "config", None), "gateway", None)
        if state == "primary":
            # Over, but the config on disk can still be the one that was saved during the failover.
            if gw is not None and any(
                all(getattr(gw, n) == p[n] for n in ("mode", "allowed_domains", "blocked_domains")) for p in applied
            ):
                self._saved_gateway_snapshot = self._own_guard_settings(gw)
                self._apply_netguard({}, active=False)
            self._saved_gateway_snapshot = None
            return
        cfg = self._get_config()
        self._state = state
        self._cap_exceeded = state == "cellular_cap_exceeded"
        self._auto_update_paused = True
        self._route_unsure = True
        self._cellular_bytes_used = self._bytes_saved = used
        self._active_netguard_policy = build_cellular_netguard_policy(
            cfg.allowed_cellular_services, alert_domains=self._extract_alert_domains(), cap_exceeded=self._cap_exceeded,
        )
        LOG.info("Cellular WAN failover was active before the restart: carrying on with it")

    def _route_payload(self, action: str, cfg: WanFailoverConfig) -> dict[str, Any]:
        serial, iface = self._resolve_sim_node_metadata(cfg.sim_node_id)
        return {"action": action, "node_id": cfg.sim_node_id, "serial": serial, "iface": iface,
                "metric": cfg.fallback_metric}

    def _end_failover_locked(self, ts: float, detail: str) -> str:
        prev, self._state = self._state, "primary"
        self._consecutive_failures = self._consecutive_recoveries = 0
        self._cap_exceeded = self._auto_update_paused = self._route_unsure = False
        self._active_netguard_policy = None
        saved = self._saved_gateway_snapshot
        self._apply_netguard({}, active=False)
        self._record_event_locked(ts, prev, "primary", detail, saved_gateway=saved)
        return f"{prev}->primary"

    def _read_sim_bytes(
        self,
        sim_node_id: str,
        snapshots: list[Any] | None,
        *,
        ts: float,
    ) -> int:
        """Read incremental cellular bytes (RX+TX) since previous sample and return added bytes."""
        sample: tuple[int, int] | None = None
        if self._byte_reader_fn is not None:
            try:
                raw = self._byte_reader_fn(sim_node_id)
                if raw is not None and len(raw) == 2:
                    sample = (max(0, int(raw[0])), max(0, int(raw[1])))
            except Exception as exc:
                LOG.warning("WAN byte_reader_fn error for %s: %s", sim_node_id, exc)

        if sample is None and snapshots:
            for snap in snapshots:
                node = getattr(snap, "node", None)
                if node is None or getattr(node, "id", "") != sim_node_id:
                    continue
                health = getattr(snap, "health", None)
                if not isinstance(health, dict):
                    continue
                rx_raw = health.get("cellular_rx_bytes", health.get("net_rx_bytes"))
                tx_raw = health.get("cellular_tx_bytes", health.get("net_tx_bytes"))
                if isinstance(rx_raw, int) and not isinstance(rx_raw, bool) and isinstance(tx_raw, int) and not isinstance(tx_raw, bool):
                    sample = (max(0, rx_raw), max(0, tx_raw))
                    break
                # Fallback estimate from net_rx_kbps / net_tx_kbps if cumulative counters are absent
                rx_kbps = health.get("net_rx_kbps")
                tx_kbps = health.get("net_tx_kbps")
                if isinstance(rx_kbps, (int, float)) and isinstance(tx_kbps, (int, float)):
                    dt = min(_MAX_RATE_SEC, max(0.0, ts - self._last_byte_ts)) if self._last_byte_ts > 0.0 else 0.0
                    self._last_byte_ts = ts
                    est = int(max(0.0, (float(rx_kbps) + float(tx_kbps)) * 1024.0 * dt))
                    return est

        if sample is None:
            return 0

        prev = self._last_byte_sample
        self._last_byte_sample = sample
        self._last_byte_ts = ts
        if prev is None:
            return 0
        delta_rx = max(0, sample[0] - prev[0]) if sample[0] >= prev[0] else sample[0]
        delta_tx = max(0, sample[1] - prev[1]) if sample[1] >= prev[1] else sample[1]
        return delta_rx + delta_tx

    def _dispatch_alert(
        self,
        event_key: str,
        title: str,
        message: str,
        *,
        severity: str,
        node_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        alerts_mgr = getattr(self.controller, "alerts", None)
        if alerts_mgr is None:
            return
        try:
            alerts_mgr.dispatch(
                event_key,
                title,
                message,
                severity=severity,
                node_id=node_id,
                metadata=metadata or {},
                bypass_cooldown=True,
            )
        except TypeError:
            try:
                alerts_mgr.dispatch(event_key, title, message, severity=severity, node_id=node_id, metadata=metadata or {})
            except Exception as exc:
                LOG.warning("WAN failover alert dispatch failed: %s", exc)
        except Exception as exc:
            LOG.warning("WAN failover alert dispatch failed: %s", exc)

    def _persist_transition_state_locked(self, saved_gateway: dict[str, Any] | None = None) -> None:
        if self._state_path is None:
            return
        self._bytes_saved = self._cellular_bytes_used
        payload = {
            "state": self._state,
            "last_transition_ts": self._last_transition_ts,
            "cellular_bytes_used": self._cellular_bytes_used,
            "cap_exceeded": self._cap_exceeded,
            "auto_update_paused": self._auto_update_paused,
            "saved_gateway": saved_gateway or self._saved_gateway_snapshot,
            "applied_settings": self._applied_settings,
            "events": list(self._events[-20:]),
        }
        try:
            ensure_secure_dir(self._state_path.parent)
            _atomic_write_bytes(
                self._state_path,
                (json.dumps(payload, indent=2) + "\n").encode("utf-8"),
                mode=0o600,
            )
        except OSError as exc:
            LOG.warning("Failed persisting WAN failover state: %s", exc)

    def _record_event_locked(
        self, ts: float, from_state: str, to_state: str, detail: str, *, saved_gateway: dict[str, Any] | None = None,
    ) -> None:
        self._last_transition_ts = int(ts)
        self._events.append(
            {
                "ts": int(ts),
                "from_state": from_state,
                "to_state": to_state,
                "detail": detail,
                "cellular_mb_used": round(self._cellular_bytes_used / (1024.0 * 1024.0), 2),
            }
        )
        self._events = self._events[-MAX_WAN_EVENTS:]
        self._persist_transition_state_locked(saved_gateway)

    def anything_to_do(self) -> bool:
        """Whether a health round needs `tick`: the feature is on, or was switched off while it was in use."""
        if self._get_config().enabled:
            return True
        with self._lock:
            self._load_state_locked()
            return self._state != "primary"

    def tick(
        self,
        *,
        probe_fn: ProbeFn | None = None,
        snapshots: list[Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Execute one non-blocking WAN health probe & anti-flap cellular failover evaluation."""
        ts = float(self._now_fn() if now is None else now)
        cfg = self._get_config()
        with self._lock:
            self._load_state_locked()
            if not cfg.enabled:
                ended = None
                if self._state != "primary":  # switched off during a failover
                    self._socket_call_fn(cfg.socket_path, self._route_payload("wan_route_disable", cfg), 15.0)
                    ended = self._end_failover_locked(ts, "WAN failover was switched off: Network Guard policy restored.")
                return {
                    "enabled": False,
                    "state": self._state,
                    "transition": ended,
                }
            if self._state != "primary":
                self._follow_config_locked()

        # Enforce >= 2 independent target hosts to prevent single-endpoint outage false failover
        independent_hosts: dict[str, str] = {}
        for target in cfg.probe_targets:
            host, _port = parse_probe_target(target)
            independent_hosts.setdefault(host.lower(), target)
        if len(independent_hosts) < 2:
            return {
                "enabled": True,
                "ok": False,
                "state": self._state,
                "transition": None,
                "error": "At least 2 independent probe_targets are required for anti-flap WAN failover",
            }

        eff_probe = probe_fn or self._probe_fn

        def reachable(target: str) -> bool:
            try:
                return bool(eff_probe(target, cfg.probe_timeout_sec))
            except Exception:
                return False

        # Side by side: the Master's health round waits here, and without internet every probe times out.
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(cfg.probe_targets))) as pool:
            probe_results = dict(zip(cfg.probe_targets, pool.map(reachable, cfg.probe_targets)))

        succeeded_hosts = {
            parse_probe_target(t)[0].lower() for t, ok in probe_results.items() if ok
        }
        primary_ok = len(succeeded_hosts) >= 1
        primary_failed = len(succeeded_hosts) == 0

        transition: str | None = None
        route_response: dict[str, Any] | None = None
        cap_bytes = cfg.data_cap_mb * 1024 * 1024

        with self._lock:
            self._last_tick_ts = int(ts)
            self._last_probe_results = dict(probe_results)

            if self._state == "primary":
                if primary_failed:
                    self._consecutive_failures += 1
                    self._consecutive_recoveries = 0
                    if self._consecutive_failures >= cfg.fail_threshold:
                        if not cfg.sim_node_id:
                            return {
                                "enabled": True,
                                "ok": False,
                                "state": self._state,
                                "transition": None,
                                "probe_results": probe_results,
                                "consecutive_failures": self._consecutive_failures,
                                "error": "wan_failover.sim_node_id is not configured",
                            }
                        req_payload = self._route_payload("wan_route_enable", cfg)
                        route_response = self._socket_call_fn(cfg.socket_path, req_payload, 15.0)
                        if route_response.get("ok"):
                            prev = self._state
                            self._state = "cellular_failover"
                            self._consecutive_recoveries = 0
                            self._cellular_bytes_used = 0
                            self._last_byte_sample = None
                            self._last_byte_ts = ts
                            self._cap_exceeded = False
                            self._auto_update_paused = True
                            # Prime baseline cellular byte counter
                            self._read_sim_bytes(cfg.sim_node_id, snapshots, ts=ts)
                            policy = build_cellular_netguard_policy(
                                cfg.allowed_cellular_services,
                                alert_domains=self._extract_alert_domains(),
                                cap_exceeded=False,
                            )
                            self._active_netguard_policy = policy
                            self._applied_settings = []
                            self._route_unsure = False
                            self._apply_netguard(policy, active=True)
                            transition = f"{prev}->cellular_failover"
                            detail = (
                                f"Primary WAN failed {self._consecutive_failures} consecutive probes across "
                                f"{len(independent_hosts)} independent targets. Activated metric-{cfg.fallback_metric} "
                                f"cellular fallback via '{cfg.sim_node_id}' and locked Network Guard to cellular allowlist."
                            )
                            self._record_event_locked(ts, prev, "cellular_failover", detail)
                            self._dispatch_alert(
                                "wan:failover",
                                "Emergency Cellular WAN Failover ACTIVE",
                                detail,
                                severity="critical",
                                node_id=cfg.sim_node_id,
                                metadata={
                                    "state": "cellular_failover",
                                    "sim_node_id": cfg.sim_node_id,
                                    "metric": cfg.fallback_metric,
                                    "data_cap_mb": cfg.data_cap_mb,
                                    "allowed_services": cfg.allowed_cellular_services,
                                },
                            )
                        else:
                            return {
                                "enabled": True,
                                "ok": False,
                                "state": self._state,
                                "transition": None,
                                "probe_results": probe_results,
                                "consecutive_failures": self._consecutive_failures,
                                "route_response": route_response,
                                "error": str(route_response.get("error") or "wan_route_enable socket request failed"),
                            }
                else:
                    self._consecutive_failures = 0
            else:
                # Currently in cellular_failover or cellular_cap_exceeded
                added_bytes = self._read_sim_bytes(cfg.sim_node_id, snapshots, ts=ts)
                if added_bytes > 0:
                    self._cellular_bytes_used += added_bytes
                    if self._cellular_bytes_used - self._bytes_saved >= cap_bytes // 100:
                        self._persist_transition_state_locked()
                if primary_failed and self._route_unsure:
                    route_response = self._socket_call_fn(
                        cfg.socket_path, self._route_payload("wan_route_enable", cfg), 15.0)
                    self._route_unsure = not route_response.get("ok")

                if (not self._cap_exceeded) and self._cellular_bytes_used >= cap_bytes:
                    prev = self._state
                    self._cap_exceeded = True
                    self._state = "cellular_cap_exceeded"
                    cap_policy = build_cellular_netguard_policy(
                        cfg.allowed_cellular_services,
                        cap_exceeded=True,
                    )
                    self._active_netguard_policy = cap_policy
                    self._apply_netguard(cap_policy, active=True)
                    transition = f"{prev}->cellular_cap_exceeded"
                    used_mb = round(self._cellular_bytes_used / (1024.0 * 1024.0), 2)
                    detail = (
                        f"Cellular failover data cap reached on '{cfg.sim_node_id}': "
                        f"{used_mb} MB >= {cfg.data_cap_mb} MB. Suspending non-critical traffic (block_all)."
                    )
                    self._record_event_locked(ts, prev, "cellular_cap_exceeded", detail)
                    self._dispatch_alert(
                        "wan:failover",
                        "Cellular Failover Data Cap REACHED",
                        detail,
                        severity="critical",
                        node_id=cfg.sim_node_id,
                        metadata={
                            "state": "cellular_cap_exceeded",
                            "cellular_mb_used": used_mb,
                            "data_cap_mb": cfg.data_cap_mb,
                        },
                    )

                if primary_ok:
                    self._consecutive_recoveries += 1
                    self._consecutive_failures = 0
                    if self._consecutive_recoveries >= cfg.recover_threshold:
                        req_payload = self._route_payload("wan_route_disable", cfg)
                        route_response = self._socket_call_fn(cfg.socket_path, req_payload, 15.0)
                        # Already gone after a reboot or when the phone was unplugged: nothing left to remove.
                        gone = any(t in str(route_response.get("error")) for t in ("No such process", "Cannot find device"))
                        if route_response.get("ok") or gone:
                            used_mb = round(self._cellular_bytes_used / (1024.0 * 1024.0), 2)
                            detail = (
                                f"Primary WAN recovered for {cfg.recover_threshold} consecutive probes. "
                                f"Disabled cellular fallback route on '{cfg.sim_node_id}' "
                                f"(session usage: {used_mb} MB) and restored Network Guard policy."
                            )
                            transition = self._end_failover_locked(ts, detail)
                            self._dispatch_alert(
                                "wan:failover",
                                "Primary WAN Restored — Cellular Failover Ended",
                                detail,
                                severity="info",
                                node_id=cfg.sim_node_id,
                                metadata={
                                    "state": "primary",
                                    "sim_node_id": cfg.sim_node_id,
                                    "cellular_mb_used": used_mb,
                                },
                            )
                else:
                    self._consecutive_recoveries = 0

            used_mb_now = round(self._cellular_bytes_used / (1024.0 * 1024.0), 2)
            return {
                "enabled": True,
                "ok": True,
                "state": self._state,
                "transition": transition,
                "probe_results": probe_results,
                "independent_target_count": len(independent_hosts),
                "consecutive_failures": self._consecutive_failures,
                "consecutive_recoveries": self._consecutive_recoveries,
                "cellular_bytes_used": self._cellular_bytes_used,
                "cellular_mb_used": used_mb_now,
                "data_cap_mb": cfg.data_cap_mb,
                "cap_exceeded": self._cap_exceeded,
                "auto_update_paused": self._auto_update_paused,
                "netguard_policy": dict(self._active_netguard_policy) if self._active_netguard_policy else None,
                "route_response": route_response,
                "evaluated_at": int(ts),
            }

    def status(self) -> dict[str, Any]:
        """Return live WAN failover state, streaks, cellular usage, and active Network Guard policy."""
        cfg = self._get_config()
        with self._lock:
            return {
                "enabled": bool(cfg.enabled),
                "config": cfg.to_dict(),
                "state": self._state,
                "consecutive_failures": self._consecutive_failures,
                "consecutive_recoveries": self._consecutive_recoveries,
                "cellular_bytes_used": self._cellular_bytes_used,
                "cellular_mb_used": round(self._cellular_bytes_used / (1024.0 * 1024.0), 2),
                "data_cap_mb": cfg.data_cap_mb,
                "cap_exceeded": self._cap_exceeded,
                "auto_update_paused": self._auto_update_paused,
                "active_netguard_policy": dict(self._active_netguard_policy) if self._active_netguard_policy else None,
                "last_probe_results": dict(self._last_probe_results),
                "last_tick_ts": self._last_tick_ts,
                "last_transition_ts": self._last_transition_ts,
                "events": list(reversed(self._events[-20:])),
            }
