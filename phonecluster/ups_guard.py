"""What the cluster does in a power cut, on the Master and on each phone (Python stdlib only).

Phones have a battery, so they outlive the router and often the Master. The guard uses that time:

- Master (`ClusterUpsGuard`): sees a power cut when most monitored phones discharge at once, or when
  the Master's own charger or a network UPS (NUT) says so. It ignores phones the charge loop switched
  off and machines without a battery. After a short grace period it pauses heavy apps, then the other
  non-critical ones as each phone's own battery sinks, and stops everything cleanly near empty.
- Phone (`WorkerAutonomousPowerGuard`): when the Master is gone and the battery is nearly empty, the
  phone stops its apps itself.
- Afterwards the paused apps start again, databases first. The phone remembers what was paused, so
  this works even if every device ran empty in between.

Poll counters stay in memory; the state file is written only when something changes (SD card wear).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import socket
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .battery_guard import extract_battery_details
from .state_vault import _atomic_write_bytes, ensure_secure_dir

LOG = logging.getLogger("phonecluster.ups_guard")

DEFAULT_CRITICAL_APPS: tuple[str, ...] = ("homestack", "adguard-home", "vaultwarden")

# Stateful/database workloads prioritized for graceful flush/stop at the critical battery floor.
STATEFUL_DATABASE_APPS: frozenset[str] = frozenset(
    {
        "postgres-db",
        "redis-cache",
        "homeassistant",
        "mosquitto",
        "vaultwarden",
        "devops-forgejo",
        "memos-notes",
        "linkding-bookmarks",
        "spoolman",
        "homebox",
        "zigbee2mqtt",
        "syncthing",
        "uptime-kuma",
        "grafana",
        "prometheus",
        "nextcloud",
    }
)

_NON_PHONE_ARCHES = frozenset({"x86_64", "amd64", "i386", "i686"})
_NON_PHONE_TAGS = frozenset({"amd64", "x86_64", "sbc", "raspberry-pi", "master-sbc", "no-battery"})
_USB_PHONE_TAGS = frozenset({"usb", "usb-hub", "usb-mode:adb", "usb-mode:rndis", "usb-mode:ncm", "phone", "battery-ups"})

MAX_UPS_EVENTS = 60
MAX_OUTAGES = 20
STATE_FILENAME = "ups_state.json"
RETRY_SEC = 60.0
SETTLE_SEC = 600.0  # after a power cut, phones boot and reconnect for a while before failover may act


def _parse_int(value: Any, default: int, field_name: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    return int(value)


_INT_RANGES: tuple[tuple[str, int, int], ...] = (
    ("blackout_share_pct", 1, 100),
    ("grace_sec", 0, 3600),
    ("shed_start_pct", 1, 100),
    ("resume_min_pct", 0, 95),
    ("resume_stagger_sec", 0, 120),
)


@dataclass
class UpsGuardConfig:
    """Configuration for Master blackout detection & Worker autonomous power guard (opt-in)."""

    enabled: bool = False
    min_usb_nodes_for_blackout: int = 1
    debounce_polls: int = 2
    critical_apps: list[str] = field(default_factory=lambda: list(DEFAULT_CRITICAL_APPS))
    shed_floor_pct: int = 15
    auto_resume_on_recovery: bool = True
    autonomous_shutdown_enabled: bool = False
    autonomous_master_timeout_sec: int = 300
    autonomous_shutdown_battery_pct: int = 12
    blackout_share_pct: int = 51  # share of monitored phones that must discharge: one loose cable is no power cut
    grace_sec: int = 60  # how long the power must be gone (or back) before anything is paused (or started)
    shed_start_pct: int = 60  # heavy apps pause at once; other non-critical ones below this battery level
    resume_min_pct: int = 20
    resume_stagger_sec: int = 3
    nut_ups: str = ""  # optional network UPS, e.g. ups@localhost (Network UPS Tools)

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("ups_guard.enabled must be true or false")
        if not isinstance(self.auto_resume_on_recovery, bool):
            raise ValueError("ups_guard.auto_resume_on_recovery must be true or false")
        if not isinstance(self.autonomous_shutdown_enabled, bool):
            raise ValueError("ups_guard.autonomous_shutdown_enabled must be true or false")

        min_nodes = _parse_int(self.min_usb_nodes_for_blackout, 1, "ups_guard.min_usb_nodes_for_blackout")
        if not (1 <= min_nodes <= 64):
            raise ValueError("ups_guard.min_usb_nodes_for_blackout must be between 1 and 64")
        self.min_usb_nodes_for_blackout = min_nodes

        deb = _parse_int(self.debounce_polls, 2, "ups_guard.debounce_polls")
        if not (1 <= deb <= 20):
            raise ValueError("ups_guard.debounce_polls must be between 1 and 20")
        self.debounce_polls = deb

        floor = _parse_int(self.shed_floor_pct, 15, "ups_guard.shed_floor_pct")
        if not (1 <= floor <= 95):
            raise ValueError("ups_guard.shed_floor_pct must be between 1 and 95")
        self.shed_floor_pct = floor

        timeout = _parse_int(self.autonomous_master_timeout_sec, 300, "ups_guard.autonomous_master_timeout_sec")
        if not (10 <= timeout <= 86400):
            raise ValueError("ups_guard.autonomous_master_timeout_sec must be between 10 and 86400")
        self.autonomous_master_timeout_sec = timeout

        auto_pct = _parse_int(self.autonomous_shutdown_battery_pct, 12, "ups_guard.autonomous_shutdown_battery_pct")
        if not (1 <= auto_pct <= 80):
            raise ValueError("ups_guard.autonomous_shutdown_battery_pct must be between 1 and 80")
        self.autonomous_shutdown_battery_pct = auto_pct

        for name, lo, hi in _INT_RANGES:
            val = _parse_int(getattr(self, name), 0, f"ups_guard.{name}")
            if not lo <= val <= hi:
                raise ValueError(f"ups_guard.{name} must be between {lo} and {hi}")
        if not isinstance(self.nut_ups, str):
            raise ValueError("ups_guard.nut_ups must be text")
        self.nut_ups = self.nut_ups.strip()
        if self.nut_ups:
            parse_nut_target(self.nut_ups)

        if not isinstance(self.critical_apps, list):
            raise ValueError("ups_guard.critical_apps must be a list of app names")
        cleaned: list[str] = []
        for item in self.critical_apps:
            name = str(item or "").strip()
            if name and name not in cleaned:
                cleaned.append(name)
        self.critical_apps = cleaned

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "UpsGuardConfig":
        if not isinstance(data, dict):
            return cls()
        raw_crit = data.get("critical_apps")
        crit = list(raw_crit) if isinstance(raw_crit, list) else list(DEFAULT_CRITICAL_APPS)
        return cls(
            enabled=bool(data.get("enabled", False))
            if isinstance(data.get("enabled", False), bool)
            else _raise_bool("ups_guard.enabled"),
            min_usb_nodes_for_blackout=_parse_int(
                data.get("min_usb_nodes_for_blackout"), 1, "ups_guard.min_usb_nodes_for_blackout"
            ),
            debounce_polls=_parse_int(data.get("debounce_polls"), 2, "ups_guard.debounce_polls"),
            critical_apps=crit,
            shed_floor_pct=_parse_int(data.get("shed_floor_pct"), 15, "ups_guard.shed_floor_pct"),
            auto_resume_on_recovery=bool(data.get("auto_resume_on_recovery", True))
            if isinstance(data.get("auto_resume_on_recovery", True), bool)
            else _raise_bool("ups_guard.auto_resume_on_recovery"),
            autonomous_shutdown_enabled=bool(data.get("autonomous_shutdown_enabled", data.get("enabled", False)))
            if isinstance(data.get("autonomous_shutdown_enabled", False), bool)
            else _raise_bool("ups_guard.autonomous_shutdown_enabled"),
            autonomous_master_timeout_sec=_parse_int(
                data.get("autonomous_master_timeout_sec"), 300, "ups_guard.autonomous_master_timeout_sec"
            ),
            autonomous_shutdown_battery_pct=_parse_int(
                data.get("autonomous_shutdown_battery_pct"), 12, "ups_guard.autonomous_shutdown_battery_pct"
            ),
            nut_ups=data.get("nut_ups") or "",
            **{name: _parse_int(data.get(name), getattr(cls, name), f"ups_guard.{name}") for name, _lo, _hi in _INT_RANGES},
        )

    @classmethod
    def merged(cls, current: dict[str, Any] | None, changes: dict[str, Any]) -> "UpsGuardConfig":
        """Apply a settings change. Switching the guard on also switches on the parts that make it whole."""
        out = {**(current if isinstance(current, dict) else {}), **changes}
        if changes.get("enabled") is True and not (current or {}).get("enabled"):
            for key in ("auto_resume_on_recovery", "autonomous_shutdown_enabled"):
                if key not in changes:
                    out[key] = True
        return cls.from_dict(out)


WORKER_CONFIG_KEYS = (
    "enabled", "auto_resume_on_recovery", "autonomous_shutdown_enabled", "autonomous_master_timeout_sec",
    "autonomous_shutdown_battery_pct", "resume_min_pct", "resume_stagger_sec",
)


def worker_config_digest(cfg: UpsGuardConfig) -> str:
    """Short fingerprint of the settings a phone acts on, reported in /health so the Master can compare."""
    raw = json.dumps([getattr(cfg, k) for k in WORKER_CONFIG_KEYS]).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12]


def _raise_bool(field_name: str) -> bool:
    raise ValueError(f"{field_name} must be true or false")


def _classify_ups_candidate(node: Any, health: dict[str, Any] | None, det: dict[str, Any]) -> tuple[bool, str]:
    """Return `(eligible, reason)` for whether a snapshot represents a USB/battery-powered phone UPS canary."""
    pct = det.get("battery_pct")
    status = str(det.get("status") or "UNKNOWN").upper()
    if pct is None or status in {"", "UNKNOWN"}:
        return False, "no_battery_sensor"

    h = health if isinstance(health, dict) else {}
    tags = {str(t).strip().lower() for t in (getattr(node, "tags", None) or []) if str(t).strip()}
    usb_mode = ""
    if hasattr(node, "tags") and hasattr(node, "host"):
        try:
            from .usb_hardening import node_usb_mode  # only on the Master: every worker loads this module

            usb_mode = node_usb_mode(node)
        except Exception:
            usb_mode = ""

    arch = str(h.get("arch") or "").strip().lower()
    if usb_mode:
        return True, f"usb:{usb_mode}"
    if tags & _USB_PHONE_TAGS:
        return True, "usb_phone_tag"
    if arch in _NON_PHONE_ARCHES or (tags & _NON_PHONE_TAGS):
        return False, "non_usb_amd64_or_sbc"
    if getattr(node, "role", "worker") == "master" and not h.get("battery_source") and not h.get("ubuntu_touch"):
        # Battery-powered phones acting as worker/USB nodes pass; unknown master SBCs without phone hints are skipped
        os_env = str(h.get("os_env") or "").strip().lower()
        if os_env not in {"termux", "ubuntu-touch", "ubuntu_touch", "android", "postmarketos", "droidian"}:
            return False, "non_usb_master_host"
    return True, "battery_sensor"


class MainsProbe:
    """Whether the Master's own mains power is on: a network UPS (NUT) or a laptop's charger.

    `on_battery` is None when nothing here can tell, which is the normal case on a Raspberry Pi.
    """

    def __init__(self, *, power_supply_dir: Path | None = None, query_fn: Callable[[str], dict[str, str]] | None = None) -> None:
        self._dir = power_supply_dir if power_supply_dir is not None else Path("/sys/class/power_supply")
        self._query = query_fn or query_nut
        self._next = 0.0
        self._target = ""
        self._last: dict[str, Any] = {"source": "", "on_battery": None, "battery_pct": None, "low": False, "error": ""}

    def read(self, nut_ups: str, *, now: float) -> dict[str, Any]:
        if nut_ups == self._target and now < self._next:
            return dict(self._last)
        self._target = nut_ups
        res = self._read_nut(nut_ups) if nut_ups else self._read_sysfs()
        self._next = now + (60.0 if res.get("error") else 5.0)
        self._last = res
        return dict(res)

    def _read_nut(self, target: str) -> dict[str, Any]:
        base = {"source": f"ups:{target}", "on_battery": None, "battery_pct": None, "low": False, "error": ""}
        try:
            vals = self._query(target)
        except (OSError, ValueError) as exc:
            return {**base, "error": str(exc)[:200]}
        flags = set(str(vals.get("ups.status") or "").upper().split())
        if flags & {"OB", "OL"}:
            base["on_battery"] = "OB" in flags
        base["low"] = "LB" in flags and "OB" in flags
        try:
            base["battery_pct"] = max(0, min(100, int(float(vals.get("battery.charge", "")))))
        except ValueError:
            pass
        return base

    def _read_sysfs(self) -> dict[str, Any]:
        res: dict[str, Any] = {"source": "", "on_battery": None, "battery_pct": None, "low": False, "error": ""}
        try:
            entries = sorted(self._dir.iterdir())
        except OSError:
            return res

        def read(p: Path) -> str:
            try:
                return p.read_text(encoding="utf-8", errors="ignore").strip()
            except OSError:
                return ""

        online = [read(e / "online") for e in entries if read(e / "type").lower() == "mains"]
        online = [v for v in online if v in {"0", "1"}]
        if online:
            res.update(source="charger", on_battery="1" not in online)
        for e in entries:
            if read(e / "type").lower() == "battery" and read(e / "scope").lower() != "device":
                try:
                    res["battery_pct"] = max(0, min(100, int(read(e / "capacity"))))
                    break
                except ValueError:
                    continue
        return res


def parse_nut_target(target: str) -> tuple[str, str, int]:
    """Split `ups@host[:port]` (the form NUT's own tools use) into its parts."""
    m = re.fullmatch(r"([A-Za-z0-9._-]{1,64})@([A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?", str(target or "").strip())
    port = int(m.group(3) or 3493) if m else 0
    if m is None or not 1 <= port <= 65535:
        raise ValueError("ups_guard.nut_ups must look like ups@localhost or ups@192.168.1.10:3493")
    return m.group(1), m.group(2), port


def query_nut(target: str, *, timeout: float = 1.5) -> dict[str, str]:
    """Read `ups.status` and `battery.charge` from a NUT server on this machine or the home network."""
    from .power import _is_lan_ip_allowed

    ups, host, port = parse_nut_target(target)
    out: dict[str, str] = {}
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addr = next((sa[0] for *_x, sa in infos if _is_lan_ip_allowed(ipaddress.ip_address(sa[0]), allow_loopback=True)), None)
    if addr is None:
        raise OSError(f"{host} is not on the home network")
    with socket.create_connection((addr, port), timeout=timeout) as sock:
        with sock.makefile("rw", encoding="utf-8", errors="replace", newline="\n") as fh:
            for var in ("ups.status", "battery.charge"):
                fh.write(f"GET VAR {ups} {var}\n")
                fh.flush()
                line = fh.readline(512).strip()
                m = re.fullmatch(r'VAR \S+ \S+ "(.*)"', line)
                if m:
                    out[var] = m.group(1)
                elif var == "ups.status":
                    raise OSError(f"The UPS server answered: {line[:80] or 'nothing'}")
    return out


class ClusterUpsGuard:
    """Master-side power-cut detector: pauses apps to save battery and starts them again afterwards.

    A phone that supports it remembers by itself which apps were paused (`power_hold`), so they come
    back even when the Master, the phone or both ran empty. The Master's own notes, saved next to
    cluster.json, cover older workers.
    """

    def __init__(
        self,
        controller: Any,
        config: UpsGuardConfig | None = None,
        *,
        is_node_intentionally_off_fn: Callable[[str], bool] | None = None,
        stop_app_fn: Callable[[str, str], dict[str, Any]] | None = None,
        start_app_fn: Callable[[str, str], dict[str, Any]] | None = None,
        list_apps_fn: Callable[[], list[dict[str, Any]]] | None = None,
        state_path: Path | None = None,
        now_fn: Callable[[], float] | None = None,
        mains_probe: MainsProbe | None = None,
        run_async: bool = False,
    ) -> None:
        self.controller = controller
        self._config = config
        self._is_intentionally_off_fn = is_node_intentionally_off_fn
        self._stop_app_fn = stop_app_fn
        self._start_app_fn = start_app_fn
        self._list_apps_fn = list_apps_fn
        self._state_path = Path(state_path) if state_path is not None else None
        self._now_fn = now_fn or time.time
        self._steady_fn = now_fn or time.monotonic  # for waiting times: the time of day of a Raspberry Pi can jump by hours
        self._mains_probe = mains_probe
        self._run_async = run_async
        self._thread: threading.Thread | None = None

        self._lock = threading.RLock()
        self._loaded = False
        self._state: str = "ac_power"  # "ac_power" | "blackout" | "critical_floor"
        self._discharging_streak: int = 0
        self._ac_recovery_streak: int = 0
        self._streak_since: float = 0.0  # on the steady clock, like the other times that are not saved
        self._streak_began_at: int = 0
        self._last_transition_ts: int = 0
        self._last_tick_ts: int = 0
        self._outage_started_at: int = 0
        self._outage_ups: str = ""  # the network UPS that reported this power cut, when no phone did
        self._recovered_at: int = 0
        self._recovered_steady: float | None = None
        self._outage_min_pct: int | None = None
        self._shed_apps: list[dict[str, Any]] = []
        self._ready_to_resume: list[dict[str, Any]] = []
        self._retry_after: dict[tuple[str, str], float] = {}
        self._drain: dict[str, tuple[float, int]] = {}
        self._push_after: dict[str, float] = {}
        self._mains: dict[str, Any] = {}
        self._last_monitored: list[dict[str, Any]] = []
        self._last_ignored: list[dict[str, str]] = []
        self._events: list[dict[str, Any]] = []
        self._outages: list[dict[str, Any]] = []

    # -- settings and saved state ------------------------------------------

    def _get_config(self) -> UpsGuardConfig:
        if self._config is not None:
            return self._config
        lock = getattr(self.controller, "config_lock", None)
        if lock is not None:
            with lock:
                cfg = getattr(self.controller.config, "ups_guard", None)
        else:
            cfg = getattr(getattr(self.controller, "config", None), "ups_guard", None)
        if isinstance(cfg, UpsGuardConfig):
            return cfg
        if isinstance(cfg, dict):
            return UpsGuardConfig.from_dict(cfg)
        return UpsGuardConfig()

    def state_path(self) -> Path | None:
        if self._state_path is not None:
            return self._state_path
        src = getattr(getattr(self.controller, "config", None), "_source", None)
        return Path(src[0]).parent / STATE_FILENAME if src else None

    def _load_locked(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        path = self.state_path()
        if path is None or not path.is_file():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            LOG.warning("Ignoring unreadable power state %s: %s", path, exc)
            return
        if not isinstance(data, dict):
            return

        def rows(key: str) -> list[dict[str, Any]]:
            raw = data.get(key)
            return [dict(r) for r in raw if isinstance(r, dict)] if isinstance(raw, list) else []

        def num(key: str) -> int:
            v = data.get(key)
            return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0

        if data.get("state") in {"ac_power", "blackout", "critical_floor"}:
            self._state = data["state"]
        self._last_transition_ts = num("last_transition_ts")
        self._outage_started_at = num("outage_started_at")
        self._outage_ups = str(data.get("outage_ups") or "")
        self._recovered_at = num("recovered_at")
        age = float(self._now_fn()) - self._recovered_at
        if self._recovered_at and 0 <= age < SETTLE_SEC:
            self._recovered_steady = float(self._steady_fn()) - age
        self._outage_min_pct = num("outage_min_pct") if data.get("outage_min_pct") is not None else None
        self._shed_apps = [r for r in rows("shed_apps") if r.get("name")]
        self._ready_to_resume = [r for r in rows("ready_to_resume") if r.get("name")]
        self._events = rows("events")[-MAX_UPS_EVENTS:]
        self._outages = rows("outages")[-MAX_OUTAGES:]

    def _persist_transition_state_locked(self) -> None:
        path = self.state_path()
        if path is None:
            return
        payload = {
            "state": self._state,
            "last_transition_ts": self._last_transition_ts,
            "outage_started_at": self._outage_started_at,
            "outage_ups": self._outage_ups,
            "recovered_at": self._recovered_at,
            "outage_min_pct": self._outage_min_pct,
            "shed_apps": list(self._shed_apps),
            "ready_to_resume": list(self._ready_to_resume),
            "events": list(self._events[-20:]),
            "outages": list(self._outages),
        }
        try:
            ensure_secure_dir(path.parent)
            _atomic_write_bytes(path, (json.dumps(payload, indent=2) + "\n").encode("utf-8"), mode=0o600)
        except (OSError, ValueError) as exc:
            LOG.warning("Failed persisting UPS transition state to %s: %s", path, exc)

    # -- plumbing ----------------------------------------------------------

    def _is_node_intentionally_off(self, node_id: str) -> bool:
        fn = self._is_intentionally_off_fn
        if fn is None:
            fn = getattr(getattr(self.controller, "charge_loop", None), "is_node_intentionally_off", None)
        if callable(fn):
            try:
                return bool(fn(node_id))
            except Exception as exc:
                LOG.warning("is_node_intentionally_off error for %s: %s", node_id, exc)
        return False

    def _dispatch_alert(
        self,
        event_key: str,
        title: str,
        message: str,
        *,
        severity: str,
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
                metadata=metadata or {},
                bypass_cooldown=True,
            )
        except TypeError:
            try:
                alerts_mgr.dispatch(event_key, title, message, severity=severity, metadata=metadata or {})
            except Exception as exc:
                LOG.warning("UPS alert dispatch failed (%s): %s", event_key, exc)
        except Exception as exc:
            LOG.warning("UPS alert dispatch failed (%s): %s", event_key, exc)

    def _list_apps(self, snapshots: list[Any]) -> list[dict[str, Any]]:
        """Every managed app with its phone, status and whether a power cut paused it."""
        if self._list_apps_fn is not None:
            return [dict(r) for r in self._list_apps_fn() if isinstance(r, dict)]
        rows: list[dict[str, Any]] = []
        partial: list[str] = []
        for snap in snapshots or []:
            health = getattr(snap, "health", None)
            if not getattr(snap, "online", False) or not isinstance(health, dict):
                continue
            services = health.get("managed_services")
            services = [s for s in services if isinstance(s, dict)] if isinstance(services, list) else []
            nid = str(snap.node.id)
            count = health.get("managed_services_count")
            if isinstance(count, int) and count > len(services):
                partial.append(nid)  # /health lists at most 32 apps
            else:
                rows += [{**s, "node_id": nid} for s in services]
        apps_mgr = getattr(self.controller, "apps", None)
        if partial and apps_mgr is not None:
            try:
                rows += [dict(r) for r in apps_mgr.list_deployed(node_ids=partial) if isinstance(r, dict)]
            except Exception as exc:
                LOG.warning("UPS guard failed listing deployed apps: %s", exc)
        return rows

    def _supports_hold(self, node_id: str) -> bool:
        return node_id in self._hold_nodes

    _hold_nodes: frozenset[str] = frozenset()

    def _call(self, fn: Callable[..., Any] | None, app_name: str, node_id: str, action: str, reason: str = "") -> dict[str, Any]:
        try:
            if fn is not None:
                res = fn(app_name, node_id)
                return res if isinstance(res, dict) else {"ok": bool(res)}
            apps_mgr = getattr(self.controller, "apps", None)
            if apps_mgr is None:
                return {"ok": False, "error": "controller.apps unavailable"}
            extra = {"reason": reason} if reason else {}
            return apps_mgr.service_action(app_name, action, node_id=node_id or None, **extra)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _stop_app(self, app_name: str, node_id: str) -> dict[str, Any]:
        return self._call(self._stop_app_fn, app_name, node_id, "stop", "power")

    def _start_app(self, app_name: str, node_id: str) -> dict[str, Any]:
        action = "power_resume" if self._supports_hold(node_id) else "start"
        return self._call(self._start_app_fn, app_name, node_id, action)

    def _is_stateful(self, svc: dict[str, Any]) -> bool:
        name = str(svc.get("name") or "").strip()
        if name.lower() in STATEFUL_DATABASE_APPS or bool(svc.get("stateful")):
            return True
        catalog = getattr(getattr(self.controller, "apps", None), "catalog", None)
        if catalog is None:
            return False
        try:
            prof = catalog.get_profile(name)
        except Exception:
            return False
        return prof.get("category") == "databases" or bool(prof.get("move_requires_restore"))

    def _is_database(self, name: str) -> bool:
        if name in {"postgres-db", "redis-cache", "mosquitto"}:
            return True
        try:
            return self.controller.apps.catalog.get_profile(name).get("category") == "databases"
        except Exception:
            return False

    def _record_transition_locked(
        self,
        *,
        ts: float,
        from_state: str,
        to_state: str,
        detail: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry = {
            "ts": int(ts),
            "from_state": from_state,
            "to_state": to_state,
            "detail": detail,
            "metadata": dict(metadata or {}),
        }
        self._last_transition_ts = int(ts)
        self._events.append(entry)
        self._events = self._events[-MAX_UPS_EVENTS:]
        self._persist_transition_state_locked()
        return entry

    # -- reading the power situation ---------------------------------------

    def _read_power(self, snapshots: list[Any], ts: float) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, str]]]:
        monitored: list[dict[str, Any]] = []
        discharging: list[dict[str, Any]] = []
        ignored: list[dict[str, str]] = []
        hold_nodes: set[str] = set()
        for snap in snapshots or []:
            node = getattr(snap, "node", None)
            if node is None or not getattr(snap, "online", False):
                continue
            nid = str(getattr(node, "id", "") or "").strip()
            if not nid:
                continue
            health = getattr(snap, "health", None)
            feats = health.get("service_features") if isinstance(health, dict) else None
            if isinstance(feats, list) and "power_hold" in feats:
                hold_nodes.add(nid)
            if self._is_node_intentionally_off(nid):
                ignored.append({"node_id": nid, "reason": "charge_loop_intentionally_off"})
                continue
            det = extract_battery_details(health)
            eligible, reason = _classify_ups_candidate(node, health, det)
            if not eligible:
                ignored.append({"node_id": nid, "reason": reason})
                continue
            row = {
                "node_id": nid,
                "battery_pct": det["battery_pct"],
                "status": det["status"],
                "voltage_mv": det["voltage_mv"],
                "current_ma": det["current_ma"],
                "eligibility": reason,
                "minutes_left": None,
            }
            monitored.append(row)
            if det["status"] == "DISCHARGING":
                discharging.append(row)
                row["minutes_left"] = self._minutes_left(nid, int(det["battery_pct"]), ts)
            else:
                self._drain.pop(nid, None)
        self._hold_nodes = frozenset(hold_nodes)
        return monitored, discharging, ignored

    def _minutes_left(self, nid: str, pct: int, ts: float) -> int | None:
        """Minutes until the floor, from how fast this phone has drained since it lost power."""
        t0, p0 = self._drain.setdefault(nid, (ts, pct))
        if pct > p0:
            self._drain[nid] = (ts, pct)
            return None
        if p0 - pct < 2 or ts <= t0:
            return None
        per_min = (p0 - pct) / ((ts - t0) / 60.0)
        return max(0, int((pct - self._get_config().shed_floor_pct) / per_min))

    # -- what to pause -----------------------------------------------------

    def _plan_stops(self, cfg: UpsGuardConfig, apps: list[dict[str, Any]], monitored: list[dict[str, Any]],
                    min_pct: int | None, mains: dict[str, Any], ts: float) -> list[dict[str, Any]]:
        """Apps to pause now. Each phone is judged by its own battery; one that still charges is left alone."""
        critical = {n.strip().lower() for n in cfg.critical_apps}
        power = {r["node_id"]: r for r in monitored}
        shed = {(a["name"], a.get("node_id", "")): a for a in self._shed_apps}
        out: list[dict[str, Any]] = []
        for svc in apps:
            name = str(svc.get("name") or "").strip()
            nid = str(svc.get("node_id") or "").strip()
            if not name or svc.get("power_hold") or str(svc.get("status") or "running").lower() in {"stopped", "removed", "exited"}:
                continue
            row = power.get(nid)
            if row is not None and row["status"] != "DISCHARGING":
                continue
            pct = row["battery_pct"] if row is not None else (mains.get("battery_pct") if mains.get("on_battery") else None)
            floor = (pct if pct is not None else min_pct)
            at_floor = floor is not None and floor <= cfg.shed_floor_pct or (row is None and bool(mains.get("low")))
            heavy = bool(svc.get("thermal_pausable"))
            if at_floor:
                phase = "critical_floor_stop"
            elif name.lower() in critical:
                continue
            elif heavy or pct is None or pct <= cfg.shed_start_pct:
                phase = "blackout_shed"
            else:
                continue
            prior = shed.get((name, nid))
            if prior is not None and (prior.get("phase") == phase or phase == "blackout_shed"):
                continue  # someone started it again during the power cut: respect that until the floor
            if ts < self._retry_after.get((name, nid), 0.0):
                continue
            out.append({"name": name, "node_id": nid, "phase": phase, "thermal_pausable": heavy,
                        "stateful": self._is_stateful(svc)})
        out.sort(key=lambda i: (
            (0, 0 if i["stateful"] else 1) if i["phase"] == "critical_floor_stop" else (1, 0 if i["thermal_pausable"] else 1),
            i["name"],
        ))
        return out

    def _per_node(self, items: list[dict[str, Any]], one: Callable[[dict[str, Any]], None]) -> None:
        """Run `one` for every item: phones side by side, apps on the same phone one after another."""
        by_node: dict[str, list[dict[str, Any]]] = {}
        for it in items:
            by_node.setdefault(str(it.get("node_id") or ""), []).append(it)

        def run(rows: list[dict[str, Any]]) -> None:
            for it in rows:
                one(it)

        if len(by_node) <= 1 or not self._run_async:
            for rows in by_node.values():
                run(rows)
            return
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(by_node))) as pool:
            for fut in [pool.submit(run, rows) for rows in by_node.values()]:
                fut.result()

    def _do_stops(self, items: list[dict[str, Any]], ts: float, steady: float) -> list[dict[str, Any]]:
        done: list[dict[str, Any]] = []

        def one(it: dict[str, Any]) -> None:
            res = self._stop_app(it["name"], it["node_id"])
            rec = {**it, "ok": bool(res.get("ok")), "error": str(res.get("error") or ""), "ts": int(ts)}
            with self._lock:
                done.append(rec)
                key = (it["name"], it["node_id"])
                if rec["ok"]:
                    self._retry_after.pop(key, None)
                    if res.get("changed") is not False:
                        self._shed_apps = [a for a in self._shed_apps if (a["name"], a.get("node_id", "")) != key] + [rec]
                else:
                    self._retry_after[key] = steady + RETRY_SEC
                    LOG.warning("Could not pause %s on %s for the power cut: %s", it["name"], it["node_id"], rec["error"])

        self._per_node(items, one)
        with self._lock:
            if self._state == "ac_power" and self._shed_apps:  # the power came back while apps were still being stopped
                self._ready_to_resume += self._shed_apps
                self._shed_apps = []
            self._persist_transition_state_locked()
        return done

    # -- starting apps again -----------------------------------------------

    def _held_locked(self, apps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Apps waiting to be started again: what phones report plus this Master's own notes."""
        held = {(a["name"], a.get("node_id", "")): dict(a) for a in self._ready_to_resume}
        reported = {(str(s.get("name") or ""), str(s.get("node_id") or "")): s for s in apps}
        for key, svc in reported.items():
            if svc.get("power_hold"):
                held.setdefault(key, {"name": key[0], "node_id": key[1], "phase": "reported"})
            elif key in held and key[1] in self._hold_nodes:
                held.pop(key)  # the phone no longer holds it: started, stopped or resumed there
        return list(held.values())

    def _due_resumes(self, cfg: UpsGuardConfig, held: list[dict[str, Any]], monitored: list[dict[str, Any]],
                     online: set[str] | None, ts: float, *, force: bool = False) -> list[dict[str, Any]]:
        power = {r["node_id"]: r for r in monitored}
        due: list[dict[str, Any]] = []
        for it in held:
            nid = str(it.get("node_id") or "")
            if online is not None and nid and nid not in online:
                continue
            row = power.get(nid)
            if not force:
                if ts < self._retry_after.get((it["name"], nid), 0.0):
                    continue
                if row is not None and (row["status"] == "DISCHARGING" or row["battery_pct"] < cfg.resume_min_pct):
                    continue
            due.append(it)
        critical = {n.lower() for n in cfg.critical_apps}
        due.sort(key=lambda i: (0 if self._is_database(i["name"]) else 1 if i["name"].lower() in critical else 2, i["name"]))
        return due

    def _do_resumes(self, items: list[dict[str, Any]], ts: float, steady: float, stagger: float) -> list[dict[str, Any]]:
        done: list[dict[str, Any]] = []
        started: set[str] = set()

        def one(it: dict[str, Any]) -> None:
            nid = str(it.get("node_id") or "")
            if nid in started and stagger > 0 and self._run_async:
                time.sleep(stagger)  # an old phone that starts ten apps at once stalls all of them
            started.add(nid)
            res = self._start_app(it["name"], nid)
            err = str(res.get("error") or "")
            rec = {"name": it["name"], "node_id": nid, "ok": bool(res.get("ok")), "error": err}
            gone = "not found" in err.lower() or "is missing on" in err
            with self._lock:
                done.append(rec)
                key = (it["name"], nid)
                self._ready_to_resume = [a for a in self._ready_to_resume if (a["name"], a.get("node_id", "")) != key]
                if rec["ok"] or gone:
                    self._retry_after.pop(key, None)
                else:
                    self._retry_after[key] = steady + RETRY_SEC
                    self._ready_to_resume.append({**it, "error": err})

        self._per_node(items, one)
        with self._lock:
            names = ", ".join(r["name"] for r in done if r["ok"])
            if names:
                self._events.append({"ts": int(ts), "from_state": "ac_power", "to_state": "ac_power",
                                     "detail": f"Started again after the power cut: {names}", "metadata": {}})
                self._events = self._events[-MAX_UPS_EVENTS:]
            self._persist_transition_state_locked()
        return done

    def _launch(self, fn: Callable[[], Any]) -> Any:
        """Run slow app actions away from the health poll. Returns the result only when run in place."""
        if not self._run_async:
            return fn()

        def guarded() -> None:
            try:
                fn()
            except Exception:
                LOG.exception("Power-cut action crashed")

        self._thread = threading.Thread(target=guarded, name="ups-guard", daemon=True)
        self._thread.start()
        return None

    def _busy(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def resume_now(self, snapshots: list[Any]) -> list[dict[str, Any]]:
        """Start every app a power cut paused, whatever the battery level (`pc ups resume`)."""
        ts, steady = float(self._now_fn()), float(self._steady_fn())
        cfg = self._get_config()
        with self._lock:
            self._load_locked()
            monitored, _dis, _ign = self._read_power(snapshots, steady)
            waiting = self._ready_to_resume
            self._ready_to_resume = waiting + [dict(a) for a in self._shed_apps if a not in waiting]
            if self._state == "ac_power":
                self._shed_apps = []  # during a power cut the notes stay: a tick must not pause these again at once
            held = self._held_locked(self._list_apps(snapshots))
            online = None if self._list_apps_fn is not None else {s.node.id for s in snapshots if s.online}
            due = self._due_resumes(cfg, held, monitored, online, steady, force=True)
        return self._do_resumes(due, ts, steady, 0.0)

    def preview(self, snapshots: list[Any]) -> list[dict[str, Any]]:
        """What each stage of a power cut would pause, without touching anything (`pc ups plan`)."""
        cfg = self._get_config()
        critical = {n.lower() for n in cfg.critical_apps}
        nodes: dict[str, dict[str, Any]] = {}
        for svc in self._list_apps(snapshots):
            name = str(svc.get("name") or "")
            if not name or str(svc.get("status") or "").lower() in {"stopped", "removed", "exited"}:
                continue
            row = nodes.setdefault(str(svc.get("node_id") or ""), {"at_once": [], "later": [], "at_floor": []})
            row["at_floor" if name.lower() in critical else "at_once" if svc.get("thermal_pausable") else "later"].append(name)
        return [{"node_id": nid, **{k: sorted(v) for k, v in row.items()}} for nid, row in sorted(nodes.items())]

    # -- other features ask before acting ----------------------------------

    def hold_reason(self, *, now: float | None = None) -> str:
        """Why failover, backups and updates should wait, or '' when power is fine and phones have settled."""
        if not self._get_config().enabled:
            return ""
        steady = float(self._steady_fn() if now is None else now)
        with self._lock:
            self._load_locked()
            if self._state != "ac_power":
                return "a power cut is in progress"
            if self._recovered_steady is not None and 0 <= steady - self._recovered_steady < SETTLE_SEC:
                return "the power just came back and phones are still starting"
        return ""

    def _sync_workers(self, cfg: UpsGuardConfig, snapshots: list[Any], ts: float) -> None:
        """Give phones the power settings, so each can look after itself when the Master is gone."""
        apps_mgr = getattr(self.controller, "apps", None)
        want = worker_config_digest(cfg)
        todo = []
        for snap in snapshots or []:
            health = getattr(snap, "health", None)
            pg = health.get("power_guard") if getattr(snap, "online", False) and isinstance(health, dict) else None
            if isinstance(pg, dict) and pg.get("config") != want and ts >= self._push_after.get(snap.node.id, 0.0):
                self._push_after[snap.node.id] = ts + RETRY_SEC
                todo.append(snap.node)
        if not todo or apps_mgr is None:
            return

        def push() -> None:
            for node in todo:
                code, body = apps_mgr._worker_request(node, "POST", "/config/power", payload=cfg.to_dict(), timeout_sec=5.0)
                if code != 200:
                    LOG.warning("Could not send power settings to %s: %s", node.id, body.get("error") or code)

        if self._run_async:
            threading.Thread(target=push, name="ups-config-push", daemon=True).start()
        else:
            push()

    # -- one round ---------------------------------------------------------

    def watching(self) -> bool:
        """True while a possible power cut is being judged. Not during one: slow polls then save the phones' batteries."""
        with self._lock:
            return self._state == "ac_power" and self._discharging_streak > 0

    def tick(self, snapshots: list[Any], *, now: float | None = None) -> dict[str, Any]:
        """Evaluate one UPS poll cycle over live node snapshots. Slow app actions run in the background."""
        ts = float(self._now_fn() if now is None else now)  # what is shown and saved
        steady = float(self._steady_fn() if now is None else now)  # what waiting is measured with
        cfg = self._get_config()
        self._sync_workers(cfg, snapshots, steady)
        if not cfg.enabled:
            with self._lock:
                return {
                    "enabled": False,
                    "state": self._state,
                    "transition": None,
                    "monitored_nodes": [],
                    "discharging_nodes": [],
                    "ignored_nodes": [],
                }

        mains = self._mains_probe.read(cfg.nut_ups, now=steady) if self._mains_probe is not None else {}
        transition: str | None = None
        stops: list[dict[str, Any]] = []
        resumes: list[dict[str, Any]] = []
        with self._lock:
            self._load_locked()
            monitored, discharging, ignored = self._read_power(snapshots, steady)
            self._last_tick_ts = int(ts)
            self._last_monitored = monitored
            self._last_ignored = ignored
            self._mains = mains
            min_pct = min((r["battery_pct"] for r in discharging), default=None)
            if min_pct is None and mains.get("on_battery"):
                min_pct = mains.get("battery_pct")

            by_share = (len(discharging) >= cfg.min_usb_nodes_for_blackout
                        and 100 * len(discharging) >= cfg.blackout_share_pct * len(monitored))
            by_mains = bool(mains.get("on_battery")) and (bool(cfg.nut_ups) or bool(discharging) or not monitored)
            blackout_poll = by_share or by_mains
            powered_poll = not blackout_poll and (bool(monitored) or mains.get("on_battery") is False
                                                  or bool(self._outage_ups) and cfg.nut_ups != self._outage_ups)

            if self._state == "ac_power":
                self._ac_recovery_streak = 0
                if blackout_poll:
                    if self._discharging_streak == 0:
                        self._streak_since, self._streak_began_at = steady, int(ts)
                    self._discharging_streak += 1
                    if self._discharging_streak >= cfg.debounce_polls and steady - self._streak_since >= cfg.grace_sec:
                        self._state = "blackout"
                        transition = "ac_power->blackout"
                        self._outage_started_at = self._streak_began_at
                        self._outage_ups = "" if by_share else cfg.nut_ups
                        self._outage_min_pct = min_pct
                        self._shed_apps = [a for a in self._ready_to_resume if a.get("ok", True)]
                        self._ready_to_resume = []
                        self._retry_after.clear()
                else:
                    self._discharging_streak = 0
            elif powered_poll:
                if self._ac_recovery_streak == 0:
                    self._streak_since = steady
                self._ac_recovery_streak += 1
                if self._ac_recovery_streak >= cfg.debounce_polls and steady - self._streak_since >= cfg.grace_sec:
                    transition = f"{self._state}->ac_power"
            else:
                self._ac_recovery_streak = 0

            apps = self._list_apps(snapshots) if self._state != "ac_power" or transition or self._ready_to_resume or any(
                self._node_holds(s) for s in snapshots or []) else []

            if self._state != "ac_power" and not (transition or "").endswith("ac_power"):
                if min_pct is not None:
                    self._outage_min_pct = min_pct if self._outage_min_pct is None else min(self._outage_min_pct, min_pct)
                if not self._busy():
                    stops = self._plan_stops(cfg, apps, monitored, min_pct, mains, steady)
                if transition:
                    self._announce_blackout(cfg, ts, discharging, min_pct, stops, mains)
                low = [r for r in discharging if r["battery_pct"] <= cfg.shed_floor_pct]
                if self._state == "blackout" and (low or (mains.get("low") and by_mains)):
                    self._state = "critical_floor"
                    transition = f"{transition or 'blackout'}->critical_floor"
                    self._announce_floor(cfg, ts, low, stops)

            if (transition or "").endswith("ac_power"):
                prev, self._state = self._state, "ac_power"
                self._discharging_streak = self._ac_recovery_streak = 0
                self._recovered_at, self._recovered_steady = int(ts), steady
                self._ready_to_resume = [{**a} for a in self._shed_apps]
                self._shed_apps = []
                self._retry_after.clear()
                self._ready_to_resume = self._held_locked(apps)
                self._announce_recovery(cfg, ts, prev, len(monitored))

            if self._state == "ac_power" and apps and not self._busy():
                self._ready_to_resume = self._held_locked(apps)
                if cfg.auto_resume_on_recovery and not blackout_poll:
                    online = None if self._list_apps_fn is not None else {s.node.id for s in snapshots if s.online}
                    resumes = self._due_resumes(cfg, self._ready_to_resume, monitored, online, steady)

        shed_now = (self._launch(lambda: self._do_stops(stops, ts, steady)) or []) if stops else []
        resumed_now = (self._launch(lambda: self._do_resumes(resumes, ts, steady, cfg.resume_stagger_sec)) or []) if resumes else []

        with self._lock:
            return {
                "enabled": True,
                "state": self._state,
                "transition": transition,
                "discharging_streak": self._discharging_streak,
                "ac_recovery_streak": self._ac_recovery_streak,
                "debounce_polls": cfg.debounce_polls,
                "monitored_nodes": list(monitored),
                "discharging_nodes": list(discharging),
                "ignored_nodes": list(ignored),
                "min_discharging_pct": min_pct,
                "shed_now": shed_now,
                "resumed_now": resumed_now,
                "shed_apps": list(self._shed_apps),
                "ready_to_resume": list(self._ready_to_resume),
                "evaluated_at": int(ts),
            }

    @staticmethod
    def _node_holds(snap: Any) -> bool:
        health = getattr(snap, "health", None)
        pg = health.get("power_guard") if getattr(snap, "online", False) and isinstance(health, dict) else None
        return isinstance(pg, dict) and bool(pg.get("held"))

    def _announce_blackout(self, cfg: UpsGuardConfig, ts: float, discharging: list[dict[str, Any]], min_pct: int | None,
                           stops: list[dict[str, Any]], mains: dict[str, Any]) -> None:
        names = ", ".join(r["node_id"] for r in discharging)
        who = f"{len(discharging)} phone(s) run on battery ({names}; lowest {min_pct}%)" if discharging else (
            f"{mains.get('source') or 'the Master'} reports battery power")
        pausing = ", ".join(sorted(i["name"] for i in stops))
        detail = (f"Power cut: {who}. " + (f"Pausing to save battery: {pausing}. " if pausing else "Nothing needs pausing yet. ")
                  + f"Kept running as long as possible: {', '.join(cfg.critical_apps) or 'none'}.")
        self._record_transition_locked(
            ts=ts, from_state="ac_power", to_state="blackout", detail=detail,
            metadata={"discharging_nodes": [r["node_id"] for r in discharging], "shed_count": len(stops)},
        )
        self._dispatch_alert(
            "ups:cluster:blackout", "Power cut: the cluster runs on battery", detail, severity="critical",
            metadata={"state": "blackout", "discharging_nodes": [r["node_id"] for r in discharging],
                      "min_battery_pct": min_pct, "shed_apps": [i["name"] for i in stops]},
        )

    def _announce_floor(self, cfg: UpsGuardConfig, ts: float, low: list[dict[str, Any]], stops: list[dict[str, Any]]) -> None:
        where = ", ".join(f"{r['node_id']}={r['battery_pct']}%" for r in low) or "the UPS"
        detail = (f"Battery nearly empty (<= {cfg.shed_floor_pct}%) on {where}. Stopping every app there cleanly, "
                  "databases first, before the power runs out.")
        self._record_transition_locked(
            ts=ts, from_state="blackout", to_state="critical_floor", detail=detail,
            metadata={"floor_nodes": [r["node_id"] for r in low], "stopped_count": len(stops)},
        )
        self._dispatch_alert(
            "ups:cluster:critical_floor", "Battery nearly empty: apps are being stopped safely", detail, severity="critical",
            metadata={"state": "critical_floor", "floor_pct": cfg.shed_floor_pct, "floor_nodes": low,
                      "stopped_apps": [i["name"] for i in stops]},
        )

    def _announce_recovery(self, cfg: UpsGuardConfig, ts: float, prev: str, monitored: int) -> None:
        start = self._outage_started_at or int(ts)
        minutes = max(1, round((ts - start) / 60))
        waiting = [a["name"] for a in self._ready_to_resume]
        detail = f"Power is back after about {minutes} min. " + (
            "No app was paused." if not waiting else
            f"Starting again: {', '.join(waiting)}." if cfg.auto_resume_on_recovery else
            f"{len(waiting)} paused app(s) wait for you: run `pc ups resume`.")
        self._outages = (self._outages + [{
            "started_at": start, "ended_at": int(ts), "min_battery_pct": self._outage_min_pct,
            "reached_floor": prev == "critical_floor", "paused_apps": waiting,
        }])[-MAX_OUTAGES:]
        self._outage_started_at = 0
        self._outage_min_pct = None
        self._record_transition_locked(ts=ts, from_state=prev, to_state="ac_power", detail=detail,
                                       metadata={"ready_to_resume": waiting})
        self._dispatch_alert(
            "ups:cluster:ac_restored", "Power is back", detail, severity="info",
            metadata={"state": "ac_power", "ready_to_resume": waiting, "monitored": monitored},
        )

    def status(self) -> dict[str, Any]:
        """Return live UPS guard status, streaks, monitored nodes, shed apps, and transition log."""
        cfg = self._get_config()
        with self._lock:
            if not self._last_tick_ts:
                self._loaded = False  # `pc ups` or `pc top`: the dashboard process owns the file, so read it afresh
            self._load_locked()
            return {
                "enabled": bool(cfg.enabled),
                "config": cfg.to_dict(),
                "state": self._state,
                "discharging_streak": self._discharging_streak,
                "ac_recovery_streak": self._ac_recovery_streak,
                "last_tick_ts": self._last_tick_ts,
                "last_transition_ts": self._last_transition_ts,
                "outage_started_at": self._outage_started_at,
                "mains": dict(self._mains),
                "monitored_nodes": list(self._last_monitored),
                "ignored_nodes": list(self._last_ignored),
                "shed_apps": list(self._shed_apps),
                "ready_to_resume": list(self._ready_to_resume),
                "events": list(reversed(self._events[-20:])),
                "outages": list(reversed(self._outages)),
            }


class WorkerAutonomousPowerGuard:
    """Worker-side autonomous fallback when Master dies or loses power during a blackout.

    Tracks `last_master_contact_ts` (updated whenever Master authenticates/polls `/health`).
    When `autonomous_shutdown_enabled` is True AND Master has been unreachable for longer
    than `autonomous_master_timeout_sec` AND local battery is `DISCHARGING` at or below
    `autonomous_shutdown_battery_pct`, invokes `stop_services_fn()` once to flush and stop
    managed services cleanly before battery exhaustion. At `LAST_RESORT_PCT` it no longer waits for
    the Master. `resume_due()` tells when the paused apps may start again without the Master.
    """

    LAST_RESORT_PCT = 5
    RESUME_AFTER_SEC = 120.0  # steady power, and no word from a Master that would do it
    RESUME_ANYWAY_SEC = 600.0

    def __init__(
        self,
        config: UpsGuardConfig | None = None,
        *,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.config = config if config is not None else UpsGuardConfig()
        self._now_fn = now_fn or time.time
        self._lock = threading.RLock()
        self._last_master_contact_ts: float = float(self._now_fn())
        self._shutdown_triggered: bool = False
        self._shutdown_ts: int = 0
        self._last_eval: dict[str, Any] = {}
        self._started_ts = self._last_master_contact_ts
        self._powered_since: float | None = None
        self._held_at_start: bool | None = None

    def apply_config(self, config: UpsGuardConfig) -> None:
        with self._lock:
            self.config = config

    def resume_due(self, health: dict[str, Any] | None, *, held: bool, has_battery: bool = True,
                   now: float | None = None) -> bool:
        """True when apps paused by a power cut should start again on this phone's own initiative.

        The Master normally does this. The phone steps in when the Master stays silent, or when the
        power has been back for so long that nobody else is going to.
        """
        ts = float(self._now_fn() if now is None else now)
        det = extract_battery_details(health)
        with self._lock:
            if self._held_at_start is None:
                self._held_at_start = held
            if not has_battery:
                # No battery to look at. Having booted again is the proof that the power is back.
                powered, since = self._held_at_start, self._started_ts
            else:
                powered = det["status"] in {"CHARGING", "FULL", "NOT_CHARGING"}
                if not powered:
                    self._powered_since = None
                elif self._powered_since is None:
                    self._powered_since = ts
                since = self._powered_since if self._powered_since is not None else ts
            if not (held and powered and self.config.auto_resume_on_recovery):
                return False
            pct = det["battery_pct"]
            if has_battery and pct is not None and pct < self.config.resume_min_pct:
                return False
            silent = ts - self._last_master_contact_ts >= self.RESUME_AFTER_SEC
            return ts - since >= (self.RESUME_AFTER_SEC if silent else self.RESUME_ANYWAY_SEC)

    @property
    def last_master_contact_ts(self) -> float:
        with self._lock:
            return self._last_master_contact_ts

    def record_master_contact(self, *, now: float | None = None) -> float:
        """Record an authenticated Master `/health` poll or control request."""
        ts = float(self._now_fn() if now is None else now)
        with self._lock:
            self._last_master_contact_ts = ts
            self._shutdown_triggered = False
            return ts

    def evaluate(
        self,
        health: dict[str, Any] | None,
        *,
        now: float | None = None,
        stop_services_fn: Callable[[], Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate local worker power state and invoke `stop_services_fn()` once if critical."""
        ts = float(self._now_fn() if now is None else now)
        det = extract_battery_details(health)
        pct = det.get("battery_pct")
        status = str(det.get("status") or "UNKNOWN").upper()

        with self._lock:
            unreachable_sec = max(0.0, ts - self._last_master_contact_ts)
            if not self.config.autonomous_shutdown_enabled:
                res = {
                    "triggered": False,
                    "reason": "disabled",
                    "battery_pct": pct,
                    "battery_status": status,
                    "master_unreachable_sec": round(unreachable_sec, 1),
                }
                self._last_eval = res
                return res

            if self._shutdown_triggered:
                if status in {"CHARGING", "FULL"}:
                    self._shutdown_triggered = False
                    res = {
                        "triggered": False,
                        "reason": "power_restored",
                        "battery_pct": pct,
                        "battery_status": status,
                        "master_unreachable_sec": round(unreachable_sec, 1),
                    }
                    self._last_eval = res
                    return res
                res = {
                    "triggered": False,
                    "already_triggered": True,
                    "reason": "already_stopped",
                    "shutdown_ts": self._shutdown_ts,
                    "battery_pct": pct,
                    "battery_status": status,
                    "master_unreachable_sec": round(unreachable_sec, 1),
                }
                self._last_eval = res
                return res

            should_stop = (
                status == "DISCHARGING"
                and pct is not None
                and (
                    pct <= self.LAST_RESORT_PCT
                    or (
                        unreachable_sec > float(self.config.autonomous_master_timeout_sec)
                        and pct <= self.config.autonomous_shutdown_battery_pct
                    )
                )
            )
            if not should_stop:
                res = {
                    "triggered": False,
                    "reason": "conditions_not_met",
                    "battery_pct": pct,
                    "battery_status": status,
                    "master_unreachable_sec": round(unreachable_sec, 1),
                    "timeout_sec": self.config.autonomous_master_timeout_sec,
                    "battery_threshold_pct": self.config.autonomous_shutdown_battery_pct,
                }
                self._last_eval = res
                return res

            self._shutdown_triggered = True
            self._shutdown_ts = int(ts)

        stop_result: Any = None
        stop_error = ""
        if stop_services_fn is not None:
            try:
                stop_result = stop_services_fn()
            except Exception as exc:
                stop_error = str(exc)
                LOG.error("Worker autonomous service shutdown failed: %s", exc)

        res = {
            "triggered": True,
            "reason": "autonomous_low_battery_master_unreachable",
            "battery_pct": pct,
            "battery_status": status,
            "master_unreachable_sec": round(unreachable_sec, 1),
            "shutdown_ts": int(ts),
            "stop_result": stop_result,
            "stop_error": stop_error,
        }
        with self._lock:
            self._last_eval = res
        return res

    def status(self, *, now: float | None = None) -> dict[str, Any]:
        ts = float(self._now_fn() if now is None else now)
        with self._lock:
            return {
                "enabled": bool(self.config.autonomous_shutdown_enabled),
                "master_timeout_sec": self.config.autonomous_master_timeout_sec,
                "shutdown_battery_pct": self.config.autonomous_shutdown_battery_pct,
                "last_master_contact_ts": int(self._last_master_contact_ts),
                "master_unreachable_sec": round(max(0.0, ts - self._last_master_contact_ts), 1),
                "shutdown_triggered": self._shutdown_triggered,
                "shutdown_ts": self._shutdown_ts,
                "last_eval": dict(self._last_eval),
            }
