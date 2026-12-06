"""Built-In Cluster UPS Blackout Detection, Load Shedding & Worker Autonomous Power Guard.

Zero external dependencies (Python 3.9+ stdlib only).
- Master-side `ClusterUpsGuard` reuses `phonecluster.battery_guard.extract_battery_details()`
  to detect AC power loss across USB-attached battery-powered phones while cleanly ignoring
  battery-less `amd64`/SBC nodes and any node intentionally powered off by `ChargeLoopController`.
- Debounces transitions across `debounce_polls` (default 2) consecutive polls and requires
  at least `min_usb_nodes_for_blackout` discharging USB phone nodes before shedding load.
- Sheds `thermal_pausable` and non-critical workloads first while keeping `critical_apps`
  alive; below `shed_floor_pct` (default 15%), gracefully stops stateful/database apps and
  remaining workloads before abrupt battery exhaustion.
- Worker-side `WorkerAutonomousPowerGuard` tracks Master contact and gracefully stops local
  managed services once if Master is unreachable for `> autonomous_master_timeout_sec` AND
  battery is discharging at `<= autonomous_shutdown_battery_pct`.
- MicroSD wear protection: poll streaks stay in memory; optional state file is atomically
  written ONLY on actual state transitions.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .battery_guard import extract_battery_details
from .state_vault import _atomic_write_bytes, ensure_secure_dir
from .usb_hardening import node_usb_mode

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


def _parse_int(value: Any, default: int, field_name: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    return int(value)


@dataclass
class UpsGuardConfig:
    """Configuration for Master blackout detection & Worker autonomous power guard (opt-in)."""

    enabled: bool = False
    min_usb_nodes_for_blackout: int = 1
    debounce_polls: int = 2
    critical_apps: list[str] = field(default_factory=lambda: list(DEFAULT_CRITICAL_APPS))
    shed_floor_pct: int = 15
    auto_resume_on_recovery: bool = False
    autonomous_shutdown_enabled: bool = False
    autonomous_master_timeout_sec: int = 300
    autonomous_shutdown_battery_pct: int = 12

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
            auto_resume_on_recovery=bool(data.get("auto_resume_on_recovery", False))
            if isinstance(data.get("auto_resume_on_recovery", False), bool)
            else _raise_bool("ups_guard.auto_resume_on_recovery"),
            autonomous_shutdown_enabled=bool(data.get("autonomous_shutdown_enabled", False))
            if isinstance(data.get("autonomous_shutdown_enabled", False), bool)
            else _raise_bool("ups_guard.autonomous_shutdown_enabled"),
            autonomous_master_timeout_sec=_parse_int(
                data.get("autonomous_master_timeout_sec"), 300, "ups_guard.autonomous_master_timeout_sec"
            ),
            autonomous_shutdown_battery_pct=_parse_int(
                data.get("autonomous_shutdown_battery_pct"), 12, "ups_guard.autonomous_shutdown_battery_pct"
            ),
        )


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


class ClusterUpsGuard:
    """Master-side blackout detector and staged load-shedding controller (`pc ups`)."""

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
    ) -> None:
        self.controller = controller
        self._config = config
        self._is_intentionally_off_fn = is_node_intentionally_off_fn
        self._stop_app_fn = stop_app_fn
        self._start_app_fn = start_app_fn
        self._list_apps_fn = list_apps_fn
        self._state_path = Path(state_path) if state_path is not None else None
        self._now_fn = now_fn or time.time

        self._lock = threading.RLock()
        self._state: str = "ac_power"  # "ac_power" | "blackout" | "critical_floor"
        self._discharging_streak: int = 0
        self._ac_recovery_streak: int = 0
        self._last_transition_ts: int = 0
        self._last_tick_ts: int = 0
        self._shed_apps: list[dict[str, Any]] = []
        self._ready_to_resume: list[dict[str, Any]] = []
        self._last_monitored: list[dict[str, Any]] = []
        self._last_ignored: list[dict[str, str]] = []
        self._events: list[dict[str, Any]] = []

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

    def _is_node_intentionally_off(self, node_id: str) -> bool:
        if self._is_intentionally_off_fn is not None:
            try:
                return bool(self._is_intentionally_off_fn(node_id))
            except Exception as exc:
                LOG.warning("is_node_intentionally_off_fn error for %s: %s", node_id, exc)
                return False
        charge_loop = getattr(self.controller, "charge_loop", None)
        fn = getattr(charge_loop, "is_node_intentionally_off", None)
        if callable(fn):
            try:
                return bool(fn(node_id))
            except Exception as exc:
                LOG.warning("charge_loop.is_node_intentionally_off error for %s: %s", node_id, exc)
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

    def _list_running_apps(self) -> list[dict[str, Any]]:
        if self._list_apps_fn is not None:
            rows = self._list_apps_fn()
            return [dict(r) for r in rows if isinstance(r, dict)]
        apps_mgr = getattr(self.controller, "apps", None)
        if apps_mgr is None:
            return []
        deployed: list[dict[str, Any]] = []
        try:
            raw = apps_mgr.list_deployed()
            if isinstance(raw, list):
                deployed = [dict(r) for r in raw if isinstance(r, dict)]
        except Exception as exc:
            LOG.warning("UPS guard failed listing deployed apps: %s", exc)
        return deployed

    def _stop_app(self, app_name: str, node_id: str) -> dict[str, Any]:
        if self._stop_app_fn is not None:
            try:
                res = self._stop_app_fn(app_name, node_id)
                return res if isinstance(res, dict) else {"ok": bool(res)}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}
        apps_mgr = getattr(self.controller, "apps", None)
        if apps_mgr is None:
            return {"ok": False, "error": "controller.apps unavailable"}
        try:
            return apps_mgr.service_action(app_name, "stop", node_id=node_id or None)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _start_app(self, app_name: str, node_id: str) -> dict[str, Any]:
        if self._start_app_fn is not None:
            try:
                res = self._start_app_fn(app_name, node_id)
                return res if isinstance(res, dict) else {"ok": bool(res)}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}
        apps_mgr = getattr(self.controller, "apps", None)
        if apps_mgr is None:
            return {"ok": False, "error": "controller.apps unavailable"}
        try:
            return apps_mgr.service_action(app_name, "start", node_id=node_id or None)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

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

    def _persist_transition_state_locked(self) -> None:
        if self._state_path is None:
            return
        payload = {
            "state": self._state,
            "last_transition_ts": self._last_transition_ts,
            "shed_apps": list(self._shed_apps),
            "ready_to_resume": list(self._ready_to_resume),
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
            LOG.warning("Failed persisting UPS transition state to %s: %s", self._state_path, exc)

    def _shed_non_critical_apps(self, cfg: UpsGuardConfig, *, ts: float) -> list[dict[str, Any]]:
        critical_set = {name.strip().lower() for name in cfg.critical_apps}
        already_shed = {(item["name"], item.get("node_id", "")) for item in self._shed_apps}
        candidates: list[dict[str, Any]] = []
        for svc in self._list_running_apps():
            name = str(svc.get("name") or "").strip()
            if not name:
                continue
            status = str(svc.get("status") or "running").strip().lower()
            if status in {"stopped", "removed", "exited"}:
                continue
            if name.lower() in critical_set:
                continue
            node_id = str(svc.get("node_id") or "").strip()
            if (name, node_id) in already_shed:
                continue
            candidates.append(
                {
                    "name": name,
                    "node_id": node_id,
                    "thermal_pausable": bool(svc.get("thermal_pausable", False)),
                }
            )
        # Shed heavy thermal_pausable apps first, then remaining non-critical apps
        candidates.sort(key=lambda item: (0 if item["thermal_pausable"] else 1, item["name"]))
        stopped: list[dict[str, Any]] = []
        for item in candidates:
            res = self._stop_app(item["name"], item["node_id"])
            rec = {
                "name": item["name"],
                "node_id": item["node_id"],
                "thermal_pausable": item["thermal_pausable"],
                "phase": "blackout_shed",
                "ok": bool(res.get("ok")),
                "error": str(res.get("error") or ""),
                "ts": int(ts),
            }
            stopped.append(rec)
            if rec["ok"]:
                self._shed_apps.append(rec)
        return stopped

    def _shed_floor_apps(self, *, ts: float) -> list[dict[str, Any]]:
        already_shed = {(item["name"], item.get("node_id", "")) for item in self._shed_apps}
        candidates: list[dict[str, Any]] = []
        for svc in self._list_running_apps():
            name = str(svc.get("name") or "").strip()
            if not name:
                continue
            status = str(svc.get("status") or "running").strip().lower()
            if status in {"stopped", "removed", "exited"}:
                continue
            node_id = str(svc.get("node_id") or "").strip()
            if (name, node_id) in already_shed:
                continue
            is_stateful = name.lower() in STATEFUL_DATABASE_APPS or bool(svc.get("stateful", False))
            candidates.append({"name": name, "node_id": node_id, "stateful": is_stateful})

        # Flush & stop database/stateful services FIRST, then all remaining services
        candidates.sort(key=lambda item: (0 if item["stateful"] else 1, item["name"]))
        stopped: list[dict[str, Any]] = []
        for item in candidates:
            res = self._stop_app(item["name"], item["node_id"])
            rec = {
                "name": item["name"],
                "node_id": item["node_id"],
                "stateful": item["stateful"],
                "phase": "critical_floor_stop",
                "ok": bool(res.get("ok")),
                "error": str(res.get("error") or ""),
                "ts": int(ts),
            }
            stopped.append(rec)
            if rec["ok"]:
                self._shed_apps.append(rec)
        return stopped

    def tick(self, snapshots: list[Any], *, now: float | None = None) -> dict[str, Any]:
        """Evaluate one non-blocking UPS poll cycle over live node snapshots."""
        ts = float(self._now_fn() if now is None else now)
        cfg = self._get_config()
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

        monitored: list[dict[str, Any]] = []
        discharging: list[dict[str, Any]] = []
        ignored: list[dict[str, str]] = []

        for snap in snapshots or []:
            node = getattr(snap, "node", None)
            if node is None or not getattr(snap, "online", False):
                continue
            nid = str(getattr(node, "id", "") or "").strip()
            if not nid:
                continue
            if self._is_node_intentionally_off(nid):
                ignored.append({"node_id": nid, "reason": "charge_loop_intentionally_off"})
                continue
            health = getattr(snap, "health", None)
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
            }
            monitored.append(row)
            if det["status"] == "DISCHARGING":
                discharging.append(row)

        min_pct = min((r["battery_pct"] for r in discharging if r["battery_pct"] is not None), default=None)
        floor_breached = [
            r for r in discharging if r["battery_pct"] is not None and r["battery_pct"] <= cfg.shed_floor_pct
        ]
        blackout_poll = len(discharging) >= cfg.min_usb_nodes_for_blackout
        ac_restored_poll = len(monitored) > 0 and len(discharging) == 0

        transition: str | None = None
        shed_now: list[dict[str, Any]] = []
        resumed_now: list[dict[str, Any]] = []

        with self._lock:
            self._last_tick_ts = int(ts)
            self._last_monitored = list(monitored)
            self._last_ignored = list(ignored)

            if self._state == "ac_power":
                if blackout_poll:
                    self._discharging_streak += 1
                    self._ac_recovery_streak = 0
                    if self._discharging_streak >= cfg.debounce_polls:
                        prev = self._state
                        self._state = "blackout"
                        transition = f"{prev}->blackout"
                        self._ready_to_resume = []
                        names = ", ".join(r["node_id"] for r in discharging)
                        detail = (
                            f"AC power lost: {len(discharging)} USB phone node(s) discharging "
                            f"({names}; min battery={min_pct}%). Shedding non-critical apps while "
                            f"preserving critical apps ({', '.join(cfg.critical_apps) or 'none'})."
                        )
                        shed_now = self._shed_non_critical_apps(cfg, ts=ts)
                        self._record_transition_locked(
                            ts=ts,
                            from_state=prev,
                            to_state="blackout",
                            detail=detail,
                            metadata={"discharging_nodes": [r["node_id"] for r in discharging], "shed_count": len(shed_now)},
                        )
                        self._dispatch_alert(
                            "ups:cluster:blackout",
                            "Cluster Blackout Detected — Battery UPS Mode",
                            detail,
                            severity="critical",
                            metadata={
                                "state": "blackout",
                                "discharging_nodes": [r["node_id"] for r in discharging],
                                "min_battery_pct": min_pct,
                                "shed_apps": [a["name"] for a in shed_now if a.get("ok")],
                            },
                        )
                else:
                    self._discharging_streak = 0

            # Evaluate critical floor both on immediate blackout entry and subsequent blackout ticks
            if self._state == "blackout" and floor_breached:
                prev = self._state
                self._state = "critical_floor"
                transition = f"{prev}->critical_floor" if transition is None else f"{transition}->critical_floor"
                low_desc = ", ".join(f"{r['node_id']}={r['battery_pct']}%" for r in floor_breached)
                detail = (
                    f"Critical UPS battery floor (<= {cfg.shed_floor_pct}%) reached on {low_desc}. "
                    "Gracefully stopping databases and remaining workloads before power exhaustion."
                )
                floor_stopped = self._shed_floor_apps(ts=ts)
                shed_now.extend(floor_stopped)
                self._record_transition_locked(
                    ts=ts,
                    from_state=prev,
                    to_state="critical_floor",
                    detail=detail,
                    metadata={"floor_nodes": [r["node_id"] for r in floor_breached], "stopped_count": len(floor_stopped)},
                )
                self._dispatch_alert(
                    "ups:cluster:critical_floor",
                    "CRITICAL UPS Battery Floor — Databases Stopped",
                    detail,
                    severity="critical",
                    metadata={
                        "state": "critical_floor",
                        "floor_pct": cfg.shed_floor_pct,
                        "floor_nodes": floor_breached,
                        "stopped_apps": [a["name"] for a in floor_stopped if a.get("ok")],
                    },
                )
            elif self._state in {"blackout", "critical_floor"}:
                if ac_restored_poll:
                    self._ac_recovery_streak += 1
                    if self._ac_recovery_streak >= cfg.debounce_polls:
                        prev = self._state
                        self._state = "ac_power"
                        self._discharging_streak = 0
                        self._ac_recovery_streak = 0
                        transition = f"{prev}->ac_power"
                        previously_shed = list(self._shed_apps)
                        self._shed_apps = []
                        if cfg.auto_resume_on_recovery:
                            for item in previously_shed:
                                res = self._start_app(item["name"], item.get("node_id", ""))
                                resumed_now.append(
                                    {
                                        "name": item["name"],
                                        "node_id": item.get("node_id", ""),
                                        "ok": bool(res.get("ok")),
                                        "error": str(res.get("error") or ""),
                                    }
                                )
                            self._ready_to_resume = [r for r in resumed_now if not r["ok"]]
                        else:
                            self._ready_to_resume = previously_shed
                        detail = (
                            f"AC power restored across {len(monitored)} monitored phone node(s). "
                            + (
                                f"Auto-resumed {sum(1 for r in resumed_now if r['ok'])}/{len(previously_shed)} shed app(s)."
                                if cfg.auto_resume_on_recovery
                                else f"{len(previously_shed)} previously shed app(s) ready to resume."
                            )
                        )
                        self._record_transition_locked(
                            ts=ts,
                            from_state=prev,
                            to_state="ac_power",
                            detail=detail,
                            metadata={"ready_to_resume": [a["name"] for a in self._ready_to_resume]},
                        )
                        self._dispatch_alert(
                            "ups:cluster:ac_restored",
                            "Cluster AC Power Restored",
                            detail,
                            severity="info",
                            metadata={
                                "state": "ac_power",
                                "ready_to_resume": [a["name"] for a in self._ready_to_resume],
                                "auto_resumed": [r["name"] for r in resumed_now if r["ok"]],
                            },
                        )
                else:
                    self._ac_recovery_streak = 0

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

    def status(self) -> dict[str, Any]:
        """Return live UPS guard status, streaks, monitored nodes, shed apps, and transition log."""
        cfg = self._get_config()
        with self._lock:
            return {
                "enabled": bool(cfg.enabled),
                "config": cfg.to_dict(),
                "state": self._state,
                "discharging_streak": self._discharging_streak,
                "ac_recovery_streak": self._ac_recovery_streak,
                "last_tick_ts": self._last_tick_ts,
                "last_transition_ts": self._last_transition_ts,
                "monitored_nodes": list(self._last_monitored),
                "ignored_nodes": list(self._last_ignored),
                "shed_apps": list(self._shed_apps),
                "ready_to_resume": list(self._ready_to_resume),
                "events": list(reversed(self._events[-20:])),
            }


class WorkerAutonomousPowerGuard:
    """Worker-side autonomous fallback when Master dies or loses power during a blackout.

    Tracks `last_master_contact_ts` (updated whenever Master authenticates/polls `/health`).
    When `autonomous_shutdown_enabled` is True AND Master has been unreachable for longer
    than `autonomous_master_timeout_sec` AND local battery is `DISCHARGING` at or below
    `autonomous_shutdown_battery_pct`, invokes `stop_services_fn()` once to flush and stop
    managed services cleanly before battery exhaustion.
    """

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
                unreachable_sec > float(self.config.autonomous_master_timeout_sec)
                and status == "DISCHARGING"
                and pct is not None
                and pct <= self.config.autonomous_shutdown_battery_pct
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
