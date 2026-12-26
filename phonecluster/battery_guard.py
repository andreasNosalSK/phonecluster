"""Master-Side Battery Swell-Risk Guard & Node Cordon / Drain Orchestrator.

Zero external dependencies (Python 3.9+ stdlib only).
Works alongside Worker `BatteryGuardLoop` (preserving 100% compatibility with
`tests/test_battery_guard.py`) to provide fleet-wide 24/7 Li-Po safety & maintenance:
1. Swell-Risk Detection:
   - Kernel battery `health` != `Good`/`Unknown` (e.g. `Overheat`, `Over voltage`, `Dead`)
   - `temp_c >= 42.0` while `status == "CHARGING"`
   - Sustained high float voltage (`voltage_mv >= 4250` continuously for > 12h while
     charging at >= 95% — classic 24/7 "spicy pillow" failure mode)
   - Critical low battery (`<= 15%` while discharging, e.g. smart plug stuck OFF)
2. Alerts & Smart-Plug Cutoff Hook + Opt-In Auto-Cordon / Auto-Drain.
3. Node Cordon, Uncordon & App Drain (`pc node cordon|uncordon|drain`):
   - Persists per-node `cordoned` + `cordon_reason` in `config/cluster.json`.
   - Migrates managed apps off a drained node using `AppManager.move_app()` while
     skipping cordoned nodes and safely reporting apps with no eligible target.
"""

from __future__ import annotations

import logging
import math
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .auth import build_webhook_opener, is_webhook_target_unsafe, safe_json_dumps
from .config import NodeConfig, validate_node_id

LOG = logging.getLogger("phonecluster.battery_guard")

CHARGING_OVERTEMP_C = 42.0
HIGH_FLOAT_VOLTAGE_MV = 4250
HIGH_FLOAT_PCT_MIN = 95
HIGH_FLOAT_WARN_SEC = 12 * 3600.0  # 12 hours continuous float >= 4250 mV
HIGH_FLOAT_CRIT_SEC = 24 * 3600.0  # 24 hours escalates to critical
CRITICAL_LOW_BATTERY_PCT = 15

_CUTOFF_OPENER = build_webhook_opener()


def extract_battery_details(health: dict[str, Any] | None) -> dict[str, Any]:
    """Extract normalized battery fields from a worker `/health` dict (supports both legacy string & expanded dict)."""
    h = health if isinstance(health, dict) else {}
    raw_det = h.get("battery_details")
    det: dict[str, Any] = dict(raw_det) if isinstance(raw_det, dict) else {}
    # Also gracefully accept a dict passed directly under `battery_health` (additive compatibility)
    bh_raw = h.get("battery_health")
    if isinstance(bh_raw, dict):
        for k, v in bh_raw.items():
            det.setdefault(k, v)
        health_str = str(bh_raw.get("health") or det.get("health") or "UNKNOWN")
    else:
        health_str = str(det.get("health") or bh_raw or "UNKNOWN")

    status_str = str(det.get("status") or h.get("battery_status") or "UNKNOWN").strip().upper().replace(" ", "_")
    health_norm = health_str.strip().upper().replace(" ", "_").replace("-", "_")

    def _opt_int(val: Any) -> int | None:
        if val is None or isinstance(val, bool):
            return None
        try:
            f = float(val)
            return int(round(f)) if math.isfinite(f) else None
        except (TypeError, ValueError, OverflowError):
            return None

    def _opt_float(val: Any) -> float | None:
        if val is None or isinstance(val, bool):
            return None
        try:
            f = float(val)
            return round(f, 2) if math.isfinite(f) else None
        except (TypeError, ValueError, OverflowError):
            return None

    temp_c = _opt_float(det.get("temp_c") if det.get("temp_c") is not None else h.get("temp_c"))
    if det.get("temp_source") == "thermal_zone":
        temp_c = None  # CPU/SoC temperature: a busy chip says nothing about the battery (the thermal limit covers it)
    pct = _opt_int(h.get("battery_pct"))
    voltage_mv = _opt_int(det.get("voltage_mv"))
    current_ma = _opt_int(det.get("current_ma"))
    cycle_count = _opt_int(det.get("cycle_count"))
    cf = _opt_int(det.get("charge_full_uah"))
    cfd = _opt_int(det.get("charge_full_design_uah"))
    wear_pct = _opt_float(det.get("wear_pct"))
    if wear_pct is None and cf is not None and cfd is not None and cfd > 0:
        wear_pct = round(max(0.0, min(100.0, (1.0 - float(cf) / float(cfd)) * 100.0)), 1)

    return {
        "battery_pct": pct,
        "voltage_mv": voltage_mv,
        "current_ma": current_ma,
        "temp_c": temp_c,
        "status": status_str,
        "health": health_norm,
        "cycle_count": cycle_count,
        "charge_full_uah": cf,
        "charge_full_design_uah": cfd,
        "wear_pct": wear_pct,
    }


def _default_post_cutoff_webhook(url: str, payload: dict[str, Any], timeout: float = 5.0) -> bool:
    if not url or is_webhook_target_unsafe(url):
        LOG.warning("Battery cutoff webhook rejected by SSRF guard or empty URL")
        return False
    req = urllib.request.Request(
        url,
        data=safe_json_dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "PhoneCluster-BatteryGuard/1.0"},
        method="POST",
    )
    try:
        with _CUTOFF_OPENER.open(req, timeout=timeout) as resp:
            ok = 200 <= int(getattr(resp, "status", 200)) < 300
            if not ok:
                LOG.warning("Battery cutoff webhook returned HTTP %s", getattr(resp, "status", "?"))
            return ok
    except (urllib.error.URLError, OSError, ValueError) as exc:
        LOG.warning("Battery cutoff webhook request failed: %s", exc)
        return False


class BatteryHealthGuard:
    """Master-side Li-Po battery swell-risk analyzer & automated safeguard coordinator."""

    def __init__(
        self,
        controller: Any,
        *,
        now_fn: Callable[[], float] | None = None,
        webhook_post_fn: Callable[[str, dict[str, Any]], bool] | None = None,
    ) -> None:
        self.controller = controller
        self._now_fn = now_fn or time.time
        # For how long something lasts. A Pi has no clock battery: its time of day can jump by hours or days.
        self._elapsed_fn = now_fn or time.monotonic
        self._webhook_post_fn = webhook_post_fn or _default_post_cutoff_webhook
        self._lock = threading.RLock()
        self._float_since: dict[str, float] = {}
        self._last_status_by_node: dict[str, dict[str, Any]] = {}
        self._last_cutoff_ts: dict[str, float] = {}

    def evaluate_node_health(
        self,
        node_id: str,
        health: dict[str, Any] | None,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Evaluate one node's battery telemetry for Li-Po swell-risk and critical discharge."""
        ts = float(self._now_fn() if now is None else now)
        tick = float(self._elapsed_fn() if now is None else now)
        if isinstance(health, dict) and (health.get("has_battery") is False or health.get("no_battery")):
            # No battery in the phone (removed, or a board with none): nothing can swell or run flat.
            with self._lock:
                self._float_since.pop(node_id, None)
            result = {"node_id": node_id, "risk_level": "ok", "findings": [], "float_hours": 0.0,
                      "details": {}, "no_battery": True, "evaluated_at": int(ts)}
            with self._lock:
                self._last_status_by_node[node_id] = result
            return result
        det = extract_battery_details(health)
        findings: list[dict[str, str]] = []

        # Rule 1: Kernel-reported battery health fault (anything other than GOOD / UNKNOWN / empty)
        bh = det["health"]
        if bh not in {"", "GOOD", "UNKNOWN"}:
            findings.append(
                {
                    "code": "kernel_health_fault",
                    "severity": "critical",
                    "message": f"Kernel reported unhealthy battery state '{bh}' on {node_id}",
                }
            )

        # Rule 2: Over-temperature while actively charging (>= 42.0 C while CHARGING)
        temp_c = det["temp_c"]
        status = det["status"]
        if temp_c is not None and temp_c >= CHARGING_OVERTEMP_C and status == "CHARGING":
            findings.append(
                {
                    "code": "charging_overtemp",
                    "severity": "critical",
                    "message": f"Battery charging over-temperature on {node_id}: {temp_c:.1f}C >= {CHARGING_OVERTEMP_C:.1f}C (swell risk)",
                }
            )

        # Rule 3: Sustained high float voltage (>= 4250 mV continuously > 12h while charging at >= 95%)
        volt = det["voltage_mv"]
        pct = det["battery_pct"]
        in_high_float = (
            volt is not None
            and volt >= HIGH_FLOAT_VOLTAGE_MV
            and status in {"CHARGING", "FULL"}
            and (pct is None or pct >= HIGH_FLOAT_PCT_MIN)
        )
        float_sec = 0.0
        with self._lock:
            if in_high_float:
                float_sec = max(0.0, tick - self._float_since.setdefault(node_id, tick))
            else:
                self._float_since.pop(node_id, None)
        if float_sec > HIGH_FLOAT_WARN_SEC:
            hrs = round(float_sec / 3600.0, 1)
            sev = "critical" if float_sec >= HIGH_FLOAT_CRIT_SEC else "warning"
            findings.append(
                {
                    "code": "sustained_high_float_voltage",
                    "severity": sev,
                    "message": (
                        f"Sustained high float voltage on {node_id}: {volt} mV at {pct if pct is not None else '?'}% "
                        f"for {hrs}h (>12h spicy-pillow swell risk)"
                    ),
                }
            )

        # Rule 4: Critical low battery floor (<= 15% while discharging / not charging)
        if pct is not None and pct <= CRITICAL_LOW_BATTERY_PCT and status in {"DISCHARGING", "NOT_CHARGING"}:
            findings.append(
                {
                    "code": "critical_low_battery",
                    "severity": "critical",
                    "message": f"Battery critically low on {node_id}: {pct}% while {status} (check smart plug / USB power)",
                }
            )

        risk_level = "ok"
        if any(f["severity"] == "critical" for f in findings):
            risk_level = "critical"
        elif findings:
            risk_level = "warning"

        result = {
            "node_id": node_id,
            "risk_level": risk_level,
            "findings": findings,
            "float_hours": round(float_sec / 3600.0, 2),
            "details": det,
            "evaluated_at": int(ts),
        }
        with self._lock:
            self._last_status_by_node[node_id] = result
        return result

    def process_snapshots(
        self,
        snapshots: list[Any],
        *,
        save_config_fn: Callable[[], None] | None = None,
        ingress_manager: Any | None = None,
        now: float | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Evaluate all online snapshots, dispatch alerts/cutoff webhook, and apply opt-in auto-cordon/drain."""
        ts = float(self._now_fn() if now is None else now)
        tick = float(self._elapsed_fn() if now is None else now)
        reports: dict[str, dict[str, Any]] = {}
        alerts_mgr = getattr(self.controller, "alerts", None)

        with self.controller.config_lock:
            safety = self.controller.config.safety
            webhook_url = str(safety.battery_webhook_url or "").strip()
            auto_cordon = bool(safety.auto_cordon_on_battery_critical)
            auto_drain = bool(safety.auto_drain_on_critical)
            webhook_cd = max(30, int(safety.webhook_cooldown_sec or 900))

        for snap in snapshots:
            if not getattr(snap, "online", False):
                continue
            node: NodeConfig = snap.node
            rep = self.evaluate_node_health(node.id, snap.health, now=now)
            reports[node.id] = rep
            if rep["risk_level"] == "ok":
                continue

            for finding in rep["findings"]:
                if alerts_mgr is not None:
                    alerts_mgr.dispatch(
                        f"battery:{node.id}:{finding['code']}",
                        f"Battery {finding['severity'].upper()} on {node.id}",
                        finding["message"],
                        severity=finding["severity"],
                        node_id=node.id,
                        metadata={"code": finding["code"], **rep["details"]},
                    )

            is_swell_critical = any(
                f["severity"] == "critical" and f["code"] in {"kernel_health_fault", "charging_overtemp", "sustained_high_float_voltage"}
                for f in rep["findings"]
            )
            if is_swell_critical and webhook_url:
                with self._lock:
                    last_c = self._last_cutoff_ts.get(node.id)
                    should_post = last_c is None or (tick - last_c) >= float(webhook_cd)
                    if should_post:
                        # Stamp short failure backoff immediately so concurrent polls don't storm;
                        # extend to full `webhook_cd` only if the cutoff webhook actually succeeds.
                        retry_backoff = min(60.0, float(webhook_cd))
                        self._last_cutoff_ts[node.id] = tick - max(0.0, float(webhook_cd) - retry_backoff)
                if should_post:
                    cutoff_ok = False
                    try:
                        cutoff_ok = bool(
                            self._webhook_post_fn(
                                webhook_url,
                                {
                                    "event": "charge_off",
                                    "reason": "battery_swell_risk",
                                    "node_id": node.id,
                                    "message": "; ".join(f["message"] for f in rep["findings"]),
                                    "battery_pct": rep["details"]["battery_pct"],
                                    "voltage_mv": rep["details"]["voltage_mv"],
                                    "temp_c": rep["details"]["temp_c"],
                                    "timestamp": int(ts),
                                },
                            )
                        )
                    except Exception as exc:
                        LOG.warning("Battery cutoff webhook failed for %s: %s", node.id, exc)
                        cutoff_ok = False
                    rep["cutoff_webhook_ok"] = cutoff_ok
                    if cutoff_ok:
                        with self._lock:
                            self._last_cutoff_ts[node.id] = tick
                    else:
                        LOG.warning(
                            "Smart-plug charger cutoff webhook failed for %s during critical battery event; will retry shortly.",
                            node.id,
                        )
                        if alerts_mgr is not None:
                            alerts_mgr.dispatch(
                                f"battery:{node.id}:cutoff_webhook_failed",
                                f"Charger Cutoff Webhook FAILED on {node.id}",
                                f"Failed to trigger charger cutoff webhook for critical battery event on {node.id}; disconnect power manually!",
                                severity="critical",
                                node_id=node.id,
                            )

            if rep["risk_level"] == "critical" and node.role != "master":
                reason = "; ".join(f["message"] for f in rep["findings"])[:180]
                if auto_cordon and not node.cordoned:
                    cordon_node(self.controller, node.id, reason=f"Auto-cordon: {reason}", save_config_fn=save_config_fn)
                    rep["auto_cordoned"] = True
                if auto_drain:
                    try:
                        drain_res = drain_node(
                            self.controller,
                            node.id,
                            dry_run=False,
                            ingress_manager=ingress_manager,
                            save_config_fn=save_config_fn,
                        )
                        rep["auto_drain"] = drain_res
                    except Exception as exc:
                        LOG.warning("Auto-drain failed for %s: %s", node.id, exc)

        return reports

    def last_status(self, node_id: str) -> dict[str, Any] | None:
        with self._lock:
            val = self._last_status_by_node.get(node_id)
            return dict(val) if val is not None else None


# ---------------------------------------------------------------------------
# Node Cordon, Uncordon & App Drain (`pc node cordon | uncordon | drain`)
# ---------------------------------------------------------------------------

def set_no_battery(
    controller: Any,
    node_id: str,
    no_battery: bool,
    *,
    save_config_fn: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Mark a phone as running without a battery (or with one again), save it and tell the phone.

    Without a battery the swell-risk checks and charge limiting skip it, and its power is never switched off.
    """
    clean_id = validate_node_id(node_id)
    with controller.config_lock:
        node = controller.config.get_node(clean_id)
        prev = node.no_battery
        node.no_battery = bool(no_battery)
        if save_config_fn is not None:
            try:
                save_config_fn()
            except Exception:
                node.no_battery = prev
                raise
    pushed: dict[str, Any] = {}
    push = getattr(controller, "push_config_to_node", None)
    if callable(push):
        try:
            pushed = push(node)
        except Exception as exc:  # the Master already treats it right; the phone learns on the next push
            pushed = {"ok": False, "error": str(exc)}
    return {"node_id": clean_id, "no_battery": bool(no_battery), "changed": prev != bool(no_battery), "pushed": pushed}


def cordon_node(
    controller: Any,
    node_id: str,
    *,
    reason: str = "",
    save_config_fn: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Mark `node_id` cordoned so job scheduler and `apps.py` smart placement skip it."""
    clean_id = validate_node_id(node_id)
    clean_reason = str(reason or "Manual maintenance cordon").strip()[:200]
    with controller.config_lock:
        node = controller.config.get_node(clean_id)
        prev = (node.cordoned, node.cordon_reason)
        node.cordoned = True
        node.cordon_reason = clean_reason
        if save_config_fn is not None:
            try:
                save_config_fn()
            except Exception:
                node.cordoned, node.cordon_reason = prev
                raise
    return {"ok": True, "node_id": clean_id, "cordoned": True, "cordon_reason": clean_reason}


def uncordon_node(
    controller: Any,
    node_id: str,
    *,
    save_config_fn: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Clear scheduling cordon on `node_id` so it accepts new jobs and app deployments again."""
    clean_id = validate_node_id(node_id)
    with controller.config_lock:
        node = controller.config.get_node(clean_id)
        prev = (node.cordoned, node.cordon_reason)
        node.cordoned = False
        node.cordon_reason = ""
        if save_config_fn is not None:
            try:
                save_config_fn()
            except Exception:
                node.cordoned, node.cordon_reason = prev
                raise
    return {"ok": True, "node_id": clean_id, "cordoned": False, "cordon_reason": ""}


def drain_node(
    controller: Any,
    node_id: str,
    *,
    target_node: str | None = None,
    dry_run: bool = False,
    config_path: Path | None = None,
    ingress_manager: Any | None = None,
    save_config_fn: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Cordon `node_id` and migrate every managed app on it to compatible uncordoned nodes via `apps.move_app()`.

    Apps with no eligible target node are reported cleanly under `unmigratable` WITHOUT killing them.
    """
    clean_id = validate_node_id(node_id)
    clean_target = validate_node_id(target_node) if target_node else None
    if clean_target and clean_target == clean_id:
        raise ValueError(f"Drain target node '{clean_target}' cannot be the same as drained node '{clean_id}'")

    with controller.config_lock:
        _ = controller.config.get_node(clean_id)
        if clean_target:
            t_obj = controller.config.get_node(clean_target)
            if t_obj.cordoned:
                raise ValueError(f"Requested drain target '{clean_target}' is cordoned")

    if not dry_run:
        cordon_node(controller, clean_id, reason=f"Draining node '{clean_id}'", save_config_fn=save_config_fn)

    # Collect managed apps on `clean_id` from both config/apps_state.json and live worker list
    app_names: list[str] = []
    state_records = controller.apps.load_apps_state(config_path=config_path)
    for app_name, rec in sorted(state_records.items()):
        if isinstance(rec, dict) and rec.get("node_id") == clean_id:
            if app_name not in app_names:
                app_names.append(app_name)
    try:
        live_svcs = controller.apps.list_deployed(node_ids=[clean_id])
    except TypeError:
        try:
            live_svcs = controller.apps.list_deployed()
        except Exception:
            live_svcs = []
    except Exception:
        live_svcs = []
    for svc in live_svcs:
        if svc.get("node_id") == clean_id and svc.get("name"):
            nm = str(svc["name"])
            if nm not in app_names:
                app_names.append(nm)

    migrated: list[dict[str, Any]] = []
    unmigratable: list[dict[str, Any]] = []

    for app_name in app_names:
        try:
            res = controller.apps.move_app(
                app_name,
                from_node=clean_id,
                target_node=clean_target,
                dry_run=dry_run,
                config_path=config_path,
                ingress_manager=ingress_manager,
                save_config_fn=save_config_fn,
            )
            if dry_run and res.get("requires_restore"):
                unmigratable.append({
                    "app": app_name, "phase": "requires_restore", "kept_running": True,
                    "error": f"Prepare {app_name} on {res['to_node']}, restore its data, then finish the move",
                })
            elif res.get("ok"):
                migrated.append(res)
            else:
                unmigratable.append({
                    "app": app_name, "error": res.get("error") or "migration failed", "phase": res.get("phase"),
                    "kept_running": None if res.get("phase") == "source_cleanup" else True,
                })
        except Exception as exc:
            unmigratable.append({"app": app_name, "error": str(exc), "kept_running": True})

    return {
        "ok": len(unmigratable) == 0,
        "node_id": clean_id,
        "cordoned": True if not dry_run else bool(controller.config.get_node(clean_id).cordoned),
        "dry_run": bool(dry_run),
        "apps_found": app_names,
        "migrated": migrated,
        "unmigratable": unmigratable,
    }
