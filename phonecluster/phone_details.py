"""What the phone page shows about one phone, built from the Master's own records.

No worker is contacted, so this works while the phone is offline (when it matters most):

- **recovery**: for each app recorded on the phone, its backups (the newest copy a restore could
  use, the last attempt and the last check) and whether automatic failover would bring it back on
  another phone, or why not. A recent failed backup is told apart from an older usable one.
- **connection**: the control and data path the Master uses for the phone, the last good probe on
  each link, why it fell back, how long the last recovery took, and one timeline of transport
  and USB watchdog events. Reading it never triggers a probe, a service action or a hub power cycle.

Python 3.9+ standard library only.
"""

from __future__ import annotations

from typing import Any

from .app_backups import _collection_confirmed, describe_age, same_installation, usable_verified_archive

TIMELINE_LIMIT = 12

# USB watchdog decisions that are routine and would only clutter a timeline.
_QUIET_WATCHDOG_ACTIONS = frozenset({
    "healthy_or_below_threshold", "cooldown_active", "skip_non_usb", "skip_no_serial",
})

_WATCHDOG_TEXT = {
    "stage1_adb_reconcile": "USB watchdog re-created the ADB tunnels",
    "stage1_link_bounce": "USB watchdog restarted the USB network link",
    "stage2_sysfs_reenumerate": "USB watchdog re-detected the USB device",
    "stage3_uhubctl_cycle": "USB watchdog switched the hub port off and on",
    "stage3_uhubctl_disabled": "Hub power cycling is off (usb_watchdog.allow_uhubctl), so nothing more was tried",
    "stage3_uhubctl_refused": "Hub power cycle refused for safety",
    "device_absent": "The phone is not detected on USB (unplugged or without power)",
    "rate_limited_hourly": "USB resets paused: the hourly limit was reached",
    "deferred_update_lock": "USB checks paused while an update or backup runs",
    "intentionally_powered_off": "Switched off on purpose by the charge loop",
}

_PLANE = {"usb": "USB", "wifi": "Wi-Fi"}


# ---------------------------------------------------------------------------
# Recovery
# ---------------------------------------------------------------------------

def _backup_note(entry: dict[str, Any], usable: dict[str, Any] | None, attempt_failed: bool, now: float) -> str:
    """Explain the gap between the newest backup and the one a restore would really use."""
    err = str(entry.get("last_error") or "unknown error")[:200]
    verr = str(entry.get("last_verify_error") or "unknown error")[:200]
    newest = entry.get("last_snapshot_id")
    if usable is None:
        if attempt_failed:
            return f"No usable backup yet: the last attempt failed ({err})"
        if entry.get("last_verify_ok") is False:
            return f"No usable backup yet: the newest one failed its check ({verr})"
        if newest:
            return "The newest backup is not checked yet, so a restore can't use it"
        return ""
    used = describe_age(usable.get("created_at"), now)
    if attempt_failed and float(entry.get("last_attempt_at") or 0) >= float(usable.get("created_at") or 0):
        return (f"The last backup attempt failed {describe_age(entry.get('last_attempt_at'), now)} ({err}). "
                f"A restore would use the older verified backup from {used}")
    if newest and newest != usable.get("snapshot_id"):
        if entry.get("last_verify_ok") is False:
            return f"The newest backup failed its check ({verr}). A restore would use the older verified backup from {used}"
        return f"The newest backup is not checked yet. A restore would use the verified backup from {used}"
    return ""


def recovery_details(controller: Any, node_id: str, *, now: float | None = None) -> dict[str, Any]:
    fo = controller.failover
    backups = getattr(controller, "app_backups", None)
    now = float(now if now is not None else fo._now())
    try:
        pol = fo.policy()
        pol_err = ""
    except ValueError as exc:
        from .failover import FailoverPolicy

        pol, pol_err = FailoverPolicy(), str(exc)
    recs = controller.apps.load_apps_state(config_path=fo.config_path())
    entries: dict[str, Any] = backups.store().load()["apps"] if backups is not None else {}
    rows = {r["app"]: r for r in (backups.status()["apps"] if backups is not None else [])}
    fstate = fo.store().load()
    pending = {a: p for a, p in fstate["pending"].items() if p.get("from_node") == node_id}
    held = {h["app"] for h in fo.held_moves() if h["from_node"] == node_id}

    apps: list[dict[str, Any]] = []
    for app in sorted(a for a, r in recs.items() if isinstance(r, dict) and r.get("node_id") == node_id):
        entry = entries.get(app) or {}
        row = rows.get(app) or {}
        usable = usable_verified_archive(entry, recs[app])
        attempt_failed = bool(entry.get("last_error")) and int(entry.get("consecutive_failures") or 0) > 0
        note = _backup_note(entry, usable, attempt_failed, now)
        if not usable and not attempt_failed and entry.get("archives"):
            newest = entry["archives"][-1]
            if not _collection_confirmed(newest):
                note = "The worker did not confirm a complete copy. Update the worker and take a fresh backup."
            elif not same_installation(newest, recs[app]):
                note = "This backup belongs to a different installation. Take and verify a fresh backup."
        item: dict[str, Any] = {
            "app": app,
            **fo.recovery_outlook(app, usable, pol=pol, now=now),
            "backup": {
                "enabled": bool(row.get("enabled")),
                "health": str(row.get("health") or "off"),
                "last_success_at": row.get("last_success_at"),
                "last_attempt_at": row.get("last_attempt_at"),
                "last_attempt_failed": attempt_failed,
                "last_error": str(entry.get("last_error") or "")[:200] if attempt_failed else "",
                "last_verify_at": row.get("last_verify_at"),
                "last_verify_ok": row.get("last_verify_ok"),
                "last_verify_error": str(row.get("last_verify_error") or "")[:200],
                "usable": None if usable is None else {
                    "snapshot_id": usable.get("snapshot_id"),
                    "created_at": usable.get("created_at"),
                    "source_node": usable.get("node_id") or "",
                    "from_this_phone": (usable.get("node_id") or node_id) == node_id,
                },
                "note": note,
            },
            "held": app in held,
            "waiting": None,
        }
        p = pending.get(app)
        if p:
            restorable = bool(p.get("backup_snapshot_id") or p.get("stateless"))
            item["waiting"] = {
                "since": p.get("since"),
                "note": str(p.get("note") or "")[:300],
                "command": f"pc failover restore {app} --to {p.get('suggested_node') or '<node>'}" if restorable else "",
            }
        apps.append(item)
    return {
        "failover_enabled": pol.enabled,
        "policy_error": pol_err,
        "node_state": fo.tracker.describe(node_id, now, pol),
        "apps": apps,
    }


# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------

def _transport_entry(ev: dict[str, Any]) -> dict[str, Any]:
    kind = str(ev.get("kind") or "")
    reason = str(ev.get("reason") or "")
    ctl = _PLANE.get(str(ev.get("control_plane") or ""), "?")
    if kind == "failover":
        text, tone = f"Switched to {ctl} only", "warn"
    elif kind == "recovery":
        text, tone = "Back on USB control with Wi-Fi data", "ok"
    elif kind == "offline":
        text, tone = "Unreachable on every link", "bad"
    elif kind == "online":
        text, tone = f"Reachable again over {ctl}", "ok"
    else:
        text, tone = f"Routing changed: {str(ev.get('to_state') or '').replace('_', ' ')}", "neutral"
    return {"ts": int(ev.get("ts") or 0), "source": "transport", "kind": kind,
            "text": text, "detail": reason, "tone": tone}


def _watchdog_entry(ev: dict[str, Any]) -> dict[str, Any] | None:
    action = str(ev.get("action") or "")
    if not action or action in _QUIET_WATCHDOG_ACTIONS:
        return None
    ok = ev.get("ok", True) is not False
    text = _WATCHDOG_TEXT.get(action, f"USB watchdog: {action.replace('_', ' ')}")
    if action.startswith("stage") and not ok and action not in ("stage3_uhubctl_disabled", "stage3_uhubctl_refused"):
        text += " (it did not help)"
    tone = "bad" if (not ok or action in ("device_absent", "rate_limited_hourly")) else "neutral"
    return {"ts": int(ev.get("ts") or 0), "source": "usb_watchdog", "kind": action,
            "text": text, "detail": str(ev.get("detail") or ev.get("error") or "")[:200], "tone": tone}


def _last_recovery(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The newest transport recovery and how long the fallback before it lasted (events newest first)."""
    for i, ev in enumerate(events):
        if ev.get("kind") != "recovery":
            continue
        start = None  # the first failover or offline event of this episode, back to the previous recovery
        for older in events[i + 1:]:
            if older.get("kind") == "recovery":
                break
            if older.get("kind") in ("failover", "offline"):
                start = older
        out: dict[str, Any] = {"at": int(ev.get("ts") or 0), "after_sec": None, "cause": ""}
        if start is not None:
            out["after_sec"] = max(0, int(ev.get("ts") or 0) - int(start.get("ts") or 0))
            out["cause"] = str(start.get("reason") or "")
        return out
    return None


def connection_details(controller: Any, node_id: str, *, watchdog: Any | None = None,
                       limit: int = TIMELINE_LIMIT) -> dict[str, Any]:
    tr = getattr(controller, "transport", None)
    if tr is None:
        return {"available": False}
    st = tr.status(event_limit=10_000)
    row = next((r for r in st.get("nodes") or [] if r.get("node_id") == node_id), None)
    if row is None:
        return {"available": False}
    t_events = [e for e in st.get("events") or [] if e.get("node_id") == node_id]
    timeline = [_transport_entry(e) for e in t_events]
    if watchdog is not None:
        try:
            wd_events = watchdog.status(event_limit=500).get("events") or []
        except Exception:
            wd_events = []
        for ev in wd_events:
            if ev.get("node_id") == node_id and (entry := _watchdog_entry(ev)) is not None:
                timeline.append(entry)
    timeline.sort(key=lambda e: e["ts"], reverse=True)

    def plane(name: str) -> dict[str, Any]:
        ph = row.get(name) or {}
        return {"configured": bool(ph.get("configured")), "status": ph.get("status") or "unconfigured",
                "last_ok_ts": ph.get("last_ok_ts") or 0, "last_checked_ts": ph.get("last_checked_ts") or 0,
                "latency_ms": ph.get("latency_ms"), "last_error": ph.get("last_error") or ""}

    fell_back = bool(row.get("failover_active")) or row.get("state") == "offline"
    return {
        "available": True,
        "has_dual_plane": bool(row.get("has_dual_plane")),
        "state": row.get("state") or "",
        "control_plane": row.get("control_plane") or "",
        "data_plane": row.get("data_plane") or "",
        "manual_override": row.get("manual_override") or "",
        "fallback": {"active": fell_back, "since": row.get("last_transition_ts") or 0,
                     "cause": row.get("last_transition_reason") or ""} if fell_back else None,
        "usb": plane("usb"),
        "wifi": plane("wifi"),
        "last_recovery": _last_recovery(t_events),
        "failovers": int(row.get("failover_count") or 0),
        "recoveries": int(row.get("recovery_count") or 0),
        "timeline": timeline[: max(0, int(limit))],
    }


def build(controller: Any, node_id: str, *, watchdog: Any | None = None, now: float | None = None) -> dict[str, Any]:
    with controller.config_lock:
        controller.config.get_node(node_id)  # KeyError for an unknown phone
    return {
        "node_id": node_id,
        "now": int(now if now is not None else controller.failover._now()),
        "recovery": recovery_details(controller, node_id, now=now),
        "connection": connection_details(controller, node_id, watchdog=watchdog),
    }


__all__ = ["build", "connection_details", "recovery_details"]
