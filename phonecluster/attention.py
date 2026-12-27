"""One short list of everything in the cluster that needs the owner ("Needs attention").

Each feature reports problems on its own dashboard card (backups on Apps, radios on Apps, remote
access on Network, login on Settings). This gathers them, worst first, each with one plain sentence
and one fix: a command to run or the tab that has the button. The Overview tab and `pc top` show it.

`collect()` is a pure function over the status dicts the features already produce, so it is cheap
and easy to test; `gather()` fetches those dicts from a running Master and never raises.
"""

from __future__ import annotations

import logging
import shlex
import time
from typing import Any, Callable

from .ssh_host_keys import RENEW_COMMAND, SHARED_KEY_TEXT, UNFINISHED_TEXT, key_problems

LOG = logging.getLogger("phonecluster.attention")

_RANK = {"bad": 0, "warn": 1, "info": 2}  # "info" is good to know: listed last, and never counted or coloured as a problem


def _item(id_: str, severity: str, title: str, detail: str = "", *, command: str = "", tab: str = "") -> dict[str, Any]:
    return {"id": id_, "severity": severity, "title": title, "detail": detail, "command": command, "tab": tab}


def _ago(ts: Any, now: float) -> str:
    try:
        sec = max(0, int(now - float(ts)))
    except (TypeError, ValueError):
        return ""
    if sec < 3600:
        return f"{max(1, sec // 60)} min"
    if sec < 86400 * 2:
        return f"{sec // 3600} h"
    return f"{sec // 86400} days"


def settings_copy_problem(offsite: dict[str, Any]) -> tuple[str, str, str] | None:
    """Why this Master could not be rebuilt if its SD card died now: a title, what to do, and the command for it."""
    st = offsite.get("settings") or {}
    if not st.get("phones") or offsite.get("policy_error"):  # the latter has its own message
        return None
    lost = "If its SD card dies, every phone and app has to be set up again. "
    if not offsite.get("configured"):
        return ("There is no copy of this Master", lost + "A USB stick is enough for one that keeps itself up to date.",
                "pc backup offsite config --help")
    if not st.get("included"):
        return ("The offsite copies leave out this Master itself", lost + "Turn its settings on, they are always encrypted.",
                "pc backup offsite config --include-settings on")
    if st.get("same_disk"):
        return ("The offsite copies are on this Master's own disk", "They are lost together with it. Use another drive.",
                "pc backup offsite config --help")
    if not offsite.get("enabled") and (st.get("stale") or not st.get("copies")):
        return ("Offsite copies are turned off", "There is no current copy of this Master. " + lost.strip(),
                "pc backup offsite config --enable")
    if not st.get("copies"):
        return "There is no copy of this Master yet", lost + "Make the first one now.", "pc backup offsite push"
    if st.get("stale"):
        return ("The copy of this Master is out of date", "Changes of the last day or more are not in it.",
                "pc backup offsite push")
    return None


def collect(*, login_required: bool, backups: dict[str, Any] | None = None, failover: dict[str, Any] | None = None,
            radios: dict[str, Any] | None = None, remote: dict[str, Any] | None = None,
            nodes: list[dict[str, Any]] | None = None, power: dict[str, Any] | None = None,
            offsite: dict[str, Any] | None = None, upgrades: list[dict[str, Any]] | None = None,
            volume_report: dict[str, Any] | None = None, ssh_keys: tuple[list[list[str]], list[str]] | None = None,
            now: float | None = None, replaced: bool = False) -> list[dict[str, Any]]:
    """Problems worth the owner's time, worst first. Inputs that are None were not available."""
    t = time.time() if now is None else float(now)
    items: list[dict[str, Any]] = []
    remote = remote or {}
    remote_on = bool(remote.get("wireguard") or remote.get("tailscale"))

    if replaced:
        items.append(_item(
            "replaced", "bad", "Another Master has taken over these phones",
            "This one no longer controls them. Its schedules, alerts and offsite copies are paused. Turn it off. Only if "
            "it should be in charge again, run the command here.", command="pc master takeover", tab="settings"))

    if not login_required:
        items.append(_item(
            "login-off", "bad" if remote_on else "warn", "Dashboard login is off",
            "Remote access is set up, so anyone who reaches the dashboard can control the cluster."
            if remote_on else "Anyone on your network can use this dashboard and change the cluster.",
            command="pc dashboard-login on", tab="settings"))

    pw = power or {}
    if pw.get("enabled"):
        paused = [str(a.get("name")) for a in pw.get("shed_apps") or [] if isinstance(a, dict)]
        waiting = [str(a.get("name")) for a in pw.get("ready_to_resume") or [] if isinstance(a, dict)]
        if pw.get("state") in ("blackout", "critical_floor"):
            low = pw.get("state") == "critical_floor"
            pcts = [r["battery_pct"] for r in pw.get("monitored_nodes") or []
                    if r.get("status") == "DISCHARGING" and isinstance(r.get("battery_pct"), int)]
            detail = f"Running on battery for {_ago(pw.get('outage_started_at'), t) or 'a moment'}"
            detail += f", lowest phone at {min(pcts)}%. " if pcts else ". "
            detail += f"Paused: {', '.join(paused)}." if paused else "Nothing had to be paused yet."
            items.append(_item("power-cut", "bad", "Power cut: batteries nearly empty" if low else "Power cut", detail,
                               command="pc ups status", tab="setup"))
        elif waiting and not (pw.get("config") or {}).get("auto_resume_on_recovery", True):
            items.append(_item("power-resume", "warn", "Apps are still paused after a power cut", ", ".join(waiting),
                               command="pc ups resume", tab="setup"))
        elif any(a.get("error") for a in pw.get("ready_to_resume") or [] if isinstance(a, dict)):
            bad = [str(a.get("name")) for a in pw["ready_to_resume"] if a.get("error")]
            items.append(_item("power-resume", "bad", "Some apps did not start again after a power cut", ", ".join(bad),
                               command="pc ups resume", tab="setup"))
        if (pw.get("mains") or {}).get("error"):
            items.append(_item("power-ups", "warn", "The UPS cannot be reached", str(pw["mains"]["error"]),
                               command="pc ups status", tab="setup"))

    for n in nodes or []:
        nid = str(n.get("id") or n.get("node_id") or "?")
        if n.get("health_unhealthy"):
            items.append(_item(f"node-health:{nid}", "bad", f"Cannot verify health on {nid}",
                               "Services may still be running. Check the worker and connectivity.",
                               command="pc doctor", tab="overview"))
        elif n.get("online") is False:
            since = n.get("offline_since")
            items.append(_item(f"node-offline:{nid}", "bad", f"Phone {nid} is offline",
                               (f"Not answering for {_ago(since, t)}. " if since else "")
                               + "Check power and connectivity. Apps may still be running.",
                               command="pc doctor", tab="overview"))
        elif n.get("overheated") or (n.get("health") or {}).get("overheated"):
            items.append(_item(f"node-hot:{nid}", "warn", f"Phone {nid} is too hot",
                               "New work is held back until it cools down.", tab="overview"))
        else:
            h = n.get("health") or {}
            if h.get("os_env") == "termux" and h.get("has_battery") and not n.get("no_battery") \
                    and h.get("battery_pct") is None and h.get("temp_c") is None and not h.get("telemetry_stale"):
                items.append(_item(f"node-blind:{nid}", "warn", f"No battery or temperature reading from {nid}",
                                   "It cannot be protected from heat or from charging too long. Install the Termux:API app "
                                   "on the phone from the same place as Termux, and open it once.",
                                   command="pc doctor", tab="overview"))
        bg = n.get("battery_guard") or {}
        if n.get("online") is not False and not n.get("no_battery") and bg.get("risk_level") in ("warning", "critical"):
            msgs = [str(f.get("message") or "") for f in bg.get("findings") or [] if f.get("message")]
            items.append(_item(f"battery:{nid}", "bad" if bg["risk_level"] == "critical" else "warn",
                               f"Battery risk on {nid}",
                               ("; ".join(msgs)[:240] + ". " if msgs else "")
                               + "Unplug it from the charger and check the battery for swelling.",
                               tab="overview"))

    groups, unfinished = ssh_keys or ([], [])
    for group in groups:
        names = f"{', '.join(group[:-1])} and {group[-1]}"
        items.append(_item(f"ssh-keys:{group[0]}", "warn", f"{names} have the same SSH key", SHARED_KEY_TEXT,
                           command=RENEW_COMMAND, tab="overview"))
    if unfinished and not groups:
        items.append(_item("ssh-keys-unfinished", "warn", f"New SSH keys for {', '.join(unfinished)} are not finished",
                           UNFINISHED_TEXT, command=RENEW_COMMAND, tab="overview"))

    fo = failover or {}
    if fo.get("policy_error"):
        items.append(_item("failover-config", "bad", "Failover settings have a problem", str(fo["policy_error"]),
                           tab="apps"))
    for p in fo.get("pending") or []:
        app = str(p.get("app") or "?")
        if p.get("uncertain_target"):
            detail = (f"Inspect {p.get('from_node') or '?'} and {p['uncertain_target']}. "
                      "Automatic retries are paused until the placement is confirmed.")
            items.append({**_item(f"failover:{app}", "bad", f"Check both copies of {app}", detail,
                                  command=f"pc failover reconcile {shlex.quote(app)}", tab="apps"),
                          "action": f"check-copies:{app}"})
            continue
        target = str(p.get("suggested_node") or "")
        cmd = f"pc failover restore {shlex.quote(app)}" + (f" --to {shlex.quote(target)}" if target else " --to <phone>")
        detail = f"Its phone ({p.get('from_node') or '?'}) went offline"
        if p.get("since"):
            detail += f" {_ago(p['since'], t)} ago"
        detail += ". Restore it on another phone from its last backup" if p.get("backup_snapshot_id") else \
            ". There is no backup to restore it from"
        items.append(_item(f"failover:{app}", "bad", f"{app} is down and waiting for a restore", detail + ".",
                           command=cmd, tab="apps"))

    bk = backups or {}
    if bk.get("policy_error"):
        items.append(_item("backup-config", "bad", "Backup settings have a problem", str(bk["policy_error"]), tab="apps"))
    for row in bk.get("apps") or []:
        app = str(row.get("app") or "?")
        health = row.get("health")
        if not row.get("deployed") or health in (None, "ok", "off", "pending", "unverified"):
            continue
        err = str(row.get("last_verify_error") or row.get("last_error") or "")
        if health == "failing":
            title = f"Backups of {app} are failing" if row.get("last_verify_ok") is not False \
                else f"The last backup of {app} failed its check"
            items.append(_item(f"backup:{app}", "bad", title, err[:200], command=f"pc backup run {shlex.quote(app)}",
                               tab="apps"))
        elif health == "stale":
            last = row.get("last_success_at")
            items.append(_item(f"backup:{app}", "warn", f"No recent backup of {app}",
                               (f"Last good backup {_ago(last, t)} ago." if last else "It has never been backed up.")
                               + (f" {err[:160]}" if err else ""),
                               command=f"pc backup run {shlex.quote(app)}", tab="apps"))
        elif health == "retrying":
            items.append(_item(f"backup:{app}", "warn", f"Backup of {app} failed, retrying", err[:200], tab="apps"))

    off = offsite or {}
    if off.get("configured") and off.get("policy_error"):
        items.append(_item("offsite-config", "warn", "Offsite backup copies need a setting", str(off["policy_error"])[:300],
                           command="pc backup offsite status", tab="apps"))
    elif off.get("configured") and off.get("enabled"):
        old = [app for app, row in sorted((off.get("apps") or {}).items()) if row.get("stale")]
        err = str(off.get("last_error") or "")
        if old or err:
            what = f"No current copy of {', '.join(old[:4])}{' and others' if len(old) > 4 else ''}. " if old else ""
            items.append(_item("offsite", "warn", "Offsite backup copies are out of date" if old
                               else "Offsite backup copy failed, retrying", (what + err[:200]).strip(),
                               command="pc backup offsite push", tab="apps"))
    if off.get("configured") and not off.get("key_saved") and not off.get("policy_error"):
        items.append(_item("offsite-key", "warn", "Save the backup key somewhere else",
                           "It is only on this Master. If the Master dies, nobody can open the offsite copies without it.",
                           command="pc backup offsite key", tab="apps"))

    problem = settings_copy_problem(off)
    if problem:
        items.append(_item("settings-copy", "warn", problem[0], problem[1], command=problem[2], tab="apps"))

    rv = radios or {}
    bridges = rv.get("bridges") or []
    svc = rv.get("service") or {}
    if bridges and not svc.get("running"):
        items.append(_item("radios-service", "warn", "Shared USB radios are not being served",
                           "The serial bridge service is not running, so apps can't reach the sticks.",
                           command="pc serial-bridge service --apply", tab="apps"))
    for b in bridges:
        name = str(b.get("name") or "?")
        st = b.get("status") or {}
        plugged = bool(st.get("plugged")) if (svc.get("running") and st.get("state")) else bool(b.get("plugged_now"))
        if not plugged:
            items.append(_item(f"radio:{name}", "bad", f"USB radio {name} is unplugged",
                               f"Plug {b.get('device') or 'the stick'} back into the Master's hub.", tab="apps"))
        elif svc.get("running") and st.get("state") == "cannot open":
            items.append(_item(f"radio:{name}", "bad", f"USB radio {name} can't be opened", str(st.get("error") or ""),
                               tab="apps"))

    wg = remote.get("wireguard")
    if wg:
        rs = remote.get("service") or {}
        if not rs.get("running"):
            items.append(_item("remote-service", "warn", "WireGuard remote access is not running",
                               "Devices can't connect until the sync service runs on the Master.",
                               command="pc remote setup wireguard --apply", tab="network"))
        elif not rs.get("interface_up"):
            items.append(_item("remote-down", "bad", "The WireGuard tunnel is down",
                               "Remote devices can't connect.",
                               command=f"journalctl -u wg-quick@{wg.get('interface') or 'pcwg0'} -n 50", tab="network"))
        if wg.get("endpoint_private"):
            items.append(_item("remote-endpoint", "warn", "Remote devices dial a home-network address",
                               f"{wg.get('endpoint')} only works at home. Use your public address or a dynamic-DNS name.",
                               command="pc remote setup wireguard --endpoint <public address>", tab="network"))
    ts = remote.get("tailscale")
    if ts:
        for hp in ts.get("funnel") or []:
            items.append(_item(f"funnel:{hp}", "bad", "Tailscale Funnel makes the dashboard public",
                               f"{hp} is reachable from the whole internet, not just your tailnet.",
                               command="sudo tailscale funnel reset", tab="network"))
        if ts.get("installed") and not ts.get("running"):
            items.append(_item("tailscale-down", "warn", "Tailscale is not logged in on the Master",
                               "Remote access over Tailscale doesn't work until it is.", command="sudo tailscale up",
                               tab="network"))

    for r in upgrades or []:
        if r.get("interrupted"):
            app = str(r["app"])
            items.append(_item(f"upgrade:{app}", "bad", f"The upgrade of {app} was interrupted",
                               "It may not be running. Finish the upgrade, or go back to the version before.",
                               command=f"pc apps upgrade {shlex.quote(app)}", tab="apps"))

    outdated = sorted(str(r["app"]) for r in upgrades or [] if r.get("update_available"))
    if outdated:
        items.append(_item("app-updates", "info", f"{len(outdated)} app{' has an update' if len(outdated) == 1 else 's have updates'}",
                           ", ".join(outdated[:6]) + (f" and {len(outdated) - 6} more" if len(outdated) > 6 else ""),
                           command="pc apps upgrade", tab="apps"))

    if isinstance(volume_report, dict):
        seen_vol_ids: set[str] = set()
        fix_cmd = "pc storage-audit --volumes"
        for vol in volume_report.get("volumes") or []:
            if not isinstance(vol, dict):
                continue
            status = str(vol.get("status") or "").strip().lower()
            if status not in ("over_quota", "disk_low"):
                continue
            app_name = str(vol.get("app") or "?").strip() or "?"
            node_id = str(vol.get("node_id") or "").strip()
            vkey = f"{node_id}:{app_name}" if node_id else app_name
            where = f" on {node_id}" if node_id else ""
            try:
                mb_f = float(vol.get("mb") or 0.0)
            except (TypeError, ValueError):
                mb_f = 0.0
            if status == "over_quota":
                item_id = f"volume-quota:{vkey}"
                if item_id in seen_vol_ids:
                    continue
                seen_vol_ids.add(item_id)
                try:
                    quota_f = float(vol.get("quota_mb") or 0.0)
                except (TypeError, ValueError):
                    quota_f = 0.0
                pct_val = vol.get("quota_pct")
                pct_str = f" ({float(pct_val):.1f}%)" if isinstance(pct_val, (int, float)) and not isinstance(pct_val, bool) else ""
                detail = (
                    f"Using {mb_f:.1f} MB of {quota_f:.1f} MB quota{pct_str}. Prune app data or raise its disk quota."
                    if quota_f > 0.0
                    else f"Using {mb_f:.1f} MB and exceeded its disk quota. Prune app data or adjust the quota."
                )
                items.append({
                    **_item(item_id, "bad", f"{app_name}{where} is over its disk quota", detail,
                            command=fix_cmd, tab="apps"),
                    "fix": fix_cmd,
                })
            elif status == "disk_low":
                item_id = f"volume-disk:{vkey}"
                if item_id in seen_vol_ids:
                    continue
                seen_vol_ids.add(item_id)
                raw_free = vol.get("mount_free_mb")
                raw_used = vol.get("mount_used_pct")
                free_f = float(raw_free) if isinstance(raw_free, (int, float)) and not isinstance(raw_free, bool) else None
                used_f = float(raw_used) if isinstance(raw_used, (int, float)) and not isinstance(raw_used, bool) else None
                is_critical = (free_f is not None and free_f < 256.0) or (used_f is not None and used_f >= 95.0)
                parts = [f"App volume uses {mb_f:.1f} MB"]
                if free_f is not None and used_f is not None:
                    parts.append(f"mount has {free_f:.1f} MB free ({used_f:.1f}% used)")
                elif free_f is not None:
                    parts.append(f"mount has {free_f:.1f} MB free")
                elif used_f is not None:
                    parts.append(f"mount is {used_f:.1f}% full")
                detail = "; ".join(parts) + ". Free up storage before apps fail."
                items.append({
                    **_item(item_id, "bad" if is_critical else "warn", f"Low disk space for {app_name}{where}", detail,
                            command=fix_cmd, tab="apps"),
                    "fix": fix_cmd,
                })

    items.sort(key=lambda i: (_RANK.get(i["severity"], 9), i["id"]))
    return items


def gather(controller: Any, *, login_required: bool | None = None, nodes: list[dict[str, Any]] | None = None,
           radios_view: Callable[[Any], dict[str, Any]] | None = None,
           remote_view: Callable[[Any], dict[str, Any]] | None = None,
           volume_report: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Collect from a running Master. A source that fails is left out instead of failing the list."""
    cfg = controller.config

    def safe(name: str, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except Exception:  # one broken source must not hide the others
            LOG.debug("attention: %s unavailable", name, exc_info=True)
            return None

    def ssh_keys() -> tuple[list[list[str]], list[str]]:
        adb = {n.id: n.adb.serial for n in cfg.nodes if n.adb is not None}
        return key_problems([{"id": n["id"], "host": n.get("host"), "adb": adb.get(n["id"], ""), "health": n.get("health")}
                             for n in nodes or [] if n.get("id") and n.get("online")])

    if radios_view is None:
        from .serial_bridge import dashboard_view as radios_view
    if remote_view is None:
        from .remote_access import dashboard_view as remote_view
    backups = safe("backups", lambda: controller.app_backups.status()) if hasattr(controller, "app_backups") else None
    failover = safe("failover", lambda: controller.failover.status(event_limit=1)) if hasattr(controller, "failover") else None
    cached_volumes = volume_report
    if cached_volumes is None:
        raw_cached = getattr(controller, "_last_volume_report", None)
        if isinstance(raw_cached, dict):
            cached_volumes = raw_cached
    return collect(
        login_required=bool(cfg.dashboard_require_auth) if login_required is None else login_required,
        backups=backups, failover=failover,
        offsite=safe("offsite", lambda: controller.offsite.status()) if hasattr(controller, "offsite") else None,
        radios=safe("radios", lambda: radios_view(cfg)),
        remote=safe("remote", lambda: remote_view(cfg)),
        nodes=nodes,
        power=safe("power", lambda: controller.ups_guard.status()) if hasattr(controller, "ups_guard") else None,
        upgrades=(safe("upgrades", lambda: controller.app_upgrades.check_deployed_upgrades(ask_workers=False))
                  if hasattr(controller, "app_upgrades") else None),
        volume_report=cached_volumes,
        ssh_keys=safe("ssh keys", ssh_keys),
        replaced=bool(safe("mastership", lambda: controller.mastership.superseded()))
        if hasattr(controller, "mastership") else False,
    )


def summary_line(items: list[dict[str, Any]]) -> str:
    """'2 problems, 1 warning' style text for `pc top`; '' when nothing needs attention."""
    bad = sum(1 for i in items if i["severity"] == "bad")
    warn = sum(1 for i in items if i["severity"] == "warn")
    parts = []
    if bad:
        parts.append(f"{bad} problem{'s' if bad != 1 else ''}")
    if warn:
        parts.append(f"{warn} warning{'s' if warn != 1 else ''}")
    return ", ".join(parts)
