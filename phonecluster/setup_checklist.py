"""The first-run setup checklist on the dashboard's Overview ("Get set up").

Each step is ticked off from the cluster's real state, never from clicks, so it stays right however
the step was done (dashboard, terminal or by editing cluster.json). Installing the phone app is
the one step only the browser can know; the dashboard ticks it itself.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

LOG = logging.getLogger("phonecluster.setup_checklist")

# Turning backups on from the checklist uses the defaults documented for the "backups" block.
BACKUPS_ON = {"enabled": True}


def _step(id_: str, title: str, done: bool, detail: str, *, command: str = "", tab: str = "",
          action: str = "", action_label: str = "") -> dict[str, Any]:
    return {"id": id_, "title": title, "done": bool(done), "detail": detail, "command": command, "tab": tab,
            "action": action, "action_label": action_label}


def alerts_configured(config: Any) -> bool:
    a = getattr(config, "alerts", None)
    if a is None or not getattr(a, "enabled", False):
        return False
    return any(str(getattr(a, f, "") or "").strip() for f in
               ("ntfy_url", "telegram_chat_id", "discord_webhook_url", "webhook_url"))


def battery_protection(config: Any) -> dict[str, Any]:
    """Which worker phones are safe from battery swelling: no battery at all, or kept at 45-60% by pc charge-loop."""
    raw = getattr(config, "charge_loop", {}) or {}
    loop_on = bool(isinstance(raw, dict) and raw.get("enabled"))
    plugs = set((raw.get("node_plugs") or {}) if isinstance(raw, dict) else {})
    uhub = isinstance(raw, dict) and raw.get("backend") == "uhubctl_socket"
    phones = [n for n in getattr(config, "nodes", []) or [] if getattr(n, "role", "") != "master"]
    unprotected = [n.id for n in phones
                   if not getattr(n, "no_battery", False)
                   and not (loop_on and (n.id in plugs or (uhub and getattr(n, "usb_serial", ""))))]
    return {"phones": len(phones), "no_battery": sum(1 for n in phones if getattr(n, "no_battery", False)),
            "unprotected": unprotected}


def build(controller: Any, *, login_required: bool,
          remote_mode: Callable[[], str] | None = None) -> list[dict[str, Any]]:
    """The checklist, in the order a new owner should do it. Never raises: an unknown step counts as not done."""
    cfg = controller.config

    def safe(name: str, fn: Callable[[], Any], default: Any) -> Any:
        try:
            return fn()
        except Exception:
            LOG.debug("setup checklist: %s unknown", name, exc_info=True)
            return default

    phones = [n for n in getattr(cfg, "nodes", []) or [] if getattr(n, "role", "") != "master"]
    deployed = safe("apps", lambda: controller.app_backups.deployed_apps(), {}) if hasattr(controller, "app_backups") else {}
    backups_on = safe("backups", lambda: bool(controller.app_backups.policy().enabled), False) \
        if hasattr(controller, "app_backups") else False
    if remote_mode is None:
        def remote_mode() -> str:
            from .remote_access import load_state

            return str(load_state().get("mode") or "")
    remote = safe("remote", remote_mode, "")

    return [
        _step("login", "Turn on dashboard login", login_required,
              "Only people with the Master token can then see or change the cluster.",
              command="pc dashboard-login on", tab="settings"),
        _step("phone", "Add a phone", bool(phones),
              f"{len(phones)} phone{'s' if len(phones) != 1 else ''} in the cluster." if phones else
              "Plug a phone into the Master with USB debugging on, or pair one over Wi-Fi.",
              command="pc adb setup", tab="setup"),
        _battery_step(cfg),
        _step("app", "Deploy an app", bool(deployed),
              f"{len(deployed)} app{'s' if len(deployed) != 1 else ''} running." if deployed else
              "Pick one from the catalog: Home Assistant, Jellyfin, a Minecraft server and 250 more.",
              tab="deploy"),
        _step("backups", "Turn on backups", backups_on,
              "Apps with data are backed up every night, and each backup is test-restored to prove it works."
              if not backups_on else "Nightly backups, each one checked by a test restore.",
              command="pc backup status", tab="apps", action="" if backups_on else "backups-on",
              action_label="Turn on backups"),
        _step("alerts", "Get alerts on your phone", alerts_configured(cfg),
              "Hear about an offline phone or a failed backup even with the dashboard closed (ntfy, Telegram, "
              "Discord or a webhook).", command="pc alerts phone --test", tab="settings",
              action="" if alerts_configured(cfg) else "notify-phone", action_label="Set up notifications"),
        _step("remote", "Set up remote access", bool(remote),
              {"wireguard": "WireGuard on the Master.", "tailscale": "Published in your tailnet."}.get(
                  remote, "Reach the dashboard from outside home, without opening it to the internet."),
              command="pc remote setup tailscale", tab="network"),
        _step("phone-app", "Install the phone app", False,
              "The dashboard on your home screen, with a badge when something needs attention.", tab="settings"),
    ]


def _battery_step(cfg: Any) -> dict[str, Any]:
    bp = battery_protection(cfg)
    if not bp["phones"]:
        return _step("batteries", "Protect the batteries", False,
                     "Add a phone first. Phones on a charger around the clock can swell; this step makes sure they don't.",
                     tab="overview")
    if not bp["unprotected"]:
        detail = ("All phones run without a battery." if bp["no_battery"] == bp["phones"] else
                  "Every phone runs without a battery or is kept at 45-60% charge.")
        return _step("batteries", "Protect the batteries", True, detail, tab="overview")
    names = ", ".join(bp["unprotected"][:6]) + ("…" if len(bp["unprotected"]) > 6 else "")
    return _step("batteries", "Protect the batteries", False,
                 f"Not protected yet: {names}. Either remove the battery and power the phone from a regulator, then "
                 "switch on 'Runs without a battery' on its phone page; or keep it at 45-60% with pc charge-loop "
                 "(smart plug or USB hub port).",
                 command=f"pc node no-battery {bp['unprotected'][0]} on", tab="overview",
                 action="open-phone:" + bp["unprotected"][0], action_label=f"Open {bp['unprotected'][0]}")


def turn_on_backups(controller: Any, save: Callable[[Callable[[], None]], bool]) -> bool:
    """Enable scheduled backups with the default policy; `save(rollback)` persists the config."""
    with controller.config_lock:
        before = dict(getattr(controller.config, "backups", {}) or {})
        controller.config.backups = {**before, **BACKUPS_ON}

        def rollback() -> None:
            controller.config.backups = before

        return save(rollback)
