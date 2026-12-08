"""Dashboard login (`pc dashboard-login`): turn it on or off, show or rotate the token, check status.

The dashboard always needs the Master token for changes (deploys, terminal, settings). With login ON
(`dashboard_require_auth` in cluster.json, or `pc dashboard --require-auth`) every page and API call,
including read-only status, needs it too, and the web UI may also change auto-update, backups, power
and HTTPS hostname settings. Stdlib only.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .config import ClusterConfig, generate_auth_token, save_config

DEFAULT_DASHBOARD_UNIT = Path("/etc/systemd/system/phonecluster-dashboard.service")


def _unit_forces_login(unit_path: Path) -> bool | None:
    """True/False when the systemd unit exists (does it pass --require-auth?), None when it does not."""
    try:
        text = unit_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return any(
        line.strip().startswith("ExecStart=") and "--require-auth" in line.split()
        for line in text.splitlines()
    )


def token_hint(token: str) -> str:
    """Last 4 characters only, so status output never reveals the token."""
    clean = str(token or "")
    return f"…{clean[-4:]}" if len(clean) >= 12 else "(not set)"


def dashboard_url(cfg: ClusterConfig) -> str:
    master = next((n for n in cfg.nodes if n.role == "master"), None)
    host = master.host if master is not None and master.host else "<master-ip>"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"http://{host}:{int(cfg.dashboard_port or 8080)}"


def login_status(cfg: ClusterConfig, *, unit_path: Path = DEFAULT_DASHBOARD_UNIT) -> dict[str, Any]:
    """Secret-free summary of dashboard login for `pc dashboard-login status`."""
    unit_forces = _unit_forces_login(unit_path)
    in_config = bool(cfg.dashboard_require_auth)
    effective = in_config or bool(unit_forces)
    return {
        "login_required": effective,
        "config_setting": in_config,
        "service_unit": str(unit_path) if unit_forces is not None else "",
        "service_forces_login": bool(unit_forces),
        "token_hint": token_hint(cfg.auth_token),
        "dashboard_url": dashboard_url(cfg),
    }


def set_login(cfg: ClusterConfig, cfg_path: Path, enabled: bool) -> bool:
    """Persist `dashboard_require_auth`. Returns True when the file changed.

    A running dashboard picks the change up from cluster.json on its next request.
    """
    if bool(cfg.dashboard_require_auth) == bool(enabled):
        return False
    cfg.dashboard_require_auth = bool(enabled)
    save_config(cfg, cfg_path)
    return True


def rotate_token(cfg: ClusterConfig, cfg_path: Path) -> list[str]:
    """Give the cluster a new Master token (the dashboard login token).

    Workers that shared the old token, or had none, get their own new token first so they keep a
    credential the Master knows. Returns the IDs of those workers. Same rules as `pc token --rotate`.
    """
    if not any(n.role == "master" for n in cfg.nodes):
        raise ValueError("Rotate credentials using the Master config, then run pc sync.")
    repairs = cfg.workers_needing_tokens()
    retired = {n.auth_token for n in repairs} | {cfg.auth_token}
    for n in repairs:
        n.auth_token = generate_auth_token()
    for n in cfg.nodes:
        if n.role == "master" and n.auth_token in retired:
            n.auth_token = ""
    cfg.auth_token = generate_auth_token()
    save_config(cfg, cfg_path)
    return [n.id for n in repairs]


ROTATE_NEXT_STEPS = (
    "On the Master, run `pc sync --skip-node <master-id>` to sync remote workers. Drain jobs and restart the "
    "local worker if enabled, the dashboard, and any separately running gateway to load the new credentials. "
    "Browsers that saved the old token must log in again."
)


def render_status(st: dict[str, Any]) -> list[str]:
    """Plain-English lines for `pc dashboard-login status`."""
    lines: list[str] = []
    if st["login_required"]:
        lines.append("Dashboard login: ON")
        lines.append("  Every page and API call needs the dashboard token.")
    else:
        lines.append("Dashboard login: OFF")
        lines.append("  Anyone on your network can view cluster status. Changes still need the token.")
        lines.append("  Some web controls (auto-update, backups, power, HTTPS hostnames) stay locked until login is ON.")
    lines.append(f"  cluster.json setting : dashboard_require_auth = {'true' if st['config_setting'] else 'false'}")
    if st["service_unit"]:
        how = "starts with --require-auth (login always ON)" if st["service_forces_login"] else "follows cluster.json"
        lines.append(f"  systemd service      : {st['service_unit']} {how}")
    lines.append(f"  Token                : ends in {st['token_hint']}  (print it: pc dashboard-login show)")
    lines.append(f"  Log in               : open {st['dashboard_url']}, paste the token under Log in, press Unlock")
    if not st["login_required"]:
        lines.append("  Turn login on        : pc dashboard-login on")
    elif st["service_forces_login"] and not st["config_setting"]:
        lines.append("  Note: `pc dashboard-login off` cannot override the service's --require-auth flag.")
    return lines
