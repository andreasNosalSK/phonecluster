"""The cluster map: the phones, the apps on them, and which app needs which.

Everything comes from what the Master already has: the last health of each phone and the saved deployments.
No phone is asked. The map names apps and phones only; settings and their values never leave this module.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .service_refs import SERVICE_REF_RE
from .supervisor import HOSTS_ENV

_MODEL_ENV = "RPC_SERVERS"  # the head of a split model names its parts here
_RUNNING = {"running", "thermal_paused"}


def _links(env: Mapping[str, Any]) -> dict[str, str]:
    """`{app: kind}` of everything `env` points at. A misspelled placeholder is not a link."""
    found: dict[str, str] = {}
    for key, value in env.items():
        kind = {HOSTS_ENV: "hosts", _MODEL_ENV: "model"}.get(str(key), "link")
        for match in SERVICE_REF_RE.finditer(str(value)):
            if found.get(match.group(1), "hosts") == "hosts":  # an address in a setting says more than a name in the hosts list
                found[match.group(1)] = kind
    return found


def _phone(node: Mapping[str, Any]) -> dict[str, Any]:
    health = node.get("health") if isinstance(node.get("health"), dict) else {}
    transport = node.get("transport") if isinstance(node.get("transport"), dict) else {}
    online = bool(node.get("online"))
    if node.get("health_unhealthy"):
        status = "unknown"
    elif not online:
        status = "off"
    elif node.get("quarantined"):
        status = "blocked"
    elif node.get("cordoned") or not node.get("ready_for_jobs"):
        status = "paused"
    else:
        status = "ready"

    def number(key: str) -> Any:
        value = health.get(key) if online else None
        return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None

    no_battery = bool(node.get("no_battery")) or health.get("has_battery") is False
    return {
        "id": str(node.get("id")), "status": status, "master": node.get("role") == "master",
        "link": str(transport.get("control_plane") or "") if online else "",
        "temp_c": number("temp_c"), "battery_pct": None if no_battery else number("battery_pct"),
        "no_battery": no_battery, "mem_free_mb": number("mem_available_mb"), "mem_total_mb": number("mem_total_mb"),
    }


def build_topology(summary: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """`{name, phones, apps, links}`. An app's `state` is running, stopped, off (its phone is), gone or unknown."""
    phones: list[dict[str, Any]] = []
    seen: dict[str, dict[str, str]] = {}  # app -> {phone: status there}
    partial: set[str] = set()  # phones that run more apps than they list
    for node in summary.get("nodes") or []:
        phone = _phone(node)
        phones.append(phone)
        health = node.get("health") if isinstance(node.get("health"), dict) else {}
        listed = [s for s in health.get("managed_services") or [] if isinstance(s, dict) and s.get("name")]
        if phone["status"] in {"off", "unknown"}:
            continue
        if int(health.get("managed_services_count") or 0) > len(listed) or not isinstance(health.get("managed_services"), list):
            partial.add(phone["id"])
        for svc in listed:
            seen.setdefault(str(svc["name"]), {})[phone["id"]] = str(svc.get("status") or "")
    by_id = {p["id"]: p for p in phones}

    apps: list[dict[str, Any]] = []
    for name in sorted({*seen, *records}):
        where = seen.get(name, {})
        home = str((records.get(name) or {}).get("node_id") or "")
        if home not in where and where and (home not in by_id or by_id[home]["status"] not in {"off", "unknown"}):
            home = min(where)  # it runs somewhere else than the record says
        phone = by_id.get(home)
        if home in where:
            state = "running" if where[home] in _RUNNING else "stopped"
        elif phone is None:
            state, home = "gone", ""
        elif phone["status"] == "off":
            state = "off"
        else:
            state = "unknown" if phone["status"] == "unknown" or home in partial else "gone"
        apps.append({"name": name, "node_id": home, "state": state})

    states = {a["name"]: a["state"] for a in apps}
    links = []
    for name in sorted(records):
        env = records[name].get("env") if isinstance(records[name].get("env"), dict) else {}
        for target, kind in sorted(_links(env).items()):
            if target != name:
                links.append({"from": name, "to": target, "kind": kind, "ok": states.get(target, "missing") in {"running", "unknown"}})
    return {
        "name": str(summary.get("cluster_name") or ""), "phones": phones,
        # An app that others need but that was never deployed, or was removed
        "apps": [*apps, *({"name": t, "node_id": "", "state": "missing"} for t in sorted({e["to"] for e in links} - set(states)))],
        "links": links,
    }


__all__ = ["build_topology"]
