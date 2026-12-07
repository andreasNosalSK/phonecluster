"""Auto-sync Homepage `services.yaml` from `apps_state.json` + Ingress routes.

Zero external dependencies (Python 3.9+ stdlib only, no PyYAML).
Strictly excludes all environment variables and secret values from generated YAML,
preferring friendly HTTPS hostname routes when registered and falling back to
`http://<master_host>:<port>`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

from .config import format_host_port
from .state_vault import _atomic_write_bytes

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

_CATEGORY_LABELS: dict[str, str] = {
    "homelab": "Homelab",
    "it": "IT & Infrastructure",
    "ai": "AI & Compute",
    "compute": "AI & Compute",
    "printfarm": "Print Farm & CAD",
    "embedded": "Embedded & IoT",
    "mechatronics": "Mechatronics & Robotics",
    "materials": "Materials & Lab",
    "electrical": "Electrical & RF",
    "gaming": "Gaming",
}


def _clean_text(value: Any, *, max_len: int = 160) -> str:
    raw = _CONTROL_CHARS_RE.sub(" ", str(value or "")).strip()
    if len(raw) > max_len:
        return raw[:max_len].rstrip()
    return raw


def _yaml_quote(value: Any, *, max_len: int = 200) -> str:
    cleaned = _clean_text(value, max_len=max_len)
    escaped = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _read_attr_or_key(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _extract_apps_map(apps_state: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    if not isinstance(apps_state, Mapping):
        raise ValueError("apps_state must be a mapping")
    wrapped = apps_state.get("apps")
    if isinstance(wrapped, Mapping) and (
        "schema_version" in apps_state
        or all(isinstance(v, Mapping) for v in wrapped.values())
    ):
        source = wrapped
    else:
        source = apps_state
    out: dict[str, dict[str, Any]] = {}
    for app_key, rec in source.items():
        if app_key == "schema_version" or not isinstance(rec, Mapping):
            continue
        name = _clean_text(rec.get("app") or app_key, max_len=64)
        if name:
            out[name] = dict(rec)
    return out


def _load_catalog_categories(apps_dir: Path | None = None) -> dict[str, dict[str, Any]]:
    from .apps import default_apps_dir

    directory = Path(apps_dir) if apps_dir is not None else default_apps_dir()
    profiles: dict[str, dict[str, Any]] = {}
    if not directory.is_dir() or directory.is_symlink():
        return profiles
    for path in sorted(directory.glob("*.json")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        if isinstance(data, dict) and data.get("name"):
            name = _clean_text(data["name"], max_len=64)
            profiles[name] = {
                "category": _clean_text(data.get("category") or "it", max_len=32).lower(),
                "description": _clean_text(data.get("description") or "", max_len=160),
            }
    return profiles


def _pick_service_url(
    app_name: str,
    record: Mapping[str, Any],
    *,
    hostname_by_app: Mapping[str, str],
    ingress_port_by_app: Mapping[str, int],
    https_port: int,
    master_host: str,
) -> str:
    hostname = hostname_by_app.get(app_name, "")
    if hostname:
        if int(https_port) == 443:
            return f"https://{hostname}"
        return f"https://{hostname}:{int(https_port)}"

    listen_port = ingress_port_by_app.get(app_name)
    if listen_port is not None and listen_port > 0:
        return f"http://{format_host_port(master_host, int(listen_port))}"

    raw_ports = record.get("ports")
    if isinstance(raw_ports, Sequence) and not isinstance(raw_ports, (str, bytes)):
        for ps in raw_ports:
            if not isinstance(ps, Mapping):
                continue
            proto = str(ps.get("proto") or "tcp").strip().lower()
            if proto == "udp":
                continue
            raw_port = ps.get("expose") or ps.get("internal")
            if isinstance(raw_port, int) and not isinstance(raw_port, bool) and 1 <= raw_port <= 65535:
                return f"http://{format_host_port(master_host, raw_port)}"
    return ""


def _tier_label(record: Mapping[str, Any]) -> str:
    raw_tier = record.get("tier")
    if isinstance(raw_tier, int) and not isinstance(raw_tier, bool) and raw_tier in (1, 2, 3):
        return f"Tier {raw_tier}"
    adapter = str(record.get("adapter") or "").strip().lower()
    if adapter == "tier3_docker":
        return "Tier 3"
    if adapter == "tier2_debian":
        return "Tier 2"
    if adapter == "tier1_termux":
        return "Tier 1"
    return "Cluster"


def _display_title(app_name: str) -> str:
    return " ".join(part.capitalize() for part in app_name.replace("_", "-").split("-") if part) or app_name


def render_homepage_services_yaml(
    apps_state: Mapping[str, Any],
    *,
    ingress_routes: Sequence[Any] | None = None,
    hostname_routes: Sequence[Any] | None = None,
    cluster_domain: str = "home.arpa",
    https_port: int = 9443,
    master_host: str = "127.0.0.1",
    catalog_profiles: Mapping[str, Mapping[str, Any]] | None = None,
) -> str:
    """Render Homepage `services.yaml` grouped by category and tier without leaking secrets."""
    apps_map = _extract_apps_map(apps_state)
    profiles = (
        dict(catalog_profiles)
        if catalog_profiles is not None
        else _load_catalog_categories()
    )
    clean_domain = _clean_text(cluster_domain or "home.arpa", max_len=128).lower().rstrip(".") or "home.arpa"
    clean_master = _clean_text(master_host or "127.0.0.1", max_len=128) or "127.0.0.1"
    clean_https_port = int(https_port) if isinstance(https_port, int) and not isinstance(https_port, bool) else 9443

    hostname_by_app: dict[str, str] = {}
    for route in hostname_routes or ():
        if not bool(_read_attr_or_key(route, "enabled", True)):
            continue
        app_ref = _clean_text(_read_attr_or_key(route, "app_name", ""), max_len=64)
        host_val = _clean_text(_read_attr_or_key(route, "hostname", ""), max_len=253).lower().rstrip(".")
        if app_ref and host_val and app_ref not in hostname_by_app:
            hostname_by_app[app_ref] = host_val

    ingress_port_by_app: dict[str, int] = {}
    for route in ingress_routes or ():
        if not bool(_read_attr_or_key(route, "enabled", True)):
            continue
        proto = str(_read_attr_or_key(route, "proto", "tcp") or "tcp").strip().lower()
        if proto == "udp":
            continue
        app_ref = _clean_text(_read_attr_or_key(route, "app_name", ""), max_len=64)
        lport = _read_attr_or_key(route, "listen_port", None)
        if (
            app_ref
            and isinstance(lport, int)
            and not isinstance(lport, bool)
            and 1 <= lport <= 65535
            and app_ref not in ingress_port_by_app
        ):
            ingress_port_by_app[app_ref] = int(lport)

    grouped: dict[str, list[dict[str, str]]] = {}
    for app_name in sorted(apps_map.keys()):
        rec = apps_map[app_name]
        prof = profiles.get(app_name) or {}
        cat_key = str(rec.get("category") or prof.get("category") or "it").strip().lower()
        cat_label = _CATEGORY_LABELS.get(cat_key, "Services")
        tier_lbl = _tier_label(rec)
        group_name = f"{cat_label} ({tier_lbl})"

        node_id = _clean_text(rec.get("node_id") or "cluster", max_len=64)
        url = _pick_service_url(
            app_name,
            rec,
            hostname_by_app=hostname_by_app,
            ingress_port_by_app=ingress_port_by_app,
            https_port=clean_https_port,
            master_host=clean_master,
        )
        desc = f"{tier_lbl} on {node_id}"
        entry: dict[str, str] = {
            "title": _display_title(app_name),
            "app_name": app_name,
            "href": url,
            "description": desc,
        }
        grouped.setdefault(group_name, []).append(entry)

    lines: list[str] = [
        f"# Auto-generated by PhoneCluster homepage_sync (domain: .{clean_domain}; secrets redacted)",
    ]
    if not grouped:
        lines.append("[]")
        return "\n".join(lines) + "\n"

    for group_name in sorted(grouped.keys()):
        lines.append(f"- {_yaml_quote(group_name)}:")
        for svc in grouped[group_name]:
            lines.append(f"    - {_yaml_quote(svc['title'])}:")
            if svc["href"]:
                lines.append(f"        href: {_yaml_quote(svc['href'], max_len=300)}")
            lines.append(f"        description: {_yaml_quote(svc['description'])}")
    return "\n".join(lines) + "\n"


def _read_json_no_symlink(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked config file: {path}")
    if not path.is_file():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return raw


def sync_homepage_services(
    config_dir: str | Path,
    homepage_config_dir: str | Path,
    *,
    master_host: str = "127.0.0.1",
    apps_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Read cluster state from `config_dir` and atomically write `<homepage_config_dir>/services.yaml`."""
    cfg_dir = Path(config_dir).expanduser()
    hp_dir = Path(homepage_config_dir).expanduser()
    if cfg_dir.is_symlink():
        raise ValueError(f"Refusing symlinked config_dir: {cfg_dir}")
    if hp_dir.is_symlink():
        raise ValueError(f"Refusing symlinked homepage_config_dir: {hp_dir}")

    apps_state = _read_json_no_symlink(cfg_dir / "apps_state.json")
    cluster_data = _read_json_no_symlink(cfg_dir / "cluster.json")
    ingress_data = _read_json_no_symlink(cfg_dir / "ingress.json")

    ingress_routes = list(cluster_data.get("ingress_routes") or [])
    if isinstance(ingress_data.get("ingress_routes"), list):
        ingress_routes.extend(ingress_data["ingress_routes"])

    hostname_routes = list(cluster_data.get("hostname_routes") or [])
    if isinstance(ingress_data.get("hostname_routes"), list):
        hostname_routes.extend(ingress_data["hostname_routes"])

    cluster_domain = str(cluster_data.get("cluster_domain") or "home.arpa")
    https_port = cluster_data.get("hostname_https_port", 9443)
    if not isinstance(https_port, int) or isinstance(https_port, bool):
        https_port = 9443

    profiles = _load_catalog_categories(Path(apps_dir) if apps_dir is not None else None)
    yaml_text = render_homepage_services_yaml(
        apps_state,
        ingress_routes=ingress_routes,
        hostname_routes=hostname_routes,
        cluster_domain=cluster_domain,
        https_port=https_port,
        master_host=master_host,
        catalog_profiles=profiles,
    )

    dest = hp_dir / "services.yaml"
    if dest.is_symlink():
        raise ValueError(f"Refusing symlink at {dest}")
    raw_bytes = yaml_text.encode("utf-8")
    _atomic_write_bytes(dest, raw_bytes, mode=0o600)

    apps_map = _extract_apps_map(apps_state)
    return {
        "path": str(dest),
        "service_count": len(apps_map),
        "bytes": len(raw_bytes),
    }
