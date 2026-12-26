"""Declarative Cluster-as-Code (`pc stack export | plan | apply`).

Enables full reproducible disaster recovery of a multi-phone PhoneCluster from a single
version-controlled JSON file (`cluster-stack.json`) with ZERO secret leakage:
- `export`: captures desired apps, node/tier placement hints, non-secret env overrides,
  Ingress routes, thermal gates, and backup target config — NEVER exporting Bearer tokens,
  TLS private keys, `app_secret_key`, or env passwords/tokens.
- `plan`: diffs desired state against live `config/apps_state.json` + live workers +
  Ingress routes (`+ deploy`, `~ expose/update`, `= in-sync`, `! missing_node`).
- `apply`: idempotently deploys missing apps, reconciles Ingress routes, and optionally
  restores the newest verified Profile Vault snapshot for newly rebuilt services.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import re
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from .config import (
    DEFAULT_CONFIG_PATH,
    IngressRouteConfig,
    validate_app_name,
    validate_node_id,
)
from .supervisor import ports_need_guard, validate_ports_spec

LOG = logging.getLogger("phonecluster.stack_sync")


def _guarded_ports_or_none(raw_ports: Any) -> list[dict[str, Any]] | None:
    """Validated ports when they carry an allow_from (exported so a rebuild keeps it), else None."""
    if not isinstance(raw_ports, list):
        return None
    try:
        ports = validate_ports_spec(raw_ports)
    except ValueError:
        return None
    return ports if ports_need_guard(ports) else None


def _allowlists_by_port(ports: Any) -> dict[tuple[str, int], frozenset[str]]:
    out: dict[tuple[str, int], frozenset[str]] = {}
    for p in ports or []:
        if isinstance(p, dict) and p.get("internal"):
            key = (str(p.get("proto") or "tcp"), int(p.get("expose") or p["internal"]))
            out[key] = frozenset(p.get("allow_from") or [])
    return out

_SECRET_ENV_KEY_RE = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|PASS|API[_-]?KEY|PRIVATE[_-]?KEY|AUTH|CREDENTIAL|COOKIE|SIGNING|ALERTS_TOPIC)",
    re.IGNORECASE,
)


def is_secret_env_key(key: str, val: Any = "") -> bool:
    """Return True if an env key or value looks sensitive (incl. URL credentials) and must NEVER be exported."""
    if _SECRET_ENV_KEY_RE.search(str(key or "")):
        return True
    sval = str(val or "").strip()
    if sval.startswith("{{secret:") and sval.endswith("}}"):
        return True
    if "://" in sval:
        try:
            parsed = urllib.parse.urlsplit(sval)
            if parsed.username is not None or parsed.password is not None:
                return True
        except ValueError:
            pass
    return False


def sanitize_env_for_export(raw_env: dict[str, Any] | None) -> dict[str, str]:
    """Filter out all secret-bearing environment entries before writing `cluster-stack.json`.

    Safe `secret://<name>` vault pointers (no plaintext value) are preserved so declarative
    rebuilds, post-reboot secret hydration, and `pc secrets rotate` remain functional.
    """
    from .secrets_store import is_secret_ref

    out: dict[str, str] = {}
    if not isinstance(raw_env, dict):
        return out
    for k, v in sorted(raw_env.items()):
        ks = str(k or "").strip()
        if not ks:
            continue
        if is_secret_ref(v):
            out[ks] = str(v).strip()
            continue
        if is_secret_env_key(ks, v):
            continue
        out[ks] = str("" if v is None else v)
    return out


def export_cluster_stack(
    controller: Any,
    *,
    config_path: Path | None = None,
    live_svcs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Export declarative, secret-free desired cluster state suitable for version control."""
    cfg_p = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH
    warnings: list[str] = []
    try:
        state_map = controller.apps.load_apps_state(config_path=cfg_p, strict=True)
    except (OSError, ValueError) as exc:
        LOG.warning("export_cluster_stack: apps_state.json cannot be read: %s", exc)
        warnings.append("The list of deployed apps (apps_state.json) cannot be read. This export has no settings of the apps, "
                        "and leaves out apps on phones that are offline. Do not replace a good export with it.")
        state_map = {}
    if live_svcs is None:
        try:
            live_svcs = controller.apps.list_deployed()
        except Exception as exc:
            LOG.warning("export_cluster_stack: list_deployed failed: %s", exc)
            warnings.append(f"Live service discovery failed ({exc}); exported from apps_state.json only.")
            live_svcs = []

    apps_by_name: dict[str, dict[str, Any]] = {}
    for app_name, rec in sorted(state_map.items()):
        if not isinstance(rec, dict):
            continue
        apps_by_name[app_name] = {
            "app": app_name,
            "node": rec.get("node_id") or None,
            "tier": rec.get("tier") or None,
            "env": sanitize_env_for_export(rec.get("env")),
            "expose": bool(rec.get("expose", True)),
        }
        guarded = _guarded_ports_or_none(rec.get("ports"))
        if guarded is not None:
            apps_by_name[app_name]["ports"] = guarded
    for svc in live_svcs:
        nm = str(svc.get("name") or "").strip()
        if not nm:
            continue
        if nm not in apps_by_name:
            ad = str(svc.get("adapter") or "")
            tier_guess = 3 if ad == "tier3_docker" else (2 if ad == "tier2_debian" else (1 if ad == "tier1_termux" else None))
            apps_by_name[nm] = {
                "app": nm,
                "node": svc.get("node_id") or None,
                "tier": tier_guess,
                "env": {},
                "expose": True,
            }
            guarded = _guarded_ports_or_none(svc.get("ports"))
            if guarded is not None:
                apps_by_name[nm]["ports"] = guarded

    with controller.config_lock:
        cfg = controller.config
        ingress_list = [
            {
                "listen_port": int(r.listen_port),
                "target_node": r.target_node,
                "target_port": int(r.target_port),
                "proto": r.proto,
                "app_name": r.app_name,
                "enabled": bool(r.enabled),
                "allow_from": list(r.allow_from),
            }
            for r in (cfg.ingress_routes or [])
        ]
        thermal_overrides = {
            n.id: dict(n.thermal_override)
            for n in cfg.nodes
            if n.thermal_override
        }
        thermal_cfg = {
            "max_temp_c": float(cfg.safety.max_temp_c),
            "resume_temp_c": float(cfg.safety.resume_temp_c),
            "pause_running_at_c": float(cfg.safety.pause_running_at_c),
            "node_overrides": thermal_overrides,
        }
        backup_cfg = {
            "backup_target": cfg.auto_update.backup_target,
            "master_backup_dir": cfg.auto_update.master_backup_dir,
            "worker_backup_dir": cfg.auto_update.worker_backup_dir,
            "backup_storage_node": cfg.auto_update.backup_storage_node,
            "keep_backups": int(cfg.auto_update.keep_backups),
            "backup_app_data": bool(cfg.auto_update.backup_app_data),
            "encrypt_backups": bool(cfg.auto_update.encrypt_backups),
        }
        cluster_name = cfg.cluster_name

    out: dict[str, Any] = {
        "schema_version": 1,
        "cluster_name": cluster_name,
        "exported_at": int(time.time()),
        "apps": [apps_by_name[k] for k in sorted(apps_by_name.keys())],
        "ingress_routes": ingress_list,
        "thermal": thermal_cfg,
        "backup": backup_cfg,
    }
    if warnings:
        out["warnings"] = warnings
    return out


def validate_stack_document(raw: Any) -> dict[str, Any]:
    """Validate an imported `cluster-stack.json` document."""
    if not isinstance(raw, dict):
        raise ValueError("cluster-stack.json must be a JSON object")
    version = raw.get("schema_version") or 1
    if type(version) is not int:
        raise ValueError("cluster-stack.json 'schema_version' must be a number")
    raw_apps = raw.get("apps")
    if raw_apps is None:
        raw_apps = []
    if not isinstance(raw_apps, list) or len(raw_apps) > 128:
        raise ValueError("cluster-stack.json 'apps' must be a list of at most 128 entries")
    clean_apps: list[dict[str, Any]] = []
    seen_apps: set[str] = set()
    for idx, item in enumerate(raw_apps):
        if not isinstance(item, dict):
            raise ValueError(f"apps[{idx}] must be an object")
        app_name = validate_app_name(str(item.get("app") or ""))
        if app_name in seen_apps:
            raise ValueError(f"Duplicate app '{app_name}' in cluster-stack.json")
        seen_apps.add(app_name)
        node = str(item.get("node") or "").strip() or None
        if node is not None:
            node = validate_node_id(node)
        raw_tier = item.get("tier")
        tier: int | None = None
        if raw_tier is not None:
            if isinstance(raw_tier, bool) or not isinstance(raw_tier, int) or raw_tier not in {1, 2, 3}:
                raise ValueError(f"apps[{idx}].tier must be 1, 2, or 3")
            tier = int(raw_tier)
        # `ports` is optional: when given, it is deployed as-is (allow_from included); when absent the
        # app's profile ports apply and a live allowlist is left alone.
        raw_ports = item.get("ports")
        clean_apps.append(
            {
                "app": app_name,
                "node": node,
                "tier": tier,
                "env": sanitize_env_for_export(item.get("env")),
                "expose": bool(item.get("expose", True)),
                "ports": validate_ports_spec(raw_ports) if raw_ports is not None else None,
            }
        )

    raw_routes = raw.get("ingress_routes") or []
    if not isinstance(raw_routes, list) or len(raw_routes) > 64:
        raise ValueError("cluster-stack.json 'ingress_routes' must be a list of at most 64 entries")
    clean_routes: list[dict[str, Any]] = []
    for item in raw_routes:
        if not isinstance(item, dict):
            raise ValueError("Each ingress_routes entry must be an object")
        rt = IngressRouteConfig.from_dict(item)
        clean_routes.append(
            {
                "listen_port": rt.listen_port,
                "target_node": rt.target_node,
                "target_port": rt.target_port,
                "proto": rt.proto,
                "app_name": rt.app_name,
                "enabled": rt.enabled,
                # None = not specified (older exports): the live route's allowlist is kept as is.
                "allow_from": list(rt.allow_from) if "allow_from" in item else None,
            }
        )

    return {
        "schema_version": version,
        "cluster_name": str(raw.get("cluster_name") or ""),
        "apps": clean_apps,
        "ingress_routes": clean_routes,
        "thermal": raw.get("thermal") if isinstance(raw.get("thermal"), dict) else {},
        "backup": raw.get("backup") if isinstance(raw.get("backup"), dict) else {},
    }


def plan_cluster_stack(
    controller: Any,
    desired_raw: dict[str, Any],
    *,
    config_path: Path | None = None,
    live_svcs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Diff `desired_raw` against live `apps_state.json`, deployed workers, and configured Ingress routes."""
    desired = validate_stack_document(desired_raw)
    cfg_p = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH

    state_map = controller.apps.load_apps_state(config_path=cfg_p)
    warnings: list[str] = []
    if live_svcs is None:
        try:
            live_svcs = controller.apps.list_deployed()
        except Exception as exc:
            LOG.warning("plan_cluster_stack: list_deployed failed: %s", exc)
            warnings.append(f"Live service discovery failed ({exc}); diff computed from apps_state.json only.")
            live_svcs = []

    live_by_app: dict[str, dict[str, Any]] = {}
    for app_name, rec in state_map.items():
        if isinstance(rec, dict):
            live_by_app[app_name] = {"node_id": rec.get("node_id"), "source": "apps_state"}
    for svc in live_svcs:
        nm = str(svc.get("name") or "")
        if not nm:
            continue
        previous = live_by_app.get(nm, {})
        if previous.get("source") == "live" and previous.get("node_id") == state_map.get(nm, {}).get("node_id"):
            continue
        live_by_app[nm] = {"node_id": svc.get("node_id"), "status": svc.get("status"), "source": "live"}

    with controller.config_lock:
        known_nodes = {n.id for n in controller.config.nodes}
        live_routes = {(r.proto, int(r.listen_port)): r for r in (controller.config.ingress_routes or [])}

    app_actions: list[dict[str, Any]] = []
    for spec in desired["apps"]:
        app_name = spec["app"]
        want_node = spec["node"]
        cur = live_by_app.get(app_name)
        pending = state_map.get(app_name, {}).get("pending_move")
        if pending:
            app_actions.append({
                "symbol": "!", "action": "pending_move", "app": app_name, "desired_node": want_node,
                "current_node": state_map[app_name]["node_id"],
                "detail": f"'{app_name}' has a prepared move to {pending['to_node']}. Finish or cancel it first",
            })
            continue
        if want_node and want_node not in known_nodes:
            app_actions.append(
                {
                    "symbol": "!",
                    "action": "missing_node",
                    "app": app_name,
                    "desired_node": want_node,
                    "current_node": cur.get("node_id") if cur else None,
                    "detail": f"Target node '{want_node}' is not in cluster.json (will auto-place if applied)",
                }
            )
            continue
        if cur is None:
            app_actions.append(
                {
                    "symbol": "+",
                    "action": "deploy",
                    "app": app_name,
                    "desired_node": want_node,
                    "tier": spec["tier"],
                    "current_node": None,
                    "detail": f"Deploy '{app_name}'" + (f" -> {want_node}" if want_node else " (smart placement)"),
                }
            )
        elif want_node and cur.get("node_id") and cur.get("node_id") != want_node:
            app_actions.append(
                {
                    "symbol": "~",
                    "action": "update",
                    "app": app_name,
                    "desired_node": want_node,
                    "current_node": cur.get("node_id"),
                    "detail": f"Currently on '{cur.get('node_id')}', desired '{want_node}'",
                }
            )
        elif spec.get("ports") is not None and _allowlists_by_port(spec["ports"]) != _allowlists_by_port(
            (state_map.get(app_name) or {}).get("ports")
        ):
            app_actions.append(
                {
                    "symbol": "~",
                    "action": "update",
                    "app": app_name,
                    "desired_node": want_node or cur.get("node_id"),
                    "current_node": cur.get("node_id"),
                    "redeploy": True,
                    "detail": f"allow_from differs on '{cur.get('node_id') or '?'}' (redeploy in place)",
                }
            )
        else:
            app_actions.append(
                {
                    "symbol": "=",
                    "action": "in_sync",
                    "app": app_name,
                    "desired_node": want_node or cur.get("node_id"),
                    "current_node": cur.get("node_id"),
                    "detail": f"In sync on '{cur.get('node_id') or '?'}'",
                }
            )

    route_actions: list[dict[str, Any]] = []
    for rspec in desired["ingress_routes"]:
        key = (rspec["proto"], int(rspec["listen_port"]))
        existing = live_routes.get(key)
        owners = {rspec.get("app_name", ""), existing.app_name if existing else ""}
        if any(state_map.get(owner, {}).get("pending_move") for owner in owners):
            route_actions.append({"symbol": "!", "action": "pending_move", "route": rspec,
                                  "detail": f"A prepared move holds {rspec['proto']} port {rspec['listen_port']}"})
        elif rspec["target_node"] not in known_nodes:
            route_actions.append(
                {
                    "symbol": "!",
                    "action": "missing_node",
                    "route": rspec,
                    "detail": f"{rspec['proto'].upper()}:{rspec['listen_port']} targets missing node '{rspec['target_node']}'",
                }
            )
        elif existing is None:
            route_actions.append(
                {
                    "symbol": "+",
                    "action": "expose",
                    "route": rspec,
                    "detail": f"Expose {rspec['proto'].upper()}:{rspec['listen_port']} -> {rspec['target_node']}:{rspec['target_port']}",
                }
            )
        elif existing.target_node != rspec["target_node"] or int(existing.target_port) != int(rspec["target_port"]):
            route_actions.append(
                {
                    "symbol": "~",
                    "action": "update",
                    "route": rspec,
                    "detail": f"Re-point {rspec['proto'].upper()}:{rspec['listen_port']} -> {rspec['target_node']}:{rspec['target_port']}",
                }
            )
        elif rspec.get("allow_from") is not None and set(rspec["allow_from"]) != set(existing.allow_from):
            route_actions.append(
                {
                    "symbol": "~",
                    "action": "update",
                    "route": rspec,
                    "detail": f"Change allow_from of {rspec['proto'].upper()}:{rspec['listen_port']}",
                }
            )
        else:
            route_actions.append(
                {
                    "symbol": "=",
                    "action": "in_sync",
                    "route": rspec,
                    "detail": f"In sync {rspec['proto'].upper()}:{rspec['listen_port']}",
                }
            )

    counts = {
        "deploy": sum(1 for a in app_actions if a["action"] == "deploy"),
        "update": sum(1 for a in app_actions if a["action"] == "update") + sum(1 for r in route_actions if r["action"] in {"expose", "update"}),
        "in_sync": sum(1 for a in app_actions if a["action"] == "in_sync") + sum(1 for r in route_actions if r["action"] == "in_sync"),
        "missing_node": sum(1 for a in app_actions if a["action"] == "missing_node") + sum(1 for r in route_actions if r["action"] == "missing_node"),
    }
    plan_out: dict[str, Any] = {
        "ok": True,
        "apps": app_actions,
        "ingress_routes": route_actions,
        "counts": counts,
        "in_sync": counts["deploy"] == 0 and counts["update"] == 0 and counts["missing_node"] == 0,
    }
    if warnings:
        plan_out["warnings"] = warnings
    return plan_out


def apply_cluster_stack(
    controller: Any,
    desired_raw: dict[str, Any],
    *,
    config_path: Path | None = None,
    ingress_manager: Any | None = None,
    save_config_fn: Callable[[], None] | None = None,
    restore_latest_backup: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Idempotently deploy missing apps, reconcile Ingress routes, and optionally restore latest Vault snapshot."""
    desired = validate_stack_document(desired_raw)
    cfg_p = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH
    plan = plan_cluster_stack(controller, desired, config_path=cfg_p)
    if dry_run:
        return {"ok": True, "dry_run": True, "plan": plan, "deployed": [], "exposed": [], "restored": None}

    with controller.config_lock:
        known_nodes = {n.id for n in controller.config.nodes}

    spec_by_app = {s["app"]: s for s in desired["apps"]}
    deployed: list[dict[str, Any]] = []
    errors: list[str] = []
    rebuilt_nodes: set[str] = set()
    blocked_apps: set[str] = set()
    moved_apps: set[str] = set()

    for act in plan["apps"]:
        if act["action"] == "pending_move":
            blocked_apps.add(act["app"])
            errors.append(act["detail"])
            continue
        if act["action"] == "update":
            spec = spec_by_app[act["app"]]
            cur_n = act.get("current_node")
            want_n = spec["node"] if (spec["node"] and spec["node"] in known_nodes) else None
            if act.get("redeploy") and cur_n:
                # Same node, different allow_from: redeploy in place with the document's ports.
                rec = controller.apps.load_apps_state(config_path=cfg_p).get(spec["app"]) or {}
                try:
                    res = controller.apps.deploy(
                        spec["app"],
                        target_node=str(cur_n),
                        target_tier=spec["tier"],
                        env_overrides=rec.get("env") if isinstance(rec.get("env"), dict) else spec["env"],
                        ports_override=spec["ports"],
                        limits=rec.get("limits"),
                        expose=bool(rec.get("expose", spec["expose"])),
                        ingress_manager=ingress_manager,
                        save_config_fn=save_config_fn,
                        config_path=cfg_p,
                    )
                    deployed.append(res)
                    if res.get("ok"):
                        rebuilt_nodes.add(str(cur_n))
                    else:
                        errors.append(f"{spec['app']}: {res.get('error') or 'redeploy failed'}")
                except Exception as exc:
                    errors.append(f"{spec['app']}: {exc}")
                continue
            if cur_n and want_n and cur_n != want_n:
                try:
                    mres = controller.apps.move_app(
                        spec["app"],
                        from_node=str(cur_n),
                        target_node=str(want_n),
                        dry_run=False,
                        config_path=cfg_p,
                        ingress_manager=ingress_manager,
                        save_config_fn=save_config_fn,
                        ports_override=spec.get("ports"),
                    )
                    deployed.append(mres)
                    if mres.get("ok"):
                        rebuilt_nodes.add(str(want_n))
                        moved_apps.add(spec["app"])
                    else:
                        blocked_apps.add(spec["app"])
                        errors.append(f"{spec['app']}: {mres.get('error') or 'move failed'}")
                except Exception as exc:
                    blocked_apps.add(spec["app"])
                    errors.append(f"{spec['app']}: {exc}")
            continue
        if act["action"] not in {"deploy", "missing_node"}:
            continue
        spec = spec_by_app[act["app"]]
        target_n = spec["node"] if (spec["node"] and spec["node"] in known_nodes) else None
        try:
            res = controller.apps.deploy(
                spec["app"],
                target_node=target_n,
                target_tier=spec["tier"],
                env_overrides=spec["env"],
                ports_override=spec.get("ports"),
                expose=spec["expose"],
                ingress_manager=ingress_manager,
                save_config_fn=save_config_fn,
                config_path=cfg_p,
            )
            deployed.append(res)
            if res.get("ok") and res.get("node_id"):
                rebuilt_nodes.add(str(res["node_id"]))
            elif not res.get("ok"):
                blocked_apps.add(spec["app"])
                errors.append(f"{spec['app']}: {res.get('error') or 'deploy failed'}")
        except Exception as exc:
            blocked_apps.add(spec["app"])
            errors.append(f"{spec['app']}: {exc}")

    exposed: list[dict[str, Any]] = []
    if ingress_manager is not None:
        for ract in plan["ingress_routes"]:
            if ract["action"] == "pending_move":
                errors.append(ract["detail"])
                continue
            if ract["action"] not in {"expose", "update"}:
                continue
            rs = ract["route"]
            if rs["target_node"] not in known_nodes:
                continue
            with controller.config_lock:
                existing = next((r for r in controller.config.ingress_routes
                                 if (r.proto, r.listen_port) == (rs["proto"], rs["listen_port"])), None)
            if rs.get("app_name") in blocked_apps or (existing and existing.app_name in blocked_apps):
                continue
            # The move may already have switched a live listener, preserving TLS and binding settings.
            if (existing and existing.app_name in moved_apps and existing.target_node == rs["target_node"]
                    and existing.target_port == rs["target_port"]):
                continue
            try:
                with controller.config_lock:
                    live_rt = next(
                        (
                            r
                            for r in controller.config.ingress_routes
                            if (r.proto, int(r.listen_port)) == (rs["proto"], int(rs["listen_port"]))
                        ),
                        None,
                    )
                if live_rt is not None:
                    # Keep the fields the document does not carry (TLS, bind address, limits) and,
                    # unless it names one, the live allowlist.
                    rt = dataclasses.replace(
                        live_rt,
                        target_node=rs["target_node"],
                        target_port=int(rs["target_port"]),
                        app_name=rs.get("app_name") or "",
                        allow_from=list(rs["allow_from"]) if rs.get("allow_from") is not None else list(live_rt.allow_from),
                    )
                else:
                    rt = IngressRouteConfig(
                        listen_port=int(rs["listen_port"]),
                        target_node=rs["target_node"],
                        target_port=int(rs["target_port"]),
                        proto=rs["proto"],
                        app_name=rs.get("app_name") or "",
                        allow_from=list(rs.get("allow_from") or []),
                    )
                exposed.append(
                    ingress_manager.expose(
                        rt,
                        start_listener=True,
                        save_fn=save_config_fn,
                        replace_for_app=bool(rt.app_name),
                    )
                )
            except Exception as exc:
                errors.append(f"ingress {rs['proto']}:{rs['listen_port']}: {exc}")

    restored_res: dict[str, Any] | None = None
    if restore_latest_backup and rebuilt_nodes:
        # A vault restore replaces worker-wide state, including apps unrelated to this stack.
        held_nodes = set()
        for rec in controller.apps.load_apps_state(config_path=cfg_p, strict=True).values():
            pending = rec.get("pending_move") or {}
            previous = rec.get("previous_copy") or {}
            if pending or previous:
                held_nodes.update((rec.get("node_id"), pending.get("to_node"), previous.get("node_id")))
        for node_id in sorted(rebuilt_nodes.intersection(held_nodes)):
            errors.append(f"Finish app move and cleanup on {node_id} before restoring a worker-wide backup")
            rebuilt_nodes.discard(node_id)
    if restore_latest_backup and rebuilt_nodes:
        snaps = controller.apps.list_backups(config_path=cfg_p)
        if snaps:
            newest_id = str(snaps[0].get("snapshot_id") or "")
            if newest_id:
                try:
                    restored_res = controller.apps.restore_backup(
                        newest_id,
                        source="auto",
                        restore_master=False,
                        restore_workers=True,
                        node_ids=sorted(rebuilt_nodes),
                        config_path=cfg_p,
                    )
                    if isinstance(restored_res, dict) and not restored_res.get("ok"):
                        errors.append(
                            f"restore {newest_id}: {restored_res.get('error') or 'one or more workers failed restore'}"
                        )
                except Exception as exc:
                    errors.append(f"restore {newest_id}: {exc}")

    return {
        "ok": len(errors) == 0,
        "dry_run": False,
        "plan": plan,
        "deployed": deployed,
        "exposed": exposed,
        "restored": restored_res,
        "errors": errors,
    }


def write_stack_file(doc: dict[str, Any], out_path: Path) -> Path:
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".stack-", suffix=".tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return dest
