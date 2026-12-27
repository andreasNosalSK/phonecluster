"""Unified CLI for PhoneCluster (worker daemon, master scheduler, workload helpers, web UI)."""

from __future__ import annotations

import argparse
import contextlib
import atexit
import errno
import functools
import gc
import importlib
import ipaddress
import itertools
import json
import math
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .categories import CATEGORY_IDS, DEFAULT_CATEGORY, legacy_hint, normalize_category
from .config import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_SSH_PORT,
    VALID_TRANSPORT_MODES,
    IngressRouteConfig,
    config_revision,
    create_default_config,
    format_host_for_url,
    format_host_port,
    generate_auth_token,
    is_loopback_or_unspecified_host,
    load_config,
    normalize_host,
    resolve_config_path,
    save_config,
    validate_app_name,
    validate_chroot_path,
    validate_host,
    validate_pool_name,
    validate_thermal_policy,
)

# Literal parser defaults mirrored from pairing/usbhub so `build_parser()` stays fast without eager daemon imports.
DEFAULT_PAIR_PORT = 8767
DEFAULT_USB_SUBNET_PREFIX = "10.77"
DEFAULT_ADB_WORKER_BASE_PORT = 18760
DEFAULT_ADB_SSH_BASE_PORT = 18020

_DEFERRED_MODULES: dict[str, tuple[str, ...]] = {
    "allowfrom": ("format_allow_from", "parse_allow_from_args"),
    "apps": ("MAX_PROFILE_BYTES",),
    "appsecrets": ("app_tokens_env", "mqtt_client_env"),
    "bundled": ("bundled_script",),
    "dashboard": ("serve_dashboard",),
    "discovery": ("detect_local_ip", "discover_lan_nodes"),
    "doctor": ("run_doctor",),
    "gateway": (
        "GATEWAY_PRESETS",
        "GatewayManager",
        "_rndis_master_host_for_node",
        "apply_gateway_preset",
        "get_worker_proxy_credentials",
    ),
    "ingress": ("IngressManager",),
    "master": ("JobOutcome", "JobSpec", "MasterController"),
    "netguard": ("apply_security_profile", "audit_cluster_network"),
    "pairing": (
        "DEFAULT_PAIR_PORT",
        "discover_pairing_masters",
        "join_cluster_via_pairing",
        "pairing_window_problem",
        "run_cli_pairing_host",
    ),
    "telemetry": ("detect_os_environment", "is_ubuntu_touch_os"),
    "tui": ("run_top_tui",),
    "updater": ("UpdateError", "env_flag", "update_checkout"),
    "usbhub": (
        "DEFAULT_ADB_SSH_BASE_PORT",
        "DEFAULT_ADB_WORKER_BASE_PORT",
        "DEFAULT_USB_SUBNET_PREFIX",
        "UsbHubWatchdog",
        "apply_adb_usb_hub",
        "build_rndis_router_commands",
        "detect_usb_hub_topology",
        "generate_usb_hub_systemd_unit",
        "plan_adb_usb_hub",
        "plan_rndis_usb_hub",
        "probe_adb_device_profile",
        "sync_usb_hub_into_config",
        "validate_subnet_prefix",
        "verify_usb_hub_connectivity",
    ),
    "wizard": ("_print_doctor_report", "run_interactive_menu", "run_setup_wizard"),
    "worker": ("WorkerState", "serve_worker"),
    "workertls": (
        "MODE_LEGACY_HTTP",
        "MODE_LOCAL_HTTP",
        "MODE_UNPINNED",
        "TRANSPORT_MODE_LABELS",
        "TLSIdentityError",
        "ensure_worker_identity",
        "format_fingerprint",
        "http_fallback_targets",
        "is_same_host_endpoint",
        "load_worker_identity",
        "node_transport_modes",
        "node_transport_summary",
        "normalize_fingerprint",
        "pin_node",
        "probe_worker_certificate",
        "require_tls_blockers",
        "set_http_fallback",
        "setup_worker_tls",
        "short_fingerprint",
    ),
}
_DEFERRED_SYMBOL_TO_MODULE: dict[str, str] = {
    sym: mod_name for mod_name, syms in _DEFERRED_MODULES.items() for sym in syms
}
_DEFERRED_SYMBOL_TO_MODULE["_TLS_MODE_LABELS"] = "workertls"
_LOADED_DEFERRED_MODULES: set[str] = set()


def _load_modules(*mod_names: str) -> None:
    """Import deferred command modules on demand without overwriting any monkeypatched globals."""
    g = globals()
    for mod_name in mod_names:
        syms = _DEFERRED_MODULES[mod_name]
        if (
            mod_name in _LOADED_DEFERRED_MODULES
            and all(s in g for s in syms)
            and (mod_name != "workertls" or "_TLS_MODE_LABELS" in g)
        ):
            continue
        mod = importlib.import_module(f".{mod_name}", __package__)
        for sym in syms:
            if sym not in g:
                g[sym] = getattr(mod, sym)
        if mod_name == "workertls" and "_TLS_MODE_LABELS" not in g:
            g["_TLS_MODE_LABELS"] = g["TRANSPORT_MODE_LABELS"]
        _LOADED_DEFERRED_MODULES.add(mod_name)


def _needs(*mod_names: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator ensuring deferred sibling modules are imported before running a CLI handler."""
    def _decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(fn)
        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            _load_modules(*mod_names)
            return fn(*args, **kwargs)
        return _wrapped
    return _decorate


def __getattr__(name: str) -> Any:
    mod_name = _DEFERRED_SYMBOL_TO_MODULE.get(name)
    if mod_name is not None:
        _load_modules(mod_name)
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

REPO_ROOT = Path(__file__).resolve().parent.parent


class _SavedStateController:
    """Stands in for MasterController where a command only shows settings and saved state.

    The real one loads every part of the Master, networking and TLS included, which takes longer than the rest
    of such a command. This one loads a part when it is used, and has nothing that could reach a phone.
    """

    _PARTS = {
        "alerts": ("alerts", "AlertManager"),
        "app_backups": ("app_backups", "AppBackupManager"),
        "apps": ("apps", "AppManager"),
        "charge_loop": ("charge_loop", "ChargeLoopController"),
        "cron": ("cluster_cron", "ClusterCronScheduler"),
        "offsite": ("backup_offsite", "OffsiteManager"),
        "phone_sensors": ("phone_sensors", "PhoneSensorManager"),
        "ups_guard": ("ups_guard", "ClusterUpsGuard"),
        "wan_failover": ("wan_failover", "WanFailoverController"),
    }

    def __init__(self, config: Any) -> None:
        self.config = config
        self.config_lock = threading.RLock()

    def __getattr__(self, name: str) -> Any:
        if name not in self._PARTS:
            raise AttributeError(name)
        mod_name, cls_name = self._PARTS[name]
        source = getattr(self.config, "_source", None)
        extra = {"config_dir": source[0].parent if source else None} if name == "cron" else {}
        part = getattr(importlib.import_module(f".{mod_name}", __package__), cls_name)(self, **extra)
        setattr(self, name, part)
        return part


def _controller(cfg: Any, saved_state_only: bool) -> Any:
    if saved_state_only:
        return _SavedStateController(cfg)
    _load_modules("master")
    return MasterController(cfg)


# Colours (first group) stay. Everything else that a terminal would obey instead of show goes: whole sequences,
# such as the ones that set the clipboard or the window title, single control characters, and text direction changes.
_TERMINAL_CONTROL = (
    "(\x1b\\[[0-9;]*m)"
    "|(?:\x1b[\\]PX^_]|[\x90\x98\x9d-\x9f])[^\x07\x1b\x9c\n]*(?:\x07|\x1b\\\\|\x9c)?"
    "|(?:\x1b\\[|\x9b)[0-?]*[ -/]*[@-~]?"
    "|\x1b[ -/]*[0-~]?"
    "|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]"
)


class _TerminalText:
    """A terminal for text only: phones answer with names, errors and logs, and must not control the terminal."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._control = re.compile(_TERMINAL_CONTROL)

    def write(self, text: str) -> int:
        self._stream.write(self._control.sub(lambda m: m.group(1) or "", text))
        return len(text)

    def writelines(self, lines: Any) -> None:
        for line in lines:
            self.write(line)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def _protect_terminal() -> None:
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if stream is not None and stream.isatty():
            setattr(sys, name, _TerminalText(stream))


def _configure_logging(verbose: bool, is_daemon: bool = False) -> None:
    import logging  # not at the top: help and --version end before this

    if verbose:
        level = logging.DEBUG
    elif is_daemon:
        level = logging.INFO
    else:
        level = logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        datefmt="%H:%M:%S",
    )


def _cmd_init_config(args: argparse.Namespace) -> int:
    out_path = Path(args.output) if args.output else resolve_config_path(args.config)
    previous_revision = config_revision(out_path)
    if previous_revision and not args.force:
        print(
            f"Config already exists at '{out_path}'. Pass --force to overwrite.",
            file=sys.stderr,
        )
        return 1
    workers = [w.strip() for w in args.workers.split(",") if w.strip()]
    cfg = create_default_config(
        cluster_name=args.name,
        master_host=args.master_host,
        worker_hosts=workers,
        ssh_user=args.ssh_user,
        ssh_port=args.ssh_port,
    )
    saved = save_config(cfg, out_path, expected_revision=previous_revision)
    print(f"Created cluster config at: {saved}")
    print(f"Cluster name : {cfg.cluster_name}")
    print(f"Master node  : node0 ({cfg.nodes[0].host})")
    print(f"Worker nodes : {len(cfg.nodes) - 1}")
    print("Auth token   : generated (stored inside config with 0600 permissions)")
    print("Next step    : Edit node IPs/ssh_user if needed, then run scripts/03_sync_cluster.sh")
    return 0


@_needs("worker", "workertls")
def _cmd_worker(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    try:
        node = cfg.get_node(args.node_id)
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    port = args.port if args.port is not None else node.worker_port
    if not (0 <= int(port) <= 65535):
        print(f"Error: worker port must be 0..65535 (got {port})", file=sys.stderr)
        return 2
    max_conc = args.max_concurrency if args.max_concurrency is not None else node.max_concurrency
    if not (1 <= int(max_conc) <= 32):
        print(f"Error: --max-concurrency must be 1..32 (got {max_conc})", file=sys.stderr)
        return 2
    workdir = Path(args.workdir).expanduser()
    if not workdir.exists() or not workdir.is_dir():
        print(f"Error: --workdir does not exist or is not a directory: {workdir}", file=sys.stderr)
        return 2
    allowed_ips: set[str] = set()
    if cfg.network.enforce_worker_source_ip:
        allowed_ips = {"127.0.0.1", "::1"} | set(cfg.network.allowed_master_ips)
        for n in cfg.nodes:
            if n.role == "master" and n.host:
                allowed_ips.add(n.host)
    eff_th = node.effective_thermal_policy(cfg.safety)
    node_safety = replace(
        cfg.safety,
        max_temp_c=eff_th["block_temp_c"],
        resume_temp_c=eff_th["resume_temp_c"],
        pause_running_at_c=eff_th["pause_running_at_c"],
    )
    state = WorkerState(
        node_id=node.id,
        role=node.role,
        auth_token=cfg.token_for_node(node),
        safety=node_safety,
        max_concurrency=int(max_conc),
        workdir=workdir,
        allowed_client_ips=allowed_ips,
        require_signed_requests=bool(cfg.network.require_signed_requests),
        config_path=cfg_path,
        allowed_hosts={n.host for n in cfg.nodes if n.host},
        chroot_path=node.chroot_path,
        load_persisted_supervisor=True,
        ups_guard=dict(cfg.ups_guard) if isinstance(getattr(cfg, "ups_guard", None), dict) else None,
        no_battery=bool(node.no_battery),
    )
    require_tls = bool(cfg.network.require_worker_tls)
    try:
        tls_ctx, tls_identity = setup_worker_tls(
            node.id,
            require=require_tls,
            disabled=bool(getattr(args, "no_tls", False)),
            tls_dir=getattr(args, "tls_dir", "") or None,
        )
    except TLSIdentityError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if tls_identity is not None:
        state.tls_fingerprint = tls_identity.fingerprint
        state.require_worker_tls = require_tls
        if tls_identity.created:
            print(
                f"Created this worker's TLS certificate (SHA-256 {tls_identity.display_fingerprint}). "
                "Run `pc sync` on the Master to pin it.",
                file=sys.stderr,
            )
    serve_worker(
        args.bind,
        port,
        state,
        ssh_port=node.ssh_port,
        ssh_user=node.ssh_user,
        enable_discovery=bool(args.discover),
        tls_context=tls_ctx,
    )
    return 0


def _fmt_table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    sep = "  "
    out = [
        sep.join(h.ljust(widths[i]) for i, h in enumerate(headers)),
        sep.join("-" * widths[i] for i in range(len(headers))),
    ]
    for row in rows:
        out.append(sep.join(cell.ljust(widths[i]) for i, cell in enumerate(row)))
    return "\n".join(out)


@_needs("allowfrom")
def _fmt_service_allow_from(svc: dict[str, Any]) -> str:
    """`pc apps ps` cell: who may connect to the service's ports (`any` when unrestricted)."""
    ports = [p for p in (svc.get("ports") or []) if isinstance(p, dict)]
    if not ports:
        return "-"
    lists = {
        f"{p.get('proto', 'tcp')}:{p.get('expose') or p.get('internal')}": format_allow_from(p.get("allow_from"))
        for p in ports
    }
    relay = " +Master relay" if svc.get("ingress_relay_from") else ""
    distinct = set(lists.values())
    if len(distinct) == 1:
        only = distinct.pop()
        return only + (relay if only != "any" else "")
    return "; ".join(f"{k}={v}" for k, v in lists.items()) + relay


@_needs("allowfrom")
def _fmt_guard_lines(guards: Any) -> list[str]:
    """Deploy output lines for the allow_from guards a worker confirmed."""
    lines: list[str] = []
    for g in guards or []:
        if not isinstance(g, dict):
            continue
        relay = f" + Master relay {format_allow_from(g.get('relay_from'))}" if g.get("relay_from") else ""
        state = "guarded" if g.get("listening") else "guard NOT listening"
        lines.append(
            f"{str(g.get('proto', 'tcp')).upper()} :{g.get('port')} {state}: only from "
            f"{format_allow_from(g.get('allow_from'))}{relay} (container on 127.0.0.1:{g.get('loopback_port')})"
        )
    return lines


@_needs("master")
def _render_status_once(ctrl: MasterController, as_json: bool) -> None:
    summary = ctrl.cluster_summary()
    if as_json:
        print(json.dumps(summary, indent=2))
        return

    print(
        f"Cluster: {summary['cluster_name']}  |  "
        f"Nodes Ready: {summary['nodes_ready']}/{summary['nodes_total']} "
        f"(Online: {summary['nodes_online']})  |  "
        f"CPU: {summary['total_cores']} cores  |  "
        f"RAM Free: {summary['mem_available_mb']/1024:.2f}/"
        f"{summary['mem_total_mb']/1024:.2f} GB"
    )
    print()

    rows: list[list[str]] = []
    tier_mismatches: list[str] = []
    for n in summary["nodes"]:
        h = n["health"]
        tp_str = f"T{n.get('tier', 1)}:{n.get('pool', 'compute')}"
        t_info = n.get("transport") if isinstance(n.get("transport"), dict) else {}
        host_cell = n["host"]
        if t_info.get("has_dual_plane"):
            c_p = str(t_info.get("control_plane") or "usb").upper()
            d_p = str(t_info.get("data_plane") or "wifi").upper()
            fo_tag = " FO!" if t_info.get("failover_active") else ""
            host_cell = f"{t_info.get('control_host', n['host'])} ({c_p}/{d_p}{fo_tag})"
        if not n["online"]:
            state_str = f"OFFLINE ({n['error'][:28]})"
            rows.append([n["id"], n["role"], tp_str, host_cell, "-", state_str, "-", "-", "-", "-", "-"])
            continue
        if n.get("quarantined"):
            state_str = "QUARANTINED"
        elif n["ready_for_jobs"]:
            state_str = f"READY ({h.get('active_jobs', 0)}/{h.get('max_concurrency', '?')})"
        else:
            raw_r = h.get("not_ready_reasons")
            reasons = ",".join(str(x) for x in raw_r) if isinstance(raw_r, list) and raw_r else "paused"
            state_str = f"PAUSED ({reasons})"
        try:
            load_v = float(h.get("load_1m", 0) or 0)
            load_txt = f"{load_v:.2f}" if load_v == load_v else "0.00"
        except (TypeError, ValueError):
            load_txt = "0.00"
        cpu_str = f"{h.get('cpu_cores', '?')}c / {load_txt}"
        ram_str = f"{h.get('mem_available_mb', 0)}/{h.get('mem_total_mb', 0)} MB"
        bat = h.get("battery_pct")
        if h.get("has_battery") is False:
            bat_str = "SBC"
        elif bat is not None:
            bat_str = f"{bat}% {str(h.get('battery_status', ''))[:4]}"
        else:
            bat_str = "N/A"
        rt_env = str(h.get("runtime_env") or h.get("os_env") or "").strip().lower()
        if int(n.get("tier", 1) or 1) == 2 and rt_env == "termux" and not bool(h.get("chroot_installed", False)):
            tier_mismatches.append(str(n["id"]))
        temp = h.get("temp_c")
        try:
            temp_f = float(temp) if temp is not None else None
            temp_str = f"{temp_f:.1f}C" if (temp_f is not None and temp_f == temp_f) else "N/A"
        except (TypeError, ValueError):
            temp_str = "N/A"
        raw_svcs = h.get("services") if isinstance(h, dict) else None
        svcs = [k.split("_")[0] for k, v in (raw_svcs.items() if isinstance(raw_svcs, dict) else ()) if v]
        svc_str = ",".join(svcs) if svcs else "-"
        rows.append(
            [
                n["id"],
                n["role"],
                tp_str,
                host_cell,
                str(h.get("os_env", "-")),
                state_str,
                cpu_str,
                ram_str,
                bat_str,
                temp_str,
                svc_str,
            ]
        )

    t_sum = summary.get("transport") if isinstance(summary.get("transport"), dict) else {}
    if t_sum.get("dual_plane_nodes") or (t_sum.get("mode") and t_sum.get("mode") != "auto"):
        print(
            f"Transport : {str(t_sum.get('mode', 'auto')).upper()} · "
            f"Dual-Plane: {t_sum.get('dual_plane_nodes', 0)} · "
            f"Failover: {t_sum.get('failover_nodes', 0)} · "
            f"Hysteresis: fail={t_sum.get('failover_threshold', 2)} / rec={t_sum.get('recovery_threshold', 2)}"
        )

    print(
        _fmt_table(
            ["NODE", "ROLE", "TIER/POOL", "HOST", "OS", "STATE", "CPU/LOAD", "RAM FREE", "BAT", "TEMP", "SERVICES"],
            rows,
        )
    )
    if tier_mismatches:
        print(
            f"\n[WARN] Tier vs. Runtime Mismatch on {', '.join(tier_mismatches)}: "
            "configured as Tier 2 (T2:services) but running Termux without an installed Debian chroot.\n"
            f"       Rooted Termux is still Tier 1 runtime until Debian chroot is installed. "
            f"Fix: `pc onboard --upgrade-tier2 {tier_mismatches[0]}` or lower tier to 1."
        )


@_needs("master")
def _cmd_status(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    watch_sec = getattr(args, "watch", 0.0)
    if watch_sec is None:
        watch_sec = 0.0
    if not math.isfinite(watch_sec) or watch_sec < 0 or watch_sec > 86400.0:
        print(f"Error: --watch must be a finite number between 0 and 86400 (got {watch_sec})", file=sys.stderr)
        return 2
    if watch_sec == 0:
        _render_status_once(ctrl, args.json)
        return 0
    try:
        while True:
            if sys.stdout.isatty():
                getattr(sys.stdout, "_stream", sys.stdout).write("\033[2J\033[H")
            print(f"Live Cluster Monitor (every {watch_sec:g}s · Ctrl+C to exit) — {time.strftime('%H:%M:%S')}\n")
            _render_status_once(ctrl, args.json)
            time.sleep(max(0.5, watch_sec))
    except KeyboardInterrupt:
        print()
    return 0


@_needs("master")
def _cmd_run(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)

    if not math.isfinite(args.timeout) or args.timeout < 0 or args.timeout > 86400.0:
        print(f"Error: --timeout must be a finite number between 0 and 86400 (got {args.timeout})", file=sys.stderr)
        return 2
    if not args.command and not args.script:
        print("Provide a shell command or --script <path>.", file=sys.stderr)
        return 2

    script_content = None
    script_name = None
    if args.script:
        sp = Path(args.script)
        if not sp.is_file():
            print(f"Script not found or not a file: {sp}", file=sys.stderr)
            return 2
        try:
            script_content = sp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            print(f"Could not read script '{sp}': {exc}", file=sys.stderr)
            return 2
        script_name = sp.name

    chroot_flag = bool(getattr(args, "chroot", False))
    chroot_path_raw = str(getattr(args, "chroot_path", "") or "").strip()
    if chroot_path_raw:
        try:
            chroot_path_raw = validate_chroot_path(chroot_path_raw)
        except ValueError as exc:
            print(f"Error: invalid --chroot-path: {exc}", file=sys.stderr)
            return 2

    spec = JobSpec(
        index=0,
        job_id=f"run-{int(time.time())}-{uuid.uuid4().hex[:6]}",
        command=" ".join(args.command) if args.command else None,
        script_content=script_content,
        script_name=script_name,
        interpreter=args.interpreter,
        args=args.script_args or [],
        timeout_sec=args.timeout or cfg.default_job_timeout_sec,
        workdir=args.workdir,
        force=args.force,
        chroot=chroot_flag,
        chroot_path=chroot_path_raw,
    )
    tags = [t.strip() for t in args.tags.split(",") if t.strip()] if args.tags else None
    outcomes = ctrl.run_single(
        spec,
        target=args.target,
        tags=tags,
        workload_hint=getattr(args, "workload", "") or "",
        retry_unknown=args.retry_unknown,
    )

    if args.json:
        print(json.dumps([o.to_dict() for o in outcomes], indent=2))
    else:
        for o in outcomes:
            status = "OK" if o.ok else f"FAIL(rc={o.returncode})"
            if o.outcome_unknown:
                status = "UNKNOWN"
            tier_tag = f" · T{o.node_tier}:{o.node_pool}" if o.node_tier else ""
            why_tag = f" — {o.routing_reason}" if o.routing_reason else ""
            print(f"=== [{o.node_id}{tier_tag}] {status} ({o.duration_sec:.2f}s){why_tag} ===")
            if o.error:
                print(f"ERROR: {o.error}", file=sys.stderr)
            if o.stdout:
                print(o.stdout, end="" if o.stdout.endswith("\n") else "\n")
            if o.stderr:
                print(o.stderr, end="" if o.stderr.endswith("\n") else "\n", file=sys.stderr)

    return 0 if all(o.ok for o in outcomes) else 1


def _load_lines(source: str) -> list[str]:
    if source == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(source).read_text(encoding="utf-8")
    lines = []
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            lines.append(stripped)
    return lines


@_needs("master")
def _cmd_map(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    if not math.isfinite(args.timeout) or args.timeout < 0 or args.timeout > 86400.0:
        print(f"Error: --timeout must be a finite number between 0 and 86400 (got {args.timeout})", file=sys.stderr)
        return 2
    if args.retries < 0:
        print(f"Error: --retries must be >= 0 (got {args.retries})", file=sys.stderr)
        return 2
    if not math.isfinite(args.wait_ready) or args.wait_ready < 0 or args.wait_ready > 86400.0:
        print(f"Error: --wait-ready must be a finite number between 0 and 86400 (got {args.wait_ready})", file=sys.stderr)
        return 2
    if args.repeat < 0:
        print(f"Error: --repeat must be >= 0 (got {args.repeat})", file=sys.stderr)
        return 2
    timeout = args.timeout or cfg.default_job_timeout_sec

    jobs: list[JobSpec] = []
    batch_id = uuid.uuid4().hex[:6]
    if args.script:
        sp = Path(args.script)
        if not sp.is_file():
            print(f"Script not found or not a file: {sp}", file=sys.stderr)
            return 2
        try:
            content = sp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            print(f"Could not read script '{sp}': {exc}", file=sys.stderr)
            return 2
        if args.args_file:
            try:
                arg_lines = _load_lines(args.args_file)
            except (OSError, UnicodeDecodeError) as exc:
                print(f"Could not read --args-file '{args.args_file}': {exc}", file=sys.stderr)
                return 2
            for idx, line in enumerate(arg_lines):
                try:
                    parsed_args = shlex.split(line)
                except ValueError as exc:
                    print(f"Invalid arguments in --args-file on line {idx + 1}: {exc}", file=sys.stderr)
                    return 2
                jobs.append(
                    JobSpec(
                        index=idx,
                        job_id=f"map-{batch_id}-{idx:04d}",
                        script_content=content,
                        script_name=sp.name,
                        interpreter=args.interpreter,
                        args=parsed_args,
                        timeout_sec=timeout,
                        workdir=args.workdir,
                        env={"PHONECLUSTER_TASK_INDEX": str(idx)},
                        force=args.force,
                    )
                )
        elif args.repeat > 0:
            for idx in range(args.repeat):
                jobs.append(
                    JobSpec(
                        index=idx,
                        job_id=f"map-{batch_id}-{idx:04d}",
                        script_content=content,
                        script_name=sp.name,
                        interpreter=args.interpreter,
                        args=args.script_args or [],
                        timeout_sec=timeout,
                        workdir=args.workdir,
                        env={"PHONECLUSTER_TASK_INDEX": str(idx)},
                        force=args.force,
                    )
                )
        else:
            print("With --script, provide either --args-file <file> or --repeat <N>.", file=sys.stderr)
            return 2
    elif args.jobs_file:
        try:
            cmd_lines = _load_lines(args.jobs_file)
        except (OSError, UnicodeDecodeError) as exc:
            print(f"Could not read --jobs-file '{args.jobs_file}': {exc}", file=sys.stderr)
            return 2
        for idx, cmd in enumerate(cmd_lines):
            jobs.append(
                JobSpec(
                    index=idx,
                    job_id=f"map-{batch_id}-{idx:04d}",
                    command=cmd,
                    timeout_sec=timeout,
                    workdir=args.workdir,
                    env={"PHONECLUSTER_TASK_INDEX": str(idx)},
                    force=args.force,
                )
            )
    elif args.command and args.repeat > 0:
        cmd_str = " ".join(args.command)
        for idx in range(args.repeat):
            jobs.append(
                JobSpec(
                    index=idx,
                    job_id=f"map-{batch_id}-{idx:04d}",
                    command=cmd_str,
                    timeout_sec=timeout,
                    workdir=args.workdir,
                    env={"PHONECLUSTER_TASK_INDEX": str(idx)},
                    force=args.force,
                )
            )
    else:
        print(
            "Provide --jobs-file <file|->, or --script with --args-file/--repeat, or --repeat N -- <cmd>.",
            file=sys.stderr,
        )
        return 2

    if not jobs:
        print("No jobs to run.", file=sys.stderr)
        return 0

    resume_flag = bool(getattr(args, "resume", False))
    if resume_flag and not args.output_jsonl:
        print("Error: --resume requires --output-jsonl <path>.", file=sys.stderr)
        return 2

    skipped_count = 0
    if resume_flag and args.output_jsonl:
        out_path_check = Path(args.output_jsonl)
        if out_path_check.exists():
            completed_indices: set[int] = set()
            try:
                with out_path_check.open("r", encoding="utf-8", errors="replace") as rf:
                    for line in rf:
                        s_line = line.strip()
                        if not s_line:
                            continue
                        try:
                            rec = json.loads(s_line)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(rec, dict):
                            continue
                        idx_val = rec.get("index")
                        if type(idx_val) is int:
                            rec_ok = rec.get("ok") is True or (
                                rec.get("returncode") == 0
                                and not rec.get("error")
                                and not rec.get("timed_out")
                                and not rec.get("cancelled")
                                and not rec.get("outcome_unknown")
                            )
                            if rec_ok:
                                completed_indices.add(idx_val)
            except OSError as exc:
                print(f"Cannot read existing --output-jsonl for --resume ({out_path_check}): {exc}", file=sys.stderr)
                return 2
            orig_total = len(jobs)
            jobs = [j for j in jobs if j.index not in completed_indices]
            skipped_count = orig_total - len(jobs)
            if not jobs:
                print(f"All {orig_total} jobs in {out_path_check} already succeeded. Nothing to resume.")
                return 0
            if not args.quiet and skipped_count > 0:
                print(f"Resuming batch from {out_path_check}: skipping {skipped_count} completed task(s), running {len(jobs)} remaining.")

    chroot_flag = bool(getattr(args, "chroot", False))
    chroot_path_raw = str(getattr(args, "chroot_path", "") or "").strip()
    if chroot_path_raw:
        try:
            chroot_path_raw = validate_chroot_path(chroot_path_raw)
        except ValueError as exc:
            print(f"Error: invalid --chroot-path: {exc}", file=sys.stderr)
            return 2
    if chroot_flag:
        jobs = [replace(j, chroot=True, chroot_path=chroot_path_raw) for j in jobs]

    tags = [t.strip() for t in args.tags.split(",") if t.strip()] if args.tags else None
    t0 = time.monotonic()

    with ExitStack() as files:
        jsonl = None
        if args.output_jsonl:
            out_path = Path(args.output_jsonl)
            try:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                if resume_flag and out_path.exists() and out_path.stat().st_size > 0:
                    # Ensure partial/truncated trailing JSONL line doesn't corrupt newly appended records
                    with out_path.open("rb+") as check_f:
                        check_f.seek(-1, os.SEEK_END)
                        if check_f.read(1) != b"\n":
                            check_f.write(b"\n")
                mode = "a" if resume_flag else "x"
                jsonl = files.enter_context(out_path.open(mode, encoding="utf-8"))
            except FileExistsError:
                print(
                    f"Batch output already exists: {out_path}. Pass --resume to continue it or choose a new --output-jsonl path.",
                    file=sys.stderr,
                )
                return 2
            except OSError as exc:
                print(f"Cannot open batch output {out_path}: {exc}", file=sys.stderr)
                return 2

        def _on_result(o: JobOutcome, done: int, total: int) -> None:
            if jsonl is not None:
                jsonl.write(json.dumps(o.to_dict()) + "\n")
                jsonl.flush()
            if args.quiet:
                return
            tag = "OK" if o.ok else f"FAIL({o.returncode})"
            if o.outcome_unknown:
                tag = "UNKNOWN"
            tier_col = f"T{o.node_tier}:{o.node_pool}" if o.node_tier else "-"
            first_line = (o.stdout.strip().splitlines()[0] if o.stdout.strip() else o.error or "")[:80]
            print(f"[{done}/{total}] {tag:9s} {o.node_id:7s} {tier_col:11s} {o.duration_sec:5.2f}s | {o.label[:36]} -> {first_line}")

        outcomes = ctrl.map_jobs(
            jobs,
            retries=args.retries,
            tags=tags,
            wait_for_ready_sec=args.wait_ready,
            on_result=_on_result,
            target=getattr(args, "target", "auto") or "auto",
            workload_hint=getattr(args, "workload", "") or "",
            retry_unknown=args.retry_unknown,
        )
    wall = round(time.monotonic() - t0, 2)

    ok_count = sum(1 for o in outcomes if o.ok)
    unknown_count = sum(1 for o in outcomes if o.outcome_unknown)
    fail_count = len(outcomes) - ok_count - unknown_count
    per_node: dict[str, int] = {}
    for o in outcomes:
        per_node[o.node_id] = per_node.get(o.node_id, 0) + 1
    dist_str = ", ".join(f"{k}:{v}" for k, v in sorted(per_node.items()))
    print(
        f"\nCompleted {len(outcomes)} jobs in {wall}s | "
        f"OK={ok_count} FAIL={fail_count} UNKNOWN={unknown_count} | Distribution: {dist_str}"
    )
    if args.output_jsonl:
        print(f"Full results saved to: {args.output_jsonl}")
    return 0 if ok_count == len(outcomes) else 1


@_needs("master")
def _cmd_distcc_env(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    hosts = ctrl.build_distcc_hosts(include_stopped=args.include_stopped)
    if not hosts:
        print("# No healthy nodes with distccd detected.", file=sys.stderr)
        return 1
    print(f'export DISTCC_HOSTS="{hosts}"')
    return 0


@_needs("master")
def _cmd_llama_rpc(args: argparse.Namespace) -> int:
    if not (1 <= int(args.port) <= 65535):
        print(f"Error: --port must be between 1 and 65535 (got {args.port})", file=sys.stderr)
        return 2
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    rpc = ctrl.build_llama_rpc_arg(port=args.port, include_master=args.include_master)
    if not rpc:
        print("# No healthy nodes listening on llama.cpp RPC port detected.", file=sys.stderr)
        return 1
    print(f"--rpc {rpc}")
    print(
        "# RPC workers only admit cluster nodes; add other inference hosts to network.llama_rpc_clients.",
        file=sys.stderr,
    )
    return 0


@_needs("master")
def _cmd_mpi_hostfile(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    content = ctrl.build_mpi_hostfile()
    if not content:
        print("# No healthy nodes available for OpenMPI.", file=sys.stderr)
        return 1
    if args.output:
        Path(args.output).write_text(content, encoding="utf-8")
        print(f"Wrote OpenMPI hostfile to {args.output}")
    else:
        print(content, end="")
    return 0


@_needs("master")
def _cmd_docker(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    action = str(args.action or "status").strip().lower()
    if action == "status":
        res = ctrl.docker_cluster_status(timeout_sec=args.timeout)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if res["ready_nodes"] > 0 or res["total_nodes"] == 0 else 1
        nodes = res.get("nodes") or []
        if not nodes:
            print("No online Docker-capable (Tier 3) nodes found.")
            print("Tip: On Ubuntu Touch, install Docker via Snap (`sudo snap install docker`) and run `bash scripts/06_ubuntu_touch_node_setup.sh`.")
            return 1
        rows = []
        for n in nodes:
            rt_tag = "snap" if n.get("is_snap") or n.get("docker_snap") else "native"
            sw_txt = str(n.get("swarm_state") or "inactive")
            if n.get("swarm_manager"):
                sw_txt += " (mgr)"
            if n.get("ok"):
                rows.append([
                    n["node_id"],
                    n["host"],
                    n.get("os_env") or "-",
                    f"{n.get('server_version') or '?'} ({rt_tag})",
                    sw_txt,
                    f"{n.get('containers_running', 0)}/{n.get('containers_total', 0)}",
                    "OK",
                ])
            else:
                rows.append([
                    n["node_id"],
                    n["host"],
                    n.get("os_env") or "-",
                    rt_tag,
                    "-",
                    "-",
                    f"ERR: {str(n.get('error') or 'unavailable')[:48]}",
                ])
        print(_fmt_table(["NODE", "HOST", "OS", "DOCKER", "SWARM", "CONTAINERS", "STATUS"], rows))
        for n in nodes:
            for c in n.get("containers") or []:
                print(f"  [{n['node_id']}] {c.get('name')} ({c.get('image')}) — {c.get('status')} {c.get('ports') or ''}".rstrip())
        return 0 if res["ready_nodes"] > 0 else 1

    if action == "swarm-init":
        if args.advertise_addr:
            try:
                validate_host(args.advertise_addr)
            except ValueError as exc:
                print(f"Error: invalid --advertise-addr: {exc}", file=sys.stderr)
                return 2
        res = ctrl.docker_swarm_setup(
            manager_node_id=args.manager or None,
            advertise_addr=args.advertise_addr or "",
        )
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        if not res.get("ok") and not res.get("manager_node_id"):
            print(f"Swarm setup failed: {res.get('error', 'unknown error')}", file=sys.stderr)
            return 1
        print(f"Swarm Manager : {res.get('manager_node_id')} ({res.get('manager_addr')})")
        if res.get("error"):
            print(f"Manager Error : {res['error']}", file=sys.stderr)
        for w in res.get("workers") or []:
            if w.get("ok"):
                st = "OK (already joined)" if w.get("already_active") else "JOINED"
            else:
                st = f"FAILED: {w.get('error')}"
            print(f"  Worker {w.get('node_id')}: {st}")
        if res.get("note"):
            print(f"\nNote: {res['note']}")
        return 0 if res.get("ok") else 1

    if action == "ps":
        spec = JobSpec(
            index=0,
            job_id=f"docker-ps-{uuid.uuid4().hex[:6]}",
            command='docker ps -a --format "table {{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}"',
            timeout_sec=args.timeout,
        )
        outcomes = ctrl.run_single(spec, target=args.target or "tier:3", workload_hint="docker")
        if args.json:
            print(json.dumps([o.to_dict() for o in outcomes], indent=2))
            return 0 if any(o.ok for o in outcomes) else 1
        for o in outcomes:
            print(f"=== [{o.node_id}] {'OK' if o.ok else 'FAIL'} ===")
            if o.stdout:
                print(o.stdout.rstrip())
            if o.stderr:
                print(o.stderr.rstrip(), file=sys.stderr)
            if o.error:
                print(f"ERROR: {o.error}", file=sys.stderr)
        return 0 if any(o.ok for o in outcomes) else 1

    print(f"Unknown docker action: {action}", file=sys.stderr)
    return 2


@_needs("bundled", "master", "usbhub")
def _cmd_usb_hub(args: argparse.Namespace) -> int:
    action = str(args.action or "scan").strip().lower()

    if action == "scan":
        topo = detect_usb_hub_topology()
        if getattr(args, "probe_devices", False):
            enriched = []
            for d in topo["adb_devices"]:
                item = dict(d)
                if item.get("state") == "device":
                    item["profile"] = probe_adb_device_profile(item["serial"])
                enriched.append(item)
            topo["adb_devices"] = enriched
        if args.json:
            print(json.dumps(topo, indent=2))
            return 0
        print(f"ADB installed    : {'yes' if topo['adb_installed'] else 'no'}")
        print(f"ADB ready phones : {topo['adb_ready_count']} (total seen: {len(topo['adb_devices'])})")
        for d in topo["adb_devices"]:
            prof = d.get("profile") if isinstance(d.get("profile"), dict) else None
            extra = ""
            if prof:
                extra = f"  os={prof.get('os_env')}  ssh={prof.get('remote_ssh_port')}  user={prof.get('ssh_user') or '-'}"
                if prof.get("usb_power_warning"):
                    extra += "  [WARN: DISCHARGING - check powered hub!]"
            print(f"  - {d['serial']}  state={d['state']}  model={d.get('model') or '-'}{extra}")
        print(f"USB-Net gadgets  : {topo['usb_net_count']}")
        for it in topo["usb_net_interfaces"]:
            ips = ", ".join(it.get("ipv4_cidrs") or []) or "(no IPv4)"
            print(f"  - {it['iface']}  mac={it.get('mac') or '-'}  driver={it.get('driver')}  state={it.get('operstate')}  ip={ips}")
        print(f"IPv4 Forwarding  : {'ON' if topo['ipv4_forwarding_enabled'] else 'OFF'}")
        if topo["subnet_collisions"]:
            print("WARNING — Subnet collisions detected:")
            for col in topo["subnet_collisions"]:
                print(f"  ! {col['subnet']} shared by: {', '.join(col['interfaces'])}")
        print(f"Recommended mode : {topo['recommended_mode']}")
        for note in topo["notes"]:
            print(f"  Note: {note}")
        return 0

    if action == "verify":
        cfg_path = resolve_config_path(args.config)
        cfg = load_config(cfg_path)
        report = verify_usb_hub_connectivity(MasterController(cfg))
        if args.json:
            print(json.dumps(report, indent=2))
            return 0 if report.get("ok") else 1
        print(f"USB Hub Verification: {report['summary']}")
        if report["nodes"]:
            rows = [
                [
                    r["node_id"],
                    r["mode"],
                    format_host_port(r["host"], r["worker_port"]),
                    "ONLINE" if r["online"] else "OFFLINE",
                    f"{r['latency_ms']}ms" if r["latency_ms"] is not None else "-",
                    f"{r['battery_pct']}% {r['battery_status']}" if r["battery_pct"] is not None else "-",
                ]
                for r in report["nodes"]
            ]
            print(_fmt_table(["NODE", "MODE", "ENDPOINT", "STATUS", "RTT", "POWER"], rows))
        if report["peer_links"]:
            p_rows = [
                [
                    f"{lk['from']} -> {lk['to']}",
                    lk["mode"],
                    format_host_port(lk["host"], int(lk["port"])),
                    "OK" if lk["ok"] else "FAIL",
                    f"{lk['latency_ms']}ms" if lk.get("latency_ms") is not None else (lk.get("error") or "-"),
                ]
                for lk in report["peer_links"]
            ]
            print("\nPhone-to-Phone Peer Links:")
            print(_fmt_table(["LINK", "TRANSPORT", "TARGET", "STATUS", "DETAIL"], p_rows))
        for w in report["warnings"]:
            print(f"  WARN: {w}")
        return 0 if report.get("ok") else 1

    if action == "systemd-unit":
        try:
            prefix = validate_subnet_prefix(args.subnet_prefix)
            cfg_path = resolve_config_path(args.config)
            unit_mode = "adb" if args.mode == "auto" else args.mode
            router_sh = bundled_script("07_usb_hub_router.sh")
            unit = generate_usb_hub_systemd_unit(
                unit_mode,
                config_path=cfg_path.resolve(),
                repo_dir=REPO_ROOT,
                subnet_prefix=prefix,
                nat_wan=args.nat_wan,
                wan_iface=args.wan_iface,
                gateway_port=args.gateway_port,
                interval_sec=args.interval,
                router_script=router_sh,
                use_python_module=not (REPO_ROOT / "phonecluster_cli.py").is_file(),
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps({"mode": unit_mode, "unit": unit}, indent=2))
        else:
            print(unit, end="")
        return 0

    if action == "setup":
        try:
            prefix = validate_subnet_prefix(args.subnet_prefix)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        topo = detect_usb_hub_topology()
        mode = args.mode
        if mode == "auto":
            mode = topo["recommended_mode"]

        if mode == "adb":
            ready = [d for d in topo["adb_devices"] if d.get("state") == "device"]
            if not ready:
                print("No authorized ADB phones found on USB hub. Run `adb devices` and approve USB debugging.", file=sys.stderr)
                return 1
            eff_remote_ssh = args.remote_ssh_port if args.remote_ssh_port is not None else 8022
            do_auto_detect = bool(getattr(args, "auto_detect", False)) or (
                not bool(getattr(args, "no_auto_detect", False)) and bool(topo.get("adb_installed"))
            )
            if do_auto_detect:
                enriched_ready = []
                for dev in ready:
                    prof = probe_adb_device_profile(dev["serial"])
                    item = dict(dev)
                    if prof.get("os_env") != "unknown":
                        item["os_env"] = prof["os_env"]
                        if args.remote_ssh_port is None:
                            item["remote_ssh_port"] = prof["remote_ssh_port"]
                    if prof.get("ssh_user"):
                        item["ssh_user"] = prof["ssh_user"]
                    enriched_ready.append(item)
                ready = enriched_ready
            elif args.remote_ssh_port is not None:
                ready = [{**dev, "remote_ssh_port": eff_remote_ssh} for dev in ready]
            cfg_path = resolve_config_path(args.config)
            cfg = load_config(cfg_path) if cfg_path.exists() or (args.write_config and not args.dry_run) else None
            eff_gw_port = args.gateway_port
            eff_gw_rev = not args.no_gateway_reverse
            if cfg is not None:
                if eff_gw_port == 8888 and cfg.gateway.port > 0:
                    eff_gw_port = cfg.gateway.port
                if not cfg.gateway.enabled:
                    eff_gw_rev = False
            plan = plan_adb_usb_hub(
                ready,
                worker_base_port=args.worker_base_port,
                ssh_base_port=args.ssh_base_port,
                remote_worker_port=args.remote_worker_port,
                remote_ssh_port=eff_remote_ssh,
                gateway_port=eff_gw_port,
                enable_gateway_reverse=eff_gw_rev,
                enable_peer_mesh=not args.no_peer_mesh,
                existing_nodes=cfg.nodes if cfg is not None else None,
                quarantined_nodes=cfg.gateway.quarantined_nodes if cfg is not None else None,
            )
            apply_res = (
                {"ok": True, "dry_run": True, "applied": 0, "unchanged": 0, "failed": 0, "errors": []}
                if args.dry_run
                else apply_adb_usb_hub(plan)
            )
            updated: list[str] = []
            if args.write_config and not args.dry_run and apply_res.get("ok") and cfg is not None:
                updated = sync_usb_hub_into_config(cfg, plan)
                save_config(cfg, cfg_path)
            out = {"plan": plan, "apply": apply_res, "updated_nodes": updated}
            if args.json:
                print(json.dumps(out, indent=2))
                return 0 if apply_res.get("ok") else 1
            print(f"ADB USB Hub Plan ({len(plan['nodes'])} phone(s), {len(plan['forward_rules'])} forwards, {len(plan['reverse_rules'])} reverses):")
            for n in plan["nodes"]:
                print(f"  - {n['node_id']} ({n['serial']}) -> 127.0.0.1:{n['worker_port']} (worker), 127.0.0.1:{n['ssh_port']} (ssh->{n['remote_ssh_port']})")
            if args.dry_run:
                print("(dry-run: tunnel changes previewed)")
            else:
                print(f"Created {apply_res['applied']} tunnel rule(s), {apply_res.get('unchanged', 0)} already matched, {apply_res['failed']} failed.")
                for err in apply_res.get("errors") or []:
                    print(f"  ERR: {err}", file=sys.stderr)
                if args.write_config and not apply_res.get("ok"):
                    print("Cluster config was not saved because tunnel setup failed.", file=sys.stderr)
            if updated:
                print(f"Saved USB hub nodes into config: {', '.join(updated)}")
            return 0 if apply_res.get("ok") else 1

        if mode == "rndis":
            ifaces = topo["usb_net_interfaces"]
            if not ifaces:
                print("No USB-Ethernet / RNDIS gadget interfaces detected on this host.", file=sys.stderr)
                return 1
            cfg_path = resolve_config_path(args.config)
            cfg = load_config(cfg_path) if cfg_path.exists() or (args.write_config and not args.dry_run) else None
            eff_remote_ssh = args.remote_ssh_port if args.remote_ssh_port is not None else 22
            eff_gw_port = args.gateway_port
            if cfg is not None and eff_gw_port == 8888 and cfg.gateway.port > 0:
                eff_gw_port = cfg.gateway.port
            plan = plan_rndis_usb_hub(
                ifaces,
                subnet_prefix=prefix,
                ssh_port=eff_remote_ssh,
                existing_nodes=cfg.nodes if cfg is not None else None,
            )
            cmds = build_rndis_router_commands(
                plan,
                nat_wan=args.nat_wan,
                wan_iface=args.wan_iface,
                gateway_port=eff_gw_port,
            )
            updated = []
            if args.write_config and not args.dry_run and cfg is not None:
                updated = sync_usb_hub_into_config(cfg, plan)
                save_config(cfg, cfg_path)
            out = {"plan": plan, "commands": cmds, "updated_nodes": updated}
            if args.json:
                print(json.dumps(out, indent=2))
                return 0
            print(f"Layer-3 USB Hub Plan ({plan['cluster_cidr']}, {len(plan['nodes'])} phone(s)):")
            for n in plan["nodes"]:
                print(f"  - {n['node_id']} on {n['iface']} (mac={n['mac'] or '-'}): Master {n['host_ip']}/30 <-> Phone {n['phone_ip']}/30")
            print("\nRun on Master Host (or execute `sudo bash scripts/07_usb_hub_router.sh setup-rndis`):")
            for c in cmds["host_commands"]:
                print(f"  {c}")
            print("\nRun on each phone:")
            for nid, pcmds in cmds["phone_commands"].items():
                print(f"  [{nid}] {pcmds[1]}")
            if updated:
                print(f"\nSaved USB hub nodes into config: {', '.join(updated)}")
            return 0

        print(f"Error: unsupported mode {mode!r}", file=sys.stderr)
        return 2

    if action == "serve":
        if not math.isfinite(args.interval) or args.interval < 1.0 or args.interval > 3600.0:
            print(f"Error: --interval must be between 1 and 3600 seconds (got {args.interval})", file=sys.stderr)
            return 2
        cfg_path = resolve_config_path(args.config)
        eff_remote_ssh = args.remote_ssh_port if args.remote_ssh_port is not None else 8022
        eff_gw_port = args.gateway_port
        if cfg_path.exists():
            try:
                serve_cfg = load_config(cfg_path)
                if eff_gw_port == 8888 and serve_cfg.gateway.port > 0:
                    eff_gw_port = serve_cfg.gateway.port
            except Exception:
                pass
        wd = UsbHubWatchdog(
            interval_sec=args.interval,
            worker_base_port=args.worker_base_port,
            ssh_base_port=args.ssh_base_port,
            remote_worker_port=args.remote_worker_port,
            remote_ssh_port=eff_remote_ssh,
            gateway_port=eff_gw_port,
            enable_gateway_reverse=not args.no_gateway_reverse,
            enable_peer_mesh=not args.no_peer_mesh,
            config_path=cfg_path if cfg_path.exists() else None,
        )
        res = wd.sync_once()
        print(
            f"USB Hub Watchdog running (ADB phones={len(res['plan']['nodes'])}, "
            f"tunnels={res['apply'].get('applied', 0)}, interval={args.interval:.1f}s). Press Ctrl+C to stop."
        )
        wd.start()
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            wd.stop()
            wd.join(timeout=2.0)
        return 0

    if action == "pin-udev":
        from .usb_hardening import apply_udev_pin_artifacts, generate_udev_pin_artifacts

        cfg_path = resolve_config_path(args.config).resolve()
        cfg = load_config(cfg_path)
        do_apply = bool(getattr(args, "apply", False)) and not bool(getattr(args, "dry_run", False))
        try:
            artifacts = generate_udev_pin_artifacts(
                cfg,
                default_prefix=str(getattr(args, "subnet_prefix", DEFAULT_USB_SUBNET_PREFIX) or DEFAULT_USB_SUBNET_PREFIX),
                config_path=str(cfg_path),
            )
            res = apply_udev_pin_artifacts(artifacts, dry_run=not do_apply)
        except (ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(res, indent=2))
            return 0
        if not do_apply:
            print(f"=== {artifacts['udev_rules_path']} (preview — pass --apply to install) ===")
            print(artifacts["udev_rules"])
            print(f"=== {artifacts['systemd_unit_path']} ===")
            print(artifacts["systemd_unit"])
        else:
            print(f"Installed pinned udev rules and systemd template ({len(res.get('entries') or [])} node(s)).")
            for f in res.get("files_written") or []:
                print(f"  wrote: {f}")
        for w in artifacts.get("warnings") or []:
            print(f"  WARN: {w}", file=sys.stderr)
        return 0

    if action == "persist-phone":
        from .usb_hardening import generate_phone_persist_bundle, reconcile_phone_ip_via_wifi

        node_id = str(getattr(args, "subaction", "") or getattr(args, "node", "") or "").strip()
        if not node_id:
            print("Error: `pc usb-hub persist-phone <node_id>` requires a node ID.", file=sys.stderr)
            return 2
        cfg_path = resolve_config_path(args.config).resolve()
        cfg = load_config(cfg_path)
        try:
            node = cfg.get_node(node_id)
        except KeyError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "via_wifi", False):
            ctrl = MasterController(cfg)
            res = reconcile_phone_ip_via_wifi(
                ctrl,
                node,
                default_prefix=str(getattr(args, "subnet_prefix", DEFAULT_USB_SUBNET_PREFIX) or DEFAULT_USB_SUBNET_PREFIX),
            )
            if args.json:
                print(json.dumps(res, indent=2))
            elif res.get("ok"):
                print(f"Reconciled '{node_id}' USB /30 IP ({res.get('phone_ip')}) over pinned-TLS Wi-Fi ({res.get('via')}).")
            else:
                print(f"Error: {res.get('error')}", file=sys.stderr)
            return 0 if res.get("ok") else 1
        bundle = generate_phone_persist_bundle(
            node,
            default_prefix=str(getattr(args, "subnet_prefix", DEFAULT_USB_SUBNET_PREFIX) or DEFAULT_USB_SUBNET_PREFIX),
        )
        if args.json:
            print(json.dumps(bundle, indent=2))
            return 0
        print(f"=== Persistent Phone-Side /30 Reconciler for {bundle['node_id']} ({bundle['phone_ip']}/30 -> {bundle['host_ip']}) ===")
        print("# Quick phone-side install (Ubuntu Touch / Tier 2 Debian):")
        dp_s = " --dual-plane" if bundle["dual_plane"] else ""
        print(f"sudo bash ~/phonecluster/scripts/07_usb_hub_router.sh phone-setup {bundle['index']} --prefix {bundle['prefix']}{dp_s} --persist")
        print("\n# Reconciler script:")
        print(bundle["reconciler_script"])
        return 0

    if action == "isolate":
        from .usb_hardening import (
            apply_usb_isolation,
            generate_usb_isolation_rules,
            inspect_usb_isolation_status,
            remove_usb_isolation,
        )

        cfg_path = resolve_config_path(args.config).resolve()
        cfg = load_config(cfg_path)
        if getattr(args, "status", False):
            st = inspect_usb_isolation_status()
            if args.json:
                print(json.dumps(st, indent=2))
            else:
                print(
                    f"USB IPv4/IPv6 Isolation: {'ACTIVE' if st['active'] else 'INACTIVE'} "
                    f"(backend={st['backend']}, table={st['table']}, ipv6_blocked={st['ipv6_blocked']}, "
                    f"lateral_blocked={st['lateral_blocked']}, ntp_allowed={st['ntp_allowed']})"
                )
            return 0
        if getattr(args, "remove", False):
            do_rm = not bool(getattr(args, "dry_run", False))
            res = remove_usb_isolation(dry_run=not do_rm)
            if args.json:
                print(json.dumps(res, indent=2))
            elif not do_rm:
                print(res.get("command", ""))
            elif res.get("removed"):
                was_on = res.get("backends") or res.get("files_removed")
                print("USB isolation is off, also after a reboot." if was_on else "USB isolation was not on.")
            else:
                print(f"Error: USB isolation is not fully removed: {res.get('error')}", file=sys.stderr)
            return 0 if (not do_rm or res.get("removed")) else 1
        try:
            spec = generate_usb_isolation_rules(
                cfg,
                allow_ntp=bool(getattr(args, "allow_ntp", False)),
                allow_dns=bool(getattr(args, "allow_dns", False)),
                allow_mqtt=bool(getattr(args, "allow_mqtt", False)),
                mqtt_port=int(getattr(args, "mqtt_port", 1883) or 1883),
                allow_discovery=bool(getattr(args, "allow_discovery", False)),
                allow_swarm=bool(getattr(args, "allow_swarm", False)),
                serial_bridge_ports=_serial_bridge_ports(),
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        do_apply = bool(getattr(args, "apply", False)) and not bool(getattr(args, "dry_run", False))
        res = apply_usb_isolation(spec, dry_run=not do_apply)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if (not do_apply or res.get("applied")) else 1
        if not do_apply:
            print(spec["nft_ruleset"])
        elif res.get("applied"):
            print(f"Applied IPv4+IPv6 USB isolation via {res.get('backend')} (table={res.get('table')}).")
        else:
            print(f"Error: {res.get('error')}", file=sys.stderr)
            return 1
        return 0

    if action == "usbguard":
        from .usb_hardening import apply_usbguard_policy, audit_usbguard_policy, generate_usbguard_policy

        sub_act = str(getattr(args, "subaction", "") or "generate").strip().lower()
        if sub_act not in {"generate", "status", "audit"}:
            print(f"Error: usbguard subcommand must be generate, status, or audit (got {sub_act!r})", file=sys.stderr)
            return 2
        if sub_act in {"status", "audit"}:
            aud = audit_usbguard_policy()
            if args.json:
                print(json.dumps(aud, indent=2))
            else:
                print(
                    f"USBGuard: installed={aud['installed']} active={aud['active']} "
                    f"badusb_blocks={aud['badusb_blocks_present']} precedence_ok={aud['precedence_ok']} "
                    f"default_reject={aud['default_reject']} rules={aud['rule_count']}"
                )
            return 0 if (aud["active"] and aud["precedence_ok"]) or sub_act == "status" else 1

        cfg_path = resolve_config_path(args.config).resolve()
        cfg = load_config(cfg_path)
        try:
            pol = generate_usbguard_policy(cfg, allow_adb=bool(getattr(args, "allow_adb", False)))
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        do_apply = bool(getattr(args, "apply", False)) and not bool(getattr(args, "dry_run", False))
        if do_apply and not bool(getattr(args, "allow_adb", False)):
            from .usb_hardening import check_adb_disable_interlock, node_usb_mode

            for n in cfg.nodes:
                if node_usb_mode(n) == "rndis":
                    try:
                        allowed, reason = check_adb_disable_interlock(
                            n.id, force=bool(getattr(args, "force", False))
                        )
                    except ValueError as exc:
                        print(f"Error: {exc}", file=sys.stderr)
                        return 2
                    if not allowed:
                        print(f"Error: {reason}", file=sys.stderr)
                        return 1
        test_secs = int(getattr(args, "test_seconds", 0) or 0)
        res = apply_usbguard_policy(pol, dry_run=not do_apply, test_seconds=test_secs)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if (not do_apply or res.get("applied")) else 1
        for w in pol.get("warnings") or []:
            print(f"WARNING: {w}", file=sys.stderr)
        if pol.get("preserved_drives"):
            print("Preserved mounted USB storage/backup drives:")
            for drv in pol["preserved_drives"]:
                print(f"  - {drv['id']} ({drv['product']}) mounted at {', '.join(drv['mountpoints'])}")
        if not do_apply:
            print(pol["rules_conf"])
        elif res.get("applied"):
            print(f"Applied USBGuard policy to {res['rules_path']}.")
            if res.get("confirm_hint"):
                print(f"  {res['confirm_hint']}")
        else:
            print(f"Error: {res.get('error')}", file=sys.stderr)
            return 1
        return 0

    if action == "watchdog":
        from .usb_watchdog import UsbFreezeWatchdog, generate_socket_helper_units

        sub_act = str(getattr(args, "subaction", "") or "status").strip().lower()
        if sub_act not in {"status", "run-once", "install-helper"}:
            print(f"Error: watchdog subcommand must be status, run-once, or install-helper (got {sub_act!r})", file=sys.stderr)
            return 2
        cfg_path = resolve_config_path(args.config).resolve()
        if sub_act == "install-helper":
            try:
                units = generate_socket_helper_units(
                    config_path=str(cfg_path),
                    socket_group=str(getattr(args, "socket_group", "phonecluster") or "phonecluster"),
                )
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            if args.json:
                print(json.dumps(units, indent=2))
                return 0
            if getattr(args, "apply", False):
                print(
                    "# Note: install-helper only prints the units; it never installs root services itself.",
                    file=sys.stderr,
                )
            print(f"=== {units['socket_unit_path']} ===")
            print(units["socket_unit"])
            print(f"=== {units['service_unit_path']} ===")
            print(units["service_unit"])
            print(
                f"# 1. Install a root-owned copy of PhoneCluster in {units['package_root']} (the helper runs as root and\n"
                "#    refuses code a non-root user can edit): bash scripts/build_deb.sh && "
                "sudo apt install ./dist/phonecluster_*_all.deb\n"
                f"#    The package includes the helper at {units['helper_install_path']}.\n"
                "# 2. Save the two units above to the paths shown (root:root 0644), create the socket group if needed\n"
                "#    (sudo groupadd --system phonecluster && sudo usermod -aG phonecluster \"$USER\"), then run:\n"
                "#    sudo systemctl daemon-reload && sudo systemctl enable --now phonecluster-usb-recover.socket"
            )
            return 0

        cfg = load_config(cfg_path)
        ctrl = MasterController(cfg)
        wd = UsbFreezeWatchdog(ctrl)
        if sub_act == "run-once":
            events = wd.run_once()
            if args.json:
                print(json.dumps({"events": events}, indent=2))
            else:
                for ev in events:
                    print(f"  [{ev.get('node_id')}] {ev.get('action')}: {ev.get('detail', '')}")
            return 0
        st = wd.status()
        if args.json:
            print(json.dumps(st, indent=2))
        else:
            wc = st["config"]
            print(
                f"USB Freeze Watchdog: {'ENABLED' if wc['enabled'] else 'DISABLED (opt-in)'} "
                f"(fail_threshold={wc['usb_fail_threshold']}, cooldown={wc['cooldown_sec']}s, "
                f"max_resets/hr={wc['max_resets_per_hour']}, allow_uhubctl={wc['allow_uhubctl']})"
            )
            print(f"  Socket Helper   : {wc['socket_path']} ({'READY' if st['socket_available'] else 'NOT INSTALLED'})")
            print(f"  Update Lock     : {'ACTIVE (deferred)' if st['update_lock_active'] else 'clear'}")
            print(f"  Recent Events   : {len(st['events'])}")
        return 0

    if action == "verify-reboot":
        from .usb_hardening import verify_node_reboot

        node_id = str(getattr(args, "subaction", "") or getattr(args, "node", "") or "").strip()
        if not node_id:
            print("Error: `pc usb-hub verify-reboot <node_id>` requires a node ID.", file=sys.stderr)
            return 2
        timeout_val = float(getattr(args, "timeout", 120.0) or 120.0)
        if not math.isfinite(timeout_val) or timeout_val < 5.0 or timeout_val > 600.0:
            print(f"Error: --timeout must be between 5 and 600 seconds (got {timeout_val})", file=sys.stderr)
            return 2
        cfg_path = resolve_config_path(args.config).resolve()
        cfg = load_config(cfg_path)
        ctrl = MasterController(cfg)
        try:
            res = verify_node_reboot(ctrl, node_id, timeout_sec=timeout_val)
        except (KeyError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        print(f"Reboot Verification for '{node_id}': {'PASS' if res.get('ok') else 'FAIL'} ({res.get('duration_sec', 0):.1f}s)")
        rows = [
            [
                str(c.get("layer") or c.get("name") or "?"),
                "PASS" if c.get("ok") else ("SKIP" if c.get("skipped") else "FAIL"),
                str(c.get("detail") or ""),
            ]
            for c in (res.get("checks") or [])
        ]
        if rows:
            print(_fmt_table(["LAYER", "STATUS", "DETAIL"], rows))
        if res.get("last_reboot_verified_at"):
            print(f"Recorded last_reboot_verified_at={res['last_reboot_verified_at']:.0f} (ADB lockdown interlock unlocked for '{node_id}').")
        return 0 if res.get("ok") else 1

    if action == "disable-adb":
        from .android_helpers import adb_list_devices, adb_run_root
        from .usb_hardening import check_adb_disable_interlock, node_usb_mode, node_usb_serial

        node_id = str(getattr(args, "subaction", "") or getattr(args, "node", "") or "").strip()
        if not node_id:
            print("Error: `pc usb-hub disable-adb <node_id>` requires a node ID.", file=sys.stderr)
            return 2
        cfg_path = resolve_config_path(args.config).resolve()
        cfg = load_config(cfg_path)
        try:
            node = cfg.get_node(node_id)
        except KeyError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if node_usb_mode(node) != "rndis":
            print(f"Error: '{node_id}' is not a Layer-3 USB (rndis) node; refusing to disable ADB.", file=sys.stderr)
            return 2
        try:
            allowed, reason = check_adb_disable_interlock(node_id, force=bool(getattr(args, "force", False)))
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if not allowed:
            if args.json:
                print(json.dumps({"ok": False, "node_id": node_id, "blocked_by_interlock": True, "error": reason}, indent=2))
            else:
                print(f"Error: {reason}", file=sys.stderr)
            return 1
        serial = node_usb_serial(node)
        if not serial:
            print(f"Error: Node '{node_id}' has no enrolled USB serial in cluster.json.", file=sys.stderr)
            return 2
        if getattr(args, "dry_run", False):
            out = {"ok": True, "dry_run": True, "node_id": node_id, "serial": serial, "detail": "Would disable ADB via settings put global adb_enabled 0"}
            print(json.dumps(out, indent=2) if args.json else f"[DRY-RUN] Would disable ADB on '{node_id}' ({serial}).")
            return 0
        ok = False
        detail = ""
        try:
            proc = adb_run_root(serial, "/system/bin/svc usb setFunctions rndis\nsettings put global adb_enabled 0\n")
            ok = proc.returncode == 0
            detail = (proc.stdout or proc.stderr or "").strip()[:200]
        except (subprocess.SubprocessError, OSError) as exc:
            detail = str(exc)[:200]
        if not ok:
            # Disabling adb_enabled over ADB intentionally terminates adbd mid-transport.
            # Confirm whether the device serial detached cleanly from `adb devices`.
            try:
                remaining = [
                    d for d in adb_list_devices()
                    if str(d.get("serial") or "") == serial and str(d.get("state") or "") == "device"
                ]
                if not remaining:
                    ok = True
                    detail = detail or "ADB detached cleanly after adb_enabled=0"
            except (subprocess.SubprocessError, OSError):
                pass
        out = {"ok": ok, "node_id": node_id, "serial": serial, "detail": detail}
        if args.json:
            print(json.dumps(out, indent=2))
        elif ok:
            print(f"Disabled ADB on Layer-3 node '{node_id}' ({serial}).")
        else:
            print(f"Error disabling ADB on '{node_id}': {out['detail']}", file=sys.stderr)
        return 0 if ok else 1

    print(f"Unknown usb-hub action: {action}", file=sys.stderr)
    return 2


_SYSTEMD_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")


def _poll_local_tcp_port(port: int, *, timeout_sec: float = 3.0, interval_sec: float = 0.2) -> bool:
    """Poll `127.0.0.1:<port>` until accepting connections or `timeout_sec` elapses."""
    import socket

    if port <= 0 or port > 65535:
        return False
    deadline = time.monotonic() + max(0.0, float(timeout_sec))
    while True:
        try:
            with socket.create_connection(("127.0.0.1", int(port)), timeout=0.4):
                return True
        except OSError:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(min(interval_sec, max(0.05, deadline - time.monotonic())))


def _reload_running_dashboard_gateway(
    cfg: ClusterConfig,
    *,
    timeout_sec: float = 2.5,
    cmd_runner: Any = None,
) -> dict[str, Any]:
    """Wake a running local Dashboard to hot-reload `cluster.json` & sync Network Guard `:8888`."""
    dash_port = int(cfg.dashboard_port or 8080)
    gw_port = int(cfg.gateway.port or 8888)
    reloaded = False
    method = "none"

    # 1. Poke local Dashboard `/api/auth/verify` (bypasses system proxy) to trigger ConfigAutoReloader immediately
    if dash_port > 0 and _poll_local_tcp_port(dash_port, timeout_sec=0.3):
        import urllib.error
        import urllib.request

        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            req = urllib.request.Request(
                f"http://127.0.0.1:{dash_port}/api/auth/verify",
                headers={"Authorization": f"Bearer {cfg.auth_token}"},
                method="GET",
            )
            with opener.open(req, timeout=1.5) as resp:
                if int(resp.status) in (200, 401):
                    reloaded = True
                    method = "dashboard_auto_reload"
        except (urllib.error.URLError, OSError, ValueError):
            pass

    # 2. If still not listening and gateway is enabled, check systemd services as fallback
    gw_listening = _poll_local_tcp_port(gw_port, timeout_sec=min(1.0, timeout_sec)) if (cfg.gateway.enabled and gw_port > 0) else False
    if cfg.gateway.enabled and not gw_listening and not reloaded:
        runner = cmd_runner or subprocess.run
        for unit in ("phonecluster-dashboard.service", "phonecluster-master.service"):
            try:
                chk = runner(
                    ["systemctl", "is-active", "--quiet", unit],
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=3.0,
                )
                if chk.returncode == 0:
                    rst = runner(
                        ["systemctl", "restart", unit],
                        shell=False,
                        capture_output=True,
                        text=True,
                        timeout=10.0,
                    )
                    if rst.returncode == 0:
                        reloaded = True
                        method = f"systemd_restart:{unit}"
                        gw_listening = _poll_local_tcp_port(gw_port, timeout_sec=timeout_sec)
                    break
            except (OSError, subprocess.SubprocessError):
                break

    if cfg.gateway.enabled and not gw_listening and gw_port > 0 and reloaded:
        gw_listening = _poll_local_tcp_port(gw_port, timeout_sec=timeout_sec)

    return {
        "reloaded": reloaded,
        "method": method,
        "gateway_enabled": bool(cfg.gateway.enabled),
        "gateway_port": gw_port,
        "gateway_listening": gw_listening,
    }


@_needs("gateway", "master")
def _cmd_gateway(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)

    gw_action = str(getattr(args, "gw_action", "") or "").strip().lower()
    gw_arg = str(getattr(args, "gw_arg", "") or "").strip()

    if gw_action == "preset":
        if not gw_arg or gw_arg.lower() == "list":
            presets_out = {
                k: {"label": str(v["label"]), "domains": list(v["domains"])}
                for k, v in sorted(GATEWAY_PRESETS.items())
            }
            if args.json:
                print(json.dumps({"presets": presets_out, "allowed_domains": list(cfg.gateway.allowed_domains)}, indent=2))
                return 0
            rows = [[k, str(v["label"]), ", ".join(v["domains"][:4]) + (" ..." if len(v["domains"]) > 4 else "")] for k, v in sorted(GATEWAY_PRESETS.items())]
            print(_fmt_table(["PRESET", "DESCRIPTION", "DOMAINS"], rows))
            print("\nApply a preset with: pc gateway preset <name>  (e.g. pc gateway preset debian_apt)")
            return 0
        try:
            res = apply_gateway_preset(cfg, gw_arg)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        save_config(cfg, cfg_path)
        reload_info = _reload_running_dashboard_gateway(cfg)
        out = {"ok": True, **res, "config_path": str(cfg_path), "reload": reload_info}
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            added_txt = ", ".join(res["added_domains"]) if res["added_domains"] else "(all domains already present)"
            print(f"Applied Network Guard preset '{res['preset']}' ({res['label']}): added {added_txt}")
            print(f"Saved -> {cfg_path} (allowlist total: {res['total_domains']} domain(s))")
            if cfg.gateway.enabled and reload_info["gateway_listening"]:
                print(f"Network Guard live on port {reload_info['gateway_port']} ({reload_info['method']}).")
            elif cfg.gateway.enabled:
                print(f"Note: Network Guard is enabled but port {reload_info['gateway_port']} is not listening yet; start `pc dashboard` or `pc gateway --serve`.")
        return 0

    if gw_action == "creds":
        if not gw_arg:
            print("Error: `pc gateway creds <node_id>` requires a worker node ID.", file=sys.stderr)
            return 2
        try:
            node = cfg.get_node(gw_arg)
            creds = get_worker_proxy_credentials(cfg, node)
        except (KeyError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "apt_conf", False):
            print(creds["apt_conf_content"], end="")
            return 0
        if args.json:
            print(json.dumps(creds, indent=2))
            return 0
        print(f"Worker Node  : {creds['node_id']}")
        print(f"Proxy Host   : {creds['proxy_host']}:{creds['proxy_port']} (gateway={'ENABLED' if creds['gateway_enabled'] else 'DISABLED'})")
        print(f"Username     : {creds['username']}")
        print(f"Password     : {creds['password']}")
        print(f"Proxy URL    : {creds['proxy_url']}")
        print(f"APT Drop-in  : {creds['apt_conf_path']}  (use --apt-conf for raw file)")
        return 0

    if args.enable and args.disable:
        print("Error: --enable and --disable cannot be used together", file=sys.stderr)
        return 2
    if args.disable and args.serve:
        print("Error: --disable and --serve cannot be used together", file=sys.stderr)
        return 2
    if args.port is not None and not (0 <= int(args.port) <= 65535):
        print(f"Error: --port must be between 0 and 65535 (got {args.port})", file=sys.stderr)
        return 2
    if args.bind:
        try:
            args.bind = validate_host(args.bind)
        except ValueError as exc:
            print(f"Error: invalid --bind host: {exc}", file=sys.stderr)
            return 2

    # Persist config updates when explicit policy-mutation flags are given (without clobbering --status / --check-isolation)
    mutated = False
    if args.enable or args.disable or args.mode:
        if args.enable:
            cfg.gateway.enabled = True
        if args.disable:
            cfg.gateway.enabled = False
        if args.mode:
            cfg.gateway.mode = args.mode
        if args.port is not None:
            cfg.gateway.port = int(args.port)
        if args.bind:
            cfg.gateway.bind_host = args.bind
        save_config(cfg, cfg_path)
        mutated = True
        reload_info = _reload_running_dashboard_gateway(cfg) if not args.serve else None
        state_txt = "ENABLED" if cfg.gateway.enabled else "DISABLED"
        print(
            f"Saved Network Guard config ({state_txt}, mode={cfg.gateway.mode}, "
            f"port={cfg.gateway.port}) -> {cfg_path}"
        )
        if reload_info is not None:
            if cfg.gateway.enabled and reload_info["gateway_listening"]:
                print(f"Network Guard proxy is now listening on port {reload_info['gateway_port']} ({reload_info['method']}).")
            elif cfg.gateway.enabled:
                print(
                    f"Note: Port {reload_info['gateway_port']} is not listening yet — start `pc dashboard` "
                    "(or `pc gateway --serve`) so workers can connect."
                )
            elif reload_info["reloaded"]:
                print(f"Stopped Network Guard proxy on running Dashboard ({reload_info['method']}).")

    if args.check_isolation:
        ctrl = MasterController(cfg)
        rows = ctrl.check_workers_wan_isolation()
        if args.json:
            print(json.dumps({"workers": rows}, indent=2))
            return 0
        if not rows:
            print("No worker phones configured.")
            return 0
        tbl_rows = [
            [
                w["node_id"],
                w["host"],
                "WAN BLOCKED" if w["wan_blocked"] is True else ("DIRECT WAN OPEN" if w["wan_blocked"] is False else "UNKNOWN"),
                w["detail"],
            ]
            for w in rows
        ]
        print(_fmt_table(["NODE", "HOST", "ISOLATION", "DETAIL"], tbl_rows))
        return 0

    if args.status:
        gw = cfg.gateway
        if args.json:
            print(json.dumps(cfg.to_dict().get("gateway", {}), indent=2))
        else:
            print(f"Network Guard : {'ENABLED' if gw.enabled else 'DISABLED (OFF by default)'}")
            print(f"Policy Mode   : {gw.mode}")
            print(f"Proxy Listen  : {format_host_port(gw.bind_host, gw.port)}")
            print(f"SSRF Guard    : {'ON' if gw.block_private_ips else 'OFF'}")
            print(f"Auto Proxy Env: {'ON' if gw.inject_proxy_env else 'OFF'}")
            print(f"Allowlist ({len(gw.allowed_domains)}): {', '.join(gw.allowed_domains[:8])}" + (" ..." if len(gw.allowed_domains) > 8 else ""))
        return 0

    if mutated and not args.serve:
        return 0

    # Standalone foreground proxy mode (great for Master phone or Raspberry Pi Zero 2 W!)
    cfg.gateway.enabled = True
    if args.bind:
        cfg.gateway.bind_host = args.bind
    if args.port is not None:
        cfg.gateway.port = args.port
    mgr = GatewayManager(cfg)
    ok, msg = mgr.start()
    if not ok:
        print(f"Failed to start Network Guard: {msg}", file=sys.stderr)
        return 1
    stop_ev = threading.Event()

    def _on_sigterm(_signum: int, _frame: Any) -> None:
        stop_ev.set()

    try:
        signal.signal(signal.SIGTERM, _on_sigterm)
    except ValueError:
        pass

    print(f"PhoneCluster Master Network Guard listening on {format_host_port(cfg.gateway.bind_host, mgr.bound_port)}")
    print(f"Policy mode: {cfg.gateway.mode} | SSRF guard: {'ON' if cfg.gateway.block_private_ips else 'OFF'} | Allowlist: {len(cfg.gateway.allowed_domains)} domains")
    print("Press Ctrl+C to stop.")
    try:
        while not stop_ev.is_set():
            stop_ev.wait(0.5)
    except KeyboardInterrupt:
        print("\nStopping Network Guard...")
    finally:
        mgr.stop()
    return 0


@_needs("master", "netguard")
def _cmd_net_audit(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    if getattr(args, "lan_subnet", ""):
        raw_sub = str(args.lan_subnet).strip()
        try:
            cfg.network.lan_subnet = str(ipaddress.ip_network(raw_sub, strict=False))
        except ValueError:
            print(f"Error: invalid --lan-subnet CIDR '{raw_sub}' (example: 192.168.1.0/24)", file=sys.stderr)
            return 2
        save_config(cfg, cfg_path)
    if args.profile:
        res = apply_security_profile(cfg, args.profile)
        save_config(cfg, cfg_path)
        ctrl = MasterController(cfg)
        pushed = ctrl.push_config_to_all()
        print(f"Applied security profile '{res['profile']}': {res['description']}")
        print(f"Saved -> {cfg_path} (live-synced to {pushed['ok_count']}/{pushed['total']} online node(s))")
        return 0

    ctrl = MasterController(cfg)
    report = audit_cluster_network(ctrl)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    if args.firewall:
        print(report["firewall_guides"]["nftables"], end="")
        return 0
    if args.ufw:
        print(report["firewall_guides"]["ufw"], end="")
        return 0
    if args.router:
        print(report["firewall_guides"]["router_checklist"], end="")
        return 0
    if args.adguard:
        print(report["adguard_snippets"]["rewrites_yaml"], end="")
        print()
        print(report["adguard_snippets"]["worker_block_rules"], end="")
        return 0

    hi = report["host_info"]
    print(f"Master Controller : {hi['friendly_name']} ({hi['master_host']} | LAN {hi['lan_subnet']})")
    print(f"Hardening Score   : {report['score']}/100 ({report['grade']})")
    print(f"AdGuard Home      : {report['adguard_url'] or 'Not detected (runs natively — NO Docker required!)'}")
    print()
    for c in report["checks"]:
        badge = {"ok": "[OK]  ", "warn": "[WARN]", "info": "[TIP] "}.get(c["status"], "[INFO]")
        print(f"  {badge} {c['name']}: {c['detail']}")
        if c["fix"]:
            print(f"         -> {c['fix']}")
    print()
    rows = [
        [
            n["id"],
            f"T{n['tier']}:{n['pool']}",
            "YES" if n["token_isolated"] else "NO",
            "ON" if n["source_ip_allowlist_active"] else "off",
            "QUARANTINED" if n["quarantined"] else ("ONLINE" if n["online"] else "OFFLINE"),
            ",".join(str(p) for p in n["unexpected_ports"]) or "clean",
        ]
        for n in report["nodes"]
    ]
    print(_fmt_table(["NODE", "TIER/POOL", "TOK-ISO", "IP-LOCK", "STATUS", "UNEXPECTED PORTS"], rows))
    return 0


def render_dashboard_systemd_unit(
    *,
    user: str,
    repo_dir: Path,
    config_path: Path,
    bind: str = "0.0.0.0",
    port: int = 8080,
    require_auth: bool = False,
    python_bin: str = "/usr/bin/python3",
) -> str:
    """Render a hardened non-root systemd unit for `pc dashboard` (+ optional Network Guard)."""
    clean_user = str(user or "").strip()
    if not clean_user or not _SYSTEMD_USER_RE.fullmatch(clean_user):
        raise ValueError(f"Invalid systemd --user {user!r}")
    clean_bind = validate_host(bind)
    clean_port = int(port)
    if not (1 <= clean_port <= 65535):
        raise ValueError(f"--port must be between 1 and 65535 (got {port})")
    for p_label, p_val in (("repo_dir", str(repo_dir)), ("config_path", str(config_path)), ("python_bin", str(python_bin))):
        if any(ch in p_val for ch in ("\x00", "\n", "\r", '"', "$", "`")):
            raise ValueError(f"Unsupported characters in {p_label}: {p_val!r}")
    auth_flag = " --require-auth" if require_auth else ""
    return (
        "[Unit]\n"
        "Description=PhoneCluster Master Web Control Center & Optional Network Guard\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={clean_user}\n"
        f"WorkingDirectory={repo_dir}\n"
        f'ExecStart={python_bin} "{repo_dir}/phonecluster_cli.py" --config "{config_path}" '
        f"dashboard --bind {clean_bind} --port {clean_port}{auth_flag}\n"
        "Restart=always\n"
        "RestartSec=3\n"
        "NoNewPrivileges=yes\n"
        "PrivateTmp=true\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _install_dashboard_systemd_service(
    cfg: ClusterConfig,
    cfg_path: Path,
    *,
    user: str = "",
    bind: str = "0.0.0.0",
    port: int = 8080,
    require_auth: bool = False,
    apply_changes: bool = False,
    dry_run: bool = False,
    unit_path: Path = Path("/etc/systemd/system/phonecluster-dashboard.service"),
    cmd_runner: Any = None,
    poll_timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Preview or install + start `phonecluster-dashboard.service` with socket readiness polling."""
    eff_user = str(user or os.environ.get("SUDO_USER") or os.environ.get("USER") or "").strip()
    if not eff_user:
        try:
            import getpass

            eff_user = getpass.getuser()
        except Exception:
            eff_user = "pi"
    repo_dir = Path(__file__).resolve().parent.parent
    py_bin = shutil.which("python3") or sys.executable or "/usr/bin/python3"
    unit_text = render_dashboard_systemd_unit(
        user=eff_user,
        repo_dir=repo_dir,
        config_path=cfg_path.resolve(),
        bind=bind,
        port=port,
        require_auth=require_auth or bool(cfg.dashboard_require_auth),
        python_bin=py_bin,
    )
    target = Path(unit_path)
    if target.is_symlink():
        raise ValueError(f"Refusing symlink systemd unit path: {target}")
    unit_name = target.name
    do_apply = bool(apply_changes) and not bool(dry_run)
    result: dict[str, Any] = {
        "ok": True,
        "applied": False,
        "dry_run": not do_apply,
        "unit_name": unit_name,
        "unit_path": str(target),
        "user": eff_user,
        "bind": bind,
        "port": int(port),
        "require_auth": bool(require_auth or cfg.dashboard_require_auth),
        "unit_content": unit_text,
        "dashboard_listening": False,
        "gateway_listening": False,
    }
    if not do_apply:
        return result

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{unit_name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(unit_text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(str(tmp_path), str(target))
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    runner = cmd_runner or subprocess.run
    for argv in (
        ["systemctl", "daemon-reload"],
        ["systemctl", "enable", unit_name],
        ["systemctl", "restart", unit_name],
    ):
        proc = runner(argv, shell=False, capture_output=True, text=True, timeout=20.0)
        if proc.returncode != 0:
            result["ok"] = False
            result["error"] = f"{' '.join(argv)} failed: {(proc.stderr or proc.stdout or f'rc={proc.returncode}').strip()[:240]}"
            return result

    result["applied"] = True
    # Poll sockets cleanly so startup latency (1-2s) never produces false connection-refused errors
    dash_ready = _poll_local_tcp_port(int(port), timeout_sec=poll_timeout_sec)
    result["dashboard_listening"] = dash_ready
    if cfg.gateway.enabled and int(cfg.gateway.port or 0) > 0:
        gw_ready = _poll_local_tcp_port(int(cfg.gateway.port), timeout_sec=poll_timeout_sec)
        result["gateway_listening"] = gw_ready
        result["gateway_port"] = int(cfg.gateway.port)
    return result


@_needs("dashboard", "master")
def _cmd_dashboard(args: argparse.Namespace) -> int:
    if args.port is not None and not (0 <= int(args.port) <= 65535):
        print(f"Error: --port must be between 0 and 65535 (got {args.port})", file=sys.stderr)
        return 2
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    dash_action = str(getattr(args, "dash_action", "serve") or "serve").strip().lower()
    port = args.port if args.port is not None else cfg.dashboard_port
    if dash_action == "install-service":
        unit_p = Path(getattr(args, "unit_path", "") or "/etc/systemd/system/phonecluster-dashboard.service")
        try:
            res = _install_dashboard_systemd_service(
                cfg,
                cfg_path,
                user=str(getattr(args, "user", "") or ""),
                bind=str(args.bind or "0.0.0.0"),
                port=int(port or 8080),
                require_auth=bool(args.require_auth),
                apply_changes=bool(getattr(args, "apply", False)),
                dry_run=bool(getattr(args, "dry_run", False)),
                unit_path=unit_p,
            )
        except (ValueError, PermissionError, OSError) as exc:
            if getattr(args, "json", False):
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            else:
                print(f"Error: {exc}", file=sys.stderr)
                if isinstance(exc, PermissionError):
                    print("Tip: run it in a terminal, and pc asks for the sudo password: pc dashboard install-service --apply", file=sys.stderr)
            return 1 if isinstance(exc, PermissionError) else 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        if res.get("dry_run"):
            print(f"# Preview systemd unit ({res['unit_path']}) — pass --apply to install:\n")
            print(res["unit_content"])
            return 0
        if not res.get("ok"):
            print(f"Error installing {res['unit_name']}: {res.get('error')}", file=sys.stderr)
            return 1
        print(f"Installed & started {res['unit_name']} -> {res['unit_path']} (user={res['user']})")
        print(f"  Dashboard :{res['port']} -> {'LISTENING' if res['dashboard_listening'] else 'starting (check journalctl)'}")
        if cfg.gateway.enabled:
            print(f"  Network Guard :{res.get('gateway_port', cfg.gateway.port)} -> {'LISTENING' if res['gateway_listening'] else 'starting (check journalctl)'}")
        return 0

    if args.require_auth:
        cfg.dashboard_require_auth = True
    ctrl = MasterController(cfg)
    try:
        serve_dashboard(
            args.bind,
            port,
            ctrl,
            config_path=cfg_path,
            enable_usb_watchdog=not getattr(args, "no_usb_watchdog", False),
            force_require_auth=bool(args.require_auth),
        )
    except OSError as exc:
        if exc.errno not in (errno.EADDRINUSE, errno.EACCES):
            raise
        print(_dashboard_port_help(exc, int(port or 0), cfg_path), file=sys.stderr)
        return 1
    return 0


@_needs("discovery")
def _dashboard_port_help(exc: OSError, port: int, cfg_path: Path) -> str:
    """Plain-English advice when the dashboard cannot listen on its port."""
    if exc.errno == errno.EACCES:
        return (
            f"Error: not allowed to use port {port} (ports below 1024 need root).\n"
            f"  Use a higher port: pc dashboard --port 8081"
        )
    lan = format_host_port(detect_local_ip(), port)
    if _phonecluster_dashboard_answers(port):
        return (
            f"A PhoneCluster dashboard is already running on port {port}: open http://{lan}\n"
            "  It is probably the background service (sudo systemctl status phonecluster-dashboard).\n"
            "  After updating PhoneCluster, restart it: sudo systemctl restart phonecluster-dashboard"
        )
    return (
        f"Error: port {port} is already used by another program (for example Pi-hole's web interface).\n"
        f"  See which program:   sudo ss -ltnp 'sport = :{port}'\n"
        f"  Use another port:    pc dashboard --port 8081\n"
        f"  Keep that port:      set \"dashboard_port\": 8081 in {cfg_path}"
    )


def _phonecluster_dashboard_answers(port: int) -> bool:
    """True when the program on `port` is a PhoneCluster dashboard (it answers /api/auth/status)."""
    import urllib.error
    import urllib.request

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}/api/auth/status", timeout=1.5) as resp:
            data = json.loads(resp.read(4096).decode("utf-8", errors="replace"))
        return isinstance(data, dict) and "login_required" in data
    except (OSError, ValueError, urllib.error.URLError):
        return False


@_needs("pairing")
def _cmd_pair(args: argparse.Namespace) -> int:
    if not (0 <= int(args.port) <= 65535):
        print(f"Error: --port must be between 0 and 65535 (got {args.port})", file=sys.stderr)
        return 2
    if hasattr(sys.stdout, "reconfigure"):
        # Show the code and PIN at once, also when the output goes to a pipe or a log file.
        sys.stdout.reconfigure(line_buffering=True)
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    return run_cli_pairing_host(
        config=cfg,
        config_path=cfg_path,
        port=args.port,
        ttl_sec=args.ttl,
        max_devices=args.count,
    )


@_needs("bundled", "pairing", "telemetry", "workertls")
def _cmd_join(args: argparse.Namespace) -> int:
    if not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > 300.0:
        print(f"Error: --timeout must be a finite number between 0 and 300 (got {args.timeout})", file=sys.stderr)
        return 2
    if not (1 <= int(args.worker_port) <= 65535):
        print(f"Error: --worker-port must be between 1 and 65535 (got {args.worker_port})", file=sys.stderr)
        return 2
    if not (1 <= int(args.max_concurrency) <= 32):
        print(f"Error: --max-concurrency must be between 1 and 32 (got {args.max_concurrency})", file=sys.stderr)
        return 2
    try:
        validated_pool = validate_pool_name(args.pool)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    cfg_path = resolve_config_path(args.config)
    master_host = ""
    pair_port = DEFAULT_PAIR_PORT
    fingerprint = ""
    cluster_name = ""
    code = str(getattr(args, "code", "") or "").strip()
    if code:
        addr, sep, code_fp = code.partition("/")
        if not sep or not addr or not code_fp or args.master:
            print(
                "Error: a join code looks like 192.168.1.20:8767/A4F2-91C8 (copy it from `pc pair`), "
                "and cannot be combined with --master.",
                file=sys.stderr,
            )
            return 2
        args.master = addr
        if args.fingerprint and args.fingerprint.strip().upper() != code_fp.strip().upper():
            print("Error: --fingerprint differs from the join code.", file=sys.stderr)
            return 2
        args.fingerprint = code_fp
    want_fp = str(getattr(args, "fingerprint", "") or "").strip().upper()
    if want_fp and not re.fullmatch(r"[0-9A-F]{4}-[0-9A-F]{4}", want_fp):
        print(f"Error: invalid fingerprint {want_fp!r} (expected something like A4F2-91C8)", file=sys.stderr)
        return 2

    if args.master:
        raw_m = args.master.strip()
        if raw_m.lower().startswith(("http://", "https://")):
            import urllib.parse

            try:
                parsed_m = urllib.parse.urlsplit(raw_m)
                master_host = normalize_host(parsed_m.hostname or "")
                if parsed_m.port is not None:
                    pair_port = parsed_m.port
            except ValueError:
                print(f"Error: invalid --master URL '{raw_m}'", file=sys.stderr)
                return 2
        elif raw_m.startswith("["):
            if "]:" in raw_m:
                h_part, p_str = raw_m.rsplit("]:", 1)
                master_host = normalize_host(h_part.lstrip("["))
                try:
                    pair_port = int(p_str.rstrip("/"))
                except ValueError:
                    print(f"Error: invalid port in --master '{raw_m}'", file=sys.stderr)
                    return 2
            else:
                master_host = normalize_host(raw_m.rstrip("/"))
        elif raw_m.count(":") == 1:
            h_part, p_str = raw_m.rsplit(":", 1)
            master_host = normalize_host(h_part)
            try:
                pair_port = int(p_str.rstrip("/"))
            except ValueError:
                print(f"Error: invalid port in --master '{raw_m}'", file=sys.stderr)
                return 2
        else:
            # Hostname, IPv4 without port, or bare IPv6 literal (multiple ':')
            master_host = normalize_host(raw_m.rstrip("/"))
        try:
            master_host = validate_host(master_host)
        except ValueError as exc:
            print(f"Error: invalid --master address '{raw_m}': {exc}", file=sys.stderr)
            return 2
        if not (1 <= pair_port <= 65535):
            print(f"Error: invalid --master address '{raw_m}' (expected host[:port] with port 1..65535)", file=sys.stderr)
            return 2
        fingerprint = want_fp
    else:
        print("Searching local Wi-Fi for a Master phone with an open Pairing Window...")
        found = discover_pairing_masters(timeout_sec=args.timeout)
        if not found:
            print(
                "No Master phone with an open Pairing Window was found on Wi-Fi.\n"
                "  1. On your Master phone, open Pairing first (`pc pair` or Web UI -> Tab 6 -> Open Pairing Window).\n"
                "  2. If your router blocks Wi-Fi broadcast (or you use Tailscale), pass `--master <ip>:<port>`.",
                file=sys.stderr,
            )
            return 1
        if len(found) == 1:
            chosen = found[0]
        else:
            print("Found multiple Masters with open pairing windows:")
            for i, m in enumerate(found, start=1):
                print(
                    f"  {i}) {m['cluster_name']} at {m['host']}:{m['pair_port']} "
                    f"(fingerprint: {m['fingerprint']}, {m['expires_in_sec']}s left)"
                )
            try:
                sel = input("Select Master [1]: ").strip() or "1"
            except (EOFError, KeyboardInterrupt):
                print("\nPairing cancelled.", file=sys.stderr)
                return 1
            idx = max(0, min(len(found) - 1, int(sel) - 1)) if (sel.isascii() and sel.isdigit()) else 0
            chosen = found[idx]
        master_host = chosen["host"]
        pair_port = int(chosen["pair_port"])
        fingerprint = chosen["fingerprint"]
        cluster_name = chosen["cluster_name"]
        if want_fp and str(fingerprint).strip().upper() != want_fp:
            print(
                f"Error: the Master found on Wi-Fi shows fingerprint {fingerprint}, not {want_fp}. Not joining.",
                file=sys.stderr,
            )
            return 1
        print(
            f"\nFound Master on Wi-Fi:\n"
            f"  Cluster     : {cluster_name}\n"
            f"  Address     : {master_host}:{pair_port}\n"
            f"  Fingerprint : {fingerprint}  (verify this matches your Master screen!)\n"
        )

    if args.master and not args.pin and not getattr(args, "pin_stdin", False):
        # Before asking for a PIN that no longer counts: a fresh phone installs for longer than the window is open.
        problem = pairing_window_problem(master_host, pair_port, want_fp)
        if problem:
            print(problem, file=sys.stderr)
            return 3  # install.sh asks for a new join code then

    if getattr(args, "pin_stdin", False):
        pin = (sys.stdin.readline() or "").strip()
    elif args.pin:
        pin = args.pin.strip()
    else:
        try:
            pin = input("Enter the 6-digit Pairing PIN shown on Master: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nPairing cancelled.", file=sys.stderr)
            return 1
    if not pin:
        print("Pairing cancelled (no PIN entered).", file=sys.stderr)
        return 1

    trust_ssh = bool(args.trust_ssh)
    if not trust_ssh and not args.no_ssh_key and sys.stdin.isatty():
        try:
            ans = input("Trust Master's SSH public key for passwordless `pc ssh` / `pc sync`? [Y/n]: ").strip().lower()
            trust_ssh = ans in {"", "y", "yes"}
        except (EOFError, KeyboardInterrupt):
            trust_ssh = False

    try:
        res = join_cluster_via_pairing(
            master_host=master_host,
            pair_port=pair_port,
            pin=pin,
            config_out=cfg_path,
            worker_port=args.worker_port,
            max_concurrency=args.max_concurrency,
            trust_ssh_key=trust_ssh,
            tier=args.tier,
            pool=validated_pool,
            expected_fingerprint=fingerprint,
            tls_dir=getattr(args, "tls_dir", "") or None,
            enable_tls=not getattr(args, "no_tls", False),
        )
    except (RuntimeError, ValueError) as exc:
        print(f"Pairing failed: {exc}", file=sys.stderr)
        return 1

    print("\n" + "=" * 58)
    print(f"  ✓ Securely Joined Cluster '{res['cluster_name']}'!")
    print("=" * 58)
    print(f"  Assigned Node ID : {res['node_id']} ({res['node_host']})")
    print(f"  Tier / Pool      : Tier {res.get('tier', 1)} ({res.get('pool', 'compute')})")
    print(f"  Scoped Config    : {res['config_path']} (0600, unique per-node token)")
    if res["ssh_key_trusted"]:
        print("  Master SSH Key   : Added to ~/.ssh/authorized_keys")
    if res.get("tls_pinned"):
        print(f"  TLS Certificate  : Pinned by Master (SHA-256 {format_fingerprint(res['tls_fingerprint'])})")
    elif res.get("tls_fingerprint"):
        print(
            "  TLS Certificate  : WARNING: the Master did not confirm the pin (it may run an older version). "
            f"On the Master: pc tls pin {res['node_id']} {format_fingerprint(res['tls_fingerprint'])}",
            file=sys.stderr,
        )
    else:
        print(
            f"  TLS Certificate  : NONE ({res.get('tls_error') or 'unavailable'})\n"
            "                     The Master refuses plain-HTTP workers. After installing openssl, run `pc join` "
            f"again, or on the Master allow legacy HTTP: pc tls allow-http {res['node_id']}",
            file=sys.stderr,
        )

    # Configure OS auto-start automatically (Termux:Boot on Android, systemd --user on Ubuntu Touch — offline-safe!)
    started_by_systemd = False
    if "com.termux" in os.environ.get("PREFIX", ""):
        setup_sh = bundled_script("02_termux_node_setup.sh")
        if setup_sh is not None:
            print("  Updating Termux:Boot startup script for your new node ID...")
            subprocess.call(["bash", str(setup_sh), "--boot-only", "--node-id", res["node_id"], "--repo-dir", str(REPO_ROOT)])
    elif is_ubuntu_touch_os(detect_os_environment()):
        ut_setup_sh = bundled_script("06_ubuntu_touch_node_setup.sh")
        if ut_setup_sh is not None:
            print("  Updating Ubuntu Touch systemd --user service for your new node ID...")
            subprocess.call(["bash", str(ut_setup_sh), "--boot-only", "--node-id", res["node_id"], "--repo-dir", str(REPO_ROOT)])
            if shutil.which("systemctl"):
                chk = subprocess.run(
                    ["systemctl", "--user", "is-active", "--quiet", "phonecluster-worker.service"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                if chk.returncode == 0:
                    started_by_systemd = True
                    print("  Worker Daemon    : Active via systemd --user (phonecluster-worker.service)")
    elif not args.no_start and sys.platform.startswith("linux"):
        from .autostart import init_system, install_systemd_user_worker, openrc_boot_command

        init = init_system()
        if init == "systemd":
            boot = install_systemd_user_worker(
                REPO_ROOT, res["node_id"], int(args.worker_port),
                stop_pid_file=REPO_ROOT / "logs" / f"worker-{res['node_id']}.pid")
            if boot["ok"]:
                started_by_systemd = True
                print(f"  Worker Daemon    : Active via systemd --user ({boot['message']}); starts again at boot")
                if not boot.get("linger"):
                    print(f"  Note: so it also starts before anyone logs in, run once: sudo loginctl enable-linger {boot.get('user', '$USER')}")
            elif "skipped" not in boot["message"]:
                print(f"  Start at boot not set up: {boot['message']}")
        elif init == "openrc":
            print("  To start the worker at boot (postmarketOS / Alpine), run once:")
            print(f"    {openrc_boot_command(REPO_ROOT, res['node_id'], int(args.worker_port))}")

    if not args.no_start and not started_by_systemd:
        log_dir = REPO_ROOT / "logs"
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            log_dir = Path.home() / ".local" / "state" / "phonecluster" / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / f"worker-{res['node_id']}.log"
        pid_file = log_dir / f"worker-{res['node_id']}.pid"
        # Stop any previously running local worker PID (verify /proc cmdline to prevent killing unrelated PIDs after reboot!)
        proc_fs_available = Path("/proc").is_dir()
        for old_pid_file in log_dir.glob("worker-*.pid"):
            try:
                old_pid = int(old_pid_file.read_text(encoding="utf-8").strip())
                if old_pid > 1 and old_pid != os.getpid():
                    is_our_worker = True
                    if proc_fs_available:
                        try:
                            cmdline = Path(f"/proc/{old_pid}/cmdline").read_bytes().decode("utf-8", errors="ignore")
                            is_our_worker = "phonecluster" in cmdline
                        except OSError:
                            is_our_worker = False
                    if is_our_worker:
                        os.kill(old_pid, signal.SIGTERM)
                        for _ in range(15):
                            time.sleep(0.1)
                            try:
                                os.kill(old_pid, 0)
                            except OSError:
                                break
            except (OSError, ValueError):
                pass
            if old_pid_file != pid_file:
                try:
                    old_pid_file.unlink(missing_ok=True)
                except OSError:
                    pass
        cli_entry = REPO_ROOT / "phonecluster_cli.py"
        cli_cmd = [sys.executable, str(cli_entry)] if cli_entry.is_file() else [sys.executable, "-m", "phonecluster.cli"]
        with log_file.open("a", encoding="utf-8") as lf:
            proc = subprocess.Popen(
                cli_cmd
                + [
                    "--config",
                    str(cfg_path),
                    "worker",
                    "--node-id",
                    res["node_id"],
                ],
                stdout=lf,
                stderr=lf,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        pid_file.write_text(f"{proc.pid}\n", encoding="utf-8")
        print(f"  Worker Daemon    : Started in background (PID {proc.pid})")
        print(f"  Worker Log       : {log_file}")

    print("\nYour phone is now live in the Master Web Control Center & `pc top`!")
    return 0


@_needs("wizard")
def _cmd_wizard(args: argparse.Namespace) -> int:
    return run_setup_wizard(args.config, master_id=args.master_id, transport=getattr(args, "transport", "ask"))


@_needs("wizard")
def _cmd_menu(args: argparse.Namespace) -> int:
    return run_interactive_menu(args.config)


@_needs("discovery")
def _cmd_discover(args: argparse.Namespace) -> int:
    if not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > 300.0:
        print(f"Error: --timeout must be a finite number between 0 and 300 (got {args.timeout})", file=sys.stderr)
        return 2
    found = discover_lan_nodes(timeout_sec=args.timeout)
    if args.json:
        print(json.dumps(found, indent=2))
        return 0
    if not found:
        print("No PhoneCluster nodes replied on Wi-Fi/LAN (UDP port 8766).")
        return 0
    rows = [
        [
            n["host"],
            str(n["worker_port"]),
            n["node_id"] or "-",
            n["role"],
            n["os_env"],
            str(n["cpu_cores"]),
            f"{n['mem_total_mb']} MB",
            n["ssh_user"] or "-",
        ]
        for n in found
    ]
    print(_fmt_table(["HOST", "PORT", "NODE", "ROLE", "OS", "CORES", "RAM", "SSH USER"], rows))
    return 0


@_needs("doctor", "wizard")
def _cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor(args.config, check_remote=not args.local_only)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_doctor_report(report)
    return 0 if report["overall"] != "fail" else 1


@_needs("master", "tui")
def _cmd_top(args: argparse.Namespace) -> int:
    if not math.isfinite(args.interval) or args.interval <= 0 or args.interval > 86400.0:
        print(f"Error: --interval must be a finite number between 0 and 86400 (got {args.interval})", file=sys.stderr)
        return 2
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if args.classic:
        return run_top_tui(ctrl, refresh_sec=args.interval, once=args.once or not interactive)
    from . import btop

    colors = "16" if args.tty else ("256" if args.low_color and btop.color_mode() == "true" else None)
    glyphs = "braille" if args.force_utf else ("tty" if args.tty and btop.glyph_mode() == "braille" else None)
    ui = btop.UIState(interval=args.interval, boxes=set(btop.PRESETS[args.preset]), proc_filter=args.filter)
    if args.once or not interactive:
        model = btop.TopModel()
        model.ingest(*ctrl.cluster_summary_and_jobs())
        size = shutil.get_terminal_size((120, 34))
        canvas = btop.render_screen(model, ui, size.columns, max(10, size.lines - 1))
        shown = glyphs or btop.glyph_mode()
        print(btop.canvas_to_ansi(canvas, colors or btop.color_mode(), shown) if sys.stdout.isatty() else btop.to_glyphs(canvas.text(), shown))
        return 0
    try:
        return btop.run_btop(ctrl, refresh_sec=args.interval, mode=colors, glyphs=glyphs, ui=ui)
    except (ImportError, btop.TerminalError) as exc:  # no termios (Windows), or a terminal without full-screen mode
        print(f"pc btop: {exc}; using the classic view.", file=sys.stderr)
        return run_top_tui(ctrl, refresh_sec=args.interval)


@_needs("master")
def _cmd_jobs(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    all_nodes = ctrl.get_all_jobs()
    if args.json:
        print(json.dumps({"nodes": all_nodes}, indent=2))
        return 0
    limit = max(0, int(args.limit))
    rows: list[list[str]] = []
    for n in all_nodes:
        nid = str(n.get("node_id", "?"))
        for j in (n.get("active") if isinstance(n.get("active"), list) else []):
            if not isinstance(j, dict):
                continue
            rows.append([nid, str(j.get("job_id", "?")), "RUNNING", f"{j.get('running_sec', 0)}s", str(j.get("command", ""))[:50]])
        for j in (n.get("recent") if isinstance(n.get("recent"), list) else [])[:limit]:
            if not isinstance(j, dict):
                continue
            st = (
                "CANCELLED"
                if j.get("cancelled")
                else ("TIMEOUT" if j.get("timed_out") else ("OK" if j.get("returncode") == 0 else f"FAIL({j.get('returncode')})"))
            )
            rows.append([nid, str(j.get("job_id", "?")), st, f"{j.get('duration_sec', 0)}s", str(j.get("command", ""))[:50]])
    if not rows:
        print("No active or recent jobs across the cluster.")
        return 0
    print(_fmt_table(["NODE", "JOB ID", "STATUS", "DURATION", "COMMAND"], rows))
    return 0


@_needs("master")
def _cmd_cancel(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    try:
        res = ctrl.cancel_node_job(args.node_id, args.job_id)
    except KeyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if res.get("cancelled"):
        print(f"Cancelled job '{args.job_id}' on '{args.node_id}'.")
        return 0
    print(f"Could not cancel job '{args.job_id}' on '{args.node_id}': {res.get('error', res)}", file=sys.stderr)
    return 1


def _cmd_token(args: argparse.Namespace) -> int:
    from .dashboard_login import ROTATE_NEXT_STEPS, rotate_token

    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    if args.rotate:
        repaired = rotate_token(cfg, cfg_path)
        if repaired:
            print("Provisioned individual tokens for " + ", ".join(repaired), file=sys.stderr)
        print(f"Rotated auth_token in {cfg_path}. {ROTATE_NEXT_STEPS}", file=sys.stderr)
    print(cfg.auth_token)
    return 0


def _cmd_dashboard_login(args: argparse.Namespace) -> int:
    from .dashboard_login import (
        ROTATE_NEXT_STEPS,
        dashboard_url,
        login_status,
        render_status,
        rotate_token,
        set_login,
    )

    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    action = str(getattr(args, "login_action", None) or "status")
    as_json = bool(getattr(args, "json", False))

    if action == "show":
        if as_json:
            print(json.dumps({"token": cfg.auth_token, "dashboard_url": dashboard_url(cfg)}, indent=2))
            return 0
        print(cfg.auth_token)
        print(f"# Paste this under Log in at {dashboard_url(cfg)}. Keep it secret.", file=sys.stderr)
        return 0

    if action == "rotate":
        repaired = rotate_token(cfg, cfg_path)
        if as_json:
            print(json.dumps({"rotated": True, "token": cfg.auth_token, "provisioned_workers": repaired}, indent=2))
            return 0
        if repaired:
            print("Gave these workers their own token: " + ", ".join(repaired), file=sys.stderr)
        print(cfg.auth_token)
        print(f"# New dashboard token saved to {cfg_path}. {ROTATE_NEXT_STEPS}", file=sys.stderr)
        return 0

    if action in {"on", "off"}:
        enable = action == "on"
        if not enable and not getattr(args, "yes", False):
            if not sys.stdin.isatty():
                print("Refusing to turn dashboard login off without --yes.", file=sys.stderr)
                return 2
            try:
                ans = input(
                    "Turn dashboard login OFF? Anyone on your network will see cluster status. [y/N]: "
                ).strip().lower()
            except (EOFError, KeyboardInterrupt):
                ans = ""
            if ans not in {"y", "yes"}:
                print("Dashboard login unchanged.")
                return 1
        changed = set_login(cfg, cfg_path, enable)
        st = login_status(cfg)
        if as_json:
            print(json.dumps({"changed": changed, **st}, indent=2))
            return 0
        state = "ON" if enable else "OFF"
        print(f"Dashboard login is now {state}." if changed else f"Dashboard login was already {state}.")
        if enable:
            print(f"  Open {st['dashboard_url']}, paste the token under Log in, and press Unlock.")
            print("  Print the token with: pc dashboard-login show")
            print("  A running dashboard applies this on its next page load; no restart needed.")
        elif st["service_forces_login"]:
            print(
                f"  Note: {st['service_unit']} starts the dashboard with --require-auth, so login stays ON "
                "there until you reinstall the service without that flag."
            )
        return 0

    st = login_status(cfg)
    if as_json:
        print(json.dumps(st, indent=2))
        return 0
    print("\n".join(render_status(st)))
    return 0


def _render_transport_table(stat: dict[str, Any]) -> None:
    print(
        f"Transport Mode     : {str(stat.get('mode', 'auto')).upper()} "
        f"(auto_failover={'ON' if stat.get('auto_failover') else 'OFF'}, "
        f"auto_recover={'ON' if stat.get('auto_recover') else 'OFF'})"
    )
    print(
        f"Probe & Hysteresis : interval={stat.get('probe_interval_sec')}s · "
        f"timeout={stat.get('probe_timeout_sec')}s · "
        f"failover_threshold={stat.get('failover_threshold')} · "
        f"recovery_threshold={stat.get('recovery_threshold')}"
    )
    print(
        f"Fleet Summary      : {stat.get('dual_plane_nodes', 0)} dual-plane · "
        f"{stat.get('single_plane_nodes', 0)} single-plane · "
        f"{stat.get('failover_nodes', 0)} failover · "
        f"{stat.get('offline_nodes', 0)} offline\n"
    )
    rows: list[list[str]] = []
    for n in stat.get("nodes") or []:
        usb = n.get("usb") or {}
        wifi = n.get("wifi") or {}
        usb_cell = (
            f"{usb.get('host')}:{usb.get('port')} [{usb.get('status')}"
            + (f" {usb.get('latency_ms')}ms" if usb.get("latency_ms") is not None else "")
            + "]"
            if usb.get("configured")
            else "-"
        )
        wifi_cell = (
            f"{wifi.get('host')}:{wifi.get('port')} [{wifi.get('status')}"
            + (f" {wifi.get('latency_ms')}ms" if wifi.get("latency_ms") is not None else "")
            + "]"
            if wifi.get("configured")
            else "-"
        )
        state_lbl = str(n.get("state") or "unknown").upper()
        if n.get("manual_override"):
            state_lbl += f" (PIN:{str(n['manual_override']).upper()})"
        rows.append(
            [
                str(n.get("node_id", "?")),
                state_lbl,
                f"{str(n.get('control_plane', '-')).upper()} ({n.get('control_host', '-')})",
                f"{str(n.get('data_plane', '-')).upper()} ({n.get('data_host', '-')})",
                usb_cell,
                wifi_cell,
            ]
        )
    print(_fmt_table(["NODE", "STATE", "CONTROL PLANE", "DATA PLANE", "USB ENDPOINT", "WI-FI ENDPOINT"], rows))
    events = stat.get("events") or []
    if events:
        print("\nRecent Failover / Recovery Events:")
        for ev in events[:8]:
            ts_s = time.strftime("%H:%M:%S", time.localtime(int(ev.get("ts", 0)))) if ev.get("ts") else "-"
            print(
                f"  [{ts_s}] {ev.get('node_id')} ({str(ev.get('kind', '')).upper()}): "
                f"{ev.get('from_state')} -> {ev.get('to_state')} ({ev.get('reason', '')})"
            )


@_needs("gateway", "master")
def _cmd_transport(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    ctrl = MasterController(cfg)
    action = getattr(args, "transport_action", None) or "status"

    if action == "status":
        stat = ctrl.transport.status()
        if getattr(args, "json", False):
            print(json.dumps(stat, indent=2))
        else:
            _render_transport_table(stat)
        return 0

    if action == "probe":
        nid = str(getattr(args, "node_id", "") or "").strip()
        if nid:
            try:
                node_stat = ctrl.transport.probe_node(nid)
            except KeyError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            stat = ctrl.transport.status()
            if getattr(args, "json", False):
                print(json.dumps({"node": node_stat, "transport": stat}, indent=2))
            else:
                _render_transport_table(stat)
            return 0 if node_stat.get("state") != "offline" else 1
        stat = ctrl.transport.probe_all()
        if getattr(args, "json", False):
            print(json.dumps(stat, indent=2))
        else:
            _render_transport_table(stat)
        return 0 if int(stat.get("offline_nodes", 0)) == 0 else 1

    if action == "mode":
        new_mode = str(getattr(args, "mode_value", "") or "").strip().lower()
        if new_mode not in VALID_TRANSPORT_MODES:
            print(f"Error: mode must be one of {', '.join(VALID_TRANSPORT_MODES)}", file=sys.stderr)
            return 2
        with ctrl.config_lock:
            ctrl.config.transport.mode = new_mode
            if not getattr(args, "no_save", False):
                save_config(ctrl.config, cfg_path)
        stat = ctrl.transport.apply_mode(new_mode)
        if getattr(args, "json", False):
            print(json.dumps(stat, indent=2))
        else:
            saved_note = "" if getattr(args, "no_save", False) else f" (saved to {cfg_path})"
            print(f"Switched cluster transport mode to '{new_mode}'{saved_note}.\n")
            _render_transport_table(stat)
        return 0

    if action == "config":
        with ctrl.config_lock:
            tc = ctrl.config.transport
            if getattr(args, "probe_interval", None) is not None:
                val = int(args.probe_interval)
                if not (1 <= val <= 300):
                    print("Error: --probe-interval must be between 1 and 300", file=sys.stderr)
                    return 2
                tc.probe_interval_sec = val
            if getattr(args, "failover_threshold", None) is not None:
                val = int(args.failover_threshold)
                if not (1 <= val <= 20):
                    print("Error: --failover-threshold must be between 1 and 20", file=sys.stderr)
                    return 2
                tc.failover_threshold = val
            if getattr(args, "recovery_threshold", None) is not None:
                val = int(args.recovery_threshold)
                if not (1 <= val <= 20):
                    print("Error: --recovery-threshold must be between 1 and 20", file=sys.stderr)
                    return 2
                tc.recovery_threshold = val
            if getattr(args, "probe_timeout", None) is not None:
                fval = float(args.probe_timeout)
                if not math.isfinite(fval) or not (0.2 <= fval <= 15.0):
                    print("Error: --probe-timeout must be between 0.2 and 15.0", file=sys.stderr)
                    return 2
                tc.probe_timeout_sec = fval
            if getattr(args, "auto_failover", None) in {"on", "off"}:
                tc.auto_failover = args.auto_failover == "on"
            if getattr(args, "auto_recover", None) in {"on", "off"}:
                tc.auto_recover = args.auto_recover == "on"
            save_config(ctrl.config, cfg_path)
        ctrl.transport.sync_nodes()
        stat = ctrl.transport.status()
        if getattr(args, "json", False):
            print(json.dumps(stat, indent=2))
        else:
            print(f"Saved transport policy to {cfg_path}.\n")
            _render_transport_table(stat)
        return 0

    if action == "set-node":
        nid = str(getattr(args, "node_id", "") or "").strip()
        try:
            with ctrl.config_lock:
                node = ctrl.config.get_node(nid)
                if getattr(args, "clear_usb", False):
                    node.usb_host = ""
                    node.usb_worker_port = 0
                    node.usb_ssh_port = 0
                elif getattr(args, "usb_host", None) is not None:
                    raw_uh = str(args.usb_host).strip()
                    node.usb_host = validate_host(raw_uh) if raw_uh else ""
                if getattr(args, "clear_wifi", False):
                    node.wifi_host = ""
                    node.wifi_worker_port = 0
                elif getattr(args, "wifi_host", None) is not None:
                    raw_wh = str(args.wifi_host).strip()
                    node.wifi_host = validate_host(raw_wh) if raw_wh else ""
                for attr, arg_name in (
                    ("usb_worker_port", "usb_worker_port"),
                    ("wifi_worker_port", "wifi_worker_port"),
                    ("usb_ssh_port", "usb_ssh_port"),
                ):
                    raw_p = getattr(args, arg_name, None)
                    if raw_p is not None:
                        pv = int(raw_p)
                        if not (0 <= pv <= 65535):
                            raise ValueError(f"--{arg_name.replace('_', '-')} must be between 0 and 65535")
                        setattr(node, attr, pv)
                # Ensure Master's RNDIS /30 .1 IP is allowlisted if this node now has an RNDIS USB plane
                rndis_m = _rndis_master_host_for_node(node)
                if rndis_m and rndis_m not in ctrl.config.network.allowed_master_ips:
                    ctrl.config.network.allowed_master_ips.append(rndis_m)
                save_config(ctrl.config, cfg_path)
        except (KeyError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        ctrl.transport.sync_nodes()
        stat = ctrl.transport.status()
        if getattr(args, "json", False):
            print(json.dumps(stat, indent=2))
        else:
            print(f"Updated dual-plane endpoints for '{nid}' in {cfg_path}.\n")
            _render_transport_table(stat)
        return 0

    print(f"Unknown transport action: {action}", file=sys.stderr)
    return 2


@_needs("master")
def _cmd_ssh(args: argparse.Namespace) -> int:
    from . import ssh_host_keys
    from .ssh_helper import build_ssh_command, run_ssh_session, write_ssh_config

    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    if getattr(args, "new_host_keys", False):
        return _new_ssh_host_keys(ctrl, str(getattr(args, "node_id", "") or "").strip())
    via_master = str(getattr(args, "via_master", "") or "").strip() or None
    if getattr(args, "write_ssh_config", False):
        ssh_host_keys.learn(ctrl, cfg.nodes)
        try:
            res = write_ssh_config(ctrl, via_master=via_master)
        except (ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0
        print(f"Wrote SSH config ({len(res['hosts_written'])} host(s)) to {res['path']} (mode 0600).")
        if res.get("warning"):
            print(f"Warning: {res['warning']}", file=sys.stderr)
        return 0

    node_id = str(getattr(args, "node_id", "") or "").strip()
    if not node_id:
        print("Error: specify a node_id (e.g. `pc ssh node1`) or pass `--write-ssh-config`.", file=sys.stderr)
        return 2
    plane_opt = getattr(args, "plane", "auto") or "auto"
    chroot = bool(getattr(args, "chroot", False))
    remote_cmd = list(getattr(args, "remote_cmd", None) or [])
    ssh_host_keys.learn(ctrl, [n for n in cfg.nodes if n.id == node_id])
    try:
        if getattr(args, "print_cmd", False):
            cmd = build_ssh_command(
                ctrl,
                node_id,
                chroot=chroot,
                via_master=via_master,
                plane=plane_opt,
                remote_cmd=remote_cmd or None,
            )
            print(shlex.join(cmd))
            return 0
        return int(
            run_ssh_session(
                ctrl,
                node_id,
                chroot=chroot,
                via_master=via_master,
                plane=plane_opt,
                remote_cmd=remote_cmd or None,
            )
        )
    except (KeyError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _new_ssh_host_keys(ctrl: Any, node_id: str) -> int:
    """`pc ssh --new-host-keys [phone]`: without a name, all phones that share a key or did not finish changing it."""
    from . import ssh_host_keys

    nodes = list(ctrl.config.nodes)
    if node_id:
        nodes = [n for n in nodes if n.id == node_id]
        if not nodes:
            print(f"Error: there is no phone {node_id!r}. Check pc status.", file=sys.stderr)
            return 2
    else:
        groups, unfinished = ssh_host_keys.key_problems(ssh_host_keys.snapshot_entries(ctrl.poll_health()))
        wanted = {n for group in groups for n in group} | set(unfinished)
        nodes = [n for n in nodes if n.id in wanted]
        if not nodes:
            print("No phones share an SSH key. Phones that are off, or that still need `pc sync` after an update, were not checked.\n"
                  "To change the keys of one anyway: pc ssh --new-host-keys <phone>")
            return 0
    failed = 0
    for node in nodes:
        try:
            ssh_host_keys.renew(ctrl, node)
        except (ssh_host_keys.HostKeyError, OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            failed = 1
    return failed


@_needs("master")
def _cmd_copy(args: argparse.Namespace) -> int:
    from . import ssh_host_keys

    cfg = load_config(args.config)
    src = Path(args.source)
    if not src.exists():
        print(f"Error: local path not found: {src}", file=sys.stderr)
        return 2
    if args.target == "all":
        nodes = list(cfg.nodes)
    elif args.target == "workers":
        nodes = [n for n in cfg.nodes if n.role != "master"]
    else:
        try:
            nodes = [cfg.get_node(args.target)]
        except KeyError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    if not nodes:
        print(f"Error: no nodes matched target '{args.target}' in cluster config.", file=sys.stderr)
        return 1

    src_arg = str(src)
    if ":" in src_arg and not src.is_absolute() and not src_arg.startswith(("./", "../")):
        src_arg = f"./{src_arg}"

    ssh_host_keys.learn(MasterController(cfg), nodes)
    rc_all = 0
    for node in nodes:
        host_scp = format_host_for_url(node.host)
        target = f"{node.ssh_user}@{host_scp}" if node.ssh_user else host_scp
        scp_cmd = ["scp", "-o", "ConnectTimeout=10", "-P", str(node.ssh_port)]  # not 2 minutes for a phone that is off
        scp_cmd.extend(ssh_host_keys.ssh_options(node.id, ssh_host_keys.known_hosts_path(cfg)))
        if src.is_dir():
            scp_cmd.append("-r")
        scp_cmd.extend(["--", src_arg, f"{target}:{args.dest}"])
        print(f"Copying {src} -> {node.id} ({target}:{args.dest})...")
        rc = subprocess.call(scp_cmd)
        if rc != 0:
            print(f"  FAILED on {node.id} (exit {rc})", file=sys.stderr)
            rc_all = 1
    return rc_all


@_needs("master")
def _cmd_push_config(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.node_id:
        try:
            cfg.get_node(args.node_id)
        except KeyError:
            print(f"Unknown node ID '{args.node_id}'. Check pc status.", file=sys.stderr)
            return 2
    ctrl = MasterController(cfg)
    node_ids = [args.node_id] if args.node_id else None
    res = ctrl.push_config_to_all(node_ids=node_ids)
    required_count = res["persisted_count"] if args.require_persisted else res["ok_count"]
    status = 0 if required_count == res["total"] else 1
    if args.json:
        print(json.dumps(res, indent=2))
        return status
    rows = [
        [
            r["node_id"],
            "OK" if r.get("ok") else "FAIL",
            str(r.get("max_concurrency", "-")),
            f"{r.get('max_temp_c', '-')}C" if r.get("ok") else "-",
            "ON" if r.get("source_ip_allowlist_active") else ("off" if r.get("ok") else "-"),
            "saved" if r.get("persisted") else (r.get("error", "memory-only")[:42]),
        ]
        for r in res["results"]
    ]
    print(_fmt_table(["NODE", "STATUS", "MAX-JOBS", "TEMP-LIMIT", "IP-LOCK", "DETAIL"], rows))
    print(
        f"\nPolicy applied on {res['ok_count']}/{res['total']} nodes. "
        f"Saved to disk on {res['persisted_count']}/{res['total']}."
    )
    return status


@_needs("bundled")
def _cmd_sync(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(args.config).resolve()
    script = bundled_script("03_sync_cluster.sh")
    if script is None:
        print("Error: sync files are missing. Reinstall PhoneCluster or run pc from its checkout.", file=sys.stderr)
        return 2
    cmd = ["bash", str(script), "--config", str(cfg_path)]
    if args.setup_keys:
        cmd.append("--setup-keys")
    if args.skip_node:
        cmd.extend(["--skip-node", args.skip_node])
    for node_id in args.node_id:
        cmd.extend(["--node-id", node_id])
    if args.dry_run:
        cmd.append("--dry-run")
    return subprocess.call(cmd, env={**os.environ, "PHONECLUSTER_MODULE_ROOT": str(REPO_ROOT)})


_TLS_RELOAD_HINT = "If the dashboard is running, click 'Reload Config from Disk' (or restart it) to apply."


@_needs("workertls")
def _tls_show(args: argparse.Namespace) -> int:
    tls_dir = getattr(args, "tls_dir", "") or None
    try:
        identity = ensure_worker_identity(tls_dir) if getattr(args, "ensure", False) else load_worker_identity(tls_dir)
    except TLSIdentityError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if identity is None:
        if getattr(args, "ensure", False):
            print("Cannot create a worker TLS certificate: the openssl command was not found.", file=sys.stderr)
        else:
            print("No worker TLS certificate yet. Start the worker or run `pc tls show --ensure`.", file=sys.stderr)
        return 1
    if getattr(args, "json", False):
        print(json.dumps({"fingerprint": identity.fingerprint, "cert_path": str(identity.cert_path), "created": identity.created}))
        return 0
    print(f"Worker TLS certificate : {identity.cert_path}{' (just created)' if identity.created else ''}")
    print(f"SHA-256 fingerprint    : {identity.display_fingerprint}")
    print("Compare it with `pc tls status` on the Master. To pin it there by hand:")
    print(f"  pc tls pin <node-id> {identity.display_fingerprint}")
    return 0


@_needs("workertls")
def _tls_status(cfg: Any, args: argparse.Namespace) -> int:
    do_probe = bool(getattr(args, "probe", False))
    timeout = float(getattr(args, "timeout", 3.0))
    if not math.isfinite(timeout) or timeout <= 0 or timeout > 30:
        print("Error: --timeout must be between 0 and 30 seconds", file=sys.stderr)
        return 2
    records: list[dict[str, Any]] = []
    mismatch = False
    for n in cfg.nodes:
        rec: dict[str, Any] = {
            "node_id": n.id,
            "role": n.role,
            "host": n.host,
            "mode": node_transport_summary(n),
            "planes": node_transport_modes(n),
            "tls_fingerprint": n.tls_fingerprint,
            "legacy_http": n.legacy_http,
        }
        if do_probe:
            probes: dict[str, Any] = {}
            for plane in ("usb", "wifi"):
                host, port = n.plane_endpoint(plane)
                if not host or not port:
                    continue
                try:
                    seen = probe_worker_certificate(host, port, timeout=timeout)
                except (OSError, ValueError) as exc:
                    probes[plane] = {"endpoint": format_host_port(host, port), "error": str(exc)[:160]}
                    continue
                matches = (seen == n.tls_fingerprint) if n.tls_fingerprint else None
                mismatch = mismatch or matches is False
                probes[plane] = {"endpoint": format_host_port(host, port), "fingerprint": seen, "matches_pin": matches}
            rec["probe"] = probes
        records.append(rec)
    if getattr(args, "json", False):
        print(json.dumps({"require_worker_tls": cfg.network.require_worker_tls, "nodes": records}, indent=2))
        return 1 if mismatch else 0
    headers = ["NODE", "HOST", "TRANSPORT", "PINNED CERT"] + (["PRESENTED"] if do_probe else [])
    rows: list[list[str]] = []
    for rec in records:
        row = [
            rec["node_id"],
            rec["host"],
            _TLS_MODE_LABELS.get(rec["mode"], rec["mode"]),
            short_fingerprint(rec["tls_fingerprint"]) + "..." if rec["tls_fingerprint"] else "-",
        ]
        if do_probe:
            cells = []
            for plane, res in rec.get("probe", {}).items():
                if "error" in res:
                    cells.append(f"{plane}: no TLS ({res['error'][:40]})")
                elif res["matches_pin"] is None:
                    cells.append(f"{plane}: {short_fingerprint(res['fingerprint'])}...")
                else:
                    cells.append(f"{plane}: {'OK' if res['matches_pin'] else 'MISMATCH ' + short_fingerprint(res['fingerprint'])}")
            row.append("; ".join(cells) or "-")
        rows.append(row)
    print(_fmt_table(headers, rows))
    unpinned = [r["node_id"] for r in records if r["mode"] == MODE_UNPINNED]
    legacy = [r["node_id"] for r in records if r["mode"] == MODE_LEGACY_HTTP]
    print(f"\nWorkers refuse plain HTTP (network.require_worker_tls): {'ON' if cfg.network.require_worker_tls else 'off'}")
    if unpinned:
        print(f"Refused until pinned: {', '.join(unpinned)}. Run `pc sync`, re-pair, or `pc tls pin <node> <fingerprint>`.")
    if legacy:
        print(f"Plain HTTP (readable on shared Wi-Fi): {', '.join(legacy)}. Pin them with `pc sync`, then `pc tls deny-http`.")
    if mismatch:
        print("A worker presented a certificate other than its pin: the Master refuses it. If the phone was reset, run `pc sync`.")
    return 1 if mismatch else 0


@_needs("workertls")
def _tls_pin(cfg: Any, cfg_path: Path, args: argparse.Namespace) -> int:
    node = cfg.get_node(args.node_id)
    if args.local:
        is_adb = node.adb is not None or any(str(t).strip().lower() == "usb-mode:adb" for t in node.tags)
        same_host = (not is_adb) and is_same_host_endpoint(node.host) and (not node.usb_host or is_same_host_endpoint(node.usb_host))
        if not same_host and not getattr(args, "tls_dir", ""):
            print(
                f"Error: '{node.id}' ({node.host}) is not on this machine, so its certificate cannot be read locally. "
                "Pass the fingerprint from `pc tls show` on that phone instead.",
                file=sys.stderr,
            )
            return 2
        try:
            identity = load_worker_identity(getattr(args, "tls_dir", "") or None)
        except TLSIdentityError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if identity is None:
            print("This machine has no worker TLS certificate yet. Start its worker first.", file=sys.stderr)
            return 1
        fingerprint = identity.fingerprint
    elif args.from_probe:
        ctl_host, ctl_port = node.host, node.worker_port
        try:
            fingerprint = probe_worker_certificate(ctl_host, ctl_port, timeout=5.0)
        except (OSError, ValueError) as exc:
            print(f"Error: could not read the certificate at {format_host_port(ctl_host, ctl_port)}: {exc}", file=sys.stderr)
            return 1
        print(f"{node.id} at {format_host_port(ctl_host, ctl_port)} presents SHA-256 {format_fingerprint(fingerprint)}")
        if not args.yes:
            if not sys.stdin.isatty():
                print("Refusing to pin without confirmation. Compare with `pc tls show` on the phone, then pass --yes.", file=sys.stderr)
                return 1
            answer = input("Does this match `pc tls show` on the phone itself? Pin it? [y/N]: ").strip().lower()
            if answer not in {"y", "yes"}:
                print("Not pinned.")
                return 1
    else:
        fingerprint = normalize_fingerprint(args.fingerprint)
        if not fingerprint:
            print("Error: pass the fingerprint (from `pc tls show` on the phone), --local, or --from-probe.", file=sys.stderr)
            return 2
    result = pin_node(node, fingerprint)
    save_config(cfg, cfg_path)
    previous = result["previous"]
    note = f" (replaced {short_fingerprint(previous)}...)" if result["status"] == "changed" else ""
    print(f"Pinned {node.id}: {format_fingerprint(fingerprint)}{note}")
    print(_TLS_RELOAD_HINT)
    return 0


@_needs("workertls")
def _cmd_tls(args: argparse.Namespace) -> int:
    action = getattr(args, "tls_action", None) or "status"
    if action == "show":
        return _tls_show(args)
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    if action == "status":
        return _tls_status(cfg, args)
    try:
        if action == "pin":
            return _tls_pin(cfg, cfg_path, args)
        if action == "unpin":
            node = cfg.get_node(args.node_id)
            node.tls_fingerprint = ""
            node.legacy_http = False
            save_config(cfg, cfg_path)
            print(f"Removed the pinned certificate of {node.id} (and cleared any legacy_http fallback). The Master now refuses it unless you re-pin it or run `pc tls allow-http {node.id}`.")
            print(_TLS_RELOAD_HINT)
            return 0
    except KeyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if action in {"allow-http", "deny-http"}:
        allow = action == "allow-http"
        if (allow and args.unpinned) or (not allow and args.all):
            targets = http_fallback_targets(cfg.nodes, allow)
        else:
            if not args.node_ids:
                print(f"Error: name node IDs or pass {'--unpinned' if allow else '--all'}.", file=sys.stderr)
                return 2
            try:
                targets = [cfg.get_node(nid) for nid in args.node_ids]
            except KeyError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
        changed, skipped = set_http_fallback(targets, allow)
        for nid in skipped:
            print(f"{nid} has a pinned certificate, so it always uses TLS; legacy_http left unchanged.")
        if changed:
            save_config(cfg, cfg_path)
        if allow:
            print(f"Plain-HTTP legacy fallback enabled for: {', '.join(changed) or 'none'}.")
            if changed:
                print(
                    "WARNING: commands, job output and deploy env (including generated app passwords) to these nodes "
                    "are readable by anyone on the same Wi-Fi. Pin them with `pc sync` as soon as possible."
                )
        else:
            print(f"Plain-HTTP fallback removed for: {', '.join(changed) or 'none'}.")
        if changed:
            print(_TLS_RELOAD_HINT)
        return 0
    if action == "require":
        want = args.state == "on"
        if want:
            # Same-host nodes count too: once workers refuse plain HTTP, the Master's own worker needs a pin.
            blockers = require_tls_blockers(cfg.nodes)
            weak = list(blockers)
            if weak and not args.force:
                local = [nid for nid, mode in blockers.items() if mode == MODE_LOCAL_HTTP]
                local_hint = f" For this machine's own worker: pc tls pin {local[0]} --local." if local else ""
                print(
                    f"Not pinned yet: {', '.join(weak)}. Their workers would refuse the Master. Pin them first "
                    f"(`pc sync`).{local_hint} Or pass --force.",
                    file=sys.stderr,
                )
                return 1
        cfg.network.require_worker_tls = want
        save_config(cfg, cfg_path)
        if getattr(args, "apply", False):
            _load_modules("master")
            ctrl = MasterController(cfg)
            res = ctrl.push_config_to_all()
            print(
                f"network.require_worker_tls = {str(want).lower()} saved and pushed live "
                f"to {res['ok_count']}/{res['total']} worker(s) (persisted on {res['persisted_count']}/{res['total']})."
            )
            return 0 if res["ok_count"] == res["total"] else 1
        print(
            f"network.require_worker_tls = {str(want).lower()} saved to disk only. "
            "IMPORTANT: run `pc push-config` (or re-run with `--apply`) so live workers enforce it immediately!"
        )
        return 0
    if action == "rotate":
        from .tls_rotate import rotate_worker_tls

        _load_modules("master")
        ctrl = MasterController(cfg)
        node_arg = str(getattr(args, "node", "") or "").strip() or None
        rot_all = bool(getattr(args, "all", False))
        if not node_arg and not rot_all:
            print("Error: specify --node <node_id> or --all.", file=sys.stderr)
            return 2
        try:
            res = rotate_worker_tls(
                ctrl,
                node_id=node_arg,
                rotate_all=rot_all,
                dry_run=bool(getattr(args, "dry_run", False)),
                config_path=cfg_path,
                save_config_fn=lambda: save_config(ctrl.config, cfg_path),
            )
        except (KeyError, ValueError, OSError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        rows = [
            [
                str(r.get("node_id", "?")),
                str(r.get("status", "?")),
                str(r.get("new_fingerprint") or r.get("current_fingerprint") or "-")[:16],
                str(r.get("detail") or r.get("error") or ""),
            ]
            for r in (res.get("results") or [])
        ]
        if rows:
            print(_fmt_table(["NODE", "STATUS", "FINGERPRINT", "DETAIL"], rows))
        else:
            print("No eligible pinned workers found to rotate.")
        return 0 if res.get("ok") else 1
    if action == "mtls":
        from .tls_rotate import enable_mtls_status
        from .workertls import ensure_master_client_identity

        tls_dir_arg = Path(args.tls_dir).expanduser() if getattr(args, "tls_dir", "") else None
        state_arg = str(getattr(args, "state", "") or "").strip().lower()
        if state_arg in {"on", "off"}:
            want_mtls = state_arg == "on"
            if want_mtls:
                ident = ensure_master_client_identity(tls_dir_arg)
                if ident is None:
                    print("Error: openssl is required to generate Master mTLS client certificate.", file=sys.stderr)
                    return 1
                cfg.network.master_tls_fingerprint = ident.fingerprint
            cfg.network.require_mtls = want_mtls
            save_config(cfg, cfg_path)
        st = enable_mtls_status(cfg, tls_dir=tls_dir_arg)
        if getattr(args, "json", False):
            print(json.dumps(st, indent=2))
            return 0
        print(f"Mutual TLS (require_mtls): {'ON' if st.get('require_mtls') else 'OFF'}")
        print(f"Master client certificate: {'present' if st.get('master_client_cert_present') else 'not initialized'}")
        if st.get("master_tls_fingerprint"):
            print(f"Master client fingerprint: {st['master_tls_fingerprint']}")
        return 0
    print(f"Unknown tls action: {action}", file=sys.stderr)
    return 2


@_needs("master")
def _cmd_pools(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    summary = ctrl.cluster_summary(record_history=False)
    pools = summary.get("pools", [])
    if args.json:
        print(json.dumps({"cluster_name": summary["cluster_name"], "pools": pools}, indent=2))
        return 0
    if not pools:
        print("No nodes configured in cluster.")
        return 0
    rows = [
        [
            f"Tier {p['tier']}",
            p["pool"],
            f"{p['nodes_ready']}/{p['nodes_total']} (online {p['nodes_online']})",
            str(p["total_cores"]),
            f"{p['mem_available_mb']/1024:.2f}/{p['mem_total_mb']/1024:.2f} GB",
            str(p["active_jobs"]),
            ", ".join(p["node_ids"]),
        ]
        for p in pools
    ]
    print(_fmt_table(["TIER", "POOL", "READY", "CORES", "RAM FREE/TOTAL", "ACTIVE", "PHONES"], rows))
    return 0


@_needs("appsecrets", "master")
def _cmd_services(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    info = ctrl.get_services_info()
    if args.json:
        print(json.dumps(info, indent=2))
        return 0
    if args.env:
        env_out = dict(info.get("env", {}))
        if env_out.get("PHONECLUSTER_MQTT_HOST"):
            # Local Master shell only: the dashboard's /api/services never includes the broker login.
            env_out.update(mqtt_client_env(cfg.app_secret_key))
        env_out.update(app_tokens_env(cfg.app_secret_key))
        for k, v in sorted(env_out.items()):
            print(f'export {k}={shlex.quote(str(v))}')
        return 0
    if args.hosts:
        print(info.get("dns_hosts", ""), end="")
        return 0
    svcs = info.get("services", [])
    if not svcs:
        print("No live cross-tier services detected yet.")
        print("Start Mosquitto, AdGuard Home, Home Assistant, llama.cpp, distcc, or Docker on any tier.")
        return 0
    rows = [
        [
            s["name"],
            s["node_id"],
            f"T{s['tier']}:{s['pool']}" if s.get("tier") else "custom",
            s["url"],
            "READY" if s.get("ready") else "BUSY/HOT",
        ]
        for s in svcs
    ]
    print(_fmt_table(["SERVICE", "NODE", "TIER/POOL", "ENDPOINT", "STATUS"], rows))
    print('\nTip: Run `eval "$(pc services --env)"` to export PHONECLUSTER_* service URLs into your shell,')
    print("     or `pc services --hosts` for AdGuard Home / `/etc/hosts` `.cluster` DNS rewrites.")
    return 0


@_needs("master")
def _cmd_pipeline(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    path = Path(args.pipeline_file)
    if not path.is_file():
        print(f"Pipeline file not found or not a file: {path}", file=sys.stderr)
        return 2
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Could not parse pipeline JSON: {exc}", file=sys.stderr)
        return 2
    steps = raw.get("steps") if isinstance(raw, dict) else raw
    if not isinstance(steps, list) or not steps or not all(isinstance(s, dict) for s in steps):
        print("Pipeline JSON must be a non-empty list of step objects (or {'steps': [...]}).", file=sys.stderr)
        return 2

    res = ctrl.run_pipeline(steps, stop_on_error=not args.continue_on_error)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        for r in res["results"]:
            status = "OK" if r["ok"] else f"FAIL(rc={r['returncode']})"
            tier_tag = f" · T{r['node_tier']}:{r['node_pool']}" if r.get("node_tier") else ""
            why = f" — {r['routing_reason']}" if r.get("routing_reason") else ""
            print(f"=== Step {r['step_index']}/{res['steps_total']}: {r['name']} [{r['node_id']}{tier_tag}] {status} ({r['duration_sec']:.2f}s){why} ===")
            if r.get("error"):
                print(f"ERROR: {r['error']}", file=sys.stderr)
            if r.get("stdout"):
                out_s = r["stdout"]
                print(out_s, end="" if out_s.endswith("\n") else "\n")
            if r.get("stderr"):
                err_s = r["stderr"]
                print(err_s, end="" if err_s.endswith("\n") else "\n", file=sys.stderr)
        overall = "SUCCESS" if res["ok"] else "FAILED"
        print(f"\nPipeline {overall}: {res['steps_completed']}/{res['steps_total']} steps in {res['duration_sec']}s")
    return 0 if res["ok"] else 1


def _print_release_status(status: Any) -> None:
    """One clear line (plus a fix) saying whether this checkout runs a verified signed release."""
    label = "OK  " if status.is_signed_release else "WARN"
    print(f"[{label}] PhoneCluster {__version__}: {status.headline}")
    if status.detail:
        print(f"       {status.detail}")
    print(f"       Signed releases required on this phone: {'yes' if status.require_signed else 'no'}")
    if status.fix:
        print(f"       Next: {status.fix}")


@_needs("updater")
def _update_status(args: argparse.Namespace) -> int:
    from .release_keys import trusted_ssh_keys
    from .updater import release_status

    try:
        status = release_status(REPO_ROOT)
    except UpdateError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    signers_path, ssh_fps = trusted_ssh_keys(REPO_ROOT) if (REPO_ROOT / ".git").exists() else ("", [])
    if getattr(args, "json", False):
        print(json.dumps({**status.to_dict(), "version": __version__, "allowed_signers_file": signers_path,
                          "trusted_ssh_keys": ssh_fps}, indent=2))
        return 0
    _print_release_status(status)
    if signers_path:
        print(f"       Trusted SSH release keys ({signers_path}): {', '.join(ssh_fps) or 'none readable'}")
    else:
        print("       Trusted SSH release keys: none (GPG keys are checked against your gpg keyring)")
    return 0


@_needs("updater")
def _update_trust_key(args: argparse.Namespace) -> int:
    from .release_keys import (
        GpgKey,
        TrustKeyError,
        fingerprint_matches,
        key_fingerprints,
        parse_key,
        read_key_source,
        trust_gpg_key,
        trust_ssh_key,
    )
    from .updater import set_config_requires_signed

    try:
        key = parse_key(read_key_source(args.source))
    except TrustKeyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    kind = "GPG" if isinstance(key, GpgKey) else f"SSH {key.key_type}"
    print(f"Release key from {args.source} ({kind}):")
    for fp in key_fingerprints(key):
        print(f"  fingerprint: {fp}")
    for uid in getattr(key, "uids", ()) or ([key.comment] if getattr(key, "comment", "") else []):
        print(f"  identity:    {uid}")
    if args.fingerprint:
        if not fingerprint_matches(key, args.fingerprint):
            print(f"Error: the key's fingerprint does not match --fingerprint {args.fingerprint}; nothing was trusted.",
                  file=sys.stderr)
            return 1
        print("  The fingerprint matches --fingerprint.")
    elif not args.yes:
        if not sys.stdin.isatty():
            print("Error: compare the fingerprint with the one the maintainer published, then re-run with "
                  "--fingerprint <fingerprint> (or --yes).", file=sys.stderr)
            return 1
        print("Compare this fingerprint with the one the maintainer published (README, release notes, in person).")
        try:
            answer = input("Trust this key for PhoneCluster releases? Type 'yes': ").strip().lower()
        except EOFError:
            answer = ""
        if answer != "yes":
            print("Nothing was trusted.", file=sys.stderr)
            return 1
    try:
        if isinstance(key, GpgKey):
            trust_gpg_key(key)
            print("Imported the GPG key into your keyring with ultimate owner trust.")
        else:
            path = trust_ssh_key(key, REPO_ROOT)
            print(f"Added the key to {path} and set gpg.ssh.allowedSignersFile in {REPO_ROOT}/.git/config.")
            print(f"  Canary auto-updates can use the same file: pc auto-update config --allowed-signers {shlex.quote(str(path))}")
        if args.require_signed:
            set_config_requires_signed(REPO_ROOT, True)
            print("Signed releases are now required: pc update and install.sh refuse unsigned or unverified code.")
    except (TrustKeyError, UpdateError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if not args.require_signed:
        print("Next: `pc update` (then optionally `pc update require-signed on`).")
    return 0


@_needs("updater")
def _update_require_signed(args: argparse.Namespace) -> int:
    from .updater import config_requires_signed, release_status, set_config_requires_signed

    try:
        if args.state == "status":
            print("on" if config_requires_signed(REPO_ROOT) else "off")
            return 0
        if args.state == "on":
            status = release_status(REPO_ROOT)
            set_config_requires_signed(REPO_ROOT, True)
            print("Signed releases are now required: pc update and install.sh refuse unsigned or unverified code.")
            if not status.is_signed_release:
                print(f"Note: this phone currently runs {status.headline}. "
                      "The next `pc update` moves it to the newest verified release, or fails until one exists "
                      "and its key is trusted (pc update trust-key).", file=sys.stderr)
        else:
            set_config_requires_signed(REPO_ROOT, False)
            print("Signed releases are no longer required (unsigned updates must still fast-forward).")
    except UpdateError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


@_needs("updater")
def _cmd_update(args: argparse.Namespace) -> int:
    if not (REPO_ROOT / ".git").exists() or not (REPO_ROOT / "install.sh").is_file():
        print("Use the package manager that installed PhoneCluster to update it, then run pc sync.", file=sys.stderr)
        return 2
    action = getattr(args, "update_action", None)
    if action == "status":
        return _update_status(args)
    if action == "trust-key":
        return _update_trust_key(args)
    if action == "require-signed":
        return _update_require_signed(args)
    ref = args.ref if args.ref is not None else os.environ.get("PHONECLUSTER_REF", "")
    require_signed = args.require_signed or env_flag("PHONECLUSTER_REQUIRE_SIGNED")
    print(f"Updating PhoneCluster in {REPO_ROOT}...")
    try:
        target = update_checkout(REPO_ROOT, ref or None, require_signed=require_signed, dry_run=args.dry_run)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except UpdateError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.dry_run:
        if target is not None:
            verified = bool(getattr(target, "verified", False))
            kind = "a verified SIGNED release" if verified and target.kind == "tag" else (
                "UNSIGNED code" if not verified else f"a verified signed {target.kind}")
            print(f"Dry run: {target.name} is {kind}.")
    else:
        from .updater import release_status

        try:
            _print_release_status(release_status(REPO_ROOT))
        except UpdateError as exc:
            print(f"Warning: could not read the release status: {exc}", file=sys.stderr)
    if args.sync and not args.dry_run:
        cfg_path = resolve_config_path(args.config).resolve()
        if not cfg_path.exists():
            print(f"Warning: --sync skipped because config file does not exist: {cfg_path}", file=sys.stderr)
            return 1
        return subprocess.call(
            ["bash", str(REPO_ROOT / "scripts" / "03_sync_cluster.sh"), "--config", str(cfg_path)],
            cwd=str(REPO_ROOT),
        )
    return 0


@_needs("master")
def _cmd_selftest(args: argparse.Namespace) -> int:
    from .selftest import ClusterOps, SelfTest, format_result, format_summary, report_json

    cfg_path = resolve_config_path(args.config).resolve()
    if not cfg_path.exists():
        print(f"Error: no cluster config at {cfg_path}. Run this on the Master (pc init / install.sh --master).",
              file=sys.stderr)
        return 2
    if not (1024 <= args.app_port <= 65535):
        print("Error: --app-port must be between 1024 and 65535.", file=sys.stderr)
        return 2
    try:
        cfg = load_config(cfg_path)
    except (OSError, ValueError) as exc:
        print(f"Error: cannot load {cfg_path}: {exc}", file=sys.stderr)
        return 2
    ctrl = MasterController(cfg)
    as_json = bool(args.json)

    def emit(res: Any) -> None:
        if not as_json:
            print(format_result(res), flush=True)

    test = SelfTest(
        ClusterOps(ctrl, cfg_path, REPO_ROOT),
        node_ids=args.node,
        reboot_test=args.reboot_test or bool(args.reboot_node),
        reboot_node=args.reboot_node,
        dry_run=args.dry_run,
        app_port=args.app_port,
        app_timeout=args.timeout,
        restart_timeout=args.restart_timeout,
        emit=emit,
    )
    if not as_json:
        scope = ", ".join(args.node) if args.node else f"all {len(cfg.nodes)} node(s)"
        mode = "cleanup" if args.cleanup else ("dry run" if args.dry_run else "live")
        print(f"PhoneCluster {__version__} self-test ({mode}) on {scope}", flush=True)
    try:
        report = test.cleanup_only() if args.cleanup else test.run()
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrupted. The test app was removed from every node it reached (see above).", file=sys.stderr)
        return 130
    if as_json:
        print(report_json(report))
    else:
        print()
        print(format_summary(report))
    return 0 if report["ok"] else 1


def _parse_kv_env_list(items: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in items or []:
        if "=" not in raw:
            raise ValueError(f"Invalid --env entry '{raw}' (expected KEY=VALUE)")
        k, v = raw.split("=", 1)
        out[k.strip()] = v
    return out


def _unknown_profile_message(name: str) -> str:
    import difflib

    from .catalog_index import browse_profiles

    names = [str(p.get("name") or "") for p in browse_profiles()]
    close = difflib.get_close_matches(str(name or "").lower(), names, n=3, cutoff=0.55)
    hint = f" Did you mean: {', '.join(close)}?" if close else " Search with: pc apps search <words>"
    return f"No app or stack profile named '{name}'.{hint}"


def _apps_browse(args: argparse.Namespace, action: str) -> int:
    """`pc apps`, `pc apps list|search|categories|tags`: catalog browsing (no cluster access needed)."""
    from .app_browser import category_label, category_summary, filter_profiles, render_profile_rows, tag_counts
    from .catalog_index import browse_profiles

    as_json = bool(getattr(args, "json", False))
    if as_json and action in {"list", "search"}:  # prints whole profiles
        from .apps import AppCatalog

        profiles = AppCatalog().list_profiles(read_only=True)
    else:
        profiles = browse_profiles()
    width = max(60, min(160, shutil.get_terminal_size((100, 24)).columns))

    if action == "overview":
        cats = category_summary(profiles)
        stacks = sum(1 for p in profiles if p.get("type") == "stack")
        print(f"{len(profiles)} profiles ({len(profiles) - stacks} apps and toolchains, {stacks} stacks) in {len(cats)} categories:")
        for c in cats:
            tags = ", ".join(c["top_tags"][:4])
            print(f"  {c['category']:<13} {c['count']:>3}  {c['label']}" + (f"  ({tags})" if tags else ""))
        print()
        print("Browse:  pc apps list --category media       pc apps search mqtt     pc apps tags")
        print("Inspect: pc apps info <name>                 (ports, tiers, logins, what deploy will do)")
        print("Deploy:  pc apps deploy <name>               pc apps ps    pc apps logs <name>")
        return 0

    if action == "categories":
        cats = category_summary(profiles)
        if as_json:
            print(json.dumps({"categories": cats}, indent=2))
            return 0
        for c in cats:
            print(f"{c['category']:<13} {c['count']:>3}  {c['label']}")
            if c["top_tags"]:
                print(f"{'':<18}tags: {', '.join(c['top_tags'])}")
        return 0

    if action == "tags":
        items = tag_counts(profiles)
        if as_json:
            print(json.dumps({"tags": [{"tag": t, "count": n} for t, n in items]}, indent=2))
            return 0
        cells = [f"{t} ({n})" for t, n in items]
        line = ""
        for cell in cells:
            if line and len(line) + len(cell) + 2 > width:
                print(line)
                line = ""
            line = f"{line}  {cell}" if line else cell
        if line:
            print(line)
        print("\nFilter by tag: pc apps list --tag <tag>")
        return 0

    cat_filter = str(getattr(args, "category", "") or "").strip().lower()
    if cat_filter and cat_filter not in {"all", "custom"} and legacy_hint(cat_filter):
        print(f"Note: {legacy_hint(cat_filter)}", file=sys.stderr)
        cat_filter = normalize_category(cat_filter) or cat_filter
    if cat_filter and cat_filter not in {"all", "custom"} and cat_filter not in CATEGORY_IDS:
        print(
            f"Error: unknown category '{cat_filter}' (valid: {', '.join(CATEGORY_IDS)}, custom, all)",
            file=sys.stderr,
        )
        return 2
    query = " ".join(getattr(args, "query", None) or []) if action == "search" else str(getattr(args, "search", "") or "")
    matches = filter_profiles(
        profiles,
        query=query,
        category=cat_filter,
        tag=str(getattr(args, "tag", "") or ""),
        kind=str(getattr(args, "kind", "") or ""),
    )
    if as_json:
        print(json.dumps({"profiles": matches, "count": len(matches)}, indent=2))
        return 0
    if not matches:
        print("No app or stack profiles matched. Try `pc apps categories` or `pc apps tags`.")
        return 0
    if action == "search":
        print("\n".join(render_profile_rows(matches, width)))
        print(f"\n{len(matches)} match(es). Details: pc apps info <name>")
        return 0
    grouped: dict[str, list[dict[str, Any]]] = {}
    for p in matches:
        grouped.setdefault(str(p.get("category") or DEFAULT_CATEGORY), []).append(p)
    order = [c for c in CATEGORY_IDS if c in grouped] + sorted(c for c in grouped if c not in CATEGORY_IDS)
    for idx, cat in enumerate(order):
        if idx:
            print()
        print(f"{category_label(cat)} [{cat}] ({len(grouped[cat])})")
        for line in render_profile_rows(grouped[cat], width - 2):
            print("  " + line)
    print(f"\n{len(matches)} profile(s). Details: pc apps info <name>   Deploy: pc apps deploy <name>")
    return 0


def _apps_info(
    ctrl: Any,  # a MasterController, or None to skip the placement
    name: str,
    *,
    target_node: str | None = None,
    target_tier: int | None = None,
    as_json: bool = False,
    start_empty: bool = False,
    config_path: Path | None = None,
) -> int:
    """`pc apps info` / `pc apps deploy --dry-run`: describe a profile and where it would run."""
    from .app_browser import build_app_info, render_app_info
    from .apps import AppCatalog

    catalog = ctrl.apps.catalog if ctrl is not None else AppCatalog()
    try:
        profile = catalog.get_profile(name)
    except KeyError:
        print(f"Error: {_unknown_profile_message(name)}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    placement = None
    if ctrl is not None:
        placement = ctrl.apps.preview_placement(
            profile["name"], target_node=target_node, target_tier=target_tier, start_empty=start_empty,
            config_path=config_path)
    info = build_app_info(profile, get_profile=catalog.get_profile, placement=placement)
    if as_json:
        print(json.dumps(info, indent=2))
        return 0
    print("\n".join(render_app_info(info)))
    return 0


def _apps_import_compose(args: argparse.Namespace, src: Path) -> int | None:
    """`pc apps import <compose file>`; None when `src` is not a compose file."""
    from .compose_import import (
        MAX_COMPOSE_BYTES,
        ComposeError,
        convert_compose_service,
        looks_like_compose,
        parse_compose,
        write_imported_profile,
    )

    try:
        with src.open("rb") as fh:
            raw = fh.read(MAX_COMPOSE_BYTES + 1)
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None if src.suffix.lower() not in {".yml", ".yaml"} else _print_err(f"cannot read {src} as UTF-8 text")
    if not looks_like_compose(src, text):
        return None
    as_json = bool(getattr(args, "json", False))
    try:
        if len(raw) > MAX_COMPOSE_BYTES:
            raise ComposeError(f"compose file is larger than {MAX_COMPOSE_BYTES // 1024} KB")
        result = convert_compose_service(
            parse_compose(text),
            service=getattr(args, "service", None),
            name=getattr(args, "name", None),
            category=getattr(args, "category", DEFAULT_CATEGORY) or DEFAULT_CATEGORY,
        )
        path = None
        if getattr(args, "write", False) or getattr(args, "yes", False):
            path = write_imported_profile(result, overwrite=bool(args.overwrite), allow_latest=bool(getattr(args, "allow_latest", False)))
    except (ComposeError, FileExistsError, ValueError) as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 2
    if as_json:
        out = {k: v for k, v in result.items() if k != "security"}
        out.update({"ok": True, "saved": bool(path), "path": str(path) if path else ""})
        print(json.dumps(out, indent=2))
        return 0
    prof = result["profile"]
    print(f"Converted compose service '{result['service']}' -> app profile '{result['name']}'\n")
    print(json.dumps(prof, indent=2))
    print()
    ports = ", ".join(f"{p['internal']}/{p['proto']} -> {p['expose']}" for p in prof["ports"]) or "none"
    print(f"Ports     : {ports}")
    mounts = prof["adapters"]["tier3_docker"]["mounts"]
    print("Data      : " + (", ".join(f"{m['container']} <- data folder '{m['subpath']}'" for m in mounts) or "none"))
    if result["secrets"]:
        print("Generated : " + ", ".join(f"{k} -> {v}" for k, v in result["secrets"].items()))
        print(f"            (after deploying: pc apps credentials {result['name']})")
    for w in result["warnings"]:
        print(f"WARN      : {w}")
    for n in result["notes"]:
        print(f"Note      : {n}")
    if path:
        print(f"\nSaved to {path}. Test it: python3 tests/container_apps.py run {result['name']} (needs Docker or Podman)")
        print(f"Deploy it: pc apps deploy {result['name']}")
    else:
        print("\nPreview only. Re-run with --write to save it to apps/custom/.")
    return 0


def _part_numbers(raw: list[str] | None, option: str, unit: Callable[[str], int] = int) -> dict[str, int]:
    out: dict[str, int] = {}
    for item in raw or []:
        part, sep, value = str(item).partition("=")
        try:
            number = unit(value)
        except (TypeError, ValueError):
            number = 0
        if not sep or not part or number <= 0:
            raise ValueError(f"{option} needs PART=NUMBER, got {item!r}")
        out[part.strip()] = number
    return out


def _part_settings(raw: list[str] | None) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for item in raw or []:
        match = re.fullmatch(r"([^:=\s]+):([A-Za-z_][A-Za-z0-9_]*)=(.*)", str(item), re.DOTALL)
        if not match:
            raise ValueError(f"--set needs PART:KEY=VALUE, got {item!r}")
        out.setdefault(match.group(1), {})[match.group(2)] = match.group(3)
    return out


def _apps_split_model(args: argparse.Namespace) -> int:
    """`pc apps split <model.gguf>`: the layers of one AI model over the phones that have room for them."""
    from .app_split import write_split
    from .model_split import download_source, model_app_name, model_apps, phones_from_snapshots, plan_model_split, read_gguf_info

    save, name = bool(args.write or args.deploy), args.name or model_app_name(args.file)
    try:
        # Everything about compose files would be ignored here, so it is refused instead.
        extra = [flag for flag, value in (("--memory", args.memory), ("--scale", args.scale), ("--port", args.port), ("--set", args.set),
                                          ("--skip", args.skip), ("--own-folders", args.own_folders), ("--skip-files", args.skip_files)) if value]
        if extra:
            raise ValueError(f"{', '.join(extra)}: only for compose files, not for models")
        info = read_gguf_info(args.file)
        source = download_source(info, args.sha256) if save else ("", "")
        _load_modules("master")
        cfg = load_config(resolve_config_path(args.config))
        phones = phones_from_snapshots(MasterController(cfg).poll_health(), quarantined=cfg.gateway.quarantined_nodes)
        plan = plan_model_split(info, phones, ctx=args.ctx)
        built = model_apps(plan, name, *source) if save and plan["ok"] else None
        saved = write_split(built, overwrite=args.overwrite) if built else []
    except (OSError, ValueError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 2
        return _print_err(str(exc))
    target = [built["stack"]["name"]] if built and built["stack"] else [name, "--node", plan["head"]["node_id"]] if plan["ok"] else []
    if args.json:
        print(json.dumps({**plan, "name": name, "saved": [str(p) for p in saved]}, indent=2))
    else:
        print("\n".join(plan["explanation"]))
        if saved:
            print(f"\nSaved {len(saved)} profiles to apps/custom/.")
            if not args.deploy:
                print(f"Start it: pc apps deploy {' '.join(target)}")
            print(f"Its login key: pc apps credentials {name}")
        elif plan["ok"]:
            print("\nPreview only. Add --write to save it, or --deploy to save and start it.")
    if not plan["ok"]:
        return 1
    if not args.deploy:
        return 0
    return main([*(["--config", str(args.config)] if getattr(args, "config", None) else []), "apps", "deploy", *target])


def _apps_split(args: argparse.Namespace) -> int:
    """`pc apps split <compose file>`: a whole multi-container app over several phones."""
    if args.file.split("?")[0].lower().endswith(".gguf"):
        return _apps_split_model(args)
    from .app_split import split_compose, write_split
    from .compose_import import MAX_COMPOSE_BYTES, ComposeError, _mem_mb, parse_compose
    from .image_info import inspect_image

    src = Path(args.file).expanduser()
    try:
        with src.open("rb") as fh:
            raw = fh.read(MAX_COMPOSE_BYTES + 1)
        if len(raw) > MAX_COMPOSE_BYTES:
            raise ComposeError(f"the compose file is larger than {MAX_COMPOSE_BYTES // 1024} KB")
        config_path, members = resolve_config_path(args.config), []
        if config_path.is_file():
            _load_modules("master")
            from .model_split import host_addresses
            members = host_addresses(MasterController(load_config(config_path)).cluster_hosts())
        elif args.write or args.deploy:
            raise ValueError("no cluster is set up here yet; the parts need its addresses to keep other devices out")
        plan = split_compose(
            parse_compose(raw.decode("utf-8")), members=members, name=args.name or src.resolve().parent.name, base=src.resolve().parent,
            category=args.category, scale=_part_numbers(args.scale, "--scale"), ports=_part_numbers(args.port, "--port"),
            memory=_part_numbers(args.memory, "--memory", lambda v: _mem_mb(v if v[-1:].isalpha() else v + "m") or 0), skip=tuple(args.skip or ()),
            settings=_part_settings(args.set),
            own_folders=args.own_folders, skip_files=args.skip_files, inspect=None if args.offline else inspect_image)
        saved = write_split(plan, overwrite=args.overwrite, allow_latest=args.allow_latest) if args.write or args.deploy else []
    except (ComposeError, OSError, UnicodeDecodeError, ValueError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 2
        return _print_err(str(exc))
    stack = plan["stack"]["name"]
    if args.json:
        print(json.dumps({"ok": True, **plan, "saved": [str(p) for p in saved]}, indent=2))
    else:
        print(f"{plan['name']}: {len(plan['profiles'])} parts, {plan['total_mb']} MB in total\n")
        for profile in plan["profiles"]:
            ports = ", ".join(str(p["expose"]) for p in profile["ports"]) or "none"
            print(f"  {profile['name']:<34} needs {profile['min_ram_mb']:>5} MB, may use {profile['max_ram_mb']:>5} MB   ports: {ports}")
        for label, lines in (("WARN", plan["warnings"]), ("Note", plan["notes"])):
            for line in lines:
                print(f"{label}: {line}")
        if len(plan["profiles"]) == 1:
            print("\nThis app is one container, so it runs on one phone. One program cannot be cut over several.")
        if saved:
            print(f"\nSaved {len(saved)} profiles to apps/custom/. See where each part goes: pc apps info {stack}")
            if not args.deploy:
                print(f"Start it: pc apps deploy {stack}")
        else:
            print("\nPreview only. Add --write to save it, or --deploy to save and start it.")
    if not args.deploy:
        return 0
    return main(["--config", str(args.config), "apps", "deploy", stack] if getattr(args, "config", None) else ["apps", "deploy", stack])


def _print_err(msg: str) -> int:
    print(f"Error: {msg}", file=sys.stderr)
    return 2


def _print_upgrade_result(res: dict[str, Any]) -> None:
    if res.get("dry_run"):
        move = f": {res['running_version']} -> {res['target_version']}" if res.get("target_version") else ""
        print(f"{res['app']}{move}" + ("" if res.get("changes", True) else " (up to date, nothing to do)"))
        if res.get("needs_confirmation"):
            print(f"  {res['reason']} Needs --allow-major.")
        for i, step in enumerate(res["steps"] if res.get("changes", True) else [], 1):
            print(f"  {i}. {step}")
    elif res.get("ok"):
        print(res.get("message") or f"{res['app']}: done.")
    else:
        print(f"{res['app']}: {res.get('error')}", file=sys.stderr)
    for note in res.get("warnings") or []:
        print(f"  NOTE: {note}", file=sys.stdout if res.get("ok") else sys.stderr)


@_needs("ingress", "master")
def _apps_upgrade(ctrl: MasterController, cfg_path: Path, args: argparse.Namespace) -> int:
    """`pc apps upgrade` and `pc apps rollback`. 0 = done, 1 = failed, 2 = refused, 3 = the old version runs again."""
    from .app_upgrades import DEFAULT_WAIT_SEC

    mgr, as_json, app = ctrl.app_upgrades, bool(args.json), args.name or ""
    how: dict[str, Any] = {
        "dry_run": bool(args.dry_run), "health_timeout_sec": float(args.wait or DEFAULT_WAIT_SEC),
        "ingress_manager": IngressManager(ctrl), "save_config_fn": lambda: save_config(ctrl.config, cfg_path),
        "start_ingress_listener": False,
    }
    if not as_json:
        how["progress"] = lambda text: print(f"  {text} ...", flush=True)

    def code_for(res: dict[str, Any]) -> int:
        return 0 if res.get("ok") else {"rolled_back": 3, "refused": 2}.get(str(res.get("result")), 1)

    try:
        if args.apps_action == "rollback":
            res = mgr.rollback_app(app, **how)
        elif args.all and (app or args.allow_major or args.check):
            print("Error: --all cannot be combined with an app name, --check or --allow-major. Big steps are done one app at a time.",
                  file=sys.stderr)
            return 2
        elif args.all:
            res = mgr.upgrade_all(skip_backup=bool(args.skip_backup), **how)
            if as_json:
                print(json.dumps(res, indent=2))
            else:
                for one in res["apps"]:
                    _print_upgrade_result(one)
                for row in res["skipped"]:
                    print(f"Left out {row['app']}: {row['reason']}")
                if not res["apps"] and not res["skipped"]:
                    print("All apps are up to date.")
            return code_for(next((r for r in res["apps"] if not r.get("ok")), {"ok": True}))
        elif args.check or not app:
            rows = [r for r in mgr.check_deployed_upgrades() if not app or r["app"] == app]
            if app and not rows:
                raise ValueError(f"'{app}' is not deployed. See `pc apps ps`")
            if as_json:
                print(json.dumps({"apps": rows}, indent=2))
                return 0
            shown = [r for r in rows if r["applicable"] or app]
            if not shown:
                print("No container apps are deployed. Debian and Termux apps are updated with their phone.")
                return 0
            print(_fmt_table(["APP", "NODE", "RUNS", "CATALOG", "NOTE"], [
                [r["app"], r["node_id"], r["running_version"] or "?", r["target_version"] or "-",
                 "An upgrade was interrupted" if r.get("interrupted") else "Being upgraded now" if r.get("upgrade_running") else r["reason"]]
                for r in shown]))
            if any(r["update_available"] for r in shown):
                print("Upgrade one: pc apps upgrade <app>. All without big steps: pc apps upgrade --all")
            for err in {r["history_error"] for r in rows if r.get("history_error")}:
                print(err, file=sys.stderr)
            return 0
        else:
            res = mgr.upgrade_app(app, skip_backup=bool(args.skip_backup), allow_major=bool(args.allow_major), **how)
    except (KeyError, ValueError, RuntimeError, OSError) as exc:
        message = str(exc.args[0]) if isinstance(exc, KeyError) and exc.args else str(exc)
        if as_json:
            print(json.dumps({"ok": False, "app": app, "result": "refused", "error": message}, indent=2))
        else:
            print(f"Error: {message}", file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps(res, indent=2))
    else:
        _print_upgrade_result(res)
    return code_for(res)


def _cmd_apps(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(args.config)
    action = getattr(args, "apps_action", None) or "overview"
    if action == "catalog":
        action = "list"
    elif action == "show":
        action = "info"

    if action in {"overview", "list", "search", "categories", "tags"}:
        return _apps_browse(args, action)
    if action == "split":
        return _apps_split(args)

    _load_modules("apps")

    if action == "import":
        from .apps import AppCatalog
        src = Path(args.file)
        if not src.is_file():
            print(f"Error: profile file not found: {src}", file=sys.stderr)
            return 2
        compose_rc = _apps_import_compose(args, src)
        if compose_rc is not None:
            return compose_rc
        if getattr(args, "service", None) or getattr(args, "name", None) or getattr(args, "write", False):
            print("Error: --service, --name and --write are for docker-compose files; profile JSON uses --yes.", file=sys.stderr)
            return 2
        try:
            if src.stat().st_size > MAX_PROFILE_BYTES:
                print(f"Error: profile JSON exceeds {MAX_PROFILE_BYTES // 1024} KB limit.", file=sys.stderr)
                return 2
            with src.open("rb") as pf:
                raw_bytes = pf.read(MAX_PROFILE_BYTES + 1)
        except OSError as exc:
            print(f"Error: cannot read profile file: {exc}", file=sys.stderr)
            return 2
        if len(raw_bytes) > MAX_PROFILE_BYTES:
            print(f"Error: profile JSON exceeds {MAX_PROFILE_BYTES // 1024} KB limit.", file=sys.stderr)
            return 2
        try:
            raw_obj = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(f"Error: invalid JSON profile: {exc}", file=sys.stderr)
            return 2
        catalog = AppCatalog()
        review = catalog.import_profile(raw_obj, overwrite=bool(args.overwrite), dry_run=True)
        if not review.get("valid"):
            if getattr(args, "json", False):
                print(json.dumps(review, indent=2))
            else:
                print("Profile rejected by security validator:", file=sys.stderr)
                for err in review.get("errors") or []:
                    print(f"  - {err}", file=sys.stderr)
            return 2

        confirmed = bool(args.yes)
        if not confirmed:
            if not getattr(args, "json", False):
                print(f"=== Security Review: {review['name']} (Risk: {str(review['risk_level']).upper()}) ===")
                for w in review.get("warnings") or []:
                    print(f"  WARN: {w}")
                cmds = (review.get("summary") or {}).get("commands") or []
                for c in cmds:
                    print(f"  CMD : {c}")
            if sys.stdin.isatty() and not getattr(args, "json", False):
                try:
                    ans = input("Approve and save this custom profile to apps/custom/? [y/N]: ").strip().lower()
                    confirmed = ans in {"y", "yes"}
                except (EOFError, KeyboardInterrupt):
                    confirmed = False
            else:
                if getattr(args, "json", False):
                    print(json.dumps(review, indent=2))
                else:
                    print("\nDry-run review complete. Re-run with `--yes` to confirm and save.")
                return 0

        if not confirmed:
            print("Custom profile import cancelled.")
            return 1
        saved = catalog.import_profile(raw_obj, overwrite=bool(args.overwrite), dry_run=False)
        if getattr(args, "json", False):
            print(json.dumps(saved, indent=2))
            return 0 if saved.get("saved") else 2
        if not saved.get("saved"):
            print("Could not save profile: " + "; ".join(saved.get("errors") or ["unknown error"]), file=sys.stderr)
            return 2
        print(f"Saved custom profile '{saved['name']}' to {saved['path']}.")
        return 0

    if action == "delete-profile":
        from .apps import AppCatalog
        try:
            clean_name = validate_app_name(args.name)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        deleted = AppCatalog().delete_custom_profile(clean_name)
        if getattr(args, "json", False):
            print(json.dumps({"deleted": deleted, "name": clean_name}, indent=2))
        elif deleted:
            print(f"Deleted custom profile '{clean_name}'.")
        else:
            print(f"Custom profile '{clean_name}' not found in apps/custom/.", file=sys.stderr)
        return 0 if deleted else 1

    if action == "check-digests":
        from .storage_guard import check_app_image_digests

        rep = check_app_image_digests(strict=bool(getattr(args, "strict", False)))
        if getattr(args, "json", False):
            print(json.dumps(rep, indent=2))
            return int(rep.get("exit_code", 0))
        print(
            f"App Image Digest Audit: {rep['total_images']} Tier-3 image(s) — "
            f"digest={rep['pinned_digest']}, version={rep['pinned_version']}, "
            f"floating={rep.get('floating_tag', 0)}, latest={rep['mutable_latest']}, untagged={rep['untagged']}"
        )
        rows = [
            [
                str(f.get("app", "?")),
                str(f.get("classification", "?")),
                str(f.get("image", "?")),
            ]
            for f in (rep.get("findings") or [])
            if f.get("classification") not in {"pinned_digest", "pinned_version"}
        ]
        if rows:
            print(_fmt_table(["APP", "STATUS", "IMAGE"], rows))
        for issue in rep["parse_errors"]:
            print(f"Catalog error in {issue['file']}: {issue['error']}", file=sys.stderr)
        if not rows and not rep["parse_errors"]:
            if rep["total_images"]:
                print("All Tier-3 Docker images use pinned version tags or immutable @sha256 digests.")
            else:
                print("This catalog has no Tier-3 Docker images.")
        return int(rep.get("exit_code", 0))

    if action == "check-updates":
        from .pin_updates import check_pin_updates, render_markdown, render_text

        timeout = float(getattr(args, "timeout", 20.0))
        if not 1.0 <= timeout <= 300.0:
            print("Error: --timeout must be between 1 and 300 seconds.", file=sys.stderr)
            return 2
        rep = check_pin_updates(
            github_token=os.environ.get("GITHUB_TOKEN", "").strip() or None,
            timeout=timeout,
            strict=bool(getattr(args, "strict", False)),
        )
        if getattr(args, "json", False):
            print(json.dumps(rep, indent=2))
        elif getattr(args, "markdown", False):
            print(render_markdown(rep))
        else:
            print(render_text(rep))
        return int(rep.get("exit_code", 0))

    if action == "update-pins":
        from .profile_updates import render_text as render_updates
        from .profile_updates import update_pins

        timeout = float(getattr(args, "timeout", 20.0))
        if not 1.0 <= timeout <= 300.0:
            print("Error: --timeout must be between 1 and 300 seconds.", file=sys.stderr)
            return 2
        from .profile_updates import TagCache, default_cache_path

        cache = TagCache(default_cache_path(), ttl_sec=0 if args.refresh else 6 * 3600)
        res = update_pins(apply=bool(args.apply), allow_major=bool(args.allow_major),
                          apps=args.app or None, exclude=args.exclude or (), timeout=timeout, cache=cache)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(render_updates(res))
            if res["applied"]:
                print("Note: if this is your Master's install folder, `pc update` waits until these edits are "
                      "committed or reset. For everyday use, let the weekly profile-updates workflow do this.")
        return 1 if any(u.get("error") for u in res["updates"]) else 0

    if action == "info" and getattr(args, "no_placement", False):
        return _apps_info(None, args.name, as_json=bool(getattr(args, "json", False)))

    # Everything below talks to the phones; the catalog commands above start faster without the Master code.
    _load_modules("allowfrom", "ingress", "master")
    cfg = load_config(cfg_path)
    ctrl = MasterController(cfg)

    if action == "info" or (action == "deploy" and getattr(args, "dry_run", False)):
        return _apps_info(
            ctrl,
            args.name,
            target_node=(getattr(args, "node", "") or None),
            target_tier=getattr(args, "tier", None),
            as_json=bool(getattr(args, "json", False)),
            start_empty=bool(getattr(args, "start_empty", False)),
            config_path=cfg_path,
        )

    if action in {"upgrade", "rollback"}:
        return _apps_upgrade(ctrl, cfg_path, args)

    if action == "credentials":
        try:
            creds = ctrl.apps.get_credentials(args.name)
        except (KeyError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(creds, indent=2))
            return 0
        if not creds["apps"]:
            print(creds["note"])
            return 0
        for entry in creds["apps"]:
            print(f"[{entry['name']}]")
            for env_key, value in entry["credentials"].items():
                print(f"  {env_key}={value}")
        print(f"# {creds['note']}", file=sys.stderr)
        return 0

    if action == "ps":
        svcs = ctrl.apps.list_deployed()
        if getattr(args, "json", False):
            print(json.dumps({"services": svcs}, indent=2))
            return 0
        seen = {(s.get("name"), s.get("node_id")) for s in svcs}
        silent = [(app, str(r["node_id"])) for app, r in sorted(ctrl.apps.load_apps_state(config_path=cfg_path).items())
                  if r.get("node_id") and (app, r["node_id"]) not in seen]
        if not svcs:
            print("No supervised services deployed across online nodes.")
            for app, nid in silent:
                print(f"  {app} belongs to {nid}, which did not report it just now. If that stays so, see `pc status`")
            return 0
        rows = []
        for s in svcs:
            ports_s = ", ".join(
                f"{p.get('proto', 'tcp')}:{p.get('expose') or p.get('internal')}"
                for p in (s.get("ports") or [])
                if isinstance(p, dict)
            ) or "-"
            rows.append([
                str(s.get("name", "?")),
                str(s.get("node_id", "?")),
                str(s.get("adapter", "-")),
                str(s.get("status", "unknown")).upper(),
                str(s.get("restarts", 0)),
                f"{int(s.get('uptime_sec', 0))}s",
                ports_s,
                _fmt_service_allow_from(s),
                "yes" if s.get("thermal_pausable") else "no",
            ])
        print(_fmt_table(["SERVICE", "NODE", "ADAPTER", "STATUS", "RESTARTS", "UPTIME", "PORTS", "ALLOW FROM", "TH-PAUSE"], rows))
        for s in svcs:
            if s.get("status") == "failed":
                print(f"  {s.get('name')} on {s.get('node_id')}: {s.get('last_error') or 'it does not run'}")
            elif int(s.get("restarts") or 0) >= 3 and int(s.get("uptime_sec") or 0) < 60:
                print(f"  {s.get('name')} on {s.get('node_id')} keeps stopping. Its log says why: pc apps logs {s.get('name')}")
        for app, nid in silent:
            print(f"  {app} belongs to {nid}, which did not report it just now. If that stays so, see `pc status`")
        return 0

    if action == "deploy":
        try:
            env_map = _parse_kv_env_list(args.env)
            allow_from = parse_allow_from_args(getattr(args, "allow_from", None))
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        ingress_mgr = IngressManager(ctrl) if not args.no_expose else None
        try:
            res = ctrl.apps.deploy(
                args.name,
                target_node=args.node or None,
                target_tier=args.tier,
                env_overrides=env_map,
                allow_from=allow_from,
                expose=False if args.no_expose else None,
                start_empty=args.start_empty,
                keep_settings=not args.reset_settings,
                ingress_manager=ingress_mgr,
                save_config_fn=lambda: save_config(ctrl.config, cfg_path),
                start_ingress_listener=False,
                config_path=cfg_path,
            )
        except KeyError as exc:
            msg = str(exc).strip("'\"")
            if "not found in catalog" in msg:
                msg = _unknown_profile_message(args.name)
            print(f"Error: {msg}", file=sys.stderr)
            return 2
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        from .app_browser import summarize_deploy

        master = next((n for n in ctrl.config.nodes if n.role == "master"), None)
        out_lines, warn_lines = summarize_deploy(res, master.host if master is not None else "")
        for line in out_lines:
            print(line)
        guard_sources = [res] + [s for s in res.get("services") or [] if isinstance(s, dict)]
        for entry in guard_sources:
            for line in _fmt_guard_lines(entry.get("port_guards")):
                print(f"  {line}")
        if any(entry.get("ingress_routes") for entry in guard_sources):
            print("  (Master ports are served while `pc dashboard` or `pc ingress serve` runs.)")
        for w in warn_lines:
            print(f"  WARN: {w}" if res.get("ok") or res.get("type") == "stack" else w, file=sys.stderr)
        if not args.no_wait:
            sys.stdout.flush()
            good, bad = ctrl.apps.first_look(res)
            for line in good:
                print(f"  Check:  {line}.")
            for line in bad:
                print(f"  WARN: {line}.", file=sys.stderr)
        return 0 if res.get("ok") else 1

    if action in {"start", "stop", "restart", "remove"}:
        ingress_mgr = IngressManager(ctrl) if action == "remove" else None
        try:
            res = ctrl.apps.service_action(
                args.name,
                action,
                node_id=args.node or None,
                purge_data=bool(getattr(args, "purge_data", False)),
                ingress_manager=ingress_mgr,
                save_config_fn=lambda: save_config(ctrl.config, cfg_path),
                config_path=cfg_path,
            )
        except (KeyError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        elif res.get("ok"):
            print(f"Action '{action}' succeeded for '{args.name}' on {res.get('node_id')}.")
            for note in res.get("notes") or []:
                print(f"  {note}")
        else:
            print(f"Action '{action}' failed for '{args.name}': {res.get('error')}", file=sys.stderr)
        return 0 if res.get("ok") else 1

    if action == "logs":
        try:
            res = ctrl.apps.service_logs(args.name, node_id=args.node or None, tail=int(args.tail))
        except (KeyError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        if not res.get("ok"):
            print(f"Could not fetch logs for '{args.name}': {res.get('error')}", file=sys.stderr)
            return 1
        print(res.get("logs") or "(no log output yet)", end="" if str(res.get("logs") or "").endswith("\n") else "\n")
        return 0

    if action == "backup":
        try:
            rec = ctrl.apps.backup_app(
                str(getattr(args, "name", "") or ""),
                node_id=(str(getattr(args, "node", "") or "") or None),
                config_path=cfg_path,
            )
        except (KeyError, ValueError, OSError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if getattr(args, "json", False):
            print(json.dumps(rec, indent=2))
            return 0
        print(f"Created profile snapshot: {rec['snapshot_id']} (target={rec['backup_target']})")
        if rec.get("running_profiles"):
            print(f"  Profiles : {', '.join(rec['running_profiles'])}")
        for loc in rec.get("locations") or []:
            print(f"  Saved at : {loc}")
        for w in rec.get("warnings") or []:
            print(f"  WARN     : {w}", file=sys.stderr)
        return 0

    if action == "backups":
        snaps = ctrl.apps.list_backups(config_path=cfg_path)
        if getattr(args, "json", False):
            print(json.dumps({"snapshots": snaps, "count": len(snaps)}, indent=2))
            return 0
        if not snaps:
            print("No Profile Vault snapshots recorded yet. Run `pc apps backup` to create one.")
            return 0
        rows = [
            [
                str(s.get("snapshot_id", "?")),
                str(s.get("backup_target", "?")),
                f"{s.get('from_ref') or '-'} -> {s.get('to_ref') or '-'}",
                ", ".join(s.get("running_profiles") or [])[:32] or "-",
                str(len(s.get("locations") or [])),
            ]
            for s in snaps
        ]
        print(_fmt_table(["SNAPSHOT ID", "TARGET", "REFS", "PROFILES", "COPIES"], rows))
        return 0

    if action == "restore":
        try:
            res = ctrl.apps.restore_backup(
                args.snapshot_id,
                source=str(getattr(args, "source", "auto") or "auto"),
                restore_master=not bool(getattr(args, "workers_only", False)),
                restore_workers=not bool(getattr(args, "master_only", False)),
                node_ids=list(getattr(args, "node", None) or []) or None,
                config_path=cfg_path,
            )
        except (KeyError, ValueError, OSError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        print(f"Restore '{res['snapshot_id']}' ({'OK' if res.get('ok') else 'PARTIAL/ERROR'})")
        if res.get("master"):
            print(f"  Master : {res['master']}")
        for nid, wres in (res.get("workers") or {}).items():
            print(f"  {nid:7s}: {'OK' if wres.get('restored') else wres.get('error', 'FAILED')}")
        return 0 if res.get("ok") else 1

    if action == "move":
        ingress_mgr = IngressManager(ctrl)
        given = _parse_kv_env_list(args.env)
        try:
            rec = ctrl.apps.load_apps_state(config_path=cfg_path).get(args.name) or {}
            lost = [] if args.finish or args.cancel else [n for n in rec.get("private_env") or [] if n not in given]
            if lost:
                print(f"Note: only {rec.get('node_id')} knows the values you gave for {', '.join(lost)}. The new copy runs without them "
                      f"until you give them again with --env.", file=sys.stderr)
            res = ctrl.apps.move_app(
                args.name,
                from_node=str(getattr(args, "from_node", "") or "") or None,
                target_node=str(getattr(args, "to", "") or "") or None,
                target_tier=getattr(args, "tier", None),
                dry_run=bool(getattr(args, "dry_run", False)),
                purge_source=bool(getattr(args, "purge_source", False)),
                prepare=args.prepare,
                finish=args.finish,
                cancel=args.cancel,
                env_overrides=given,
                config_path=cfg_path,
                ingress_manager=ingress_mgr,
                save_config_fn=lambda: save_config(ctrl.config, cfg_path),
            )
        except (KeyError, ValueError, RuntimeError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        if not res.get("ok"):
            print(f"Move of '{args.name}' stopped during {res.get('phase', 'setup')}. {res.get('error')}", file=sys.stderr)
            return 1
        if res.get("phase") == "prepared":
            print(f"Staged '{res['app']}' stopped on {res['to_node']}. Restore the app data and quiesce the source if needed, "
                  f"then run pc apps move {res['app']} --finish.")
            return 0
        if res.get("phase") in {"cancelled", "would_cancel"}:
            verb = "Would cancel" if res.get("dry_run") else "Cancelled"
            print(f"{verb} the staged move of '{res['app']}' to {res['to_node']}. Source: {res['from_node']}.")
            return 0
        verb = "Would move" if res.get("dry_run") else "Moved"
        print(
            f"{verb} '{res['app']}' from {res['from_node']} -> {res['to_node']} "
            f"({res.get('adapter', '-')}: {res.get('placement_reason', '')})."
        )
        if res.get("dry_run") and res.get("requires_restore"):
            print("This profile requires --prepare, an application-data restore, and --finish.")
        return 0

    if action == "audit":
        rep = ctrl.apps.audit_containers(config_path=cfg_path)
        managed_flagged = int(rep.get("managed_flagged_count", rep.get("flagged_count", 0)))
        ext_count = int(rep.get("external_count", 0))
        if getattr(args, "json", False):
            print(json.dumps(rep, indent=2))
            return 0 if managed_flagged == 0 else 1
        print(
            f"Container Security Audit: {rep['containers_checked']} container(s) checked, "
            f"{managed_flagged} managed flagged, {ext_count} external (unmanaged)."
        )
        rows: list[list[str]] = []
        for nd in rep.get("nodes") or []:
            nid = str(nd.get("node_id", "?"))
            for c in nd.get("containers") or []:
                issues = ", ".join(c.get("issues") or []) or "OK"
                if c.get("managed_by_phonecluster") is False:
                    posture = "EXTERNAL"
                else:
                    posture = "HARDENED" if c.get("hardened") else "WARN"
                rows.append([
                    nid,
                    str(c.get("name", "?")),
                    str(c.get("status", "-")),
                    posture,
                    issues[:60],
                ])
        if rows:
            print(_fmt_table(["NODE", "CONTAINER", "STATUS", "POSTURE", "FINDINGS"], rows))
        return 0 if managed_flagged == 0 else 1

    if action == "scaffold":
        from .scaffold import scaffold_custom_profile

        parsed_mounts: list[dict[str, Any]] | None = None
        raw_mounts = list(getattr(args, "mount", None) or [])
        if raw_mounts:
            parsed_mounts = []
            for spec in raw_mounts:
                parts = str(spec).split(":")
                if len(parts) < 2:
                    print(f"Error: --mount must be subpath:/container[:ro] (got {spec!r})", file=sys.stderr)
                    return 2
                entry: dict[str, Any] = {"subpath": parts[0].strip(), "container": parts[1].strip()}
                if len(parts) >= 3 and parts[2].strip().lower() == "ro":
                    entry["read_only"] = True
                parsed_mounts.append(entry)
        parsed_env: dict[str, str] = {}
        for item in list(getattr(args, "env", None) or []):
            if "=" not in str(item):
                print(f"Error: --env must be KEY=VALUE (got {item!r})", file=sys.stderr)
                return 2
            ek, ev = str(item).split("=", 1)
            parsed_env[ek.strip()] = ev
        try:
            res = scaffold_custom_profile(
                args.name,
                image=args.image,
                internal_port=int(getattr(args, "internal_port", 8080)),
                expose_port=getattr(args, "port", None),
                proto=str(getattr(args, "proto", "tcp") or "tcp"),
                category=str(getattr(args, "category", DEFAULT_CATEGORY) or DEFAULT_CATEGORY),
                description=str(getattr(args, "description", "") or ""),
                min_ram_mb=int(getattr(args, "min_ram", 128)),
                max_ram_mb=int(getattr(args, "max_ram", 512)),
                thermal_pausable=bool(getattr(args, "thermal_pausable", False)),
                mounts=parsed_mounts,
                env_defaults=parsed_env or None,
                tier2_exec=str(getattr(args, "tier2_exec", "") or ""),
                write=not bool(getattr(args, "dry_run", False)),
                overwrite=bool(getattr(args, "overwrite", False)),
            )
        except (ValueError, FileExistsError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0
        verb = "Previewed" if getattr(args, "dry_run", False) else "Scaffolded"
        print(f"{verb} custom profile '{args.name}' -> {res['path']} (port={res['port']})")
        for w in (res.get("security") or {}).get("warnings") or []:
            print(f"  WARN: {w}")
        return 0

    print(f"Unknown apps action: {action}", file=sys.stderr)
    return 2


@_needs("master")
def _cmd_auto_update(args: argparse.Namespace) -> int:
    from .autoupdate import AutoUpdateEngine

    cfg_path = resolve_config_path(args.config).resolve()
    action = getattr(args, "au_action", None) or "status"

    if action == "install-timer":
        script = REPO_ROOT / "scripts" / "install_autoupdate_timer.sh"
        if not script.is_file():
            print(f"Error: installer script not found: {script}", file=sys.stderr)
            return 1
        cmd = ["bash", str(script), "--config", str(cfg_path)]
        if getattr(args, "system", False):
            cmd.append("--system")
        if getattr(args, "user_account", ""):
            cmd.extend(["--user-account", str(args.user_account)])
        if getattr(args, "schedule", ""):
            cmd.extend(["--schedule", str(args.schedule)])
        if getattr(args, "dry_run", False):
            cmd.append("--dry-run")
        return subprocess.call(cmd, cwd=str(REPO_ROOT))

    cfg = load_config(cfg_path)
    ctrl = MasterController(cfg)
    engine = AutoUpdateEngine(ctrl, config_path=cfg_path, repo_root=REPO_ROOT)

    if action == "status":
        st = engine.status()
        if getattr(args, "json", False):
            print(json.dumps(st, indent=2))
            return 0
        c = st["config"]
        s = st["state"]
        print(f"Zero-Trust Auto-Update : {'ENABLED' if c['enabled'] else 'DISABLED (opt-in)'}")
        print(f"  Schedule / Window    : {c['schedule']} ({c['maintenance_window'] or 'anytime'}) [in_window={st['in_maintenance_window']}]")
        print(f"  Signed Tags Required : {c['require_signed_tags']} (allowed_signers={c['allowed_signers_file'] or 'GPG keyring'})")
        print(f"  Current / Floor      : {s.get('current_version')} (min_allowed={s.get('min_allowed_version')})")
        print(f"  Canary Node          : {c['canary_node'] or 'auto (first online pinned worker)'}")
        print(f"  Backup Save Target   : {c['backup_target']}")
        print(f"  Master Backup Dir    : {c['master_backup_dir']}")
        print(f"  Worker Backup Dir    : {c['worker_backup_dir']}")
        if c["backup_target"] == "storage_node":
            print(f"  Storage Node         : {c['backup_storage_node']}")
        enc_txt = (
            f"ON (AES-256-CBC+HMAC-SHA256, key={c.get('backup_key_file') or 'unset'})"
            if c.get("encrypt_backups")
            else "off (opt-in)"
        )
        print(f"  Vault Encryption     : {enc_txt}")
        print(f"  Snapshots Recorded   : {st['snapshots_count']}")
        if s.get("blocked_refs"):
            print(f"  Blocked Refs         : {', '.join(s['blocked_refs'])}")
        if s.get("last_run"):
            lr = s["last_run"]
            print(f"  Last Run             : {lr.get('status')} ({lr.get('message', '')})")
        return 0

    if action == "config":
        updates: dict[str, Any] = {}
        if getattr(args, "enable", False):
            updates["enabled"] = True
        elif getattr(args, "disable", False):
            updates["enabled"] = False
        if getattr(args, "schedule", None):
            updates["schedule"] = args.schedule
        if getattr(args, "window", None) is not None:
            updates["maintenance_window"] = args.window
        if getattr(args, "require_signed_tags", None) is not None:
            updates["require_signed_tags"] = bool(args.require_signed_tags)
        if getattr(args, "allowed_signers", None) is not None:
            updates["allowed_signers_file"] = args.allowed_signers
        if getattr(args, "remote_url", None):
            updates["allowed_remote_url"] = args.remote_url
        if getattr(args, "canary_node", None) is not None:
            updates["canary_node"] = args.canary_node
        if getattr(args, "backup_target", None):
            updates["backup_target"] = args.backup_target
        if getattr(args, "master_backup_dir", None):
            updates["master_backup_dir"] = args.master_backup_dir
        if getattr(args, "worker_backup_dir", None):
            updates["worker_backup_dir"] = args.worker_backup_dir
        if getattr(args, "backup_storage_node", None) is not None:
            updates["backup_storage_node"] = args.backup_storage_node
        if getattr(args, "backup_app_data", None) is not None:
            updates["backup_app_data"] = bool(args.backup_app_data)
        if getattr(args, "max_app_backup_mb", None) is not None:
            updates["max_app_backup_mb"] = int(args.max_app_backup_mb)
        if getattr(args, "keep_backups", None) is not None:
            updates["keep_backups"] = int(args.keep_backups)
        if getattr(args, "min_free_disk_mb", None) is not None:
            updates["min_free_disk_mb"] = int(args.min_free_disk_mb)
        if getattr(args, "health_timeout", None) is not None:
            updates["health_timeout_sec"] = int(args.health_timeout)
        if getattr(args, "defer_active_jobs", None) is not None:
            updates["defer_if_active_jobs"] = bool(args.defer_active_jobs)
        if getattr(args, "verify_profiles", None) is not None:
            updates["verify_profiles_after_update"] = bool(args.verify_profiles)
        if getattr(args, "rollback_on_failure", None) is not None:
            updates["rollback_on_health_failure"] = bool(args.rollback_on_failure)
        if getattr(args, "encrypt_backups", None) is not None:
            updates["encrypt_backups"] = bool(args.encrypt_backups)
        if getattr(args, "backup_key_file", None) is not None:
            updates["backup_key_file"] = str(args.backup_key_file)
        if getattr(args, "node_backup_dir", None):
            nbd: dict[str, str] = {}
            for item in args.node_backup_dir:
                if "=" not in item:
                    print(f"Error: --node-backup-dir expects NODE_ID=PATH (got {item!r})", file=sys.stderr)
                    return 2
                nid, bpath = item.split("=", 1)
                nbd[nid.strip()] = bpath.strip()
            updates["node_backup_dirs"] = nbd
        try:
            saved = engine.update_config(updates)
        except (KeyError, ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps({"ok": True, "auto_update": saved}, indent=2))
            return 0
        print("Saved auto_update configuration to", cfg_path)
        print(f"  enabled={saved['enabled']}  backup_target={saved['backup_target']}  master_dir={saved['master_backup_dir']}")
        return 0

    if action == "run":
        try:
            res = engine.run(
                trigger=str(getattr(args, "trigger", "manual") or "manual"),
                target_ref=str(getattr(args, "ref", "") or ""),
                dry_run=bool(getattr(args, "dry_run", False)),
                force=bool(getattr(args, "force", False)),
                skip_fetch=bool(getattr(args, "skip_fetch", False)),
            )
        except (KeyError, ValueError, OSError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Auto-Update [{res.get('status')}]: {res.get('message', '')}")
            if res.get("snapshot_id"):
                print(f"  Snapshot : {res['snapshot_id']}")
            if res.get("updated_nodes"):
                print(f"  Workers  : {', '.join(res['updated_nodes'])}")
        return 0 if res.get("ok") else 1

    if action == "rollback":
        try:
            res = engine.rollback(
                snapshot_id=str(getattr(args, "snapshot", "") or ""),
                to_ref=str(getattr(args, "to_ref", "") or ""),
                restore_state=bool(getattr(args, "restore_state", False)),
            )
        except (KeyError, ValueError, OSError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Rollback [{res.get('status')}] -> {res.get('to_ref')} (ok={res.get('ok')})")
        return 0 if res.get("ok") else 1

    if action == "backups":
        sub_act = str(getattr(args, "backups_action", "") or "").strip().lower()
        if sub_act == "init-key":
            from .state_vault import init_vault_keyfile

            key_dest = str(getattr(args, "key_path", "") or "").strip()
            if not key_dest:
                print("Error: `pc auto-update backups init-key <external-path>` requires an absolute path.", file=sys.stderr)
                return 2
            try:
                created_path = init_vault_keyfile(
                    key_dest,
                    repo_root=REPO_ROOT,
                    overwrite=bool(getattr(args, "overwrite", False)),
                )
            except (ValueError, FileExistsError, OSError) as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            if getattr(args, "enable_encryption", False):
                try:
                    engine.update_config({"encrypt_backups": True, "backup_key_file": str(created_path)})
                except (ValueError, OSError) as exc:
                    print(f"Error enabling encryption in cluster.json: {exc}", file=sys.stderr)
                    return 2
            if getattr(args, "json", False):
                print(json.dumps({"ok": True, "key_path": str(created_path), "mode": "0600"}, indent=2))
                return 0
            print(f"Created 32-byte Profile Vault encryption keyfile (mode 0600): {created_path}")
            if not getattr(args, "enable_encryption", False):
                print(
                    f"Enable encrypted backups with:\n"
                    f"  pc auto-update config --encrypt-backups --backup-key-file {shlex.quote(str(created_path))}"
                )
            return 0
        if sub_act and sub_act != "list":
            print(f"Error: unknown backups sub-action '{sub_act}' (expected 'list' or 'init-key <path>')", file=sys.stderr)
            return 2

        snaps = engine.vault.list_snapshots()
        if getattr(args, "json", False):
            print(json.dumps({"snapshots": snaps, "count": len(snaps)}, indent=2))
            return 0
        if not snaps:
            print("No Profile Vault snapshots recorded yet.")
            return 0
        rows = [
            [
                str(s.get("snapshot_id", "?")),
                str(s.get("backup_target", "?")),
                f"{s.get('from_ref') or '-'} -> {s.get('to_ref') or '-'}",
                ", ".join(s.get("running_profiles") or [])[:32] or "-",
                str(len(s.get("locations") or [])),
            ]
            for s in snaps
        ]
        print(_fmt_table(["SNAPSHOT ID", "TARGET", "REFS", "PROFILES", "COPIES"], rows))
        return 0

    if action == "restore":
        try:
            res = engine.vault.restore_snapshot(
                args.snapshot_id,
                source=str(getattr(args, "source", "auto") or "auto"),
                restore_master=not bool(getattr(args, "workers_only", False)),
                restore_workers=not bool(getattr(args, "master_only", False)),
                node_ids=list(getattr(args, "node", None) or []) or None,
            )
        except (KeyError, ValueError, OSError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Restore '{res['snapshot_id']}' ({'OK' if res.get('ok') else 'PARTIAL/ERROR'})")
        return 0 if res.get("ok") else 1

    if action == "probe-backup":
        try:
            res = engine.vault.probe_location(
                args.path,
                role=str(getattr(args, "role", "master") or "master"),
                node_id=str(getattr(args, "node", "") or ""),
            )
        except (KeyError, ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0 if res.get("valid") else 1
        if res.get("valid"):
            print(
                f"VALID: {res.get('resolved_path')} (writable={res.get('writable')}, "
                f"free={res.get('free_mb')} MB / {res.get('total_mb')} MB)"
            )
            if res.get("warning"):
                print(f"  WARN: {res['warning']}")
            return 0
        print(f"INVALID: {res.get('error')}", file=sys.stderr)
        return 1

    if action == "unblock":
        res = engine.unblock_ref(args.ref)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Unblocked '{args.ref}' (removed={res['removed']}).")
        return 0

    print(f"Unknown auto-update action: {action}", file=sys.stderr)
    return 2


@_needs("allowfrom", "ingress", "master")
def _cmd_expose(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    ctrl = MasterController(cfg)
    raw_target = str(args.target or "").strip()
    if ":" not in raw_target:
        print("Error: target must be formatted as <node_id>:<target_port> (e.g. node1:25565).", file=sys.stderr)
        return 2
    node_id, port_str = raw_target.rsplit(":", 1)
    try:
        target_port = int(port_str)
        allow_from = parse_allow_from_args(getattr(args, "allow_from", None)) or []
        route = IngressRouteConfig.from_dict(
            {
                "listen_port": int(args.listen_port),
                "target_node": node_id.strip(),
                "target_port": target_port,
                "proto": str(args.proto or "tcp").lower(),
                "bind_host": str(args.bind or "0.0.0.0").strip(),
                "app_name": str(args.app or "").strip(),
                "max_connections": int(args.max_conn),
                "max_sessions": int(args.max_sessions),
                "idle_timeout_sec": float(args.idle_timeout),
                "enabled": True,
                "tls": bool(getattr(args, "tls", False)),
                "allow_from": allow_from,
            }
        )
    except (ValueError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    mgr = IngressManager(ctrl)
    try:
        info = mgr.expose(
            route,
            start_listener=bool(args.serve),
            save_fn=lambda: save_config(ctrl.config, cfg_path),
        )
    except (KeyError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if getattr(args, "json", False) and not args.serve:
        print(json.dumps(info, indent=2))
        return 0
    print(
        f"Exposed {str(info['proto']).upper()} {info['bind_host']}:{info['listen_port']} -> "
        f"{info['target_node']} ({info['target_host']}:{info['target_port']}), "
        f"allowed sources: {format_allow_from(info.get('allow_from'))}"
    )
    if args.serve:
        print("Master Ingress listener running in foreground. Press Ctrl+C to stop.")
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            print("\nStopping Master Ingress listener...")
        finally:
            mgr.stop_all()
    else:
        print("Saved route to cluster.json. Keep `pc dashboard` or `pc ingress serve` running on Master to forward traffic.")
    return 0


@_needs("ingress", "master")
def _cmd_unexpose(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    ctrl = MasterController(cfg)
    mgr = IngressManager(ctrl)
    removed = mgr.unexpose(
        int(args.listen_port),
        proto=str(args.proto or "tcp").lower(),
        save_fn=lambda: save_config(ctrl.config, cfg_path),
    )
    if getattr(args, "json", False):
        print(json.dumps({"removed": removed, "listen_port": int(args.listen_port), "proto": args.proto}, indent=2))
        return 0 if removed else 1
    if removed:
        print(f"Removed ingress route {str(args.proto).upper()}:{args.listen_port} from {cfg_path}.")
        return 0
    print(f"No ingress route found for {str(args.proto).upper()}:{args.listen_port}.", file=sys.stderr)
    return 1


@_needs("allowfrom", "discovery", "ingress", "master")
def _cmd_ingress(args: argparse.Namespace) -> int:
    action = str(getattr(args, "ingress_action", None) or getattr(args, "action", None) or "list").lower()
    if action == "tls":
        from .tls_ca import LocalCAError, get_ca_trust_info, init_local_cluster_ca

        tls_sub = str(getattr(args, "ingress_tls_action", None) or "trust-info").lower()
        ca_dir = Path(args.ca_dir).expanduser() if getattr(args, "ca_dir", "") else None
        if tls_sub == "init":
            cfg_obj = None
            try:
                cfg_obj = load_config(resolve_config_path(args.config))
            except FileNotFoundError:
                cfg_obj = None
            try:
                res = init_local_cluster_ca(
                    config=cfg_obj,
                    ca_dir=ca_dir,
                    extra_sans=list(getattr(args, "san", None) or []),
                    common_name=str(getattr(args, "cn", "PhoneCluster Local CA") or "PhoneCluster Local CA"),
                    valid_days=int(getattr(args, "days", 825)),
                    force=bool(getattr(args, "force", False)),
                )
            except (LocalCAError, ValueError, OSError) as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            if getattr(args, "json", False):
                print(json.dumps(res, indent=2))
                return 0
            verb = "Created" if res.get("created") else "Loaded"
            print(f"{verb} Local Cluster CA in {res['ca_dir']}")
            print(f"  CA Cert      : {res['ca_cert_path']}")
            print(f"  CA SHA-256   : {res['ca_fingerprint_display']}")
            print(f"  Server Cert  : {res['server_cert_path']}")
            print(f"  SANs         : {', '.join(res.get('sans') or [])}")
            print("Run `pc ingress tls trust-info` for OS certificate trust commands.")
            return 0
        info = get_ca_trust_info(ca_dir=ca_dir)
        if getattr(args, "json", False):
            print(json.dumps(info, indent=2))
            return 0
        if not info.get("initialized"):
            print(f"Local Cluster CA not initialized yet in {info['ca_dir']}.")
            print("Initialize it with: pc ingress tls init")
            return 1
        print(f"Local Cluster CA ({info['ca_cert_path']})")
        print(f"  SHA-256 : {info.get('ca_fingerprint_display') or info.get('ca_fingerprint_sha256')}")
        if info.get("sans"):
            print(f"  SANs    : {', '.join(info['sans'])}")
        for os_name, cmd in (info.get("instructions") or {}).items():
            print(f"\n[{os_name.upper()}]\n  {cmd}")
        return 0

    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    if action == "export-caddy":
        from .tls_ca import export_caddyfile

        ca_dir = Path(args.ca_dir).expanduser() if getattr(args, "ca_dir", "") else None
        domain = str(getattr(args, "domain", "phonecluster.local") or "phonecluster.local")
        caddy_txt = export_caddyfile(cfg, ca_dir=ca_dir, host_domain=domain)
        out_file = str(getattr(args, "output", "") or "").strip()
        if out_file:
            out_p = Path(out_file).expanduser()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(caddy_txt, encoding="utf-8")
        if getattr(args, "json", False):
            print(json.dumps({"domain": domain, "output": out_file or None, "caddyfile": caddy_txt}, indent=2))
            return 0
        if out_file:
            print(f"Wrote Caddyfile to {out_file}")
        else:
            print(caddy_txt, end="" if caddy_txt.endswith("\n") else "\n")
        return 0

    ctrl = MasterController(cfg)
    mgr = IngressManager(ctrl)
    if action == "dns-rewrites":
        from .discovery import detect_local_ip
        from .ingress_hostname import HostnameRoute, build_adguard_dns_rewrites, build_avahi_service_commands

        master_ip = str(getattr(args, "master_ip", "") or detect_local_ip())
        h_objs = [HostnameRoute.from_dict(r) for r in (getattr(cfg, "hostname_routes", []) or []) if isinstance(r, dict)]
        rewrites = build_adguard_dns_rewrites(h_objs, master_ip)
        avahi_cmds = build_avahi_service_commands(h_objs, master_ip)
        if getattr(args, "json", False):
            print(json.dumps({"master_ip": master_ip, "adguard_rewrites": rewrites, "avahi_commands": avahi_cmds}, indent=2))
            return 0
        for row in rewrites:
            print(f"{row['domain']} -> {row['answer']}")
        if not rewrites:
            print("No hostname routes configured yet.")
        return 0
    if action == "portless-docs":
        from .ingress_hostname import render_portless_redirect_docs

        port = int(getattr(cfg, "hostname_https_port", 9443) or 9443)
        print(render_portless_redirect_docs(listen_port=port))
        return 0
    if action == "hostname-add":
        from .ingress_hostname import suggest_route_hostname

        node_id, sep, port_str = str(args.target or "").rpartition(":")
        if not sep or not node_id or not port_str.isdigit():
            print("Error: target must be <node_id>:<port>", file=sys.stderr)
            return 2
        node = cfg.get_node(node_id)
        t_host = ctrl.transport.data_host(node) or node.host
        dom = str(getattr(cfg, "cluster_domain", "home.arpa") or "home.arpa")
        hname = str(getattr(args, "hostname", "") or "").strip() or suggest_route_hostname(str(args.app), domain=dom)
        route_dict = {
            "hostname": hname,
            "app_name": str(args.app),
            "target_host": t_host,
            "target_port": int(port_str),
            "require_cluster_login": bool(getattr(args, "require_cluster_login", False)),
            "allow_from": parse_allow_from_args(getattr(args, "allow_from", None)) or [],
        }
        out = mgr.register_hostname_route(route_dict, save_fn=lambda: save_config(ctrl.config, cfg_path))
        if getattr(args, "json", False):
            print(json.dumps(out, indent=2))
        else:
            h_port = int(getattr(cfg, "hostname_https_port", 9443) or 9443)
            print(f"Registered https://{out['hostname']}:{h_port} -> {t_host}:{port_str}")
            if out.get("warning"):
                print(f"Warning: {out['warning']}", file=sys.stderr)
        return 0
    if action == "hostname-rm":
        removed = mgr.unregister_hostname_route(str(args.hostname), save_fn=lambda: save_config(ctrl.config, cfg_path))
        if getattr(args, "json", False):
            print(json.dumps({"removed": removed, "hostname": args.hostname}, indent=2))
        else:
            print(f"{'Removed' if removed else 'Not found'}: {args.hostname}")
        return 0 if removed else 1
    if action == "hostname-list":
        rows = mgr.list_hostname_routes()
        if getattr(args, "json", False):
            print(json.dumps({"routes": rows}, indent=2))
        else:
            for r in rows:
                print(f"{r.get('url')} -> {r.get('target_host')}:{r.get('target_port')} (app={r.get('app_name')}, login={r.get('require_cluster_login')})")
            if not rows:
                print("No hostname routes configured.")
        return 0

    if action == "serve":
        mgr.start_configured_routes()
        routes = mgr.list_routes()
        if not routes:
            print("No configured ingress routes in cluster.json. Add one with `pc expose <port> <node>:<port>`.")
        else:
            for r in routes:
                st = "ACTIVE" if r.get("running") else f"ERR ({r.get('last_error') or 'stopped'})"
                tls_lbl = " [TLS]" if r.get("tls") else ""
                allow_lbl = f" [only {format_allow_from(r.get('allow_from'))}]" if r.get("allow_from") else ""
                print(
                    f"  {str(r['proto']).upper():3s} {r['bind_host']}:{r['listen_port']}{tls_lbl}{allow_lbl} -> "
                    f"{r['target_node']} ({r['target_host']}:{r['target_port']}) [{st}]"
                )
        print("Master Dynamic TCP/UDP Ingress Router running. Press Ctrl+C to stop.")
        from .config import ConfigAutoReloader

        reloader = ConfigAutoReloader(ctrl, cfg_path, on_reload=lambda _cfg: mgr.sync_with_config())
        try:
            while True:
                time.sleep(1.0)
                reloader.check_and_reload()
        except KeyboardInterrupt:
            print("\nStopping Master Ingress Router...")
        finally:
            mgr.stop_all()
        return 0

    routes = mgr.list_routes()
    if getattr(args, "json", False):
        print(json.dumps({"routes": routes}, indent=2))
        return 0
    if not routes:
        print("No ingress routes configured. Expose an app with: pc expose 25565 node1:25565 --proto tcp")
        return 0
    rows = [
        [
            str(r["proto"]).upper(),
            f"{r['bind_host']}:{r['listen_port']}",
            "TLS" if r.get("tls") else "plain",
            f"{r['target_node']} ({r['target_host'] or '?'}:{r['target_port']})",
            r["app_name"] or "-",
            format_allow_from(r.get("allow_from"))
            + (f" (denied {r['denied_connections']})" if r.get("denied_connections") else ""),
            f"conn={r['max_connections']} sess={r['max_sessions']} idle={r['idle_timeout_sec']}s",
            "ON" if r["enabled"] else "OFF",
        ]
        for r in routes
    ]
    print(_fmt_table(["PROTO", "MASTER LISTEN", "TLS", "CLUSTER TARGET", "APP", "ALLOW FROM", "LIMITS", "ENABLED"], rows))
    return 0


def _serial_bridge_ports() -> list[int]:
    """Ports of the configured serial bridges (opened in the USB isolation firewall)."""
    from .serial_bridge import load_bridges

    try:
        return [b.port for b in load_bridges()]
    except (OSError, ValueError):
        return []


def _cmd_serial_bridge(args: argparse.Namespace) -> int:
    """`pc serial-bridge`: share USB serial adapters (Zigbee, Z-Wave, LoRa) with apps on the phones."""
    import logging as _logging
    import threading as _threading

    from . import serial_bridge as sb

    action = getattr(args, "sb_action", None) or "list"
    as_json = bool(getattr(args, "json", False))
    try:
        if action == "list":
            adapters = sb.list_adapters()
            bridges = sb.load_bridges()
            if as_json:
                print(json.dumps({"adapters": adapters, "bridges": [b.__dict__ for b in bridges]}, indent=2))
                return 0
            print("USB serial adapters on this machine:")
            for a in adapters or [None]:
                print("  none found" if a is None else f"  {a['tty']:<14} {a['by_id'] or '(no stable by-id name)'}")
            print("Serial bridges:")
            if not bridges:
                print("  none. Add one: pc serial-bridge add zigbee <by-id path> [--port 6638]")
            live = sb.read_status()
            for b in bridges:
                state = "plugged in" if sb.resolve_device(b.device) else "NOT plugged in"
                extra = f", also allows {', '.join(b.allow)}" if b.allow else ""
                print(f"  {b.name:<12} {b.device} -> tcp port {b.port} ({b.baud} baud{', RTS/CTS' if b.rtscts else ''}; {state}{extra})")
                st = live["bridges"].get(b.name) or {}
                if not live["running"]:
                    print("      bridge service: not running (pc serial-bridge service --apply)")
                elif st.get("client"):
                    print(f"      in use by {st['client']}; {st.get('bytes_to_serial', 0)} B to the radio, {st.get('bytes_to_client', 0)} B back")
                else:
                    print(f"      {st.get('state') or 'starting'}, no app connected"
                          + (f"; last refused {st['last_refused']}" if st.get("last_refused") else ""))
            return 0

        if action == "add":
            device = sb.normalize_device(args.device)
            new = sb.add_bridge({"name": args.name, "device": device, "port": args.port, "baud": args.baud,
                                 "rtscts": bool(args.rtscts), "bind": args.bind, "allow": args.allow})
            if new.device != device:
                print(f"Using the stable name {new.device} for {device} (tty numbers change between plug-ins).")
            path = sb.default_state_file()
            if as_json:
                print(json.dumps({"saved": str(path), "bridge": new.__dict__}, indent=2))
                return 0
            print(f"Saved bridge '{new.name}': {new.device} -> tcp port {new.port} ({path}).")
            print("A running bridge service starts it within a few seconds. Not running yet? pc serial-bridge service --apply")
            print(f"Then point the app at the Master: Zigbee2MQTT tcp://<master-ip>:{new.port}, Home Assistant ZHA socket://<master-ip>:{new.port}")
            print("Using USB isolation on the hub? Re-apply it so phones can reach the port: pc usb-hub isolate --apply")
            return 0

        if action == "remove":
            try:
                sb.remove_bridge(args.name)
            except KeyError as exc:
                print(f"Error: {exc.args[0]}", file=sys.stderr)
                return 2
            print(f"Removed bridge '{args.name}'. A running bridge service stops it within a few seconds.")
            return 0

        if action == "run":
            bridges = sb.load_bridges()
            only = set(args.names) if args.names else None
            if only:
                unknown = sorted(only - {b.name for b in bridges})
                if unknown:
                    print(f"Error: no serial bridge named {', '.join(unknown)}", file=sys.stderr)
                    return 2
            _logging.basicConfig(level=_logging.INFO, format="%(asctime)s %(message)s")
            cfg_path = resolve_config_path(args.config)
            allowed = sb.cluster_node_addresses(load_config(cfg_path)) if cfg_path.is_file() else ["127.0.0.1", "::1"]
            stop = _threading.Event()
            supervisor = sb.BridgeSupervisor(allowed, status=sb.StatusBoard())
            print(f"Serving {len(bridges)} serial bridge(s); bridges added or removed later start or stop by themselves.")
            print(f"Allowed: cluster nodes {', '.join(allowed)}, plus each bridge's extras. Ctrl+C stops.")
            try:
                supervisor.follow(sb.default_state_file(), stop, only=only)
            except KeyboardInterrupt:
                pass
            finally:
                stop.set()
            return 0

        # service
        import getpass

        user = os.environ.get("SUDO_USER") or getpass.getuser()
        pc_path = _pc_command()
        cfg_path = str(resolve_config_path(args.config).resolve())
        unit = sb.systemd_unit(pc_path=pc_path, user=user, config_path=cfg_path)
        unit_path = Path("/etc/systemd/system/phonecluster-serial-bridge.service")
        if not args.apply:
            print(f"# {unit_path}  (preview; add --apply to install and start it)")
            print(unit)
            return 0
        if os.geteuid() != 0:
            print("Error: installing the service needs root. In a terminal, run: pc serial-bridge service --apply", file=sys.stderr)
            return 2
        tmp = unit_path.with_suffix(".tmp")
        tmp.write_text(unit, encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, unit_path)
        for argv in (["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", unit_path.name],
                     ["systemctl", "restart", unit_path.name]):
            res = subprocess.run(argv, capture_output=True, text=True, timeout=60)
            if res.returncode != 0:
                print(f"Error: {' '.join(argv)}: {(res.stderr or res.stdout).strip()}", file=sys.stderr)
                return 1
        print(f"Installed and started {unit_path.name} (runs as {user}). Logs: journalctl -u {unit_path.name} -f")
        return 0
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _remote_state_file(args: argparse.Namespace) -> Path:
    """The user's device list, also when run under sudo (where HOME may be /root)."""
    from .remote_access import user_state_file

    explicit = str(getattr(args, "state", "") or "").strip()
    return Path(explicit) if explicit else user_state_file()


def _give_back_to_sudo_user(path: Path) -> None:
    """Files written under sudo into the user's home stay owned by the user."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() == 0 and uid and gid:
        for p in (path.parent, path):
            try:
                os.chown(p, int(uid), int(gid))
            except OSError:
                pass


def _cmd_remote(args: argparse.Namespace) -> int:
    """`pc remote`: reach the dashboard and exposed apps from outside home, over WireGuard or Tailscale."""
    import shutil as _shutil
    import threading as _threading

    from . import remote_access as ra
    from .qr import encode as qr_encode
    from .qr import to_terminal

    action = getattr(args, "remote_action", None) or "status"
    as_json = bool(getattr(args, "json", False))
    state_file = _remote_state_file(args)
    cfg_path = resolve_config_path(args.config).resolve()
    try:
        cfg = load_config(cfg_path) if cfg_path.is_file() else None
        dash_port = int(getattr(cfg, "dashboard_port", 8080) or 8080)

        if action == "status":
            if cfg is None:
                print(f"Error: no cluster config at {cfg_path}", file=sys.stderr)
                return 2
            view = ra.dashboard_view(cfg, state_file=state_file)
            if as_json:
                print(json.dumps(view, indent=2))
                return 0
            ts = view["tailscale"]
            wg = view["wireguard"]
            if not wg and not ts:
                print("Remote access is not set up. Pick one:")
                print("  pc remote setup tailscale             (easiest; works behind any router, also CGNAT)")
                print("  pc remote setup wireguard --endpoint <your public address>   (no account; one router port)")
                return 0
            if not view["login_required"]:
                print("WARNING: dashboard login is off, so anyone who reaches the dashboard can use it. pc dashboard-login on")
            if wg:
                svc = view["service"]
                print(f"WireGuard: {wg['endpoint']} -> {ra.INTERFACE} {wg['server_ip']} (UDP {wg['listen_port']})")
                print(f"  dashboard over the VPN: {wg['dashboard_url']}")
                if not svc["running"]:
                    print("  sync service: not running (pc remote setup wireguard --apply)")
                elif not svc["interface_up"]:
                    print(f"  tunnel {ra.INTERFACE} is down; see journalctl -u wg-quick@{ra.INTERFACE}")
                print("  devices:" if view["devices"] else "  devices: none yet. Add one: pc remote add <name>")
                for d in view["devices"]:
                    if d["online"]:
                        seen = f"online from {d['endpoint'] or '?'}"
                    elif d["last_handshake"]:
                        seen = f"last seen {time.strftime('%Y-%m-%d %H:%M', time.localtime(d['last_handshake']))}"
                    else:
                        seen = "never connected"
                    print(f"    {d['name']:<16} {d['ip']:<15} {seen}")
            if ts:
                if not ts["installed"]:
                    print("Tailscale: not installed (curl -fsSL https://tailscale.com/install.sh | sh)")
                elif not ts["running"]:
                    print("Tailscale: installed but not logged in (sudo tailscale up)")
                else:
                    print(f"Tailscale: {ts['dns_name'] or ', '.join(ts['ips'])}")
                    for srv in ts["serve"]:
                        print(f"  serving {srv['url']} -> {srv['proxy']} (tailnet only)")
                    if not ts["serve"]:
                        print("  dashboard not published yet: pc remote setup tailscale --apply")
                for hp in ts.get("funnel") or []:
                    print(f"  WARNING: Funnel is ON for {hp}: that makes it public on the internet. "
                          "Turn it off: sudo tailscale funnel reset")
            return 0

        if action == "setup":
            if cfg is None:
                print(f"Error: no cluster config at {cfg_path}", file=sys.stderr)
                return 2
            if not cfg.dashboard_require_auth:
                print("Error: turn on dashboard login first (pc dashboard-login on). Through a tunnel the dashboard "
                      "must still ask for the Master token.", file=sys.stderr)
                return 2
            if args.method == "tailscale":
                info = ra.tailscale_info()
                if not info["installed"]:
                    print("Tailscale is not installed. Install it on the Master, then run this again:")
                    print("  curl -fsSL https://tailscale.com/install.sh | sh")
                    return 1
                if not info["running"]:
                    print("Tailscale is installed but not logged in. Run, and open the link it prints:")
                    print("  sudo tailscale up")
                    return 1
                serve = ra.tailscale_serve_command(dash_port)
                if not args.apply:
                    print("Publishes the dashboard in your tailnet only (not on the internet). Run with --apply, or:")
                    print("  sudo " + " ".join(serve))
                    return 0
                res = subprocess.run(serve, capture_output=True, text=True, timeout=60)
                if res.returncode != 0:
                    print(f"Error: {' '.join(serve)}: {(res.stderr or res.stdout).strip()}", file=sys.stderr)
                    print("Not root? Run it with sudo, or allow your user once: sudo tailscale set --operator=$USER",
                          file=sys.stderr)
                    return 1
                path = state_file
                ra.setup_tailscale(state_file=path)
                _give_back_to_sudo_user(path)
                name = info["dns_name"] or (info["ips"][0] if info["ips"] else "this machine")
                print(f"Dashboard published in your tailnet: https://{name}/")
                print("Open it from any device logged in to the same tailnet. Funnel (public access) stays off.")
                return 0

            # wireguard
            if not args.endpoint and not ra.load_state(state_file).get("wireguard"):
                print("Error: --endpoint is required: the public address of your home, e.g. myhome.duckdns.org "
                      "(a dynamic-DNS name keeps working when your IP changes)", file=sys.stderr)
                return 2
            prev = ra.load_state(state_file).get("wireguard") or {}
            state = ra.setup_wireguard(args.endpoint or prev.get("endpoint"),
                                       subnet=args.subnet or prev.get("subnet") or ra.DEFAULT_SUBNET,
                                       listen_port=args.listen_port or prev.get("listen_port") or ra.DEFAULT_LISTEN_PORT,
                                       state_file=state_file)
            _give_back_to_sudo_user(state_file)
            wg = state["wireguard"]
            port = wg["listen_port"]
            if ra.endpoint_is_private(wg["endpoint"]):
                print(f"Note: {wg['endpoint']} is a home-network address; devices outside home can't reach it. "
                      "Use your public IP or a dynamic-DNS name.")
            if not args.apply:
                print(f"Saved WireGuard server ({wg['endpoint']}, VPN {wg['subnet']}) to {state_file}.")
                print("Next: pc remote setup wireguard --apply   (installs the tunnel and its sync service)")
                return 0
            if os.geteuid() != 0:
                print(f"Error: this needs root. In a terminal, run: pc remote {action} ... --apply", file=sys.stderr)
                return 2
            missing = [t for t in ("wg", "wg-quick", "nft") if not _shutil.which(t)]
            if missing:
                print(f"Error: {', '.join(missing)} not found. Install: sudo apt install wireguard-tools nftables",
                      file=sys.stderr)
                return 1
            pc_path = _pc_command()
            unit = ra.sync_unit(pc_path=pc_path, config_path=str(cfg_path), state_file=str(state_file))
            ra.apply_wireguard(state, cfg)
            tmp = ra.SYNC_UNIT_PATH.with_suffix(".tmp")
            tmp.write_text(unit, encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, ra.SYNC_UNIT_PATH)
            for argv in (["systemctl", "daemon-reload"], ["systemctl", "enable", f"wg-quick@{ra.INTERFACE}"],
                         ["systemctl", "enable", "--now", ra.SYNC_UNIT_PATH.name],
                         ["systemctl", "restart", ra.SYNC_UNIT_PATH.name]):
                res = subprocess.run(argv, capture_output=True, text=True, timeout=60)
                if res.returncode != 0:
                    print(f"Error: {' '.join(argv)}: {(res.stderr or res.stdout).strip()}", file=sys.stderr)
                    return 1
            lan_ip = ""
            try:
                from .net_config import _detect_master_ip

                lan_ip = _detect_master_ip(cfg)
            except Exception:
                pass
            print(f"WireGuard is up on {ra.INTERFACE} ({wg['subnet']}); {ra.SYNC_UNIT_PATH.name} keeps devices in sync.")
            print(f"On your router, forward UDP {port} to {lan_ip or 'this machine'} (only this one port).")
            print("No public IPv4 from your provider (CGNAT)? Port forwarding can't work there: use pc remote setup tailscale.")
            print("Using pc netguard's firewall? Re-apply it so the tunnel port is let in.")
            print("Then add a device: pc remote add phone")
            return 0

        if action == "add":
            device, private, state = ra.add_device(args.name, state_file=state_file)
            exposed = []
            if cfg is not None:
                from .net_config import wireguard_firewall

                exposed = wireguard_firewall(cfg, table=ra.NFT_TABLE)["ingress"]
            conf = ra.client_config(state, device, private, dashboard_port=dash_port, exposed=exposed)
            out = str(getattr(args, "out", "") or "").strip()
            if out:
                dest = Path(out)
                fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(conf)
            if as_json:
                print(json.dumps({"device": device, "config": conf, "saved": out or None}, indent=2))
                return 0
            print(f"Added '{device['name']}' as {device['ip']}. This is shown once; the private key is not kept.")
            if not args.no_qr:
                print("Scan with the WireGuard app (+ > Scan from QR code):")
                print(to_terminal(qr_encode(ra.qr_payload(conf))))
            if out:
                print(f"Config saved to {out} (import it in the WireGuard app, then delete the file).")
            else:
                print("--- config (for a laptop: save as phonecluster.conf and import it) ---")
                print(conf)
            if not ra.read_status()["running"]:
                print("The sync service isn't running, so the Master doesn't know this device yet: "
                      "pc remote setup wireguard --apply")
            return 0

        if action == "remove":
            try:
                ra.remove_device(args.name, state_file=state_file)
            except KeyError as exc:
                print(f"Error: {exc.args[0]}", file=sys.stderr)
                return 2
            print(f"Removed '{args.name}'. Its key stops working within a few seconds.")
            return 0

        if action == "sync":
            if os.geteuid() != 0:
                print("Error: pc remote sync runs as root from the sync service", file=sys.stderr)
                return 2
            stop = _threading.Event()
            print(f"Keeping {ra.INTERFACE} in sync with {state_file}")
            try:
                ra.follow(state_file, cfg_path, stop, log=lambda m: print(m, flush=True))
            except KeyboardInterrupt:
                stop.set()
            return 0

        if action == "off":
            steps: list[list[str]] = []
            state = ra.load_state(state_file)
            if state.get("wireguard"):
                steps += [["systemctl", "disable", "--now", ra.SYNC_UNIT_PATH.name],
                          ["systemctl", "disable", "--now", f"wg-quick@{ra.INTERFACE}"]]
            if state.get("tailscale"):
                steps.append(["tailscale", "serve", "--https=443", "off"])
            if not steps:
                print("Remote access is not set up.")
                return 0
            if not args.apply:
                print("Turns remote access off (devices and keys are kept; setup --apply turns it back on):")
                for argv in steps:
                    print("  sudo " + " ".join(argv))
                print("Run with --apply to do it.")
                return 0
            if os.geteuid() != 0:
                print(f"Error: this needs root. In a terminal, run: pc remote {action} ... --apply", file=sys.stderr)
                return 2
            failed = False
            for argv in steps:
                res = subprocess.run(argv, capture_output=True, text=True, timeout=60)
                if res.returncode != 0:
                    failed = True
                    print(f"Warning: {' '.join(argv)}: {(res.stderr or res.stdout).strip()}", file=sys.stderr)
            state["mode"] = ""
            state.pop("tailscale", None)
            ra.save_state(state, state_file)
            _give_back_to_sudo_user(state_file)
            print("Remote access is off." if not failed else "Remote access is off, with warnings above.")
            return 1 if failed else 0

        print(f"Unknown remote action: {action}", file=sys.stderr)
        return 2
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _cmd_storage_audit(args: argparse.Namespace) -> int:
    from .storage_guard import enforce_log_rotation_caps, run_storage_audit

    quota_mb = getattr(args, "quota_mb", None)
    if quota_mb is not None:
        if isinstance(quota_mb, bool) or not math.isfinite(float(quota_mb)) or float(quota_mb) < 0.0:
            print("Error: --quota-mb must be a finite number >= 0", file=sys.stderr)
            return 2
        quota_mb = float(quota_mb)

    show_volumes = bool(getattr(args, "volumes", False) or quota_mb is not None)
    cfg_path = resolve_config_path(args.config)
    rep = run_storage_audit(config_path=cfg_path if cfg_path.is_file() else None)
    cap_res = None
    if getattr(args, "cap_logs", False):
        state_logs = Path(rep.get("state_dir") or (Path.home() / ".phonecluster")) / "logs"
        cap_res = enforce_log_rotation_caps(state_logs, dry_run=bool(getattr(args, "dry_run", False)))
        rep["log_rotation"] = cap_res

    vol_rep: dict[str, Any] | None = None
    if show_volumes:
        _load_modules("master")

        try:
            cfg = load_config(cfg_path)
        except (OSError, ValueError) as exc:
            print(f"Error loading cluster config for --volumes: {exc}", file=sys.stderr)
            return 2
        ctrl = MasterController(cfg)
        vol_rep = ctrl.collect_app_volume_usage(quota_mb=quota_mb)
        rep["volumes"] = vol_rep["volumes"]
        rep["volume_report"] = vol_rep

    has_volume_alert = bool(
        vol_rep is not None
        and any(v.get("status") in ("over_quota", "disk_low") for v in (vol_rep.get("volumes") or []))
    )
    exit_code = 1 if (rep.get("status") == "fail" or has_volume_alert) else 0

    if getattr(args, "json", False):
        print(json.dumps(rep, indent=2))
        return exit_code

    rt_raw = rep.get("runtime_dir_fs") if isinstance(rep.get("runtime_dir_fs"), dict) else rep.get("runtime_dir")
    rt = rt_raw if isinstance(rt_raw, dict) else {"path": str(rt_raw or "-"), "fstype": "?", "on_tmpfs": bool(rep.get("on_tmpfs"))}
    fs = rep.get("state_dir_fs") or {}
    print(f"Master Storage & MicroSD Wear Guard: {str(rep.get('status', 'ok')).upper()}")
    print(
        f"  Runtime dir : {rt.get('path', '-')} "
        f"(fstype={rt.get('fstype', '?')}, on_tmpfs={'YES' if rt.get('on_tmpfs') else 'NO'})"
    )
    print(
        f"  State FS    : {fs.get('mountpoint', '-')} "
        f"(fstype={fs.get('fstype', '?')}, free={fs.get('free_mb', '?')} MB / {fs.get('total_mb', '?')} MB)"
    )
    print(f"  Log bytes   : {rep.get('log_bytes', 0)} bytes")
    for rec in rep.get("recommendations") or []:
        print(f"  TIP         : {rec}")

    if vol_rep is not None:
        checked = ", ".join(vol_rep.get("nodes_checked") or []) or "none"
        skipped = ", ".join(vol_rep.get("nodes_skipped") or []) or "none"
        print()
        print(
            f"Fleet App Volumes: {len(vol_rep.get('volumes') or [])} volume(s) · "
            f"{vol_rep.get('total_mb', 0.0):.2f} MB total "
            f"(checked: {checked}; skipped: {skipped})"
        )
        vols = vol_rep.get("volumes") or []
        if not vols:
            print("  No app persistent volumes found.")
        else:
            rows = []
            for v in vols:
                q_mb = float(v.get("quota_mb") or 0.0)
                q_str = f"{q_mb:.1f}" if q_mb > 0.0 else "-"
                qp = v.get("quota_pct")
                qp_str = f"{float(qp):.1f}%" if isinstance(qp, (int, float)) else "-"
                size_str = f"{float(v.get('mb') or 0.0):.2f}" + ("*" if v.get("truncated") else "")
                m_free = f"{float(v.get('mount_free_mb') or 0.0):.0f} MB ({float(v.get('mount_used_pct') or 0.0):.0f}%)"
                rows.append([
                    str(v.get("app") or "?"),
                    str(v.get("node_id") or "-"),
                    size_str,
                    str(v.get("file_count") or 0),
                    q_str,
                    qp_str,
                    m_free,
                    str(v.get("status") or "ok").upper(),
                ])
            print(_fmt_table(["APP", "NODE", "SIZE (MB)", "FILES", "QUOTA (MB)", "QUOTA %", "MOUNT FREE", "STATUS"], rows))
        oldest = max((int(v.get("age_sec") or 0) for v in vols), default=0)
        if oldest >= 60:
            print(f"  NOTE        : large folders were counted up to {oldest // 60} min ago; run this again later for newer figures")
        for w in vol_rep.get("warnings") or []:
            print(f"  WARN        : {w}")
    return exit_code


@_needs("discovery", "master")
def _cmd_thermal(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(args.config)
    cfg = load_config(cfg_path)
    ctrl = MasterController(cfg)
    action = getattr(args, "thermal_action", None) or "status"

    if action == "status":
        summary = ctrl.cluster_summary(record_history=False)
        safety = summary.get("safety") or {}
        warning = ""
        if float(safety.get("max_temp_c", 40.0)) > 45.0 or float(safety.get("pause_running_at_c", 45.0)) > 50.0:
            warning = "Li-Po safety warning: thresholds above 45°C block / 50°C pause accelerate battery swelling."
        out = {
            "cluster_safety": safety,
            "lipo_warning": warning,
            "nodes": [
                {
                    "id": n["id"],
                    "online": n["online"],
                    "temp_c": (n.get("health") or {}).get("temp_c"),
                    "overheated": bool((n.get("health") or {}).get("overheated")),
                    "thermal_override": n.get("thermal_override") or {},
                    "effective_thermal": n.get("effective_thermal") or {},
                    "worker_reported_limits": (n.get("health") or {}).get("thermal_limits") or {},
                }
                for n in summary.get("nodes") or []
            ],
        }
        if getattr(args, "json", False):
            print(json.dumps(out, indent=2))
            return 0
        print(
            f"Cluster Thermal Gate: Block >= {safety.get('max_temp_c')}C · "
            f"Resume <= {safety.get('resume_temp_c')}C · "
            f"Auto-Pause Heavy Apps >= {safety.get('pause_running_at_c')}C"
        )
        if warning:
            print(f"  WARNING: {warning}")
        print()
        rows = []
        for nd in out["nodes"]:
            eff = nd["effective_thermal"]
            t_val = f"{nd['temp_c']}C" if nd["temp_c"] is not None else "N/A"
            ov = "CUSTOM" if nd["thermal_override"] else "cluster"
            rows.append([
                nd["id"],
                "ONLINE" if nd["online"] else "OFFLINE",
                t_val,
                "HOT" if nd["overheated"] else "OK",
                f"{eff.get('block_temp_c')}C / {eff.get('resume_temp_c')}C / {eff.get('pause_running_at_c')}C",
                ov,
            ])
        print(_fmt_table(["NODE", "STATE", "LIVE TEMP", "GATE", "BLOCK / RESUME / PAUSE", "POLICY"], rows))
        return 0

    if action == "set":
        nid = str(getattr(args, "node", "") or "").strip()
        if getattr(args, "clear_override", False) and not nid:
            print("Error: --clear-override requires --node <node_id>.", file=sys.stderr)
            return 2
        push_node_ids: list[str] | None = None
        try:
            with ctrl.config_lock:
                if nid:
                    node = ctrl.config.get_node(nid)
                    node_tags = {str(t).strip().lower() for t in (node.tags or [])}
                    node_has_battery = True
                    if node_tags & {"no-battery", "sbc", "batteryless"}:
                        node_has_battery = False
                    elif node.role == "master" and (
                        is_loopback_or_unspecified_host(node.host) or node.host == detect_local_ip()
                    ):
                        from .telemetry import detect_has_battery

                        if not detect_has_battery():
                            node_has_battery = False
                    if getattr(args, "clear_override", False):
                        node.thermal_override = {}
                        eff = node.effective_thermal_policy(ctrl.config.safety)
                        clean_pol, lipo_warn = validate_thermal_policy(
                            eff["block_temp_c"], eff["resume_temp_c"], eff["pause_running_at_c"],
                            has_battery=node_has_battery,
                        )
                    else:
                        cur = node.effective_thermal_policy(ctrl.config.safety)
                        blk = cur["block_temp_c"] if args.block is None else float(args.block)
                        res_t = cur["resume_temp_c"] if args.resume is None else float(args.resume)
                        pau = cur["pause_running_at_c"] if args.pause_running is None else float(args.pause_running)
                        clean_pol, lipo_warn = validate_thermal_policy(
                            blk, res_t, pau, has_battery=node_has_battery,
                        )
                        node.thermal_override = {
                            "block_temp_c": clean_pol["block_temp_c"],
                            "resume_temp_c": clean_pol["resume_temp_c"],
                            "pause_running_at_c": clean_pol["pause_running_at_c"],
                        }
                    save_config(ctrl.config, cfg_path)
                    push_node_ids = [node.id]
                else:
                    s = ctrl.config.safety
                    blk = s.max_temp_c if args.block is None else float(args.block)
                    res_t = s.resume_temp_c if args.resume is None else float(args.resume)
                    pau = s.pause_running_at_c if args.pause_running is None else float(args.pause_running)
                    clean_pol, lipo_warn = validate_thermal_policy(blk, res_t, pau)
                    s.max_temp_c = clean_pol["block_temp_c"]
                    s.resume_temp_c = clean_pol["resume_temp_c"]
                    s.pause_running_at_c = clean_pol["pause_running_at_c"]
                    save_config(ctrl.config, cfg_path)
                    push_node_ids = None
        except (KeyError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        # Push OUTSIDE `ctrl.config_lock` so ThreadPoolExecutor worker threads never deadlock on RLock!
        push_res = (
            {"ok_count": 0, "total": 0, "results": []}
            if args.no_push
            else ctrl.push_thermal_to_all(node_ids=push_node_ids)
        )

        out = {"scope": nid or "cluster", "policy": clean_pol, "warning": lipo_warn, "push": push_res}
        if getattr(args, "json", False):
            print(json.dumps(out, indent=2))
            return 0
        print(
            f"Saved thermal policy ({nid or 'cluster'}): "
            f"block={clean_pol['block_temp_c']}C, resume={clean_pol['resume_temp_c']}C, "
            f"pause_running={clean_pol['pause_running_at_c']}C."
        )
        if lipo_warn:
            print(f"  WARNING: {lipo_warn}", file=sys.stderr)
        if not args.no_push:
            print(f"Live sync pushed to {push_res['ok_count']}/{push_res['total']} worker(s).")
        return 0

    print(f"Unknown thermal action: {action}", file=sys.stderr)
    return 2


def _cmd_alerts(args: argparse.Namespace) -> int:
    from .alerts import redact_alerts_config, validate_alert_url
    from .config import VALID_ALERT_SEVERITIES

    cfg_path = resolve_config_path(args.config).resolve()
    cfg = load_config(cfg_path)
    action = getattr(args, "alerts_action", None) or "status"
    ctrl = _controller(cfg, saved_state_only=action in {"status", "history"})

    if action == "phone":
        from . import notify_phone as npm
        from .qr import encode as qr_encode
        from .qr import to_terminal

        try:
            url = npm.plan(cfg, server=args.server, new=bool(args.new_topic))
            new_alerts = npm.apply(cfg, url)
            validate_alert_url(new_alerts.ntfy_url, channel="ntfy", config=cfg)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        cfg.alerts = new_alerts
        save_config(cfg, cfg_path)
        print("Alerts are on and go to this private ntfy topic:")
        print(f"  {url}")
        print("On your phone: install the free ntfy app, then scan this with the camera (or open the address) and subscribe:")
        print(to_terminal(qr_encode(url)))
        print("Keep the address private: anyone who has it can read your cluster's alerts.")
        if args.test:
            ok, detail = npm.test_delivered(ctrl.alerts.send_test_alert(message="PhoneCluster can reach your phone."))
            print("Test alert sent: check your phone." if ok else f"Test alert failed: {detail}")
            return 0 if ok else 1
        print("Send a test: pc alerts test.  A running dashboard or Master daemon picks the change up by itself.")
        return 0

    if action == "status":
        st = ctrl.alerts.status(history_limit=20)
        if getattr(args, "json", False):
            print(json.dumps(st, indent=2))
            return 0
        ac = st["config"]
        print(f"Alerting Engine     : {'ENABLED' if ac['enabled'] else 'DISABLED (opt-in)'}")
        print(f"  Min Severity      : {ac['min_severity']} · Cooldown: {ac['cooldown_sec']}s")
        print(f"  ntfy              : {ac['ntfy_url'] or '-'} (token={'set' if ac['ntfy_token_set'] else 'none'})")
        print(
            f"  Telegram          : chat={ac['telegram_chat_id'] or '-'} "
            f"(bot_token={'set' if ac['telegram_bot_token_set'] else 'none'})"
        )
        print(f"  Discord           : {ac['discord_webhook_url'] or '-'}")
        print(
            f"  Webhook           : {ac['webhook_url'] or '-'} "
            f"(HMAC={'set' if ac['webhook_hmac_secret_set'] else 'none'})"
        )
        dm = st["deadman"]
        dm_last = (
            f"{'OK' if dm['last_ping_ok'] else 'ERR'} ({dm['last_ping_detail']})"
            if dm.get("last_ping_ts")
            else "never"
        )
        print(f"  Dead-Man's Switch : {ac['deadman_ping_url'] or '-'} (interval={ac['deadman_interval_sec']}s, last={dm_last})")
        print(f"  History Recorded  : {st['history_count']} event(s)")
        return 0

    if action == "history":
        limit = max(1, min(100, int(getattr(args, "limit", 25) or 25)))
        hist = ctrl.alerts.history(limit=limit)
        if getattr(args, "json", False):
            print(json.dumps({"history": hist, "count": len(hist)}, indent=2))
            return 0
        if not hist:
            print("No alert deliveries recorded yet.")
            return 0
        rows: list[list[str]] = []
        for h in hist:
            ts_s = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(h.get("ts", 0)))) if h.get("ts") else "-"
            ch_s = ", ".join(
                f"{k}:{'ok' if v.get('ok') else 'err'}"
                for k, v in (h.get("channels") or {}).items()
                if isinstance(v, dict)
            ) or "none"
            rows.append([
                ts_s,
                str(h.get("severity", "?")).upper(),
                str(h.get("node_id") or "-"),
                str(h.get("title") or "")[:36],
                ch_s[:32],
            ])
        print(_fmt_table(["TIME", "SEV", "NODE", "TITLE", "CHANNELS"], rows))
        return 0

    if action == "test":
        res = ctrl.alerts.send_test_alert(message=str(getattr(args, "message", "") or ""))
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            rec = res.get("record") or {}
            ch = rec.get("channels") or {}
            return 0 if (not ch or rec.get("delivered")) else 1
        rec = res.get("record") or {}
        ch = rec.get("channels") or {}
        if not ch:
            print("Test alert recorded locally (no outbound alert channels configured yet).")
            return 0
        print(f"Test alert dispatch ({'DELIVERED' if rec.get('delivered') else 'FAILED'}):")
        for k, v in ch.items():
            print(f"  - {k}: {'OK' if v.get('ok') else 'FAIL'} ({v.get('detail', '')})")
        return 0 if rec.get("delivered") else 1

    if action == "disable":
        with ctrl.config_lock:
            ctrl.config.alerts.enabled = False
            save_config(ctrl.config, cfg_path)
            red = redact_alerts_config(ctrl.config.alerts)
        if getattr(args, "json", False):
            print(json.dumps({"ok": True, "alerts": red}, indent=2))
        else:
            print(f"Disabled alerting engine in {cfg_path}.")
        return 0

    if action in {"enable", "config"}:
        try:
            with ctrl.config_lock:
                ac = ctrl.config.alerts
                if action == "enable":
                    ac.enabled = True
                if getattr(args, "min_severity", None):
                    ms = str(args.min_severity).strip().lower()
                    if ms not in VALID_ALERT_SEVERITIES:
                        raise ValueError(f"--min-severity must be one of {', '.join(VALID_ALERT_SEVERITIES)}")
                    ac.min_severity = ms
                if getattr(args, "cooldown", None) is not None:
                    cd = int(args.cooldown)
                    if not (0 <= cd <= 86400):
                        raise ValueError("--cooldown must be between 0 and 86400 seconds")
                    ac.cooldown_sec = cd
                if getattr(args, "deadman_interval", None) is not None:
                    dmi = int(args.deadman_interval)
                    if not (30 <= dmi <= 86400):
                        raise ValueError("--deadman-interval must be between 30 and 86400 seconds")
                    ac.deadman_interval_sec = dmi
                for attr, arg_name, ch_name in (
                    ("ntfy_url", "ntfy_url", "ntfy"),
                    ("discord_webhook_url", "discord_url", "discord"),
                    ("webhook_url", "webhook_url", "webhook"),
                    ("deadman_ping_url", "deadman_url", "deadman"),
                ):
                    raw_u = getattr(args, arg_name, None)
                    if raw_u is not None:
                        clean_u = str(raw_u).strip()
                        if clean_u:
                            validate_alert_url(clean_u, channel=ch_name, config=ctrl.config)
                        setattr(ac, attr, clean_u)
                for attr, arg_name in (
                    ("ntfy_token", "ntfy_token"),
                    ("telegram_bot_token", "telegram_token"),
                    ("telegram_chat_id", "telegram_chat_id"),
                    ("webhook_hmac_secret", "webhook_secret"),
                ):
                    raw_v = getattr(args, arg_name, None)
                    if raw_v is not None:
                        val = str(raw_v).strip()
                        if any(c in val for c in ("\x00", "\r", "\n")):
                            raise ValueError(f"Invalid control characters in --{arg_name.replace('_', '-')}")
                        setattr(ac, attr, val)
                save_config(ctrl.config, cfg_path)
                red = redact_alerts_config(ac)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps({"ok": True, "alerts": red}, indent=2))
        else:
            print(f"Saved alerting configuration to {cfg_path} (enabled={red['enabled']}, min_severity={red['min_severity']}).")
        return 0

    print(f"Unknown alerts action: {action}", file=sys.stderr)
    return 2


@_needs("ingress", "master")
def _cmd_node(args: argparse.Namespace) -> int:
    from .battery_guard import cordon_node, drain_node, set_no_battery, uncordon_node

    cfg_path = resolve_config_path(args.config).resolve()
    cfg = load_config(cfg_path)
    ctrl = MasterController(cfg)
    action = getattr(args, "node_action", None) or ""

    if action == "no-battery":
        if args.state is None:
            try:
                node = cfg.get_node(args.node_id)
            except KeyError as exc:
                print(f"Error: {exc.args[0]}", file=sys.stderr)
                return 2
            print(f"{node.id}: {'runs without a battery' if node.no_battery else 'has a battery'}")
            return 0
        try:
            res = set_no_battery(ctrl, args.node_id, args.state == "on",
                                 save_config_fn=lambda: save_config(ctrl.config, cfg_path))
        except (KeyError, ValueError) as exc:
            print(f"Error: {exc.args[0] if exc.args else exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0
        if res["no_battery"]:
            print(f"{res['node_id']} runs without a battery: battery checks and charge limiting skip it, "
                  "and its power is never switched off.")
        else:
            print(f"{res['node_id']} has a battery again: swell-risk checks and charge limiting apply.")
        if not (res.get("pushed") or {}).get("ok", False) and res.get("pushed") is not None:
            print("The phone didn't get the change yet (offline?); it gets it with the next pc push-config or pc sync.")
        return 0

    if action == "cordon":
        try:
            res = cordon_node(
                ctrl,
                args.node_id,
                reason=str(getattr(args, "reason", "") or ""),
                save_config_fn=lambda: save_config(ctrl.config, cfg_path),
            )
        except (KeyError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Cordoned node '{res['node_id']}': {res['cordon_reason']}")
        return 0

    if action == "uncordon":
        try:
            res = uncordon_node(
                ctrl,
                args.node_id,
                save_config_fn=lambda: save_config(ctrl.config, cfg_path),
            )
        except (KeyError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Uncordoned node '{res['node_id']}' (scheduling re-enabled).")
        return 0

    if action == "drain":
        ingress_mgr = IngressManager(ctrl)
        try:
            res = drain_node(
                ctrl,
                args.node_id,
                target_node=str(getattr(args, "target", "") or "") or None,
                dry_run=bool(getattr(args, "dry_run", False)),
                config_path=cfg_path,
                ingress_manager=ingress_mgr,
                save_config_fn=lambda: save_config(ctrl.config, cfg_path),
            )
        except (KeyError, ValueError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        prefix = "[DRY-RUN] " if res.get("dry_run") else ""
        print(f"{prefix}Drain summary for '{res['node_id']}' (cordoned={res['cordoned']}):")
        for m in res.get("migrated") or []:
            print(f"  MOVED  : {m['app']} -> {m.get('to_node')} ({m.get('adapter', '-')})")
        for u in res.get("unmigratable") or []:
            print(f"  CHECK {u['app']}  {u.get('error') or u.get('reason') or 'no eligible target'}", file=sys.stderr)
        for f in res.get("failed") or []:
            print(f"  FAILED : {f['app']} ({f.get('error', 'error')})", file=sys.stderr)
        if not (res.get("migrated") or res.get("unmigratable") or res.get("failed")):
            print("  No managed apps running on this node.")
        return 0 if res.get("ok") else 1

    if action == "remove":
        from .onboard import remove_cluster_node

        try:
            res = remove_cluster_node(
                cfg_path,
                args.node_id,
                purge_udev=bool(getattr(args, "purge_udev", False)),
                dry_run=bool(getattr(args, "dry_run", False)),
            )
        except (KeyError, ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        prefix = "[DRY-RUN] " if res.get("dry_run") else ""
        if res.get("ok"):
            print(f"{prefix}Removed node '{res.get('node_id')}' from {cfg_path}.")
            for w in res.get("warnings") or []:
                print(f"  WARN: {w}", file=sys.stderr)
            if res.get("purge_udev"):
                udev_res = res.get("udev_result") or {}
                if udev_res.get("removed") or (res.get("dry_run") and udev_res.get("found")):
                    ifaces = ", ".join(udev_res.get("matched_ifaces") or [])
                    suffix = f" ({ifaces})" if ifaces else ""
                    print(f"  {prefix}Cleaned up udev pin & systemd unit for '{res.get('node_id')}'{suffix}.")
                elif not udev_res.get("found"):
                    print(f"  No pinned udev rule found for '{res.get('node_id')}'.")
                for r_err in udev_res.get("reload_errors") or []:
                    print(f"  WARN (udev reload): {r_err}", file=sys.stderr)
        else:
            print(f"Error: {res.get('error') or 'remove failed'}", file=sys.stderr)
        return 0 if res.get("ok") else 1

    print(f"Unknown node action: {action}", file=sys.stderr)
    return 2


def _stdin_is_tty() -> bool:
    try:
        return bool(sys.stdin is not None and sys.stdin.isatty())
    except Exception:
        return False


def _cmd_ssh_setup(args: argparse.Namespace) -> int:
    """`pc ssh-setup user@phone`: set up a Linux phone (postmarketOS, Mobian, Droidian, …) over SSH."""
    from .adb_setup import AdbSetupError
    from .ssh_setup import SshSetupOptions, setup_linux_phone

    opts = SshSetupOptions(
        target=args.target, config_path=args.config, port=args.port, identity=args.identity or "",
        master_host=args.master_host or "", pair_port=args.pair_port, worker_port=args.worker_port,
        docker=bool(args.docker), force=bool(args.force), dry_run=bool(args.dry_run),
        verify_health=not bool(args.no_verify),
    )
    say = (lambda _m: None) if args.json else print
    try:
        res = setup_linux_phone(opts, say=say)
    except AdbSetupError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc), "fix": exc.fix}, indent=2))
        else:
            print(f"Error: {exc}", file=sys.stderr)
            if exc.fix:
                print(f"  fix: {exc.fix}", file=sys.stderr)
        return 1
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2))
    elif res["status"] == "ok":
        print(f"Done: {res['node_id']} is in the cluster. Check it with: pc doctor")
    return 0


def _cmd_adb(args: argparse.Namespace) -> int:
    from .adb_setup import (
        AdbClient,
        AdbSetupError,
        AdbSetupOptions,
        list_phones,
        setup_phones,
    )

    action = getattr(args, "adb_action", None)
    if not action:
        print(
            "Usage: pc adb setup | list | pair <ip:port> | connect <ip:port>\n"
            "  pc adb setup        set up every phone attached over USB or wireless ADB\n"
            "  pc adb pair IP:PORT pair with Android 11+ Wireless debugging (asks for the code)\n"
            "  pc adb connect IP:PORT\n"
            "  pc adb list         attached phones and whether they are in the cluster",
            file=sys.stderr,
        )
        return 2
    try:
        if action == "pair":
            import getpass

            adb = AdbClient(args.adb)
            try:
                code = getpass.getpass("6-digit Wireless debugging pairing code: ")
            except (EOFError, KeyboardInterrupt):
                print("\nCancelled.", file=sys.stderr)
                return 1
            res = adb.pair(args.address, code)
            out = ((res.stdout or "") + (res.stderr or "")).strip()
            print(out or f"adb pair exited with {res.returncode}")
            if res.returncode == 0 and "Successfully paired" in out:
                print("Next: pc adb connect <ip>:<port shown on the Wireless debugging screen>, then pc adb setup")
                return 0
            return 1
        if action == "connect":
            adb = AdbClient(args.adb)
            res = adb.connect(args.address)
            out = ((res.stdout or "") + (res.stderr or "")).strip()
            print(out or f"adb connect exited with {res.returncode}")
            return 0 if res.returncode == 0 and "connected" in out.lower() and "cannot" not in out.lower() else 1
        if action == "list":
            rows = list_phones(AdbSetupOptions(config_path=args.config, adb_binary=args.adb))
            if args.json:
                print(json.dumps(rows, indent=2))
                return 0
            if not rows:
                print("No phones attached over ADB. Plug one in with USB debugging on, or use `pc adb pair` / `pc adb connect`.")
                return 0
            table = [
                [
                    r["serial"],
                    r["state"],
                    r.get("model") or "-",
                    r.get("os") or "-",
                    r.get("wifi_ip") or "-",
                    r.get("node_id") or ("not set up" if r["state"] == "device" else "-"),
                ]
                for r in rows
            ]
            print(_fmt_table(["SERIAL", "STATE", "MODEL", "OS", "WI-FI", "NODE"], table))
            return 0
        # setup
        if args.pair_port and not (1 <= args.pair_port <= 65535):
            print("Error: --pair-port must be 1..65535", file=sys.stderr)
            return 2
        if not (1 <= args.worker_port <= 65535):
            print("Error: --worker-port must be 1..65535", file=sys.stderr)
            return 2
        opts = AdbSetupOptions(
            config_path=args.config,
            serials=list(args.serial),
            connect=list(args.connect),
            master_host=args.master_host,
            pair_port=args.pair_port,
            worker_port=args.worker_port,
            tier=args.tier,
            use_chroot="never" if args.no_chroot else (args.chroot or "auto"),
            upgrade_packages=args.upgrade,
            install_apps=not args.no_install_apps,
            apk_dir=args.apk_dir,
            force=args.force,
            dry_run=args.dry_run,
            verify_health=not args.no_verify,
            adb_binary=args.adb,
        )
        say = (lambda _m: None) if args.json else print
        result = setup_phones(opts, say=say)
    except AdbSetupError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        if exc.fix:
            print(f"Fix: {exc.fix}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") else 1
    if result.get("error"):
        print(f"\n{result['error']}")
        if result.get("fix"):
            print(result["fix"])
        return 1
    print("\nSummary:")
    rows = [
        [r["serial"], r.get("label") or "-", r.get("os") or "-", r["status"], r.get("node_id") or "-", r.get("message") or ""]
        for r in result["results"]
    ]
    print(_fmt_table(["SERIAL", "PHONE", "OS", "RESULT", "NODE", "NOTE"], rows))
    fixes = [r for r in result["results"] if r.get("fix")]
    for r in fixes:
        print(f"  {r['serial']}: {r['fix']}")
    if result.get("ok"):
        print("\nAll phones are set up. Check them with `pc status` or `pc top`. Re-running `pc adb setup` is safe.")
        return 0
    print("\nSome phones need attention (see above). Fix them and run `pc adb setup` again; finished phones are skipped.")
    return 1


def _cmd_onboard(args: argparse.Namespace) -> int:
    from .onboard import OnboardOptions, run_onboard, run_onboard_all

    cfg_path = resolve_config_path(args.config).resolve()
    opts = OnboardOptions(
        mode=str(getattr(args, "mode", "usb") or "usb"),
        tier=str(getattr(args, "tier", "auto") or "auto"),
        node_id=str(getattr(args, "node_id", "") or ""),
        subnet_prefix=str(getattr(args, "subnet_prefix", DEFAULT_USB_SUBNET_PREFIX) or DEFAULT_USB_SUBNET_PREFIX),
        apk_dir=str(getattr(args, "apk_dir", "") or "") or None,
        termux_mirror=str(getattr(args, "termux_mirror", "") or ""),
        upgrade_tier2=str(getattr(args, "upgrade_tier2", "") or ""),
        repair=str(getattr(args, "repair", "") or ""),
        verify_reboot=bool(getattr(args, "verify_reboot", False)),
        dry_run=bool(getattr(args, "dry_run", False)),
        non_interactive=bool(getattr(args, "non_interactive", False)),
        config_path=cfg_path,
        wifi_host=str(getattr(args, "wifi_host", "") or ""),
        serial=str(getattr(args, "serial", "") or ""),
        ssh_user=str(getattr(args, "ssh_user", "") or ""),
        ssh_port=int(getattr(args, "ssh_port", 0) or 0),
        master_lan_ip=str(getattr(args, "master_lan_ip", "") or ""),
        device_type=str(getattr(args, "device_type", "auto") or "auto"),
        chroot_path=str(getattr(args, "chroot_path", "") or ""),
        setup_mode=str(getattr(args, "setup_mode", "") or ""),
        uninstall_termux=bool(getattr(args, "uninstall_termux", False)),
        airgap_apt=getattr(args, "airgap_apt", None),
        rootfs_cache=str(getattr(args, "rootfs_cache", "") or "") or None,
        rebuild_rootfs=bool(getattr(args, "rebuild_rootfs", False)),
    )
    as_json = bool(getattr(args, "json", False))
    onboard_all = bool(getattr(args, "onboard_all", False))
    emit_fn = (lambda _msg: None) if as_json else print
    try:
        if onboard_all:
            res = run_onboard_all(opts, print_fn=emit_fn)
        else:
            interactive_input = input if (not opts.non_interactive and not as_json and _stdin_is_tty()) else None
            res = run_onboard(
                opts,
                input_fn=interactive_input,
                print_fn=emit_fn,
            )
    except (ValueError, KeyError, OSError) as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps(res, indent=2))
    elif onboard_all:
        status_word = "OK" if res.get("ok") else "FAILED"
        dry_tag = " [DRY-RUN]" if res.get("dry_run") else ""
        print(
            f"\nBatch Onboarding{dry_tag}: {status_word} "
            f"(succeeded={res.get('succeeded', 0)}/{res.get('total', 0)}, "
            f"skipped_enrolled={len(res.get('skipped_enrolled') or [])})"
        )
        for item in res.get("results") or []:
            mark = "OK" if item.get("ok") else "FAIL"
            detail = f"node={item.get('node_id') or '-'}" if item.get("ok") else f"error={item.get('error') or 'failed'}"
            print(f"  [{mark}] {item.get('serial')} ({item.get('model') or 'Android'}): {detail}")
        if res.get("error"):
            print(f"  Error: {res['error']}", file=sys.stderr)
    else:
        status_word = "OK" if res.get("ok") else "FAILED"
        dry_tag = " [DRY-RUN]" if res.get("dry_run") else ""
        print(f"\nOnboarding{dry_tag}: {status_word} (node={res.get('node_id') or '-'}, mode={res.get('mode')}, tier={res.get('tier', '-')})")
        if res.get("error"):
            print(f"  Error: {res['error']}", file=sys.stderr)
        for w in res.get("warnings") or []:
            print(f"  WARN : {w}", file=sys.stderr)
    return 0 if res.get("ok") else 1


@_needs("ingress", "master")
def _cmd_stack(args: argparse.Namespace) -> int:
    from .stack_sync import apply_cluster_stack, export_cluster_stack, plan_cluster_stack, write_stack_file

    cfg_path = resolve_config_path(args.config).resolve()
    cfg = load_config(cfg_path)
    ctrl = MasterController(cfg)
    action = getattr(args, "stack_action", None) or "export"

    if action == "export":
        doc = export_cluster_stack(ctrl, config_path=cfg_path)
        out_f = str(getattr(args, "output", "") or "").strip()
        if out_f:
            dest = write_stack_file(doc, Path(out_f))
            if getattr(args, "json", False):
                print(json.dumps({"ok": True, "path": str(dest), "apps_count": len(doc["apps"])}, indent=2))
            else:
                print(
                    f"Exported secret-free cluster stack ({len(doc['apps'])} app(s), "
                    f"{len(doc['ingress_routes'])} ingress route(s)) to {dest}"
                )
            return 0
        print(json.dumps(doc, indent=2))
        return 0

    src_file = Path(str(getattr(args, "file", "") or ""))
    if not src_file.is_file():
        print(f"Error: stack file not found: {src_file}", file=sys.stderr)
        return 2
    try:
        desired_raw = json.loads(src_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error: cannot parse stack JSON: {exc}", file=sys.stderr)
        return 2

    if action == "plan":
        try:
            plan = plan_cluster_stack(ctrl, desired_raw, config_path=cfg_path)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(plan, indent=2))
            return 0
        c = plan["counts"]
        print(
            f"Cluster Stack Plan: +{c['deploy']} deploy · ~{c['update']} update/expose · "
            f"={c['in_sync']} in-sync · !{c['missing_node']} missing-node"
        )
        for a in plan["apps"]:
            print(f"  {a['symbol']} app/{a['app']}: {a['detail']}")
        for r in plan["ingress_routes"]:
            print(f"  {r['symbol']} ingress: {r['detail']}")
        return 0

    if action == "apply":
        dry = bool(getattr(args, "dry_run", False))
        if not dry and not bool(getattr(args, "yes", False)):
            plan = plan_cluster_stack(ctrl, desired_raw, config_path=cfg_path)
            if getattr(args, "json", False):
                print(json.dumps({"ok": False, "requires_yes": True, "plan": plan}, indent=2))
            else:
                print("Dry preview (pass `--yes` to apply changes):")
                for a in plan["apps"]:
                    print(f"  {a['symbol']} app/{a['app']}: {a['detail']}")
                for r in plan["ingress_routes"]:
                    print(f"  {r['symbol']} ingress: {r['detail']}")
            return 0
        ingress_mgr = IngressManager(ctrl)
        try:
            res = apply_cluster_stack(
                ctrl,
                desired_raw,
                config_path=cfg_path,
                ingress_manager=ingress_mgr,
                save_config_fn=lambda: save_config(ctrl.config, cfg_path),
                restore_latest_backup=bool(getattr(args, "restore_latest_backup", False)),
                dry_run=dry,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        print(
            f"Stack apply {'DRY-RUN' if dry else ('OK' if res.get('ok') else 'ERRORS')}: "
            f"{len(res.get('deployed') or [])} deployed, {len(res.get('exposed') or [])} ingress updated."
        )
        for err in res.get("errors") or []:
            print(f"  ERR: {err}", file=sys.stderr)
        return 0 if res.get("ok") else 1

    print(f"Unknown stack action: {action}", file=sys.stderr)
    return 2


def _cmd_net_config(args: argparse.Namespace) -> int:
    from .net_config import generate_mikrotik_config, generate_wireguard_config

    cfg_path = resolve_config_path(args.config).resolve()
    cfg = load_config(cfg_path)
    action = getattr(args, "net_config_action", None) or "mikrotik"

    try:
        if action == "mikrotik":
            res = generate_mikrotik_config(
                cfg,
                vlan_subnet=str(getattr(args, "vlan_subnet", "10.50.0.0/24") or "10.50.0.0/24"),
                master_ip=str(getattr(args, "master_ip", "") or ""),
                allow_ingress=not bool(getattr(args, "no_allow_ingress", False)),
                vlan_interface=str(getattr(args, "vlan_interface", "vlan50-cluster") or "vlan50-cluster"),
                wan_interface_list=str(getattr(args, "wan_list", "WAN") or "WAN"),
                main_lan_subnet=str(getattr(args, "main_lan", "192.168.88.0/24") or "192.168.88.0/24"),
            )
        elif action == "wireguard":
            res = generate_wireguard_config(
                cfg,
                endpoint=str(getattr(args, "endpoint", "vpn.example.com:51820") or "vpn.example.com:51820"),
                subnet=str(getattr(args, "subnet", "10.66.0.0/24") or "10.66.0.0/24"),
                listen_port=int(getattr(args, "listen_port", 51820) or 51820),
            )
        else:
            print(f"Unknown net-config action: {action}", file=sys.stderr)
            return 2
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    out_f = str(getattr(args, "output", "") or "").strip()
    if out_f:
        dest = Path(out_f)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(res["config_text"], encoding="utf-8")
        if getattr(args, "json", False):
            print(json.dumps({**res, "output_path": str(dest)}, indent=2))
        else:
            print(f"Wrote {action} configuration template to {dest}")
        return 0
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    else:
        print(res["config_text"], end="")
    return 0


@_needs("master")
def _cmd_logs(args: argparse.Namespace) -> int:
    from .log_stream import ClusterLogStream, format_log_line

    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    stream = ClusterLogStream(ctrl)
    stack_or_app = str(getattr(args, "stack", "") or "").strip() or None
    node_id = str(getattr(args, "node", "") or "").strip() or None
    level = str(getattr(args, "level", "") or "").strip() or None
    tail = int(getattr(args, "tail", 80) or 80)
    limit = int(getattr(args, "limit", 200) or 200)
    as_json = bool(getattr(args, "json", False))

    if getattr(args, "follow", False):
        stop_evt = threading.Event()
        try:
            for entry in stream.iter_follow(
                stop_event=stop_evt,
                stack=stack_or_app,
                node_id=node_id,
                level=level,
                tail=tail,
                poll_interval=float(getattr(args, "interval", 1.5) or 1.5),
            ):
                if as_json:
                    print(json.dumps(entry), flush=True)
                else:
                    print(format_log_line(entry), flush=True)
        except KeyboardInterrupt:
            stop_evt.set()
        return 0

    entries = stream.snapshot(stack=stack_or_app, node_id=node_id, level=level, tail=tail, limit=limit)
    if as_json:
        print(json.dumps({"entries": entries}, indent=2))
        return 0
    for entry in entries:
        print(format_log_line(entry))
    if not entries:
        print("No matching log entries found.")
    return 0


@_needs("master")
def _cmd_power(args: argparse.Namespace) -> int:
    from .power import DEFAULT_KWH_RATE, estimate_cluster_power

    cfg = load_config(args.config)
    ctrl = MasterController(cfg)
    pm_cfg = dict(getattr(cfg, "power_monitor", {}) or {})
    kwh_rate = float(getattr(args, "kwh_rate", None) or pm_cfg.get("kwh_rate", DEFAULT_KWH_RATE))
    plug_cfg = pm_cfg.get("smart_plug") if isinstance(pm_cfg.get("smart_plug"), dict) else None
    plug_url = str(getattr(args, "plug_url", "") or "").strip()
    if plug_url:
        plug_cfg = {
            "type": str(getattr(args, "plug_type", "shelly") or "shelly"),
            "url": plug_url,
            "token_env": str(getattr(args, "plug_token_env", "") or ""),
        }
    rep = estimate_cluster_power(ctrl, tracker=ctrl.power_tracker, kwh_rate=kwh_rate, smart_plug_cfg=plug_cfg)
    if getattr(args, "json", False):
        print(json.dumps(rep, indent=2))
        return 0
    tot = rep.get("total_watts")
    tot_str = f"{tot:.2f} W" if isinstance(tot, (int, float)) else "N/A"
    print(f"Cluster Power   : {tot_str}  (source={rep.get('measurement_source') or rep.get('power_source', 'battery')})")
    if rep.get("wh_per_day") is not None:
        mo_cost = rep.get("estimated_monthly_cost") if rep.get("estimated_monthly_cost") is not None else rep.get("est_monthly_cost")
        print(f"Rolling Energy  : {float(rep['wh_per_day']):.1f} Wh/day  |  Est. Monthly Cost: {float(mo_cost or 0.0):.2f} (@ {kwh_rate}/kWh)")
    rows = [
        [
            str(n.get("node_id", "?")),
            f"{n['watts']:.2f} W" if isinstance(n.get("watts"), (int, float)) else "N/A",
            str(n.get("status", "-")),
            f"{n['voltage_mv']} mV" if n.get("voltage_mv") is not None else "-",
            f"{n['current_ma']} mA" if n.get("current_ma") is not None else "-",
        ]
        for n in (rep.get("nodes") or [])
    ]
    if rows:
        print(_fmt_table(["NODE", "WATTS", "STATUS", "VOLTAGE", "CURRENT"], rows))
    return 0


@_needs("master")
def _cmd_bench(args: argparse.Namespace) -> int:
    from .bench import (
        format_bench_markdown,
        parse_duration_sec,
        run_cpu_bench,
        run_flash_io_bench,
        run_thermal_soak,
        run_transport_bench,
        save_bench_summary,
    )

    cfg_path = resolve_config_path(args.config).resolve()
    cfg = load_config(cfg_path)
    ctrl = MasterController(cfg)
    summary: dict[str, Any] = {
        "cluster_name": cfg.cluster_name,
        "cpu": run_cpu_bench(duration_sec=float(getattr(args, "cpu_sec", 1.0) or 1.0)),
        "flash_io": run_flash_io_bench(total_kb=int(getattr(args, "flash_kb", 256) or 256)),
    }
    target_node = str(getattr(args, "node", "") or "").strip() or (cfg.nodes[0].id if cfg.nodes else "")
    if getattr(args, "usb_vs_wifi", False) and target_node:
        summary["transport"] = run_transport_bench(ctrl, target_node)
    soak_spec = str(getattr(args, "soak", "") or "").strip()
    if soak_spec and target_node:
        summary["thermal_soak"] = run_thermal_soak(
            ctrl,
            target_node,
            duration_sec=parse_duration_sec(soak_spec),
            abort_temp_c=float(getattr(args, "abort_temp", 45.0) or 45.0),
        )
    state_dir = Path.home() / ".phonecluster"
    try:
        save_bench_summary(state_dir, summary)
    except OSError:
        pass
    if getattr(args, "json", False):
        print(json.dumps(summary, indent=2))
    elif getattr(args, "markdown", False):
        print(format_bench_markdown(summary))
    else:
        print(format_bench_markdown(summary))
    return 0


def _reliability_ctrl(args: argparse.Namespace, saved_state_only: bool = False) -> tuple[Any, Path]:
    cfg_path = resolve_config_path(getattr(args, "config", None))
    ctrl = _controller(load_config(cfg_path), saved_state_only)
    ctrl.app_backups._config_path = cfg_path
    if not saved_state_only:
        ctrl.failover._config_path = cfg_path
    return ctrl, cfg_path


def _ts_text(ts: Any, now: float) -> str:
    from .app_backups import describe_age

    if not ts:
        return "never"
    return f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(float(ts)))} ({describe_age(ts, now)})"


def _print_backup_result(res: dict[str, Any]) -> None:
    from .app_backups import describe_size

    app = res.get("app")
    if not res.get("ok"):
        print(f"{app}: FAILED - {res.get('error')}")
        return
    if res.get("unchanged"):
        print(f"{app}: OK - unchanged since {res.get('snapshot_id')}, nothing new written")
    else:
        print(f"{app}: OK - saved {describe_size(res.get('size_bytes'))} from {res.get('node_id')} ({res.get('snapshot_id')})")
    for w in res.get("warnings") or []:
        print(f"  note: {w}")


def _print_verify_result(res: dict[str, Any]) -> None:
    app = res.get("app")
    if res.get("ok"):
        print(f"{app}: VERIFIED - {res.get('snapshot_id')}")
        for c in res.get("checks") or []:
            print(f"  ok: {c}")
    else:
        print(f"{app}: FAILED - {res.get('error')}")


def _cmd_app_backups(args: argparse.Namespace, action: str) -> int:
    from .app_backups import describe_size

    ctrl, _cfg_path = _reliability_ctrl(args, saved_state_only=action == "status")
    mgr = ctrl.app_backups
    as_json = bool(getattr(args, "json", False))
    if action == "status":
        st = mgr.status()
        if as_json:
            print(json.dumps(st, indent=2))
            return 0
        now = float(st["now"])
        old = [r for r in st["apps"] if r["old_archives"]]
        st["apps"] = [r for r in st["apps"] if r["deployed"]]
        if st.get("policy_error"):
            print(f"Backup settings problem: {st['policy_error']}", file=sys.stderr)
        off_hint = 'OFF (turn on with "backups": {"enabled": true} in cluster.json)'
        print(f"Scheduled backups: {'ON' if st['enabled'] else off_hint}")
        if not st["apps"]:
            print("No deployed apps yet.")
            _print_old_backups(old, now)
            _print_offsite_line(ctrl.offsite.status())
            return 0
        rows = [[
            r["app"], r["node_id"] or "-", r["schedule"] if r["enabled"] else "off", r["health"].upper(),
            _ts_text(r["last_success_at"], now) if r["last_success_at"] else "never",
            describe_size(r["last_size_bytes"]),
            (_ts_text(r["last_verified_ok_at"], now) if r["last_verified_ok_at"] else "never"),
        ] for r in st["apps"]]
        print(_fmt_table(["APP", "NODE", "SCHEDULE", "STATE", "LAST BACKUP", "SIZE", "LAST VERIFIED"], rows))
        for r in st["apps"]:
            if r["last_error"] and r["health"] != "ok":
                print(f"  {r['app']}: last error: {r['last_error']}")
            if r["last_verify_ok"] is False:
                print(f"  {r['app']}: last check failed: {r['last_verify_error']}")
            ct = r.get("last_container_test") or {}
            if r.get("container_test") and ct.get("result") in {"passed", "skipped"}:
                print(f"  {r['app']}: container test {ct['result']}: {str(ct.get('detail') or '').splitlines()[0]}")
        _print_old_backups(old, now)
        _print_offsite_line(ctrl.offsite.status())
        return 0

    target = str(getattr(args, "app", "") or "").strip()
    if target:
        apps = [target]
    else:
        st = mgr.status()
        if action == "run":
            apps = mgr.manual_candidates()
        else:
            apps = [r["app"] for r in st["apps"] if r["archives"] and r["deployed"]]
        if not apps:
            print("Nothing to do: no apps with data are deployed." if action == "run" else "No app backups recorded yet.")
            return 0
    results = []
    for app in apps:
        try:
            res = mgr.run_backup(app) if action == "run" else mgr.run_verify(app)
        except (ValueError, OSError) as exc:
            res = {"ok": False, "app": app, "error": str(exc)}
        results.append(res)
        if not as_json:
            (_print_backup_result if action == "run" else _print_verify_result)(res)
    if as_json:
        print(json.dumps({"results": results}, indent=2))
    return 0 if all(r.get("ok") for r in results) else 1


def _print_old_backups(rows: list[dict[str, Any]], now: float) -> None:
    from .app_backups import describe_size

    if not rows:
        return
    print("\nBackups of removed apps and earlier installations. They stay until you delete them:")
    for r in rows:
        n = r["old_archives"]
        print(f"  {r['app']}: {n} backup{'s' if n != 1 else ''}, {describe_size(r['old_size_bytes'])}, newest "
              f"{_ts_text(r['old_newest_at'], now) if r['old_newest_at'] else 'unknown'}"
              f"{' (installed again since)' if r['deployed'] else ''}. Delete: pc backup delete {r['app']}")


def _cmd_backup_delete(args: argparse.Namespace) -> int:
    """`pc backup delete <app>`: only copies of a removed app or an earlier installation, after a yes."""
    from .app_backups import describe_size

    ctrl, _cfg_path = _reliability_ctrl(args)
    mgr = ctrl.app_backups
    try:
        app = validate_app_name(args.app)
        old = mgr.old_archives(app)
        row = next((r for r in mgr.status()["apps"] if r["app"] == app), {})
        if not old:
            why = (f"The backups of '{app}' belong to the app that is installed now. Older ones are replaced by themselves "
                   "(\"retention\" in the backup settings)" if row.get("archives") else f"There are no backups of '{app}'")
            print(f"{why}. Nothing was deleted.", file=sys.stderr)
            return 1
        now = time.time()
        if not args.json:
            print(f"Backups of '{app}' from {'an earlier installation' if row.get('deployed') else 'before it was removed'}:")
            for arc in reversed(old):
                checked = "test-restored" if arc.get("verified_ok") is True else "check failed" if arc.get("verified_ok") is False else "not checked"
                print(f"  {_ts_text(arc.get('created_at'), now)}  {describe_size(arc.get('size_bytes'))}  from {arc.get('node_id') or '?'}  {checked}")
            offsite = sum(1 for a in old if a.get("offsite_synced_at"))
            print("They may be the last copy of that data. Deleting them cannot be undone."
                  + (f" Offsite copies of {offsite} of them are not touched." if offsite else ""))
        if not args.yes:
            if args.json or not sys.stdin.isatty():
                print("Nothing was deleted. Add --yes to delete them without a question.", file=sys.stderr)
                return 1
            if input(f"Type the name of the app ({app}) to delete them: ").strip() != app:
                print("Nothing was deleted.")
                return 1
        res = mgr.delete_old(app, [str(a.get("snapshot_id")) for a in old])
    except (EOFError, KeyboardInterrupt):
        print("\nNothing was deleted.")
        return 1
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Deleted {res['deleted']} backup{'s' if res['deleted'] != 1 else ''} of '{app}' ({describe_size(res['freed_bytes'])}).")
        for path in res["not_deleted"]:
            print(f"  Not in the backup folder of today, or not deletable. Delete it by hand: {path}", file=sys.stderr)
    return 1 if res["not_deleted"] else 0


def _print_offsite_line(st: dict[str, Any]) -> None:
    from .app_backups import describe_age

    if not st["configured"]:
        print("Offsite copies: none. If this Master dies, its backups are gone too (pc backup offsite config --help)")
        return
    if st["policy_error"]:
        print(f"Offsite copies: PAUSED. {st['policy_error']}")
        return
    when = describe_age(st["last_push_at"], time.time())
    print(f"Offsite copies: {'ON' if st['enabled'] else 'OFF'}, to {st['target']['label']}, last complete run {when}")
    if st["last_error"]:
        print(f"  last error: {st['last_error']}")
    if not st["key_saved"]:
        print("  WARNING: the backup key is only on this Master. Without it the copies cannot be opened. "
              "Save it now: pc backup offsite key")


def _offsite_place(args: argparse.Namespace) -> dict[str, Any]:
    """Where the copies are, as far as the options say it."""
    changes: dict[str, Any] = {}
    kind = {"local": "local_dir"}.get(args.type or "", args.type)
    if kind:
        changes["type"] = kind
    for key in ("path", "host", "port", "user", "endpoint", "region", "bucket", "prefix", "access_key_id"):
        if getattr(args, key) is not None:
            changes[key] = getattr(args, key)
    if args.ssh_key is not None:
        changes["key_file"] = args.ssh_key
    if args.address_style:
        changes["path_style"] = args.address_style == "path"
    if args.allow_http:
        changes["allow_http"] = args.allow_http == "on"
    return changes


def _offsite_config(args: argparse.Namespace, mgr: Any) -> int:
    import getpass

    changes = _offsite_place(args)
    kind = changes.get("type")
    if args.keep is not None:
        changes["retention"] = args.keep
    if args.include_settings:
        changes["include_settings"] = args.include_settings == "on"
    if args.enable or args.disable:
        changes["enabled"] = bool(args.enable)
    secret = ""
    if args.secret_stdin:
        secret = sys.stdin.read().strip()
    elif kind == "s3" and sys.stdin.isatty():
        secret = getpass.getpass("Secret access key (not shown; empty keeps the stored one): ").strip()
    if changes or secret:
        pol = mgr.configure(changes, s3_secret=secret)
        print(f"Saved. Copies go to {pol.label}, {pol.retention} per app"
              + (", with this Master itself (pc master restore)." if pol.include_settings else
                 ". This Master itself is NOT copied (--include-settings on)."))
    _print_offsite_line(mgr.status())
    if changes or secret:
        print("Next: pc backup offsite test, then: pc backup offsite push\n"
              "A dashboard that is already running needs a restart, or Reload Config from Disk, to start copying by itself.")
        st = mgr.status()
        if sys.stdin.isatty() and sys.stdout.isatty() and not st["key_saved"] and not st["policy_error"]:
            print()
            _offsite_key(argparse.Namespace(enter="", saved=False, show=False), mgr, Path())
    return 0


def _offsite_key(args: argparse.Namespace, mgr: Any, cfg_path: Path) -> int:
    from .backup_offsite import key_from_text, key_id
    from .state_vault import init_vault_keyfile, validate_vault_keyfile

    terminal = sys.stdin.isatty() and sys.stdout.isatty()
    if args.enter:
        dest = Path(args.enter).expanduser()
        if terminal:
            print("Type the key as you wrote it down. Spaces and small letters do not matter.")
            text = input("Key: ")
        else:
            text = sys.stdin.read()
        key = key_from_text(text)
        if dest.exists():
            if validate_vault_keyfile(str(dest), repo_root=REPO_ROOT).read_bytes() != key:
                print(f"Error: {dest} holds another key. Choose a new file name.", file=sys.stderr)
                return 1
        else:
            dest = init_vault_keyfile(str(dest), repo_root=REPO_ROOT, key_bytes=key)
        cfg = mgr.controller.config
        cfg.auto_update.backup_key_file = str(dest)
        save_config(cfg, cfg_path)
        mgr.mark_key_saved()  # it was just typed from a copy kept elsewhere
        print(f"The key is correct and saved in {dest} (mode 0600). See what is stored: pc backup offsite list")
        return 0
    if args.saved:
        mgr.mark_key_saved()
        print("Noted: you have a copy of the backup key outside this Master.")
        return 0
    if not terminal and not args.show:
        print("Error: the key is only shown on a terminal. In a script, use --show and mind where the output goes.",
              file=sys.stderr)
        return 2
    text = mgr.key_text()
    if not terminal:
        print(text)
        return 0
    groups = text.split()
    print("This key opens your offsite backups. Keep it in a password manager, or on paper, but not on this Master.\n"
          "Anyone who has both the key and the copies can read your data.\n")
    for i in range(0, len(groups), 7):
        print("    " + " ".join(groups[i:i + 7]))
    print("\nTo confirm that you saved it, type the last two groups from your copy (or press Enter to do this later).")
    answer = "".join(input("Last two groups: ").split()).upper()
    if answer != "".join(groups[-2:]):
        print("Not confirmed. " + ("Compare your copy with the key above and run this again."
                                   if answer else "The reminder stays until you run this again."))
        return 1
    mgr.mark_key_saved()
    print("Confirmed. If this Master ever breaks, a new one asks for it: pc master restore")
    return 0


def _cmd_backup_offsite(args: argparse.Namespace) -> int:
    from .app_backups import describe_age, describe_size

    ctrl, cfg_path = _reliability_ctrl(args, saved_state_only=True)  # nothing here talks to a phone
    mgr = ctrl.offsite
    action = getattr(args, "offsite_action", None) or "status"
    as_json = bool(getattr(args, "json", False))
    app = str(getattr(args, "app", "") or "")
    try:
        if action == "config":
            return _offsite_config(args, mgr)
        if action == "key":
            return _offsite_key(args, mgr, cfg_path)
        if action == "pull" and args.settings:  # the older way to say it, with the place and key set up before
            return _master_restore(argparse.Namespace(**{
                **dict.fromkeys(("type", "path", "host", "port", "user", "ssh_key", "endpoint", "region", "bucket", "prefix",
                                 "access_key_id", "address_style", "allow_http")),
                "config": args.config, "folder": "", "secret_stdin": False, "key_file": "", "address": "",
                "snapshot": app, "replace_cluster": args.yes}))
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if action == "pull" and not (app and args.snapshot_id):
        print("Error: name an app and a snapshot ID from `pc backup offsite list`, or use --settings.", file=sys.stderr)
        return 2
    if action == "status":
        res = mgr.status()
    elif action == "test":
        res = mgr.test()
    elif action == "push":
        res = mgr.push(app or None)
    elif action == "list":
        res = mgr.list_remote(app or None)
    else:
        res = mgr.pull(app, args.snapshot_id, extract_to=args.extract_to or None)
    ok = bool(res.get("ok", True))
    if as_json:
        print(json.dumps(res, indent=2))
        return 0 if ok else 1
    now = time.time()
    if action == "status":
        _print_offsite_line(res)
        if res["running"]:
            print("  Copies are being made now.")
        if res["apps"]:
            print(_fmt_table(["APP", "COPIES", "LAST COPY", "STATE"], [
                [name, str(row["copies"]), describe_age(row["last_synced_at"], now),
                 "OLD" if row["stale"] else ("OK" if row["copies"] else "WAITING")] for name, row in res["apps"].items()]))
    elif action == "test":
        for step in res["steps"]:
            print(f"{'OK  ' if step['ok'] else 'FAIL'}  {step['name']}" + (f": {step['detail']}" if step["detail"] else ""))
        if ok:
            print("Offsite copies can be stored and read back.")
    elif action == "push":
        for row in res["results"]:
            state = "nothing new" if row["skipped"] else ("copied and read back" if row["ok"] else f"FAILED - {row['error']}")
            print(f"{row['app']}: {state} ({row['snapshot_id']})")
        if ok and not res["results"]:
            print("There are no backups to copy yet. Make one: pc backup run")
    elif action == "list":
        rows = [[r["app"], r["snapshot_id"], describe_age(r["created_at"], now), describe_size(r["size_bytes"])]
                for r in res["copies"]]
        rows += [["(settings)", r["snapshot_id"], describe_age(r["created_at"], now), describe_size(r["size_bytes"])]
                 for r in res["settings"]]
        if rows:
            print(_fmt_table(["APP", "SNAPSHOT ID", "MADE", "SIZE"], rows))
        elif ok:
            print("Nothing is stored there" + (f" for '{app}'." if app else "."))
    elif ok:
        print(f"{res['app']}: fetched and checked ({res['snapshot_id']})")
        if res["extracted_to"]:
            print(f"  Unpacked into {res['extracted_to']}. Copy it to the phone as described in the Setup Guide, "
                  "\"Without a copy of the settings\".")
        elif res["restorable"]:
            print(f"  Bring the app back once its old phone is off: "
                  f"pc failover restore {res['app']} --to <phone> --snapshot {res['snapshot_id']}")
        else:
            print(f"  Saved as {res['path']}.\n  This Master does not know the installation it belongs to, so it cannot be "
                  "restored automatically.\n  Get the old settings back first (pc master restore), or "
                  "unpack it with --extract-to <new folder>.")
    if not ok:
        print(f"Error: {res['error']}", file=sys.stderr)
    return 0 if ok else 1


def _looks_like_archive(target: str) -> bool:
    from .backup_verify import _is_backup_archive_name

    return "/" in target or target.startswith(".") or _is_backup_archive_name(target) or Path(target).is_file()


def _cmd_backup(args: argparse.Namespace) -> int:
    action = getattr(args, "backup_action", None) or "status"
    if action in {"status", "run"}:
        return _cmd_app_backups(args, action)
    if action == "delete":
        return _cmd_backup_delete(args)
    if action == "offsite":
        return _cmd_backup_offsite(args)
    from .backup_verify import sync_backups_offsite, verify_backup_archive, verify_vault_backups
    from .state_vault import validate_vault_keyfile

    if action == "verify":
        target = str(getattr(args, "archive", "") or "").strip()
        explicit_vault = bool(getattr(args, "vault_dir", "") or getattr(args, "sha256", "") or getattr(args, "key_file", ""))
        if not explicit_vault and not (target and _looks_like_archive(target)):
            if target or _app_backups_recorded(args):
                args.app = target
                return _cmd_app_backups(args, "verify")
    key_bytes: bytes | None = None
    key_file = str(getattr(args, "key_file", "") or "").strip()
    if key_file:
        kp = validate_vault_keyfile(key_file)
        key_bytes = kp.read_bytes()

    if action == "verify":
        archive = str(getattr(args, "archive", "") or "").strip()
        if archive:
            res = verify_backup_archive(Path(archive), expected_sha256=(getattr(args, "sha256", "") or None), key_bytes=key_bytes)
        else:
            vdir = Path(getattr(args, "vault_dir", "") or (Path.home() / ".phonecluster" / "vault"))
            res = verify_vault_backups(vdir, key_bytes=key_bytes)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Backup verify: {'OK' if res.get('ok') else 'FAILED'}")
            for err in res.get("errors") or []:
                print(f"  ERR: {err}", file=sys.stderr)
        return 0 if res.get("ok") else 1

    if action == "sync":
        src = Path(getattr(args, "source_dir", "") or (Path.home() / ".phonecluster" / "vault"))
        cfg_file = Path(args.sync_config) if getattr(args, "sync_config", "") else None
        res = sync_backups_offsite(
            src,
            backend=str(args.backend),
            destination=str(args.dest),
            config_file=cfg_file,
            dry_run=bool(getattr(args, "dry_run", False)),
        )
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Backup sync ({args.backend}): {'OK' if res.get('ok') else 'FAILED'} — {res.get('detail') or res.get('error', '')}")
        return 0 if res.get("ok") else 1

    print(f"Unknown backup action: {action}", file=sys.stderr)
    return 2


def _cmd_ups(args: argparse.Namespace) -> int:
    from .ups_guard import UpsGuardConfig

    cfg_path = resolve_config_path(args.config).resolve()
    cfg = load_config(cfg_path)
    action = getattr(args, "ups_action", None) or "status"
    ctrl = _controller(cfg, saved_state_only=action in {"status", "config"})
    if action == "config":
        merged = dict(getattr(cfg, "ups_guard", {}) or {})
        changes: dict[str, Any] = {}
        if getattr(args, "enable", False):
            changes["enabled"] = True
        elif getattr(args, "disable", False):
            changes["enabled"] = False
        for arg, key in (
            ("floor_pct", "shed_floor_pct"), ("debounce", "debounce_polls"), ("min_usb_nodes", "min_usb_nodes_for_blackout"),
            ("grace", "grace_sec"), ("share", "blackout_share_pct"), ("pause_below", "shed_start_pct"),
            ("resume_at", "resume_min_pct"), ("ups", "nut_ups"),
        ):
            if getattr(args, arg, None) is not None:
                changes[key] = getattr(args, arg)
        for arg, key in (("auto_resume", "auto_resume_on_recovery"), ("phone_shutdown", "autonomous_shutdown_enabled")):
            if getattr(args, arg, None):
                changes[key] = getattr(args, arg) == "on"
        if getattr(args, "keep", None) is not None:
            changes["critical_apps"] = [a.strip() for a in args.keep.split(",") if a.strip()]
        try:
            parsed = UpsGuardConfig.merged(merged, changes)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        cfg.ups_guard = parsed.to_dict()
        save_config(cfg, cfg_path)
    guard = ctrl.ups_guard
    if action == "plan":
        rows = guard.preview(ctrl.poll_health())
        if getattr(args, "json", False):
            print(json.dumps(rows, indent=2))
            return 0
        c = guard._get_config()
        if not rows:
            print("No running apps found on phones that answer.")
        for row in rows:
            print(row["node_id"])
            for key, label in (("at_once", "paused at once (heavy)"), ("later", f"paused below {c.shed_start_pct}%"),
                               ("at_floor", f"kept until {c.shed_floor_pct}%")):
                if row[key]:
                    print(f"  {label:<24} {', '.join(row[key])}")
        if not c.enabled:
            print("Power-cut protection is off. Turn it on: pc ups config --enable")
        return 0
    if action == "resume":
        done = guard.resume_now(ctrl.poll_health())
        if getattr(args, "json", False):
            print(json.dumps(done, indent=2))
        elif not done:
            print("No app is paused by a power cut.")
        else:
            for r in done:
                print(f"{'OK  ' if r['ok'] else 'FAIL'}  {r['name']} on {r['node_id']}" + (f": {r['error']}" if r["error"] else ""))
        return 0 if all(r["ok"] for r in done) else 1
    st = guard.status()
    if getattr(args, "json", False):
        print(json.dumps(st, indent=2))
        return 0
    c = st["config"]
    label = {"ac_power": "power is on", "blackout": "POWER CUT, running on battery",
             "critical_floor": "POWER CUT, batteries nearly empty"}[st["state"]]
    print(f"Power-cut protection: {'on' if st['enabled'] else 'off'}" + (f" ({label})" if st["enabled"] else ""))
    if not st["enabled"]:
        print("  Turn it on: pc ups config --enable")
        return 0
    print(f"  Counts as a power cut : {c['blackout_share_pct']}% of the phones on battery for {c['grace_sec']}s"
          + (f", or the UPS {c['nut_ups']} says so" if c["nut_ups"] else ""))
    print(f"  Pauses                : heavy apps at once, others below {c['shed_start_pct']}%, everything at {c['shed_floor_pct']}%")
    print(f"  Kept longest          : {', '.join(c['critical_apps']) or 'none'}")
    print(f"  Starts them again     : {'by itself' if c['auto_resume_on_recovery'] else 'when you run pc ups resume'}, "
          f"once a phone is above {c['resume_min_pct']}%")
    print(f"  Phone without Master  : {'stops its apps safely at ' + str(c['autonomous_shutdown_battery_pct']) + '%' if c['autonomous_shutdown_enabled'] else 'does nothing by itself'}")
    for key, title in (("shed_apps", "Paused now"), ("ready_to_resume", "Waiting to start")):
        if st[key]:
            print(f"  {title:<22}: " + ", ".join(f"{a['name']} ({a.get('node_id') or '?'})" for a in st[key]))
    for o in st["outages"][:5]:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(o["started_at"]))
        low = f", lowest battery {o['min_battery_pct']}%" if o.get("min_battery_pct") is not None else ""
        print(f"  Power cut {when}: {max(1, round((o['ended_at'] - o['started_at']) / 60))} min{low}")
    return 0


def _cmd_charge_loop(args: argparse.Namespace) -> int:
    from .charge_loop import ChargeLoopConfig

    cfg_path = resolve_config_path(args.config).resolve()
    cfg = load_config(cfg_path)
    action = getattr(args, "charge_loop_action", None) or "status"
    ctrl = _controller(cfg, saved_state_only=action in {"status", "config"})
    if action in {"on", "off"}:
        node_id = str(getattr(args, "node", "") or "").strip()
        if not node_id:
            print("Error: --node is required for on/off.", file=sys.stderr)
            return 2
        try:
            res = ctrl.charge_loop.set_manual_power(node_id, action == "on")
        except (KeyError, ValueError) as exc:
            print(f"Error: {exc.args[0] if exc.args else exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Charge-loop {action.upper()} on {node_id}: {'OK' if res.get('ok') else res.get('error', 'FAILED')}")
        return 0 if res.get("ok") else 1
    if action == "config":
        merged = dict(getattr(cfg, "charge_loop", {}) or {})
        if getattr(args, "enable", False):
            merged["enabled"] = True
        elif getattr(args, "disable", False):
            merged["enabled"] = False
        if getattr(args, "high", None) is not None:
            merged["high_pct"] = int(args.high)
        if getattr(args, "low", None) is not None:
            merged["low_pct"] = int(args.low)
        if getattr(args, "backend", None):
            merged["backend"] = str(args.backend)
        parsed = ChargeLoopConfig.from_dict(merged)
        cfg.charge_loop = parsed.to_dict()
        save_config(cfg, cfg_path)
    st = ctrl.charge_loop.status()
    if getattr(args, "json", False):
        print(json.dumps(st, indent=2))
    else:
        print(f"Charge-Loop: enabled={st.get('enabled')} backend={st.get('backend')} range={st.get('low_pct')}%-{st.get('high_pct')}%")
    return 0


def _app_backups_recorded(args: argparse.Namespace) -> bool:
    from .app_backups import STATUS_FILENAME, BackupStatusStore

    cfg_path = resolve_config_path(getattr(args, "config", None))
    data = BackupStatusStore(cfg_path.parent / STATUS_FILENAME).load()
    return any((e or {}).get("archives") for e in data["apps"].values())


@_needs("master")
def _cmd_failover(args: argparse.Namespace) -> int:
    from .app_backups import describe_age
    from .failover import source_unreachable

    ctrl, _cfg_path = _reliability_ctrl(args)
    mgr = ctrl.failover
    action = getattr(args, "failover_action", None) or "status"
    as_json = bool(getattr(args, "json", False))
    if action == "reconcile":
        try:
            result = mgr.reconcile(args.app, confirmed=bool(args.yes))
        except (KeyError, ValueError, RuntimeError, OSError) as exc:
            print(f"Cannot reconcile '{args.app}': {exc}", file=sys.stderr)
            return 1
        if as_json:
            print(json.dumps(result, indent=2))
        elif result["cleared"]:
            print(f"Cleared the interrupted recovery record for '{args.app}'. Worker services and data are unchanged.")
        else:
            print(f"Recorded owner for '{args.app}' is {result['owner']}. Check {result['from_node']} and {result['target']}.")
            print("Confirm no operation is in flight, one authoritative copy and safe routing. Inspect any staged data.")
            print(f"Only then run pc failover reconcile {args.app} --yes to clear the incident.")
        return 0
    if action in {"status", "events"}:
        live = {snap.node.id: snap for snap in ctrl.poll_health() if snap.node.role == "worker"} if action == "status" else {}
        st = mgr.status(event_limit=int(getattr(args, "limit", 20) or 20))
        if as_json:
            print(json.dumps(st if action == "status" else {"events": st["events"]}, indent=2))
            return 0
        now = float(st["now"])
        if action == "status":
            if st.get("policy_error"):
                print(f"Failover settings problem: {st['policy_error']}", file=sys.stderr)
            print(f"Automatic failover: {'ON' if st['enabled'] else 'OFF'} "
                  f"(acts after {st['grace_sec']}s and {st['min_failed_polls']} missed polls; "
                  f"old copies on returning phones: {st['return_action']})")
            rows = [[nid, "reachable" if snap.online else
                     ("UNREACHABLE" if source_unreachable(snap) else "HEALTH UNKNOWN") +
                     f" ({(snap.error or 'no reply')[:60]})"]
                    for nid, snap in sorted(live.items())]
            if rows:
                print(_fmt_table(["NODE", "NOW"], rows))
            if st["app_modes"]:
                unfenced = set(st.get("needs_fencing") or [])
                print(_fmt_table(["APP", "IF ITS PHONE DIES"], [[a, {
                    "auto": "move automatically", "manual": "alert + offer restore from backup",
                    "auto_restore": "restore from verified backup automatically", "pinned": "stay down (pinned)",
                }.get(m, m) if a not in unfenced else 'alert + offer restore (auto restore needs "fencing": "operator")']
                    for a, m in st["app_modes"].items()]))
            for p in st["pending"]:
                if p.get("uncertain_target"):
                    print(f"\nCHECK BOTH COPIES: '{p['app']}' on {p['from_node']} and {p['uncertain_target']}.")
                    print("  The destination is unconfirmed. Automatic retries are paused. Inspect with pc apps ps.")
                    print(f"  Check the placement with pc failover reconcile {p['app']}")
                    continue
                when = describe_age(p.get("backup_created_at"), now) if p.get("backup_created_at") else ""
                print(f"\nWAITING: '{p['app']}' is down with {p['from_node']} (since {describe_age(p.get('since'), now)}).")
                if p.get("backup_snapshot_id"):
                    print(f"  Newest verified backup: {p['backup_snapshot_id']} ({when}).")
                    print(f"  Restore it elsewhere:   pc failover restore {p['app']} --to {p.get('suggested_node') or '<node>'}")
                elif p.get("stateless"):
                    print(f"  Retry the move:         pc failover restore {p['app']} --to <node>")
                else:
                    print("  No verified backup exists; it comes back when the phone returns.")
                if p.get("note"):
                    print(f"  Note: {p['note']}")
            for c in st["stale_copies"]:
                print(f"\nOLD COPY: '{c['app']}' on {c['node_id']} will be "
                      f"{'stopped (done, waiting for you to remove it)' if c.get('stopped') else 'stopped and unregistered when that phone returns'}.")
            if not st["pending"] and not st["stale_copies"]:
                print("\nNothing waiting.")
        events = st["events"]
        if action == "events" or events:
            print("\nRecent events:" if action == "status" else "Failover events (newest first):")
            for ev in events[: (5 if action == "status" else len(events))]:
                print(f"  {time.strftime('%Y-%m-%d %H:%M', time.localtime(ev['at']))}  {ev['message']}")
            if not events:
                print("  (none)")
        return 0

    if action == "restore":
        app = str(args.app)
        to_node = str(getattr(args, "to", "") or "") or None
        snap_id = str(getattr(args, "snapshot", "") or "")
        try:
            plan = mgr.plan_restore(app, to_node=to_node, snapshot_id=snap_id)
        except (KeyError, ValueError, RuntimeError, OSError) as exc:
            print(f"Error: {exc.args[0] if isinstance(exc, KeyError) and exc.args else exc}", file=sys.stderr)
            return 1
        arc = plan.get("backup")
        print(f"Plan: bring '{plan['app']}' back on {plan['to_node']} (it was on {plan['from_node']}, which is offline).")
        print(f"  Placement: {plan['placement_reason']}")
        if arc:
            created = float(arc.get("created_at") or 0)
            print(f"  Data: backup {arc.get('snapshot_id')} taken {_ts_text(created, time.time())}.")
            print(f"  WARNING: anything '{plan['app']}' saved after {time.strftime('%Y-%m-%d %H:%M', time.localtime(created))} "
                  "will NOT be in the restored copy.")
            print(f"  The old copy on {plan['from_node']} is not deleted: when that phone returns it is stopped and its data kept.")
            if not getattr(args, "yes", False):
                if not sys.stdin.isatty():
                    print("Re-run with --yes to confirm.", file=sys.stderr)
                    return 1
                if input("Type 'yes' to restore: ").strip().lower() != "yes":
                    print("Cancelled.")
                    return 1
        else:
            print("  This app keeps no data; it is simply redeployed.")
        try:
            res = mgr.restore(app, to_node=plan["to_node"], confirmed=True, snapshot_id=snap_id, expected_plan=plan)
        except (KeyError, ValueError, RuntimeError, OSError) as exc:
            print(f"Error: {exc.args[0] if isinstance(exc, KeyError) and exc.args else exc}", file=sys.stderr)
            return 1
        if as_json:
            print(json.dumps(res, indent=2, default=str))
        elif res.get("ok"):
            extra = f", {res['restored_files']} files restored" if res.get("restored_files") else ""
            print(f"Done: '{res['app']}' now runs on {res['to_node']}{extra}.")
        else:
            print(f"Restore failed: {res.get('error')}", file=sys.stderr)
        return 0 if res.get("ok") else 1

    print(f"Unknown failover action: {action}", file=sys.stderr)
    return 2


def _cmd_wan_failover(args: argparse.Namespace) -> int:
    from .wan_failover import WanFailoverConfig, generate_wan_failover_setup_script

    cfg_path = resolve_config_path(args.config).resolve()
    cfg = load_config(cfg_path)
    action = getattr(args, "wan_failover_action", None) or "status"
    ctrl = _controller(cfg, saved_state_only=action in {"status", "config", "setup-script"})
    if action == "setup-script":
        from .usb_hardening import node_pinned_iface, node_usb_subnet_info

        wf = WanFailoverConfig.from_dict(dict(getattr(cfg, "wan_failover", {}) or {}))
        sim_id = str(getattr(args, "sim_node", "") or wf.sim_node_id or "").strip()
        if not sim_id:
            print("Error: configure sim_node_id or pass --sim-node.", file=sys.stderr)
            return 2
        node = cfg.get_node(sim_id)
        _prefix, idx, _host_ip, phone_ip = node_usb_subnet_info(node, fallback_index=1)
        iface = node_pinned_iface(node, idx)
        script = generate_wan_failover_setup_script(
            node.id, iface, phone_ip, metric=wf.fallback_metric, socket_path=wf.socket_path
        )
        print(script, end="")
        return 0
    if action == "config":
        merged = dict(getattr(cfg, "wan_failover", {}) or {})
        if getattr(args, "enable", False):
            merged["enabled"] = True
        elif getattr(args, "disable", False):
            merged["enabled"] = False
        if getattr(args, "sim_node", ""):
            merged["sim_node_id"] = str(args.sim_node).strip()
        if getattr(args, "data_cap_mb", None) is not None:
            merged["data_cap_mb"] = int(args.data_cap_mb)
        parsed = WanFailoverConfig.from_dict(merged)
        cfg.wan_failover = parsed.to_dict()
        save_config(cfg, cfg_path)
    st = ctrl.wan_failover.status()
    if getattr(args, "json", False):
        print(json.dumps(st, indent=2))
    else:
        print(f"WAN Failover: enabled={st.get('enabled')} state={st.get('state')} sim_node={st.get('sim_node_id') or '-'} cap={st.get('data_cap_mb')}MB")
    return 0


def _cmd_sensors(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    action = getattr(args, "sensors_action", None) or "status"
    ctrl = _controller(cfg, saved_state_only=action == "status")
    if action == "start":
        res = ctrl.phone_sensors.start_bridge(
            node_id=str(args.node),
            kind=str(args.kind),
            target_url=str(getattr(args, "target_url", "") or ""),
        )
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Sensor bridge ({args.kind} on {args.node}): {'OK' if res.get('ok') else res.get('error', 'FAILED')}")
        return 0 if res.get("ok") else 1
    if action == "stop":
        res = ctrl.phone_sensors.stop_bridge(node_id=str(args.node), kind=str(args.kind))
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Sensor bridge stop ({args.kind} on {args.node}): {'OK' if res.get('ok') else res.get('error', 'FAILED')}")
        return 0 if res.get("ok") else 1
    st = ctrl.phone_sensors.status()
    if getattr(args, "json", False):
        print(json.dumps(st, indent=2))
    else:
        print(f"Phone Sensors: {len(st.get('bridges') or [])} configured bridge(s)")
    return 0


def _cmd_secrets(args: argparse.Namespace) -> int:
    import getpass
    from .secrets_store import EncryptedSecretsStore

    state_dir = Path(getattr(args, "state_dir", "") or (Path.home() / ".phonecluster"))
    key_path = Path(args.key_file) if getattr(args, "key_file", "") else None
    action = getattr(args, "secrets_action", None) or "list"
    store = EncryptedSecretsStore(state_dir, key_path=key_path, auto_init_key=(action == "set"))

    if action == "list":
        try:
            items = store.list_secrets()
        except (FileNotFoundError, ValueError):
            items = []
        if getattr(args, "json", False):
            print(json.dumps({"secrets": items}, indent=2))
            return 0
        if not items:
            print("No encrypted secrets stored yet.")
            return 0
        rows = [[str(i.get("name")), str(i.get("version", 1)), str(i.get("sha256_prefix", "")), str(i.get("updated_at", ""))] for i in items]
        print(_fmt_table(["NAME", "VER", "SHA256-PREFIX", "UPDATED"], rows))
        return 0

    if action == "delete":
        deleted = store.delete_secret(str(args.name))
        if getattr(args, "json", False):
            print(json.dumps({"deleted": deleted, "name": args.name}, indent=2))
        else:
            print(f"{'Deleted' if deleted else 'Not found'}: {args.name}")
        return 0 if deleted else 1

    if action in {"set", "rotate"}:
        val_env = str(getattr(args, "value_env", "") or "").strip()
        if val_env:
            if val_env not in os.environ:
                print(f"Error: environment variable '{val_env}' is not set.", file=sys.stderr)
                return 2
            secret_val = os.environ[val_env]
        elif getattr(args, "value_stdin", False):
            secret_val = sys.stdin.read().rstrip("\r\n")
        else:
            secret_val = getpass.getpass(f"Enter value for secret://{args.name}: ")
        if not secret_val:
            print("Error: secret value cannot be empty.", file=sys.stderr)
            return 2
        if action == "set":
            meta = store.set_secret(str(args.name), secret_val)
            if getattr(args, "json", False):
                print(json.dumps(meta, indent=2))
            else:
                print(f"Stored secret://{meta['name']} (version={meta['version']}, sha256={meta['sha256_prefix']}...).")
            return 0
        # action == "rotate"
        _load_modules("master")
        cfg_path = resolve_config_path(args.config).resolve()
        ctrl = MasterController(load_config(cfg_path)) if cfg_path.is_file() else None
        apps_state = ctrl.apps.load_apps_state(config_path=cfg_path, strict=False) if ctrl is not None else {}
        res = store.rotate_secret(str(args.name), secret_val, controller=ctrl, apps_state=apps_state)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Rotated secret://{args.name} (affected_apps={len(res.get('affected_apps') or [])}).")
        return 0

    print(f"Unknown secrets action: {action}", file=sys.stderr)
    return 2


def _cmd_cron(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(args.config).resolve()
    cfg = load_config(cfg_path)
    action = getattr(args, "cron_action", None) or "list"
    ctrl = _controller(cfg, saved_state_only=action == "list")
    if action == "add":
        job_spec: dict[str, Any] = {
            "job_id": str(args.id),
            "schedule": str(args.schedule),
            "kind": str(args.kind),
            "command": str(getattr(args, "command", "") or ""),
            "builtin_name": str(getattr(args, "builtin", "") or ""),
        }
        job_d = ctrl.cron.add_job(
            job_spec,
            allow_arbitrary_command=True,
            source="cli",
        )
        out = {"ok": True, "job": job_d, "enabled": ctrl.cron.enabled}
        if getattr(args, "json", False):
            print(json.dumps(out, indent=2))
        else:
            print(f"Added cron job '{job_d.get('job_id')}' ({job_d.get('schedule')}, local time).")
            if not out["enabled"]:
                print("Scheduled jobs are off. Turn them on with: pc cron enable")
        return 0
    if action == "remove":
        removed = ctrl.cron.remove_job(str(args.id), allow_arbitrary_command=True, source="cli")
        print(json.dumps({"removed": removed, "job_id": args.id}, indent=2) if getattr(args, "json", False) else f"{'Removed' if removed else 'Not found'}: {args.id}")
        return 0 if removed else 1
    if action in {"pause", "resume"}:
        try:
            job_d = ctrl.cron.set_job_paused(str(args.id), action == "pause", allow_command_jobs=True)
        except KeyError as exc:
            print(f"Error: {exc.args[0]}", file=sys.stderr)
            return 1
        print(json.dumps({"ok": True, "job": job_d}, indent=2) if getattr(args, "json", False) else f"{'Paused' if action == 'pause' else 'Resumed'} cron job '{args.id}'.")
        return 0
    if action in {"enable", "disable"}:
        ctrl.cron.set_enabled(action == "enable")
        cfg.cron_enabled = action == "enable"
        save_config(cfg, cfg_path)
    st = ctrl.cron.status()
    if getattr(args, "json", False):
        print(json.dumps(st, indent=2))
    else:
        print(f"Cluster Cron: enabled={st.get('enabled')} jobs={len(st.get('jobs') or [])}")
        for j in st.get("jobs") or []:
            print(f"  {j.get('job_id')}: [{j.get('schedule')}] kind={j.get('kind')} paused={j.get('paused')}")
            if j["running"]:
                since = time.strftime("%Y-%m-%d %H:%M", time.localtime(j["running"]["since"]))
                print(f"      running since {since} on {j['running']['node_id'] or 'the Master'}")
            if j["last_run_ts"]:
                last = time.strftime("%Y-%m-%d %H:%M", time.localtime(j["last_run_ts"]))
                detail = j["last_error"] or (f"exit code {j['last_returncode']}" if j["last_returncode"] is not None else "")
                print(f"      last run {last} on {j['last_node_id'] or 'the Master'}: {'OK' if j['last_ok'] else 'FAILED'}"
                      + (f" ({detail})" if detail else ""))
                for line in j["last_output"].splitlines()[-5:]:
                    print(f"        {line}")
        if st["jobs"]:
            print(f"Times are the Master's local time ({st['timezone']}). Jobs run while the dashboard is running.")
        if st["state_error"]:
            print(f"Warning: {st['state_error']}", file=sys.stderr)
        elif st["invalid_jobs"]:
            print(f"Warning: {st['invalid_jobs']} invalid job(s) in {st['config_path']} are ignored", file=sys.stderr)
    return 0


def _print_claims(rows: list[dict[str, Any]]) -> bool:
    """What each phone said to its new Master. Returns whether every one that is on accepted it."""
    said = {
        "ok": "OK", "off": "OFF. It is told by the running dashboard when it returns",
        "old": "OK, but its PhoneCluster is too old to refuse the old Master",
    }
    for r in rows:
        print(f"  {r['node_id']}: {said.get(r['state']) or 'REFUSED - ' + r['error']}")
    return all(r["state"] in said for r in rows)


def _dashboard_service(action: str) -> bool:
    """Stop or start the dashboard service, if there is one. Returns whether nothing is left to do."""
    unit = "phonecluster-dashboard.service"
    if not shutil.which("systemctl"):
        return True

    def run(*argv: str, quiet: bool = True) -> bool:
        try:
            return subprocess.run(argv, shell=False, timeout=90, **(
                {"stdin": subprocess.DEVNULL, "capture_output": True} if quiet else {})).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    if not run("systemctl", "is-active" if action == "stop" else "is-enabled", "--quiet", unit):
        return True
    if os.geteuid() == 0:
        return run("systemctl", action, unit)
    return run("sudo", "-n", "systemctl", action, unit) or (
        sys.stdin.isatty() and run("sudo", "systemctl", action, unit, quiet=False))


def _restore_source(args: argparse.Namespace, mgr: Any, secret: str) -> tuple[Any, dict[str, Any] | None, Any]:
    """Where to read from: its policy, the settings to keep using it for new copies (None: as in the copy), the target."""
    from .backup_offsite import S3_SECRET_NAME, OffsitePolicy
    from .offsite_targets import mount_problem

    place = _offsite_place(args)
    if args.folder:
        if place.get("type") not in (None, "local_dir") or "path" in place:
            raise ValueError("Use either --from or --type")
        place = {"type": "local_dir", "path": os.path.abspath(os.path.expanduser(args.folder))}
    if not place:
        pol = mgr.policy()
        if not pol.configured:
            raise ValueError("Say where the copies are, for example: pc master restore --from /mnt/usb-backup/phonecluster\n"
                             "More examples: pc master restore --help")
        return pol, None, mgr.open_target(pol, reading=True)
    if place.get("type") == "s3":
        place["secret_access_key"] = f"secret://{S3_SECRET_NAME}"
    if place.get("type") == "local_dir":
        folder = Path(place.get("path") or "")
        if not folder.is_dir():
            raise ValueError(f"There is no folder {folder}. Is the drive plugged in and mounted?")
        # The owner may name the drive instead of the folder on it.
        inside = [folder, *sorted(p for p in folder.iterdir() if p.is_dir() and not p.is_symlink())]
        folder = next((p for p in inside if any(p.glob("pcbackup1.*.pcenc")) or any(p.glob("pcbackup1_settings.*.pcenc"))), folder)
        place["path"] = str(folder)
    pol = OffsitePolicy.from_dict(place)
    target = mgr.open_target(pol, s3_secret=secret, reading=True)
    keep: dict[str, Any] | None = place
    if pol.type == "local_dir":
        try:
            mgr.open_target(pol)
            keep = None if mount_problem(Path(pol.path), mgr.config_path().parent) else place
        except ValueError:
            keep = None  # fine for reading, but no place for copies
    return pol, keep, target


def _restore_find(args: argparse.Namespace, mgr: Any, target: Any) -> dict[str, Any]:
    """The newest usable copy, opened with the key from a file, from this Master, or typed in."""
    from .backup_offsite import key_from_text
    from .state_vault import validate_vault_keyfile

    def fetch(key: bytes) -> dict[str, Any]:
        found = mgr.fetch_settings(args.snapshot, source=(key, target))
        if not found["ok"]:
            raise ValueError(found["error"])
        return found

    if args.key_file:
        raw = Path(args.key_file).expanduser().read_bytes()
        try:
            return fetch(key_from_text(raw.decode("ascii")))  # written down as text
        except (UnicodeDecodeError, ValueError) as exc:
            if "typing mistake" not in str(exc) and not isinstance(exc, UnicodeDecodeError):
                raise
        return fetch(raw)
    own = str(mgr.controller.config.auto_update.backup_key_file or "")
    if own:
        with contextlib.suppress(ValueError, OSError):
            return {**fetch(validate_vault_keyfile(own, repo_root=REPO_ROOT).read_bytes()), "own_key": True}
    if not sys.stdin.isatty():
        return fetch(key_from_text(sys.stdin.read()))
    print("Type the backup key as you wrote it down. Spaces and small letters do not matter.")
    for left in (2, 1, 0):
        try:
            return fetch(key_from_text(input("Key: ")))
        except ValueError as exc:
            if not left:
                raise
            print(f"  {exc}")
    raise AssertionError


@_needs("discovery")
def _master_restore(args: argparse.Namespace) -> int:
    import getpass

    from .app_backups import describe_age
    from .backup_offsite import key_id
    from .master_recovery import align_apps
    from .onboard import ensure_master_ssh_key
    from .state_vault import init_vault_keyfile, validate_vault_keyfile

    if not resolve_config_path(args.config).exists():
        print("Error: PhoneCluster is not set up here yet. Install it as a Master first, then run this again.", file=sys.stderr)
        return 1
    ctrl, cfg_path = _reliability_ctrl(args, saved_state_only=True)
    mgr = ctrl.offsite
    secret = ""
    if args.type == "s3":
        secret = (sys.stdin.readline() if args.secret_stdin or not sys.stdin.isatty()
                  else getpass.getpass("Secret access key of the storage (not shown): ")).strip()
    pol, place, target = _restore_source(args, mgr, secret)
    found = _restore_find(args, mgr, target)
    cfg = found["_config"]
    print(f"Found the Master of '{cfg.cluster_name}' in {pol.label}, copied {describe_age(found['created_at'], time.time())}: "
          f"{found['phones']} phones, {found['apps']} apps.")
    if found["skipped"]:
        print(f"  {found['skipped']} newer copies are damaged. This is the newest one that is whole.")
    if not found["complete"]:
        print("  It was made by an older PhoneCluster. Scheduled jobs, stored secrets and the certificate authority are not in it.")

    phones = [n.id for n in ctrl.config.nodes if n.role == "worker"]
    here = list(mgr.backups.deployed_apps())
    if (phones or here) and not args.replace_cluster:
        same = ctrl.config.auth_token == cfg.auth_token
        print(f"\nWARNING: this machine is already the Master of {'this cluster' if same else 'ANOTHER cluster'}: "
              f"{len(phones)} phones ({', '.join(phones[:8])}), {len(here)} apps.\n"
              "Its settings, app list, secrets and certificate authority are replaced by the copy.")
        if not sys.stdin.isatty():
            print("Nothing was changed. To replace them, run this again with --replace-cluster", file=sys.stderr)
            return 1
        if input("Type 'replace' to go on: ").strip().lower() != "replace":
            print("Nothing was changed.")
            return 1

    address = args.address.strip() or detect_local_ip()
    if not args.address and is_loopback_or_unspecified_host(address):
        address = ""
        print("  This machine has no network address yet. The one of the old Master stays in the settings.")
    elif args.address:
        validate_host(address)
    if not _dashboard_service("stop"):
        print("Error: the dashboard is still running. Stop it, then run this again: sudo systemctl stop phonecluster-dashboard",
              file=sys.stderr)
        return 1

    key = found["_key"]
    key_path = Path.home() / ".phonecluster" / "backup.key"
    if key_path.exists() and validate_vault_keyfile(str(key_path), repo_root=REPO_ROOT).read_bytes() != key:
        key_path = key_path.with_name(f"backup-{key_id(key)[:8]}.key")
    if not key_path.exists():
        init_vault_keyfile(str(key_path), repo_root=REPO_ROOT, key_bytes=key)
    done = mgr.apply_settings(found, place=place, key_file=str(key_path), address=address, s3_secret=secret)

    ctrl, cfg_path = _reliability_ctrl(args)  # from here on as the new Master
    cfg, mgr = ctrl.config, ctrl.offsite
    print("Settings restored." + (f" The previous ones are in {done['previous']}." if phones or here else ""))
    try:
        pubkey = str(ensure_master_ssh_key()["public_key"])
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        pubkey = ""
        print(f"  No SSH key could be made ({exc}). pc sync needs one: pc sync --setup-keys")
    print("Telling the phones:")
    rows = ctrl.mastership.take_over(ssh_pubkey=pubkey, raise_term=False)
    workers = {n.id for n in cfg.nodes if n.role == "worker"}
    accepted = _print_claims([r for r in rows if r["node_id"] in workers])
    for line in align_apps(ctrl, cfg_path):
        print(f"  {line}")
    problem = ""
    try:
        mgr.adopt_copies()
        if not found.get("own_key"):
            mgr.mark_key_saved()  # it was just read from outside this Master
    except (OSError, ValueError, RuntimeError) as exc:
        problem = str(exc)
    started = _dashboard_service("start")
    return _restore_next_steps(ctrl, mgr, done, accepted=accepted, started=started, problem=problem, address=address,
                               outdated=[r["node_id"] for r in rows if r["state"] == "old" and r["node_id"] in workers])


def _restore_next_steps(ctrl: Any, mgr: Any, done: dict[str, Any], *, accepted: bool, started: bool, problem: str,
                        address: str, outdated: list[str]) -> int:
    """What the program cannot do itself. Printed as a numbered list with exact commands."""
    cfg = ctrl.config
    steps: list[str] = []
    if not started:
        steps.append("Start the dashboard: sudo systemctl start phonecluster-dashboard")
    if not accepted:
        steps.append("A phone refused this Master. Set only that one up again: pc pair")
    if outdated:
        steps.append(f"Update {', '.join(outdated)}, so that they refuse the old Master: pc sync --setup-keys")
    if done["old_address"]:
        steps.append(f"The old Master had the address {done['old_address']}, this one has {address}. Change it wherever you entered "
                     "it: DNS names, port forwarding in the router, bookmarks, apps on your computers")
    if problem:
        steps.append(f"New offsite copies do not work yet. Check with: pc backup offsite test\n     {problem}")
    elif not mgr.policy().configured:
        steps.append("Set up offsite copies again: pc backup offsite config --help")
    master = next((n.id for n in cfg.nodes if n.role == "master"), "")
    lost = [name for name, rec in sorted(mgr.backups.deployed_apps().items()) if rec.get("node_id") == master]
    if lost:
        stored = mgr.list_remote()["copies"]
        for app in lost:
            snap = next((c["snapshot_id"] for c in stored if c["app"] == app), "")
            steps.append(f"{app} ran on the old Master itself. Bring it back on a phone: " + (
                f"pc backup offsite pull {app} {snap} && " if snap else "") + f"pc failover restore {app} --to <phone>")
    if master:
        steps.append(f"{'After that, let' if lost else 'Let'} this machine run jobs and apps itself, if the old one did: "
                     f"pc sync --node {master}")
    home = Path.home() / ".phonecluster"
    mode = _json_mode(home / "remote_access.json") if "state/remote_access.json" in done["files"] else ""
    if mode:
        steps.append(f"Turn remote access on again: pc remote setup {mode} --apply")
    if "state/serial_bridges.json" in done["files"]:
        steps.append("Plug the USB radios in and run: pc serial-bridge service --apply")
    steps.append("Check everything: pc doctor")
    print("\nThis machine is the Master now. Keep the old one turned off; "
          + ("phones with an older PhoneCluster would obey both." if outdated else "the phones refuse it if it comes back.")
          + "\nWhat is left:")
    for i, step in enumerate(steps, 1):
        print(f"  {i}. {step}")
    return 0 if accepted and started and not problem else 1


def _json_mode(path: Path) -> str:
    try:
        return str(json.loads(path.read_text(encoding="utf-8")).get("mode") or "")
    except (OSError, ValueError, AttributeError):
        return ""


def _master_takeover(args: argparse.Namespace) -> int:
    ctrl, _cfg_path = _reliability_ctrl(args)
    if not args.yes:
        print("This Master takes charge of all phones in its list. Any other Master of this cluster is refused from then on.")
        if not sys.stdin.isatty():
            print("Re-run with --yes to confirm.", file=sys.stderr)
            return 1
        if input("Type 'yes' to go on: ").strip().lower() != "yes":
            print("Cancelled.")
            return 1
    phones = {n.id for n in ctrl.config.nodes if n.role == "worker"}
    return 0 if _print_claims([r for r in ctrl.mastership.take_over() if r["node_id"] in phones]) else 1


def _cmd_master(args: argparse.Namespace) -> int:
    from .master_standby import StandbyConfig, init_standby_key, load_standby_key, promote_standby, standby_status, sync_to_standby
    from .tls_ca import resolve_ca_dir

    action = getattr(args, "master_action", None) or "standby"
    if action == "promote":
        key_bytes = load_standby_key(Path(args.key_file))
        switch_wifi = not bool(getattr(args, "keep_usb", False))
        res = promote_standby(
            Path(args.bundle),
            Path(args.target_config_dir),
            key_bytes=key_bytes,
            ca_dir=resolve_ca_dir(getattr(args, "ca_dir", "") or None),
            state_dir=Path.home() / ".phonecluster",  # where `pc secrets` looks for the vault
            switch_to_wifi=switch_wifi,
            standby_ip=str(getattr(args, "standby_ip", "") or ""),
        )
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Promoted Standby Master -> {args.target_config_dir} (switch_to_wifi={switch_wifi}).")
            for w in res.get("warnings") or []:
                print(f"  WARN: {w}", file=sys.stderr)
            print("Then make the phones obey this Master only, so that the old one cannot interfere: pc master takeover")
        return 0

    if action == "takeover":
        return _master_takeover(args)
    if action == "restore":
        try:
            return _master_restore(args)
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    sb_action = getattr(args, "standby_action", None) or "status"
    if sb_action == "init":
        res = init_standby_key(Path(args.key_file))
        print(json.dumps(res, indent=2) if getattr(args, "json", False) else f"Created 0600 pre-shared standby key at {res['keyfile_path']}. Copy out-of-band to Standby.")
        return 0
    cfg_path = resolve_config_path(args.config).resolve()
    cfg = load_config(cfg_path)
    sb_cfg = StandbyConfig.from_dict(dict(getattr(cfg, "standby", {}) or {}))
    if sb_action == "sync":
        kp = Path(getattr(args, "key_file", "") or sb_cfg.keyfile_path)
        key_bytes = load_standby_key(kp)
        res = sync_to_standby(_controller(cfg, saved_state_only=False), sb_cfg, config_dir=cfg_path.parent, key_bytes=key_bytes,
                              ca_dir=resolve_ca_dir(None), state_dir=Path.home() / ".phonecluster")
        print(json.dumps(res, indent=2) if getattr(args, "json", False) else f"Standby sync: {'OK' if res.get('ok') else res.get('error', 'FAILED')}")
        return 0 if res.get("ok") else 1
    st = standby_status(sb_cfg)
    print(json.dumps(st, indent=2) if getattr(args, "json", False) else f"Standby Master: enabled={st.get('enabled')} host={st.get('standby_host') or '-'}")
    return 0


def _cmd_chaos(args: argparse.Namespace) -> int:
    from .chaos import run_chaos_suite

    selected: list[str] = []
    if getattr(args, "drop_usb", False):
        selected.append("drop_usb")
    if getattr(args, "kill_mid_move", False):
        selected.append("kill_mid_move")
    if getattr(args, "spike_temp", None) is not None:
        selected.append("spike_temp")
    if getattr(args, "corrupt_vault", False):
        selected.append("corrupt_vault")
    if getattr(args, "allow_from", False):
        selected.append("allow_from")
    if getattr(args, "all", False) or not selected:
        selected = None  # type: ignore[assignment]
    spike_c = float(args.spike_temp) if getattr(args, "spike_temp", None) is not None else 48.0
    rep = run_chaos_suite(scenarios=selected, spike_temp_c=spike_c)
    if getattr(args, "json", False):
        print(json.dumps(rep, indent=2))
    else:
        print(f"Chaos Harness: {'PASS' if rep.get('ok') else 'FAILED'} ({rep.get('passed_count', 0)}/{rep.get('total_count', 0)})")
        for sc in rep.get("scenarios") or []:
            checks = sc.get("checks") or []
            ok_checks = sum(1 for c in checks if isinstance(c, dict) and c.get("passed"))
            detail = str(sc.get("error") or f"{ok_checks}/{len(checks)} checks passed")
            print(f"  [{'OK' if sc.get('passed') else 'FAIL'}] {sc.get('scenario')}: {detail}")
    return 0 if rep.get("ok") else 1


class _NeedFullParser(Exception):
    """Raised when argparse picked a subcommand that a lazily built parser skipped."""


class _SkippedParser:
    """Stand-in for a subcommand parser that this invocation will never use.

    Every method call (add_argument, set_defaults, add_subparsers, add_parser, groups ...) is
    absorbed and returns the stand-in itself, so `build_parser` runs unchanged.
    """

    def __getattr__(self, _name: str) -> Any:
        return self._absorb

    def _absorb(self, *_args: Any, **_kwargs: Any) -> "_SkippedParser":
        return self

    def parse_known_args(self, *_args: Any, **_kwargs: Any) -> Any:
        raise _NeedFullParser()


_CHOICE_ERROR_RE = re.compile(
    r"^(?P<prefix>.*?)invalid choice: '(?P<bad>[^']*)'.*?\(choose from (?P<choices>.*)\)\s*$", re.S
)


class _PcArgumentParser(argparse.ArgumentParser):
    """argparse with a short "did you mean" line instead of a wall of every possible choice."""

    pc_wanted: tuple[str, ...] = ()  # the words after this parser's own name; () builds everything below it

    def add_subparsers(self, **kwargs: Any) -> Any:  # type: ignore[override]
        if not self.pc_wanted:
            return super().add_subparsers(**kwargs)
        sub = super().add_subparsers(action=_LazySubParsersAction, **kwargs)
        sub._pc_wanted = self.pc_wanted
        return sub

    def error(self, message: str) -> Any:  # type: ignore[override]
        m = _CHOICE_ERROR_RE.match(message)
        if m:
            import difflib

            choices = [c.strip().strip("'\"") for c in m.group("choices").split(",") if c.strip()]
            bad = m.group("bad")
            close = difflib.get_close_matches(bad, choices, n=3, cutoff=0.6)
            if close:
                hint = " Did you mean " + " or ".join(repr(c) for c in close) + "?"
            elif len(choices) <= 12:
                hint = " Choose from: " + ", ".join(choices) + "."
            else:
                hint = " Run 'pc help' to see the common commands, or 'pc help all' for every one."
            # The usage line would repeat every choice; the suggestion is what helps.
            self.exit(2, f"{self.prog}: error: {m.group('prefix')}invalid choice: {bad!r}.{hint}\n")
        super().error(message)


QUICK_HELP = """PhoneCluster: spare phones working together as one cluster.

Start here
  pc add                   Add a phone: USB, Wireless debugging, SSH or Wi-Fi pairing
  pc doctor                Check the Master and every phone, with a fix for each problem
  pc dashboard             Web dashboard and phone app on port 8080 (unlock code: pc token)

Every day
  pc status                Phones, temperatures and jobs (live view: pc btop)
  pc run "<command>"       Run a command on the best phone
  pc apps search <word>    Find an app, then install it with: pc apps deploy <app>
  pc logs --all --follow   Live logs from every app

Keep it safe
  pc backup status         Backups and their last check
  pc failover status       What happens to apps if a phone dies
  pc update --sync         Update the Master and every phone

When something is wrong
  pc report                One file to send to somebody who helps you, without passwords or keys
  pc fieldtest             Test everything step by step on your own phones

More
  pc                       A menu with all of this
  pc help all              Every command
  pc help <command>        Help for one command, for example: pc help apps
"""


def _cmd_help(args: argparse.Namespace) -> int:
    topic = [t for t in (getattr(args, "topic", None) or []) if t]
    if not topic:
        print(QUICK_HELP, end="")
        return 0
    if topic == ["all"]:
        build_parser().print_help()
        return 0
    return main([*topic, "-h"])


def _print_add_methods() -> None:
    print("  - Android or Ubuntu Touch: turn on USB debugging, plug it in, then run: pc add")
    print("  - A Linux phone with SSH (postmarketOS, Mobian...): pc add <user>@<phone-ip>")
    print("  - Over Wi-Fi without a cable, run pc pair and follow the instructions it prints")


def _cmd_report(args: argparse.Namespace) -> int:
    from .support_report import cmd_report

    return cmd_report(args)


def _cmd_fieldtest(args: argparse.Namespace) -> int:
    from .fieldtest import cmd_fieldtest

    return cmd_fieldtest(args)


def _cmd_add(args: argparse.Namespace) -> int:
    """Add a phone the simplest way that fits what is connected."""
    if getattr(args, "no_pair", False):
        print("Ways to add a phone (preview only):")
        _print_add_methods()
        return 0
    base = ["-c", args.config] if getattr(args, "config", None) else []
    target = str(getattr(args, "target", "") or "").strip()
    if target:
        print(f"Setting up {target} over SSH...")
        return main([*base, "ssh-setup", target])
    try:
        from .usbhub import list_adb_devices

        devices = list_adb_devices()
    except Exception:  # adb missing or broken: fall through to the other ways
        devices = []
    seen = [d for d in devices if d.get("state") in ("device", "unauthorized")]
    if seen:
        print(f"Found {len(seen)} phone(s) on USB or Wireless debugging. Setting them up (safe to repeat)...")
        return main([*base, "adb", "setup"])
    print("No phone is connected with USB debugging or Wireless debugging. Ways to add one:")
    _print_add_methods()
    if not sys.stdin.isatty():
        print("Start Wi-Fi pairing with: pc pair")
        return 1
    print()
    return main([*base, "pair"])


class _LazySubParsersAction(argparse._SubParsersAction):
    """Builds only the parser of the subcommand being run, at every level (`pc apps`, then `deploy`).

    Constructing all ~175 (sub)parsers costs more than the rest of `pc` startup on a phone (argparse
    resolves gettext translations for every parser). Skipped commands keep their names, so usage
    and "invalid choice" errors list every command exactly as the full parser would.
    """

    _pc_wanted: tuple[str, ...] = ("",)

    def add_parser(self, name: str, **kwargs: Any) -> Any:  # type: ignore[override]
        names = (name, *kwargs.get("aliases", ()))
        if self._pc_wanted[0] in names:
            parser = super().add_parser(name, **kwargs)
            parser.pc_wanted = self._pc_wanted[1:]
            return parser
        skipped = _SkippedParser()
        for alias in names:
            self._name_parser_map[alias] = skipped  # type: ignore[assignment]
        return skipped


_GLOBAL_FLAGS = {"-v", "--verbose"}
_GLOBAL_VALUE_OPTS = {"-c", "--config"}


def _subcommand_from_argv(argv: list[str]) -> tuple[str, ...]:
    """The subcommand words argparse will pick, or () when a full parser is needed (help, odd global flags).

    Stops at the first option after the subcommand. A wrong guess costs time, not correctness: argparse then
    reaches a skipped parser, and `_parse_args` starts again with all of them.
    """
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok in _GLOBAL_FLAGS:
            i += 1
        elif tok in _GLOBAL_VALUE_OPTS:
            i += 2
        elif tok.startswith("--config=") or (tok.startswith("-c") and len(tok) > 2 and not tok.startswith("--")):
            i += 1
        elif tok.startswith("-") or not tok:
            return ()  # -h, --version, abbreviations, `--`, combined flags: build everything
        else:
            return tuple(itertools.takewhile(lambda t: t and not t.startswith("-"), argv[i:i + 3]))
    return ()


def _parse_args(argv: list[str]) -> argparse.Namespace:
    try:
        return build_parser(_subcommand_from_argv(argv) or ("menu",) * (not argv)).parse_args(argv)
    except _NeedFullParser:  # argparse chose a different subcommand than predicted: be exact
        return build_parser().parse_args(argv)


def _add_offsite_place(p: argparse.ArgumentParser) -> None:
    """The options that say where offsite copies are."""
    p.add_argument("--type", choices=["local", "sftp", "s3"], default=None, help="A mounted drive, SFTP, or S3 storage")
    p.add_argument("--path", default=None, help="local: folder on the mounted drive; sftp: folder on the server")
    p.add_argument("--host", default=None, help="sftp: server name")
    p.add_argument("--port", type=int, default=None, help="sftp: port (default 22)")
    p.add_argument("--user", default=None, help="sftp: login name")
    p.add_argument("--ssh-key", default=None, help="sftp: private key file, mode 0600, without a passphrase")
    p.add_argument("--endpoint", default=None, help="s3: address of the storage, https://...")
    p.add_argument("--region", default=None, help="s3: region (default us-east-1; Cloudflare R2: auto)")
    p.add_argument("--bucket", default=None, help="s3: bucket name")
    p.add_argument("--prefix", default=None, help="s3: folder in the bucket (default: phonecluster)")
    p.add_argument("--access-key-id", default=None, help="s3: access key ID. The secret is asked for, never an argument")
    p.add_argument("--secret-stdin", action="store_true", help="s3: read the secret access key from standard input")
    p.add_argument("--address-style", choices=["path", "host"], default=None,
                   help="s3: bucket in the path (default, works almost everywhere) or in the host name")
    p.add_argument("--allow-http", choices=["on", "off"], default=None, help="s3: http for storage in your own network")


def build_parser(only_subcommand: tuple[str, ...] = ()) -> argparse.ArgumentParser:
    """Build the CLI parser; with `only_subcommand` ("apps", "deploy"), the other ones get cheap stand-ins."""
    parser = _PcArgumentParser(
        prog="phonecluster",
        description="Unified Master-Worker toolkit for Android (Termux / Debian 13) phone clusters.",
        epilog="Most used commands, grouped: pc help",
    )
    parser.add_argument("--version", action="version", version=f"phonecluster {__version__}")
    parser.add_argument(
        "-c",
        "--config",
        default=None,
        help=f"Path to cluster.json (default: $PHONECLUSTER_CONFIG or {DEFAULT_CONFIG_PATH})",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")

    parser.pc_wanted = only_subcommand
    sub = parser.add_subparsers(dest="subcommand", required=False)

    p_add = sub.add_parser(
        "add",
        help="Add a phone: sets up phones on USB/Wireless debugging, or SSH (pc add user@host), or opens Wi-Fi pairing",
    )
    p_add.add_argument("target", nargs="?", default="", help="user@host of a Linux phone with SSH (optional)")
    p_add.add_argument("--no-pair", action="store_true", help="Show instructions only, without scanning or setting up phones")
    p_add.set_defaults(func=_cmd_add)

    p_help = sub.add_parser("help", help="The most used commands, grouped (pc help all: every command)")
    p_help.add_argument("topic", nargs="*", help="all, or a command such as apps")
    p_help.set_defaults(func=_cmd_help)

    # pair & join (security-first zero-config phone onboarding)
    p_pair = sub.add_parser(
        "pair",
        help="Open a temporary 2-minute encrypted pairing window on Master to add a new phone",
    )
    p_pair.add_argument("--ttl", type=int, default=120, help="Pairing window duration in seconds (default: 120)")
    p_pair.add_argument("--count", type=int, default=1, help="Number of phones allowed to pair (default: 1)")
    p_pair.add_argument("--port", type=int, default=DEFAULT_PAIR_PORT, help=f"Temporary pairing port (default: {DEFAULT_PAIR_PORT})")
    p_pair.set_defaults(func=_cmd_pair)

    p_join = sub.add_parser(
        "join",
        help="Auto-search Wi-Fi for your Master phone and securely join the cluster using its 6-digit PIN",
    )
    p_join.add_argument(
        "code",
        nargs="?",
        default="",
        help="Join code printed by `pc pair` (host:port/FINGERPRINT); the PIN is still asked for",
    )
    p_join.add_argument("--master", default="", help="Manual Master host:port (e.g. 192.168.1.201:8080) if Wi-Fi blocks broadcast")
    p_join.add_argument(
        "--fingerprint",
        default="",
        help="Expected Master pairing fingerprint (e.g. A4F2-91C8); joining stops if it differs",
    )
    p_join.add_argument("--pin", default="", help="6-digit Pairing PIN (prompted interactively if omitted; prefer the prompt or --pin-stdin)")
    p_join.add_argument(
        "--pin-stdin",
        action="store_true",
        help="Read the PIN from the first line of stdin (used by `pc adb setup`; keeps it out of argv)",
    )
    p_join.add_argument("--timeout", type=float, default=2.5, help="Wi-Fi search timeout in seconds (default: 2.5)")
    p_join.add_argument("--worker-port", type=int, default=8765, help="Local worker HTTP port (default: 8765)")
    p_join.add_argument("--max-concurrency", type=int, default=2, help="Max parallel jobs on this phone (default: 2)")
    p_join.add_argument(
        "--tier",
        type=int,
        choices=[0, 1, 2, 3],
        default=0,
        help="Device tier: 0=auto-detect (default), 1=Termux compute, 2=Debian 13 services, 3=Docker/Droidspaces",
    )
    p_join.add_argument(
        "--pool",
        default="auto",
        help="Workload pool name (default: auto -> compute/services/docker based on tier)",
    )
    p_join.add_argument("--trust-ssh", action="store_true", help="Automatically trust Master's SSH public key")
    p_join.add_argument("--no-ssh-key", action="store_true", help="Do not install Master's SSH public key")
    p_join.add_argument("--no-start", action="store_true", help="Save config only; do not auto-start worker daemon")
    p_join.add_argument(
        "--tls-dir",
        default="",
        help="Worker TLS certificate folder (default: $PHONECLUSTER_TLS_DIR or ~/.phonecluster/tls)",
    )
    p_join.add_argument(
        "--no-tls",
        action="store_true",
        help="Do not create or send a TLS certificate (the Master then needs `pc tls allow-http` for this phone)",
    )
    p_join.set_defaults(func=_cmd_join)

    # wizard
    p_wiz = sub.add_parser("wizard", help="Guided interactive setup wizard (choose Wireless Wi-Fi or USB 3.0 Hub)")
    p_wiz.add_argument("--master-id", default="node0", help="Master node ID used for its local worker (default: node0)")
    p_wiz.add_argument(
        "--transport",
        default="ask",
        choices=["ask", "wifi", "usb", "usb-adb", "usb-rndis"],
        help="Worker connection mode: ask (default), wifi, usb, usb-adb, or usb-rndis",
    )
    p_wiz.set_defaults(func=_cmd_wizard)

    # menu
    p_menu = sub.add_parser("menu", help="Interactive numbered terminal menu (no flags to memorize)")
    p_menu.set_defaults(func=_cmd_menu)

    # discover
    p_disc = sub.add_parser("discover", help="Auto-discover phones running PhoneCluster on your Wi-Fi")
    p_disc.add_argument("--timeout", type=float, default=2.0, help="Discovery listen duration in seconds")
    p_disc.add_argument("--json", action="store_true", help="Output raw JSON")
    p_disc.set_defaults(func=_cmd_discover)

    # selftest
    p_self = sub.add_parser(
        "selftest",
        help="Check the whole cluster end to end (TLS, versions, a throwaway app via ingress, jobs, backups); PASS/FAIL per step",
    )
    p_self.add_argument("--node", action="append", default=[], help="Only test this node (repeat for several)")
    p_self.add_argument("--dry-run", action="store_true", help="Only the read-only checks; print what else would run")
    p_self.add_argument("--reboot-test", action="store_true", help="Also restart one worker's daemon and check it and its services come back")
    p_self.add_argument("--reboot-node", default="", help="Worker to restart for --reboot-test (default: the first online worker)")
    p_self.add_argument("--app-port", type=int, default=18799, help="Port of the throwaway test app on the phones (default: 18799)")
    p_self.add_argument("--timeout", type=float, default=90.0, help="Seconds to wait for the test app to answer (default: 90)")
    p_self.add_argument("--restart-timeout", type=float, default=180.0, help="Seconds to wait for a restarted worker (default: 180)")
    p_self.add_argument("--cleanup", action="store_true", help="Only remove a test app left by an interrupted self-test")
    p_self.add_argument("--json", action="store_true", help="Output the report as JSON")
    p_self.set_defaults(func=_cmd_selftest)

    p_rep = sub.add_parser("report", help="Write one file for somebody who helps you: state, errors and settings, without secrets")
    p_rep.add_argument("--output", "-o", default="", help="File or folder to write to (default: a new file in your home folder)")
    p_rep.set_defaults(func=_cmd_report)

    p_ft = sub.add_parser("fieldtest", help="Guided test of a real cluster, step by step (docs/FIELD_TEST.md); stop and continue any time")
    p_ft.add_argument("--restart", action="store_true", help="Forget the answers so far and begin again")
    p_ft.set_defaults(func=_cmd_fieldtest)

    # doctor
    p_doc = sub.add_parser("doctor", help="Run automated health, SSH, thermal, and 24/7 battery checks")
    p_doc.add_argument("--local-only", action="store_true", help="Skip polling remote worker phones")
    p_doc.add_argument("--json", action="store_true", help="Output raw JSON")
    p_doc.set_defaults(func=_cmd_doctor)

    # init-config
    p_init = sub.add_parser("init-config", help="Generate cluster.json with a fresh secret auth token")
    p_init.add_argument("--name", default="redmi-cluster", help="Cluster display name")
    p_init.add_argument("--master-host", default="192.168.1.201", help="Static LAN IP of the Master phone")
    p_init.add_argument(
        "--workers",
        default="192.168.1.202,192.168.1.203",
        help="Comma-separated static LAN IPs of Worker phones",
    )
    p_init.add_argument("--ssh-user", default="", help="Default Termux/Debian SSH username (from `whoami`)")
    p_init.add_argument("--ssh-port", type=int, default=DEFAULT_SSH_PORT, help=f"Default SSH port (default: {DEFAULT_SSH_PORT}; use 22 for Raspberry Pi/Debian)")
    p_init.add_argument("-o", "--output", default=None, help="Output JSON path (defaults to --config or $PHONECLUSTER_CONFIG)")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config file")
    p_init.set_defaults(func=_cmd_init_config)

    # worker
    p_worker = sub.add_parser("worker", help="Run the worker HTTP agent + thermal/battery guard")
    p_worker.add_argument("--node-id", required=True, help="Node ID from cluster.json (e.g. node0)")
    p_worker.add_argument("--bind", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    p_worker.add_argument("--port", type=int, default=None, help="Override worker HTTP port")
    p_worker.add_argument("--max-concurrency", type=int, default=None, help="Override max concurrent jobs")
    p_worker.add_argument("--workdir", default=".", help="Default working directory for jobs")
    p_worker.add_argument(
        "--discover",
        action="store_true",
        help="Opt-in: broadcast presence on UDP port 8766 (OFF by default for LAN privacy)",
    )
    p_worker.add_argument(
        "--tls-dir",
        default="",
        help="Worker TLS certificate folder (default: $PHONECLUSTER_TLS_DIR or ~/.phonecluster/tls)",
    )
    p_worker.add_argument(
        "--no-tls",
        action="store_true",
        help="Serve plain HTTP only (debugging; the Master then needs `legacy_http` for this node)",
    )
    p_worker.set_defaults(func=_cmd_worker)

    # status
    p_status = sub.add_parser("status", help="Show unified 'one PC' cluster health & telemetry")
    p_status.add_argument("--json", action="store_true", help="Output raw JSON")
    p_status.add_argument(
        "-w",
        "--watch",
        nargs="?",
        const=3.0,
        type=float,
        default=0.0,
        help="Live-refresh every N seconds (default 3s when flag is given)",
    )
    p_status.set_defaults(func=_cmd_status)

    # top (multi-device btop terminal control)
    p_top = sub.add_parser(
        "top",
        aliases=["btop"],
        help="btop for all phones: per-core CPU, memory, swap, disk, network, temperature, battery, processes",
        description="btop for the whole cluster. Keys: Tab focuses one phone, arrows select and sort processes, ? shows all keys, q quits.",
    )
    p_top.add_argument(
        "-i",
        "--interval",
        type=float,
        default=2.0,
        help="Refresh interval in seconds (default: 2.0)",
    )
    p_top.add_argument(
        "--once",
        action="store_true",
        help="Render one snapshot frame and exit (non-interactive)",
    )
    p_top.add_argument("-l", "--low-color", action="store_true", help="Use 256 colours even when the terminal shows more")
    p_top.add_argument("-t", "--tty", action="store_true", help="Use 16 colours and plain block characters")
    p_top.add_argument("--force-utf", action="store_true", help="Draw braille graphs even when the locale is not UTF-8")
    p_top.add_argument("-p", "--preset", type=int, choices=(0, 1, 2), default=0, help="Start with box layout 0 (all), 1 (cpu, proc) or 2 (cpu, mem, net)")
    p_top.add_argument("-f", "--filter", default="", metavar="TEXT", help="Start with this process filter")
    p_top.add_argument("--classic", action="store_true", help="Use the previous single-list view instead of the btop layout")
    p_top.set_defaults(func=_cmd_top)

    # jobs & cancel
    p_jobs = sub.add_parser("jobs", help="Show active and recent jobs across all phones")
    p_jobs.add_argument("--limit", type=int, default=5, help="Recent finished jobs per phone (default: 5)")
    p_jobs.add_argument("--json", action="store_true", help="Output raw JSON")
    p_jobs.set_defaults(func=_cmd_jobs)

    p_cancel = sub.add_parser("cancel", help="Cancel a running job on a specific phone")
    p_cancel.add_argument("node_id", help="Node ID (e.g. node1)")
    p_cancel.add_argument("job_id", help="Job ID from `pc jobs`")
    p_cancel.set_defaults(func=_cmd_cancel)

    # token
    p_tok = sub.add_parser("token", help="Show (or rotate) the cluster auth_token for unlocking the Web UI")
    p_tok.add_argument("--rotate", action="store_true", help="Rotate the Master token and provision missing or shared worker tokens")
    p_tok.set_defaults(func=_cmd_token)

    p_login = sub.add_parser(
        "dashboard-login",
        help="Dashboard login: turn it on/off, show or rotate the login token, check status",
        description=(
            "Changes in the web dashboard always need the login token. With dashboard login ON, viewing "
            "any page needs it too. Commands: status (default), on, off, show, rotate."
        ),
    )
    login_sub = p_login.add_subparsers(dest="login_action")
    p_login_st = login_sub.add_parser("status", help="Is dashboard login on, and how do I log in?")
    p_login_st.add_argument("--json", action="store_true", help="Output raw JSON")
    p_login_on = login_sub.add_parser("on", help="Require the login token for every dashboard page")
    p_login_on.add_argument("--json", action="store_true", help="Output raw JSON")
    p_login_off = login_sub.add_parser("off", help="Let anyone on your network view status (changes still need the token)")
    p_login_off.add_argument("--yes", action="store_true", help="Do not ask for confirmation")
    p_login_off.add_argument("--json", action="store_true", help="Output raw JSON")
    p_login_show = login_sub.add_parser("show", help="Print the login token to paste into the dashboard")
    p_login_show.add_argument("--json", action="store_true", help="Output raw JSON")
    p_login_rot = login_sub.add_parser("rotate", help="Create a new login token (same as `pc token --rotate`)")
    p_login_rot.add_argument("--json", action="store_true", help="Output raw JSON")
    p_login.set_defaults(func=_cmd_dashboard_login)

    # ssh & copy
    p_ssh = sub.add_parser("ssh", help="Open an SSH session to a phone by node ID or export ~/.ssh/config.d/phonecluster")
    p_ssh.add_argument("node_id", nargs="?", default="", help="Node ID from cluster.json (omit when using --write-ssh-config)")
    p_ssh.add_argument("--plane", choices=["auto", "usb", "wifi"], default="auto", help="Transport plane to use (default: auto control plane)")
    p_ssh.add_argument("--chroot", action="store_true", help="Enter Tier 2 Debian chroot interactively (-t PTY)")
    p_ssh.add_argument("--write-ssh-config", action="store_true", help="Write ~/.ssh/config.d/phonecluster (0600) with active cluster endpoints")
    p_ssh.add_argument("--new-host-keys", action="store_true", help="Give a phone new SSH host keys; without a node ID, all phones that share theirs")
    p_ssh.add_argument("--via-master", default="", help="Optional ProxyJump target (<user>@<host>[:port]) for external laptop export")
    p_ssh.add_argument("--print-cmd", action="store_true", help="Print the resolved SSH command without executing it")
    p_ssh.add_argument("--json", action="store_true", help="Output raw JSON (for --write-ssh-config)")
    p_ssh.add_argument("remote_cmd", nargs="*", help="Optional command to run over SSH")
    p_ssh.set_defaults(func=_cmd_ssh)

    p_cp = sub.add_parser("copy", help="Copy a file or folder (e.g. dataset or AI model) to phones via SCP")
    p_cp.add_argument("source", help="Local file or folder path")
    p_cp.add_argument("dest", help="Remote destination path (e.g. ~/models/)")
    p_cp.add_argument("--target", default="workers", help="'workers' (default), 'all', or a node_id")
    p_cp.set_defaults(func=_cmd_copy)

    # push-config (live HTTP policy push to workers without SSH)
    p_push = sub.add_parser(
        "push-config",
        help="Push live safety, concurrency, and Master-IP allowlist policy to online workers over HTTP (no SSH needed)",
    )
    p_push.add_argument("--node-id", default="", help="Optional single node ID to push to (default: all)")
    p_push.add_argument("--require-persisted", action="store_true", help="Fail unless all selected nodes save the policy to disk")
    p_push.add_argument("--json", action="store_true", help="Output raw JSON")
    p_push.set_defaults(func=_cmd_push_config)

    # sync & update
    p_tls = sub.add_parser(
        "tls",
        help="Show and manage the pinned TLS certificates that encrypt Master -> worker traffic",
    )
    tls_sub = p_tls.add_subparsers(dest="tls_action")
    p_tls_status = tls_sub.add_parser("status", help="Show each node's transport: pinned TLS, legacy HTTP, or not pinned")
    p_tls_status.add_argument("--probe", action="store_true", help="Also connect and compare the certificate each worker presents")
    p_tls_status.add_argument("--timeout", type=float, default=3.0, help="Probe timeout per endpoint in seconds (default: 3)")
    p_tls_status.add_argument("--json", action="store_true", help="Output JSON")
    p_tls_show = tls_sub.add_parser("show", help="On a worker phone: print its certificate fingerprint for manual checks")
    p_tls_show.add_argument("--ensure", action="store_true", help="Create the certificate first if missing (needs openssl)")
    p_tls_show.add_argument("--tls-dir", default="", help="Certificate folder (default: ~/.phonecluster/tls)")
    p_tls_show.add_argument("--json", action="store_true", help="Output JSON")
    p_tls_pin = tls_sub.add_parser("pin", help="Pin a node's certificate fingerprint (verify it with `pc tls show` on the phone)")
    p_tls_pin.add_argument("node_id", help="Node ID from cluster.json")
    p_tls_pin.add_argument("fingerprint", nargs="?", default="", help="SHA-256 fingerprint (AB:CD:... or 64 hex characters)")
    p_tls_pin.add_argument("--local", action="store_true", help="Pin the worker certificate of this machine (e.g. the Master's own node)")
    p_tls_pin.add_argument("--from-probe", action="store_true", help="Read the certificate the node presents and confirm it interactively")
    p_tls_pin.add_argument("--yes", action="store_true", help="With --from-probe: pin without the confirmation prompt")
    p_tls_pin.add_argument("--tls-dir", default="", help="With --local: certificate folder (default: ~/.phonecluster/tls)")
    p_tls_unpin = tls_sub.add_parser("unpin", help="Forget a node's pinned certificate (the Master then refuses it)")
    p_tls_unpin.add_argument("node_id", help="Node ID from cluster.json")
    p_tls_allow = tls_sub.add_parser(
        "allow-http", help="Explicit migration fallback: allow plain HTTP to node(s) that have no pinned certificate"
    )
    p_tls_allow.add_argument("node_ids", nargs="*", help="Node IDs")
    p_tls_allow.add_argument("--unpinned", action="store_true", help="Every node that is currently refused for lacking a pin")
    p_tls_deny = tls_sub.add_parser("deny-http", help="Remove the plain-HTTP fallback from node(s)")
    p_tls_deny.add_argument("node_ids", nargs="*", help="Node IDs")
    p_tls_deny.add_argument("--all", action="store_true", help="Every node with the fallback enabled")
    p_tls_req = tls_sub.add_parser("require", help="Make workers refuse plain HTTP (network.require_worker_tls)")
    p_tls_req.add_argument("state", choices=["on", "off"])
    p_tls_req.add_argument("--force", action="store_true", help="Turn on even while some nodes are not pinned")
    p_tls_req.add_argument("--apply", action="store_true", help="Immediately push updated TLS enforcement live to workers (`pc push-config`)")
    p_tls_rot = tls_sub.add_parser("rotate", help="Atomically stage, activate, verify & pin fresh worker TLS certificates")
    p_tls_rot.add_argument("--node", default="", help="Rotate a single worker node ID")
    p_tls_rot.add_argument("--all", action="store_true", help="Rotate all pinned worker nodes sequentially")
    p_tls_rot.add_argument("--dry-run", action="store_true", help="Preview rotation plan without modifying certificates or config")
    p_tls_rot.add_argument("--json", action="store_true", help="Output raw JSON")
    p_tls_mtls = tls_sub.add_parser("mtls", help="Inspect or toggle opt-in mutual TLS (network.require_mtls)")
    p_tls_mtls.add_argument("state", nargs="?", choices=["status", "on", "off"], default="status")
    p_tls_mtls.add_argument("--tls-dir", default="", help="Optional TLS directory override")
    p_tls_mtls.add_argument("--json", action="store_true", help="Output raw JSON")
    p_tls.set_defaults(func=_cmd_tls)

    p_sync = sub.add_parser("sync", help="Push code & cluster.json to all phones and restart workers")
    p_sync.add_argument("--setup-keys", action="store_true", help="Copy SSH keys with ssh-copy-id first")
    p_sync.add_argument("--skip-node", default="", help="Skip syncing one node ID (e.g. node0)")
    p_sync.add_argument("--node-id", "--node", "--target", dest="node_id", action="append", default=[], help="Sync only this node (repeat for multiple nodes)")
    p_sync.add_argument("--dry-run", action="store_true", help="Preview selected nodes without SSH or key setup")
    p_sync.set_defaults(func=_cmd_sync)

    p_upd = sub.add_parser("update", help="Update to the newest verified PhoneCluster release from GitHub")
    p_upd.add_argument(
        "--ref",
        default=None,
        help="Tag, commit or origin branch to check out (default: $PHONECLUSTER_REF, else the newest "
        "vX.Y.Z release tag, or main with a warning while no release exists)",
    )
    p_upd.add_argument(
        "--require-signed",
        action="store_true",
        help="Refuse refs without a verified git signature (also PHONECLUSTER_REQUIRE_SIGNED=1)",
    )
    p_upd.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch and verify, print the incoming commits, but do not switch",
    )
    p_upd.add_argument("--sync", action="store_true", help="Also sync the update to all worker phones")
    p_upd.set_defaults(func=_cmd_update, update_action=None)
    upd_sub = p_upd.add_subparsers(dest="update_action", metavar="{status,trust-key,require-signed}")
    p_upd_st = upd_sub.add_parser("status", help="Show whether this phone runs a verified signed release or unsigned code")
    p_upd_st.add_argument("--json", action="store_true", help="Output JSON")
    p_upd_tk = upd_sub.add_parser(
        "trust-key",
        help="Trust the maintainer's release-signing key (SSH .pub or armored GPG key, from a file or https URL)",
    )
    p_upd_tk.add_argument("source", help="Key file path or https:// URL (see docs/release-keys/README.md)")
    p_upd_tk.add_argument(
        "--fingerprint", default="",
        help="Expected fingerprint (SHA256:... for SSH, 40 hex digits for GPG); refuse the key if it differs",
    )
    p_upd_tk.add_argument("--yes", action="store_true", help="Trust without the confirmation prompt")
    p_upd_tk.add_argument(
        "--require-signed", action="store_true",
        help="Afterwards accept only verified signed releases on this phone (pc update require-signed on)",
    )
    p_upd_rs = upd_sub.add_parser("require-signed", help="Accept only verified signed releases on this phone (on|off)")
    p_upd_rs.add_argument("state", choices=["on", "off", "status"])

    # auto-update (Zero-Trust Canary Auto-Updates & Profile Backup Vault)
    p_au = sub.add_parser(
        "auto-update",
        help="Zero-trust signed-tag canary auto-updates, Profile Vault backups & rollback",
    )
    au_sub = p_au.add_subparsers(dest="au_action")
    p_au_st = au_sub.add_parser("status", help="Show auto-update policy, version floor, alerts & snapshots")
    p_au_st.add_argument("--json", action="store_true", help="Output raw JSON")

    p_au_cfg = au_sub.add_parser("config", help="Configure auto-update schedule, signing & Profile Save Locations")
    p_au_cfg_en = p_au_cfg.add_mutually_exclusive_group()
    p_au_cfg_en.add_argument("--enable", action="store_true", help="Enable unattended signed-tag auto-updates")
    p_au_cfg_en.add_argument("--disable", action="store_true", help="Disable unattended auto-updates")
    p_au_cfg.add_argument("--schedule", choices=["hourly", "daily", "weekly", "manual"], default=None)
    p_au_cfg.add_argument("--window", default=None, help="Maintenance window HH:MM-HH:MM (empty string for anytime)")
    p_au_cfg.add_argument("--require-signed-tags", dest="require_signed_tags", action="store_true", default=None)
    p_au_cfg.add_argument("--no-require-signed-tags", dest="require_signed_tags", action="store_false")
    p_au_cfg.add_argument("--allowed-signers", default=None, help="Absolute path to OpenSSH allowed_signers file outside repo")
    p_au_cfg.add_argument("--remote-url", default=None, help="Allowed HTTPS git origin URL")
    p_au_cfg.add_argument("--canary-node", default=None, help="Preferred canary worker node ID (empty for auto)")
    p_au_cfg.add_argument("--backup-target", choices=["both", "master", "worker", "storage_node"], default=None)
    p_au_cfg.add_argument("--master-backup-dir", default=None, help="Master snapshot directory")
    p_au_cfg.add_argument("--worker-backup-dir", default=None, help="Default worker snapshot directory")
    p_au_cfg.add_argument("--backup-storage-node", default=None, help="Dedicated storage node ID for backup_target=storage_node")
    p_au_cfg.add_argument("--node-backup-dir", action="append", default=[], help="Per-node override NODE_ID=PATH (repeatable)")
    p_au_cfg.add_argument("--backup-app-data", dest="backup_app_data", action="store_true", default=None)
    p_au_cfg.add_argument("--no-backup-app-data", dest="backup_app_data", action="store_false")
    p_au_cfg.add_argument("--max-app-backup-mb", type=int, default=None)
    p_au_cfg.add_argument("--keep-backups", type=int, default=None)
    p_au_cfg.add_argument("--min-free-disk-mb", type=int, default=None)
    p_au_cfg.add_argument("--health-timeout", type=int, default=None)
    p_au_cfg.add_argument("--defer-active-jobs", dest="defer_active_jobs", action="store_true", default=None)
    p_au_cfg.add_argument("--no-defer-active-jobs", dest="defer_active_jobs", action="store_false")
    p_au_cfg.add_argument("--verify-profiles", dest="verify_profiles", action="store_true", default=None)
    p_au_cfg.add_argument("--no-verify-profiles", dest="verify_profiles", action="store_false")
    p_au_cfg.add_argument("--rollback-on-failure", dest="rollback_on_failure", action="store_true", default=None)
    p_au_cfg.add_argument("--no-rollback-on-failure", dest="rollback_on_failure", action="store_false")
    p_au_cfg.add_argument("--encrypt-backups", dest="encrypt_backups", action="store_true", default=None, help="Enable authenticated Encrypt-then-MAC encryption for Profile Vault archives")
    p_au_cfg.add_argument("--no-encrypt-backups", dest="encrypt_backups", action="store_false", help="Disable encryption for new Profile Vault archives")
    p_au_cfg.add_argument("--backup-key-file", default=None, help="External 0600 keyfile path (outside repo) for encrypted Profile Vault backups")
    p_au_cfg.add_argument("--json", action="store_true", help="Output raw JSON")

    p_au_run = au_sub.add_parser("run", help="Run a zero-trust canary update (verified tag + backup + rollout)")
    p_au_run.add_argument("--trigger", choices=["manual", "timer", "apt", "api"], default="manual")
    p_au_run.add_argument("--ref", default="", help="Optional specific semver tag (e.g. v0.2.0)")
    p_au_run.add_argument("--dry-run", action="store_true", help="Verify signature & plan rollout without applying")
    p_au_run.add_argument("--force", action="store_true", help="Bypass maintenance window & active-job deferral")
    p_au_run.add_argument("--skip-fetch", action="store_true", help="Use already-fetched local git tags")
    p_au_run.add_argument("--json", action="store_true", help="Output raw JSON")

    p_au_rb = au_sub.add_parser("rollback", help="Roll back Master + Workers to a previous tag or snapshot")
    p_au_rb.add_argument("--to-ref", default="", help="Git tag/commit to roll back to")
    p_au_rb.add_argument("--snapshot", default="", help="Optional snapshot ID to identify ref / restore state")
    p_au_rb.add_argument("--restore-state", action="store_true", help="Also restore Master & Worker profile data from snapshot")
    p_au_rb.add_argument("--json", action="store_true", help="Output raw JSON")

    p_au_baks = au_sub.add_parser("backups", help="List Profile Vault snapshots or initialize an external encryption keyfile (`init-key <path>`)")
    p_au_baks.add_argument("backups_action", nargs="?", default="", help="Optional sub-action: 'list' (default) or 'init-key'")
    p_au_baks.add_argument("key_path", nargs="?", default="", help="With init-key: absolute path outside repo (e.g. /etc/phonecluster/backup.key)")
    p_au_baks.add_argument("--overwrite", action="store_true", help="With init-key: replace an existing keyfile")
    p_au_baks.add_argument("--enable-encryption", action="store_true", help="With init-key: also enable encrypt_backups in cluster.json")
    p_au_baks.add_argument("--json", action="store_true", help="Output raw JSON")

    p_au_rest = au_sub.add_parser("restore", help="Restore profiles & config from a verified snapshot")
    p_au_rest.add_argument("snapshot_id", help="Snapshot ID (from `pc auto-update backups`)")
    p_au_rest.add_argument("--source", choices=["auto", "master", "worker"], default="auto")
    p_au_rest.add_argument("--master-only", action="store_true")
    p_au_rest.add_argument("--workers-only", action="store_true")
    p_au_rest.add_argument("--node", action="append", default=[], help="Restrict worker restore to node ID (repeatable)")
    p_au_rest.add_argument("--json", action="store_true", help="Output raw JSON")

    p_au_prb = au_sub.add_parser("probe-backup", help="Validate backup path safety, writability & free disk space")
    p_au_prb.add_argument("path", help="Directory path to test")
    p_au_prb.add_argument("--role", choices=["master", "worker"], default="master")
    p_au_prb.add_argument("--node", default="", help="Worker node ID when --role=worker")
    p_au_prb.add_argument("--json", action="store_true", help="Output raw JSON")

    p_au_ub = au_sub.add_parser("unblock", help="Remove a failed tag from blocked_refs so it can be retried")
    p_au_ub.add_argument("ref", help="Tag name (e.g. v0.2.0)")
    p_au_ub.add_argument("--json", action="store_true", help="Output raw JSON")

    p_au_tmr = au_sub.add_parser("install-timer", help="Install hardened rootless (or non-root system) systemd timer")
    p_au_tmr.add_argument("--system", action="store_true", help="Install hardened system unit (requires non-root --user-account)")
    p_au_tmr.add_argument("--user-account", default="", help="Non-root user account for --system mode")
    p_au_tmr.add_argument("--schedule", choices=["hourly", "daily", "weekly"], default="daily")
    p_au_tmr.add_argument("--dry-run", action="store_true", help="Preview generated unit files without installing")
    p_au.set_defaults(func=_cmd_auto_update)

    # pools, services, pipeline (heterogeneous multi-tier orchestration)
    p_pools = sub.add_parser("pools", help="Show Tier 1/2/3 device pools and aggregated cores/RAM")
    p_pools.add_argument("--json", action="store_true", help="Output raw JSON")
    p_pools.set_defaults(func=_cmd_pools)

    p_svcs = sub.add_parser("services", help="Discover live cross-tier services (MQTT, AdGuard, HA, AI, Docker)")
    p_svcs.add_argument("--env", action="store_true", help="Output `export PHONECLUSTER_*=...` shell vars")
    p_svcs.add_argument("--hosts", action="store_true", help="Output `.cluster` DNS rewrites for AdGuard / /etc/hosts")
    p_svcs.add_argument("--json", action="store_true", help="Output raw JSON")
    p_svcs.set_defaults(func=_cmd_services)

    p_pipe = sub.add_parser("pipeline", help="Run a multi-step cross-tier JSON workflow (Tier 1 -> Tier 2 -> Tier 3)")
    p_pipe.add_argument("pipeline_file", help="Path to pipeline JSON file (see examples/cross_tier_pipeline.json)")
    p_pipe.add_argument("--continue-on-error", action="store_true", help="Continue remaining steps if a step fails")
    p_pipe.add_argument("--json", action="store_true", help="Output raw JSON")
    p_pipe.set_defaults(func=_cmd_pipeline)

    # run
    p_run = sub.add_parser("run", help="Run a command or script (auto-routes to ideal Tier/Pool by default)")
    p_run.add_argument(
        "--target",
        "--node",
        dest="target",
        default="auto",
        help="Target: 'auto' (default smart tier), 'tier:1|2|3', 'pool:<name>', 'best', 'all', or a node_id",
    )
    p_run.add_argument(
        "--workload",
        default="",
        help="Optional routing hint when --target=auto: compute, ai, service, docker",
    )
    p_run.add_argument("--script", default=None, help="Local Python/Shell script to ship & execute")
    p_run.add_argument("--interpreter", default=None, help="Interpreter override (e.g. python3, bash)")
    p_run.add_argument("--script-args", nargs="*", default=None, help="Arguments passed to --script")
    p_run.add_argument("--tags", default=None, help="Comma-separated node tags filter")
    p_run.add_argument("--timeout", type=float, default=0, help="Job timeout in seconds")
    p_run.add_argument("--workdir", default=None, help="Remote working directory")
    p_run.add_argument("--chroot", action="store_true", help="Execute command inside the node's Tier 2 Debian 13 chroot")
    p_run.add_argument("--chroot-path", default="", help="Override chroot root path (e.g. /data/local/linux/debian13)")
    p_run.add_argument("--force", action="store_true", help="Bypass thermal/RAM gate")
    p_run.add_argument("--retry-unknown", action="store_true", help="Allow failover after a lost result for work safe to repeat")
    p_run.add_argument("--json", action="store_true", help="Output raw JSON")
    p_run.add_argument("command", nargs="*", help="Shell command to execute")
    p_run.set_defaults(func=_cmd_run)

    # map
    p_map = sub.add_parser("map", help="Run many commands/scripts in parallel with smart Tier/Pool routing")
    p_map.add_argument(
        "--target",
        default="auto",
        help="Target: 'auto' (default smart routing per job), 'tier:1|2|3', 'pool:<name>', 'all', or node_id",
    )
    p_map.add_argument(
        "--workload",
        default="",
        help="Optional routing hint for all batch jobs: compute, ai, service, docker",
    )
    p_map.add_argument("--jobs-file", default=None, help="File with one shell command per line (or '-' for stdin)")
    p_map.add_argument("--script", default=None, help="Local script to ship & execute in parallel")
    p_map.add_argument("--args-file", default=None, help="File with one arg list per line for --script (or '-')")
    p_map.add_argument("--interpreter", default=None, help="Interpreter override for --script")
    p_map.add_argument("--script-args", nargs="*", default=None, help="Args passed to --script when using --repeat")
    p_map.add_argument("--repeat", type=int, default=0, help="Repeat command or --script N times across cluster")
    p_map.add_argument("--retries", type=int, default=1, help="Retries after pre-execution rejection or connection refusal")
    p_map.add_argument("--retry-unknown", action="store_true", help="Also retry lost results for jobs safe to repeat, up to --retries")
    p_map.add_argument("--wait-ready", type=float, default=30.0, help="Seconds to wait if all nodes are hot/busy")
    p_map.add_argument("--tags", default=None, help="Comma-separated node tags filter")
    p_map.add_argument("--timeout", type=float, default=0, help="Per-job timeout in seconds")
    p_map.add_argument("--workdir", default=None, help="Remote working directory")
    p_map.add_argument("--chroot", action="store_true", help="Execute batch tasks inside each node's Tier 2 Debian chroot")
    p_map.add_argument("--chroot-path", default="", help="Override chroot root path for --chroot")
    p_map.add_argument("--force", action="store_true", help="Bypass thermal/RAM gate")
    p_map.add_argument("--output-jsonl", default=None, help="Write and flush results in completion order to a JSONL file")
    p_map.add_argument("--resume", action="store_true", help="Resume an interrupted --output-jsonl batch, skipping succeeded indices")
    p_map.add_argument("-q", "--quiet", action="store_true", help="Suppress per-job progress lines")
    p_map.add_argument("command", nargs="*", help="Shell command (used with --repeat)")
    p_map.set_defaults(func=_cmd_map)

    # apps / app (Unified Cross-Tier App Lifecycle Manager & Custom Profile Import)
    p_apps = sub.add_parser(
        "apps",
        aliases=["app"],
        help="Deploy, supervise, inspect, and import cross-tier apps, stacks & toolchains",
    )
    apps_sub = p_apps.add_subparsers(dest="apps_action")
    p_apps_list = apps_sub.add_parser(
        "list",
        aliases=["catalog"],
        help="List app/stack/toolchain profiles, one line each, grouped by category",
    )
    p_apps_list.add_argument(
        "--category",
        default="",
        help=f"Filter by category ({', '.join(CATEGORY_IDS)}, custom); see `pc apps categories`",
    )
    p_apps_list.add_argument("--tag", default="", help="Only profiles with this tag (see `pc apps tags`)")
    p_apps_list.add_argument("--type", dest="kind", choices=["app", "stack", "toolchain"], default="", help="Only apps, stacks or toolchains")
    p_apps_list.add_argument("--search", default="", help="Filter profiles by name, tag, or description keyword")
    p_apps_list.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_search = apps_sub.add_parser("search", help="Search profiles by name, tag or description (all words must match)")
    p_apps_search.add_argument("query", nargs="+", help="Words to search for, e.g. `pc apps search mqtt broker`")
    p_apps_search.add_argument("--category", default="", help="Only this category")
    p_apps_search.add_argument("--tag", default="", help="Only profiles with this tag")
    p_apps_search.add_argument("--type", dest="kind", choices=["app", "stack", "toolchain"], default="", help="Only apps, stacks or toolchains")
    p_apps_search.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_cats = apps_sub.add_parser("categories", help="Show categories with profile counts and common tags")
    p_apps_cats.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_tags = apps_sub.add_parser("tags", help="Show all tags with profile counts")
    p_apps_tags.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_info = apps_sub.add_parser(
        "info",
        aliases=["show"],
        help="Explain a profile: ports, tiers, generated logins, and what deploy will do (and where)",
    )
    p_apps_info.add_argument("name", help="App or stack profile name")
    p_apps_info.add_argument("--node", default="", help="Preview placement on this node ID")
    p_apps_info.add_argument("--tier", type=int, choices=[1, 2, 3], default=None, help="Preview placement on this tier")
    p_apps_info.add_argument("--no-placement", action="store_true", help="Do not contact the phones (catalog details only)")
    p_apps_info.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_ps = apps_sub.add_parser("ps", help="Show deployed supervised services across all nodes")
    p_apps_ps.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_dep = apps_sub.add_parser("deploy", help="Deploy an app or stack with smart RAM/thermal placement")
    p_apps_dep.add_argument("name", help="App or stack profile name (from `pc apps list`)")
    p_apps_dep.add_argument("--node", default="", help="Optional target node ID override")
    p_apps_dep.add_argument("--tier", type=int, choices=[1, 2, 3], default=None, help="Optional target tier override")
    p_apps_dep.add_argument("--env", action="append", default=[], help="Environment override KEY=VALUE (repeatable)")
    p_apps_dep.add_argument("--no-expose", action="store_true", help="Skip auto-registering Master Ingress ports")
    p_apps_dep.add_argument("--dry-run", action="store_true", help="Show what would happen and where, without deploying")
    p_apps_dep.add_argument("--no-wait", action="store_true", help="Do not look for up to 15 seconds whether it stays up and answers")
    p_apps_dep.add_argument("--start-empty", action="store_true",
                            help="With --node: start without the data that this app has on another phone. That data stays there")
    p_apps_dep.add_argument("--reset-settings", action="store_true",
                            help="Forget the --env, --allow-from, --no-expose and limits of earlier deploys, which are kept otherwise")
    p_apps_dep.add_argument(
        "--allow-from",
        action="append",
        default=None,
        metavar="IP|CIDR",
        help=(
            "Only these hosts may connect to the app's ports, e.g. 192.168.1.20 or 192.168.1.0/24 "
            "(repeatable or comma-separated; replaces allow_from in the profile). Enforced on Tier 3 "
            "(Docker) and on the Master ingress routes; other tiers are refused"
        ),
    )
    p_apps_dep.add_argument("--json", action="store_true", help="Output raw JSON")
    for act_name, act_help in (
        ("start", "Start a deployed supervised service"),
        ("stop", "Stop a deployed supervised service"),
        ("restart", "Restart a deployed supervised service"),
        ("remove", "Remove a deployed supervised service"),
    ):
        p_act = apps_sub.add_parser(act_name, help=act_help)
        p_act.add_argument("name", help="Service name")
        p_act.add_argument("--node", default="", help="Optional node ID if deployed on multiple nodes")
        if act_name == "remove":
            p_act.add_argument("--purge-data", action="store_true", help="Also remove persistent data directory")
        p_act.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_creds = apps_sub.add_parser(
        "credentials",
        help="Show the generated logins (MQTT, Redis, code-server, Grafana, ...) for an app or stack",
    )
    p_apps_creds.add_argument("name", help="App or stack profile name")
    p_apps_creds.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_logs = apps_sub.add_parser("logs", help="View bounded rolling logs for a supervised service")
    p_apps_logs.add_argument("name", help="Service name")
    p_apps_logs.add_argument("--node", default="", help="Optional node ID")
    p_apps_logs.add_argument("--tail", type=int, default=200, help="Lines to tail (1..1000, default 200)")
    p_apps_logs.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_imp = apps_sub.add_parser(
        "import",
        help="Import a profile JSON, or convert a docker-compose service into a hardened profile",
        description=(
            "Profile JSON: security review, then --yes saves it to apps/custom/. "
            "docker-compose.yml (or compose JSON): converts one service into a hardened profile and shows it; "
            "--write saves it to apps/custom/<name>.json. Passwords and tokens become generated secrets."
        ),
    )
    p_apps_imp.add_argument("file", help="Profile JSON (max 64 KB) or docker-compose.yml / compose JSON (max 256 KB)")
    p_apps_imp.add_argument("--yes", action="store_true", help="Profile JSON: approve the security review and save")
    p_apps_imp.add_argument("--overwrite", action="store_true", help="Overwrite an existing custom profile")
    p_apps_imp.add_argument("--service", default=None, help="Compose: the service to convert (needed when there are several)")
    p_apps_imp.add_argument("--name", default=None, help="Compose: profile name (default: the service name)")
    p_apps_imp.add_argument("--category", default=DEFAULT_CATEGORY, help=f"Compose: catalog category (default: {DEFAULT_CATEGORY}; see `pc apps categories`)")
    p_apps_imp.add_argument("--write", action="store_true", help="Compose: save the converted profile to apps/custom/")
    p_apps_imp.add_argument("--allow-latest", action="store_true", help="Compose: save even if the image is :latest or untagged")
    p_apps_imp.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_split = apps_sub.add_parser(
        "split",
        help="Split a big app (docker-compose file) or a big AI model (.gguf) over phones",
        description=(
            "Every service of the compose file becomes its own app on its own phone; the largest gets the strongest phone. "
            "The parts keep finding each other under their compose names. Reads .env next to the file. Shows a preview "
            "unless --write or --deploy is given. One container cannot be cut in two. For an AI model, give the https address "
            "of its .gguf file: its layers go to the fewest phones that have enough free memory together."
        ),
    )
    p_apps_split.add_argument("file", help="docker-compose.yml (max 256 KB), or the https address of a .gguf model")
    p_apps_split.add_argument("--ctx", type=int, default=2048, help="Models: how many tokens a conversation can hold (default: 2048)")
    p_apps_split.add_argument("--sha256", default=None, help="Models: checksum of the file, for sites other than Hugging Face")
    p_apps_split.add_argument("--name", default=None, help="Name of the app (default: the folder's name)")
    p_apps_split.add_argument("--memory", action="append", metavar="PART=MB", help="Memory a part needs, such as server=2048 or server=2g (repeatable)")
    p_apps_split.add_argument("--scale", action="append", metavar="PART=N", help="Run N copies of a worker part, each on another phone (repeatable)")
    p_apps_split.add_argument("--port", action="append", metavar="PART=PORT", help="A port the parts use that the file does not mention (repeatable)")
    p_apps_split.add_argument("--set", action="append", metavar="PART:KEY=VALUE", help="Add or change a setting of a part (repeatable)")
    p_apps_split.add_argument("--skip", action="append", metavar="PART", help="Leave a part out (repeatable)")
    p_apps_split.add_argument("--own-folders", action="store_true", help="Parts that share a folder each get their own instead")
    p_apps_split.add_argument("--skip-files", action="store_true", help="Leave out single files mounted from your computer")
    p_apps_split.add_argument("--offline", action="store_true", help="Do not ask the registries whether the images run on ARM64")
    p_apps_split.add_argument("--category", default=DEFAULT_CATEGORY, help=f"Catalog category (default: {DEFAULT_CATEGORY})")
    p_apps_split.add_argument("--write", action="store_true", help="Save the parts and the template to apps/custom/")
    p_apps_split.add_argument("--deploy", action="store_true", help="Save them and start the app")
    p_apps_split.add_argument("--overwrite", action="store_true", help="Replace an earlier split of the same name")
    p_apps_split.add_argument("--allow-latest", action="store_true", help="Save even if an image is :latest or untagged")
    p_apps_split.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_del = apps_sub.add_parser("delete-profile", help="Delete a user-imported custom profile from apps/custom/")
    p_apps_del.add_argument("name", help="Custom profile name")
    p_apps_del.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_bak = apps_sub.add_parser("backup", help="Snapshot running app/profile state into the Profile Vault")
    p_apps_bak.add_argument("name", nargs="?", default="", help="Optional single app name (omit for all active profiles)")
    p_apps_bak.add_argument("--node", default="", help="Optional node ID filter")
    p_apps_bak.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_baks = apps_sub.add_parser("backups", help="List recorded Profile Vault snapshots")
    p_apps_baks.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_rest = apps_sub.add_parser("restore", help="Restore app/profile state from a verified snapshot")
    p_apps_rest.add_argument("snapshot_id", help="Snapshot ID (from `pc apps backups`)")
    p_apps_rest.add_argument("--source", choices=["auto", "master", "worker"], default="auto")
    p_apps_rest.add_argument("--master-only", action="store_true")
    p_apps_rest.add_argument("--workers-only", action="store_true")
    p_apps_rest.add_argument("--node", action="append", default=[], help="Restrict worker restore to node ID (repeatable)")
    p_apps_rest.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_move = apps_sub.add_parser("move", help="Redeploy an app and switch its routes. Use --prepare to restore persistent data yourself")
    p_apps_move.add_argument("name", help="App profile name")
    p_apps_move.add_argument("--to", default="", help="Destination node ID (omit for smart placement)")
    p_apps_move.add_argument("--from-node", default="", help="Source node ID override")
    p_apps_move.add_argument("--tier", type=int, choices=[1, 2, 3], default=None, help="Optional destination tier override")
    p_apps_move.add_argument("--dry-run", action="store_true", help="Plan destination node without migrating")
    phases = p_apps_move.add_mutually_exclusive_group()
    phases.add_argument("--prepare", action="store_true", help="Register a stopped destination for data restoration and keep the source routes")
    phases.add_argument("--finish", action="store_true", help="Start the prepared destination if needed, verify it, and switch its routes")
    phases.add_argument("--cancel", action="store_true", help="Cancel the current preparation and retain the data directories")
    p_apps_move.add_argument("--env", action="append", default=[], metavar="KEY=VALUE", help="Set a destination override when preparing (repeatable)")
    p_apps_move.add_argument("--purge-source", action="store_true", help="With --finish, also purge the old worker data during source removal")
    p_apps_move.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_aud = apps_sub.add_parser("audit", help="Audit running Tier 3 Docker containers for security hardening posture")
    p_apps_aud.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_dig = apps_sub.add_parser("check-digests", help="Offline audit of Tier 3 Docker image pins vs mutable :latest tags")
    p_apps_dig.add_argument("--strict", action="store_true", help="Exit 1 if any mutable :latest or untagged image is found")
    p_apps_dig.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_upd = apps_sub.add_parser(
        "check-updates",
        help="Report image tags and installer versions that are behind upstream (network, report only)",
        description=(
            "Compare each apps/*.json image tag with its registry's tags and each scripts/apps/install_*.sh "
            "default version with the project's releases. Nothing is changed. Set GITHUB_TOKEN to raise the "
            "GitHub API rate limit; it is sent to api.github.com only."
        ),
    )
    p_apps_upd_fmt = p_apps_upd.add_mutually_exclusive_group()
    p_apps_upd_fmt.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_upd_fmt.add_argument("--markdown", action="store_true", help="Output a Markdown report (CI step summary)")
    p_apps_upd.add_argument("--strict", action="store_true", help="Exit 1 if a pin is outdated or a source could not be checked")
    p_apps_upd.add_argument("--timeout", type=float, default=20.0, help="Per-request timeout in seconds (default: 20)")
    p_apps_pin = apps_sub.add_parser(
        "update-pins",
        help="Bump profile images to their newest stable version (patch/minor; --apply writes)",
        description=(
            "Find newer stable image tags for every apps/*.json profile (the check-updates report) and, with "
            "--apply, change only the image text in each profile: formatting and every other setting stay as "
            "they are. Major updates are held back unless --allow-major. Re-test bumped apps in real containers "
            "before deploying them."
        ),
    )
    p_apps_pin.add_argument("--apply", action="store_true", help="Write the updates (default: only show them)")
    p_apps_pin.add_argument("--allow-major", action="store_true", help="Also propose major updates (read their release notes)")
    p_apps_pin.add_argument("--app", action="append", default=[], metavar="NAME", help="Only this app (repeatable)")
    p_apps_pin.add_argument("--exclude", action="append", default=[], metavar="NAME", help="Never this app (repeatable)")
    p_apps_pin.add_argument("--refresh", action="store_true", help="Ask the registries again instead of using tag lists from the last 6 hours")
    p_apps_pin.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_pin.add_argument("--timeout", type=float, default=20.0, help="Per-request timeout in seconds (default: 20)")
    p_apps_upg = apps_sub.add_parser(
        "upgrade",
        help="Show deployed apps that are behind the catalog, or upgrade them (with backup and automatic way back)",
        description=(
            "Without an app: list what runs and what the catalog has. With an app: download the new version, back up and check "
            "the data, replace the app on its phone, and put the old version back if the new one does not work. "
            "Exit codes: 0 done, 1 failed, 2 refused (nothing changed), 3 the old version runs again."
        ),
    )
    p_apps_upg.add_argument("name", nargs="?", default="", help="The deployed app to upgrade")
    p_apps_upg.add_argument("--check", action="store_true", help="Only compare the versions")
    p_apps_upg.add_argument("--all", action="store_true", help="Every outdated app, one after another. Leaves out big steps, stops at the first failure")
    p_apps_upg.add_argument("--skip-backup", action="store_true", help="Do not back up the app's data first (then there is no way back to it)")
    p_apps_upg.add_argument("--allow-major", action="store_true", help="Also a big step that may not read the old data (read the app's release notes)")
    p_apps_rbk = apps_sub.add_parser("rollback", help="Return an app to the version before its last upgrade (its files stay as they are now)")
    p_apps_rbk.add_argument("name", help="The deployed app")
    for p_up in (p_apps_upg, p_apps_rbk):
        p_up.add_argument("--dry-run", action="store_true", help="Show the steps without doing them")
        p_up.add_argument("--wait", type=int, default=0, metavar="SEC", help="How long the app may take to come up (30-3600, default: 300)")
        p_up.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps_scf = apps_sub.add_parser("scaffold", help="Generate a Snap-confined, hardened custom app manifest in apps/custom/")
    p_apps_scf.add_argument("name", help="New custom app name (lowercase alphanumeric, '-' or '_')")
    p_apps_scf.add_argument("--image", required=True, help="Pinned Tier 3 Docker image (e.g. ghcr.io/org/app:1.2.3)")
    p_apps_scf.add_argument("--internal-port", type=int, default=8080, help="Container internal port (default: 8080)")
    p_apps_scf.add_argument("--port", type=int, default=None, help="Host/Ingress expose port (auto-selects unused port if omitted)")
    p_apps_scf.add_argument("--proto", choices=["tcp", "udp"], default="tcp", help="Port protocol (default: tcp)")
    p_apps_scf.add_argument("--category", default=DEFAULT_CATEGORY, help=f"Catalog category (default: {DEFAULT_CATEGORY}; see `pc apps categories`)")
    p_apps_scf.add_argument("--description", default="", help="Short description")
    p_apps_scf.add_argument("--min-ram", type=int, default=128, help="Minimum RAM MB (default: 128)")
    p_apps_scf.add_argument("--max-ram", type=int, default=512, help="Maximum RAM cap MB (default: 512)")
    p_apps_scf.add_argument("--thermal-pausable", action="store_true", help="Allow thermal gate to auto-pause this app")
    p_apps_scf.add_argument("--mount", action="append", default=[], help="Relative mount subpath:/container[:ro] (repeatable)")
    p_apps_scf.add_argument("--env", action="append", default=[], help="Default env KEY=VALUE (repeatable)")
    p_apps_scf.add_argument("--tier2-exec", default="", help="Optional native Tier 2 Debian command")
    p_apps_scf.add_argument("--overwrite", action="store_true", help="Overwrite existing apps/custom/<name>.json")
    p_apps_scf.add_argument("--dry-run", action="store_true", help="Validate & preview manifest without writing file")
    p_apps_scf.add_argument("--json", action="store_true", help="Output raw JSON")
    p_apps.set_defaults(func=_cmd_apps)

    # expose / unexpose / ingress (Zero-Pip Master Dynamic TCP & UDP Ingress Router)
    p_exp = sub.add_parser("expose", help="Expose a cluster node TCP/UDP port via Master Ingress (SSRF-guarded)")
    p_exp.add_argument("listen_port", type=int, help="Master port to listen on (1..65535, non-reserved)")
    p_exp.add_argument("target", help="Cluster target as <node_id>:<target_port> (e.g. node1:25565)")
    p_exp.add_argument("--proto", choices=["tcp", "udp"], default="tcp", help="Protocol: tcp (default) or udp")
    p_exp.add_argument("--bind", default="0.0.0.0", help="Master bind address (default: 0.0.0.0)")
    p_exp.add_argument("--app", default="", help="Optional app name label")
    p_exp.add_argument("--tls", action="store_true", help="Enable Master-side TLS termination for this TCP route using the Local Cluster CA")
    p_exp.add_argument(
        "--allow-from",
        action="append",
        default=None,
        metavar="IP|CIDR",
        help="Only these source hosts may use the route (repeatable or comma-separated); others are dropped on connect",
    )
    p_exp.add_argument("--max-conn", type=int, default=128, help="Max concurrent TCP connections (default: 128)")
    p_exp.add_argument("--max-sessions", type=int, default=256, help="Max concurrent UDP sessions (default: 256)")
    p_exp.add_argument("--idle-timeout", type=float, default=60.0, help="Idle timeout in seconds (default: 60)")
    p_exp.add_argument("--serve", action="store_true", help="Run listener in foreground immediately after saving")
    p_exp.add_argument("--json", action="store_true", help="Output raw JSON")
    p_exp.set_defaults(func=_cmd_expose)

    p_unexp = sub.add_parser("unexpose", help="Remove a Master Ingress route")
    p_unexp.add_argument("listen_port", type=int, help="Master listen port to remove")
    p_unexp.add_argument("--proto", choices=["tcp", "udp"], default="tcp", help="Protocol: tcp (default) or udp")
    p_unexp.add_argument("--json", action="store_true", help="Output raw JSON")
    p_unexp.set_defaults(func=_cmd_unexpose)

    p_ing = sub.add_parser("ingress", help="Manage Master Dynamic TCP/UDP Ingress, Local Cluster CA TLS & Caddy export")
    p_ing.add_argument("--json", action="store_true", help="Output raw JSON")
    ing_sub = p_ing.add_subparsers(dest="ingress_action")
    p_ing_list = ing_sub.add_parser("list", help="List configured Master Ingress routes")
    p_ing_list.add_argument("--json", action="store_true", help="Output raw JSON")
    p_ing_serve = ing_sub.add_parser("serve", help="Run configured Master Ingress listeners in foreground")
    p_ing_serve.add_argument("--json", action="store_true", help="Output raw JSON")
    p_ing_tls = ing_sub.add_parser("tls", help="Initialize or inspect the Local Cluster CA for HTTPS Ingress")
    ing_tls_sub = p_ing_tls.add_subparsers(dest="ingress_tls_action")
    p_ing_tls_init = ing_tls_sub.add_parser("init", help="Create or renew the Local Cluster CA & multi-SAN server cert")
    p_ing_tls_init.add_argument("--san", action="append", default=[], help="Extra SAN DNS name or IP (repeatable)")
    p_ing_tls_init.add_argument("--cn", default="PhoneCluster Local CA", help="CA Common Name")
    p_ing_tls_init.add_argument("--days", type=int, default=825, help="Server certificate validity in days (default: 825)")
    p_ing_tls_init.add_argument("--ca-dir", default="", help="Optional CA directory override")
    p_ing_tls_init.add_argument("--force", action="store_true", help="Regenerate CA & server certificate")
    p_ing_tls_init.add_argument("--json", action="store_true", help="Output raw JSON")
    p_ing_tls_trust = ing_tls_sub.add_parser("trust-info", help="Print Local Cluster CA SHA-256 fingerprint & OS trust commands")
    p_ing_tls_trust.add_argument("--ca-dir", default="", help="Optional CA directory override")
    p_ing_tls_trust.add_argument("--json", action="store_true", help="Output raw JSON")
    p_ing_caddy = ing_sub.add_parser("export-caddy", help="Export an injection-safe Caddyfile for active Ingress routes")
    p_ing_caddy.add_argument("--domain", default="phonecluster.local", help="Base LAN domain (default: phonecluster.local)")
    p_ing_caddy.add_argument("--ca-dir", default="", help="Optional CA directory override")
    p_ing_caddy.add_argument("-o", "--output", default="", help="Write Caddyfile to path instead of stdout")
    p_ing_caddy.add_argument("--json", action="store_true", help="Output raw JSON")
    p_ing_dns = ing_sub.add_parser("dns-rewrites", help="Export AdGuard Home .home.arpa DNS rewrites and opt-in Avahi .local commands")
    p_ing_dns.add_argument("--master-ip", default="", help="Override Master LAN IP")
    p_ing_dns.add_argument("--json", action="store_true", help="Output raw JSON")
    ing_sub.add_parser("portless-docs", help="Print optional nftables/sysctl instructions for portless HTTPS (443 -> 9443)")
    p_ing_hadd = ing_sub.add_parser("hostname-add", help="Register a friendly HTTPS hostname route (default port 9443)")
    p_ing_hadd.add_argument("app", help="App profile name")
    p_ing_hadd.add_argument("target", help="Cluster target as <node_id>:<target_port>")
    p_ing_hadd.add_argument("--hostname", default="", help="Friendly hostname (default: <app>.<cluster_domain>)")
    p_ing_hadd.add_argument("--require-cluster-login", action="store_true", help="Enable isolated host-only forward-auth gate (browser UIs only)")
    p_ing_hadd.add_argument("--allow-from", action="append", default=None, metavar="IP|CIDR", help="Optional source IP/CIDR allowlist")
    p_ing_hadd.add_argument("--json", action="store_true", help="Output raw JSON")
    p_ing_hrm = ing_sub.add_parser("hostname-rm", help="Unregister a friendly HTTPS hostname route")
    p_ing_hrm.add_argument("hostname", help="Hostname to remove")
    p_ing_hrm.add_argument("--json", action="store_true", help="Output raw JSON")
    p_ing_hl = ing_sub.add_parser("hostname-list", help="List registered friendly HTTPS hostname routes")
    p_ing_hl.add_argument("--json", action="store_true", help="Output raw JSON")
    p_ing.set_defaults(func=_cmd_ingress)

    # storage-audit (Master MicroSD Wear Guard & tmpfs / Log Cap Audit)
    # serial-bridge: share USB radios on the Master's hub with apps on the phones
    p_sb = sub.add_parser("serial-bridge", help="Share USB serial adapters (Zigbee, Z-Wave, LoRa) with apps on the phones over TCP")
    sb_sub = p_sb.add_subparsers(dest="sb_action")
    p_sb_list = sb_sub.add_parser("list", help="Serial adapters on this machine and configured bridges")
    p_sb_list.add_argument("--json", action="store_true", help="Output raw JSON")
    p_sb_add = sb_sub.add_parser("add", help="Share an adapter on a TCP port (saved; start it with run or service)")
    p_sb_add.add_argument("name", help="Short name, e.g. zigbee")
    p_sb_add.add_argument("device", help="/dev/serial/by-id/... path (preferred) or /dev/ttyUSB0")
    p_sb_add.add_argument("--port", type=int, default=6638, help="TCP port (default: 6638)")
    p_sb_add.add_argument("--baud", type=int, default=115200, help="Baud rate (default: 115200, what Zigbee sticks use)")
    p_sb_add.add_argument("--rtscts", action="store_true", help="Hardware flow control (some EZSP/Ember sticks need it)")
    p_sb_add.add_argument("--bind", default="0.0.0.0", help="Address to listen on (default: all)")
    p_sb_add.add_argument("--allow", action="append", default=[], metavar="IP|CIDR",
                          help="Also allow this address or network (the cluster's nodes are always allowed; repeatable)")
    p_sb_add.add_argument("--json", action="store_true", help="Output raw JSON")
    p_sb_rm = sb_sub.add_parser("remove", help="Remove a bridge")
    p_sb_rm.add_argument("name")
    p_sb_run = sb_sub.add_parser("run", help="Run the bridges in the foreground")
    p_sb_run.add_argument("names", nargs="*", help="Only these bridges (default: all)")
    p_sb_svc = sb_sub.add_parser("service", help="systemd service that keeps the bridges running (preview; --apply under sudo)")
    p_sb_svc.add_argument("--apply", action="store_true", help="Install, enable and start it (asks for sudo)")
    p_sb.set_defaults(func=_cmd_serial_bridge)

    # remote: reach the cluster from outside home (WireGuard on the Master, or Tailscale)
    p_rm = sub.add_parser("remote", help="Safe remote access from outside home (WireGuard with QR codes, or Tailscale)")
    rm_sub = p_rm.add_subparsers(dest="remote_action")
    p_rm_st = rm_sub.add_parser("status", help="What is set up, and which devices are connected")
    p_rm_st.add_argument("--json", action="store_true", help="Output raw JSON")
    p_rm_setup = rm_sub.add_parser("setup", help="Set up WireGuard or Tailscale (needs dashboard login on)")
    p_rm_setup.add_argument("method", choices=["wireguard", "tailscale"])
    p_rm_setup.add_argument("--endpoint", default="", help="WireGuard: your home's public address, e.g. myhome.duckdns.org[:51820]")
    p_rm_setup.add_argument("--subnet", default="", help="WireGuard: VPN address range (default: 10.77.0.0/24)")
    p_rm_setup.add_argument("--listen-port", type=int, default=0, help="WireGuard: UDP port to forward on the router (default: 51820)")
    p_rm_setup.add_argument("--apply", action="store_true", help="Install and start it (asks for sudo)")
    p_rm_add = rm_sub.add_parser("add", help="Add a device; prints a QR code for the WireGuard app")
    p_rm_add.add_argument("name", help="Device name, e.g. phone or laptop")
    p_rm_add.add_argument("--out", default="", help="Also save the config to this file (mode 600)")
    p_rm_add.add_argument("--no-qr", action="store_true", help="Don't print the QR code")
    p_rm_add.add_argument("--json", action="store_true", help="Output raw JSON (includes the private key)")
    p_rm_rm = rm_sub.add_parser("remove", help="Revoke a device")
    p_rm_rm.add_argument("name")
    p_rm_off = rm_sub.add_parser("off", help="Turn remote access off (keeps devices; preview, --apply under sudo)")
    p_rm_off.add_argument("--apply", action="store_true", help="Do it (asks for sudo)")
    p_rm_sync = rm_sub.add_parser("sync", help=argparse.SUPPRESS)
    for sp in (p_rm_st, p_rm_setup, p_rm_add, p_rm_rm, p_rm_off, p_rm_sync):
        sp.add_argument("--state", default="", help=argparse.SUPPRESS)
    p_rm.set_defaults(func=_cmd_remote)

    p_sa = sub.add_parser("storage-audit", help="Audit Master tmpfs runtime, MicroSD wear posture, free space, log caps & app volumes")
    p_sa.add_argument("--cap-logs", action="store_true", help="Enforce rolling log rotation caps on oversized state logs")
    p_sa.add_argument("--dry-run", action="store_true", help="With --cap-logs: preview actions without modifying files")
    p_sa.add_argument("--volumes", action="store_true", help="Scan live per-app persistent volume sizes across online cluster nodes")
    p_sa.add_argument("--quota-mb", type=float, default=None, help="With --volumes: per-app disk quota threshold in MB (0 = disabled)")
    p_sa.add_argument("--json", action="store_true", help="Output raw JSON")
    p_sa.set_defaults(func=_cmd_storage_audit)

    # thermal (Cluster + Per-Node Thermal Gate & Heavy-App Auto-Pause Controls)
    p_th = sub.add_parser("thermal", help="Inspect or configure cluster & per-node thermal gates and auto-pause limits")
    th_sub = p_th.add_subparsers(dest="thermal_action")
    p_th_st = th_sub.add_parser("status", help="Show live temperatures, thermal gates, and per-node overrides")
    p_th_st.add_argument("--json", action="store_true", help="Output raw JSON")
    p_th_set = th_sub.add_parser("set", help="Update cluster or per-node thermal thresholds and sync live to workers")
    p_th_set.add_argument("--node", "--target", dest="node", default="", help="Optional single node ID for a per-node override (omit for cluster default)")
    p_th_set.add_argument("--block", type=float, default=None, help="Block new jobs at this temperature (°C)")
    p_th_set.add_argument("--resume", type=float, default=None, help="Resume scheduling/apps at this temperature (°C, <= block - 1)")
    p_th_set.add_argument("--pause-running", type=float, default=None, help="Auto-pause heavy apps at this temperature (°C, >= block)")
    p_th_set.add_argument("--clear-override", action="store_true", help="Clear per-node override and inherit cluster default")
    p_th_set.add_argument("--no-push", action="store_true", help="Save to cluster.json without live HTTP sync to workers")
    p_th_set.add_argument("--json", action="store_true", help="Output raw JSON")
    p_th.set_defaults(func=_cmd_thermal)

    # distcc-env
    p_distcc = sub.add_parser("distcc-env", help="Print `export DISTCC_HOSTS=...` for healthy distccd phones")
    p_distcc.add_argument(
        "--include-stopped",
        action="store_true",
        help="Include healthy phones where distccd is installed even if port 3632 is not currently open",
    )
    p_distcc.set_defaults(func=_cmd_distcc_env)

    # llama-rpc
    p_llama = sub.add_parser("llama-rpc", help="Print `--rpc host:port,...` for healthy llama.cpp RPC phones")
    p_llama.add_argument("--port", type=int, default=50052, help="llama.cpp rpc-server port (default: 50052)")
    p_llama.add_argument("--include-master", action="store_true", help="Include master phone in RPC list")
    p_llama.set_defaults(func=_cmd_llama_rpc)

    # mpi-hostfile
    p_mpi = sub.add_parser("mpi-hostfile", help="Generate an OpenMPI hostfile from healthy phones")
    p_mpi.add_argument("-o", "--output", default=None, help="Write hostfile to path instead of stdout")
    p_mpi.set_defaults(func=_cmd_mpi_hostfile)

    # docker (Ubuntu Touch / Snap Docker & Tier 3 container cluster management)
    p_dk = sub.add_parser("docker", help="Inspect Snap/native Docker containers or set up a 2-phone Docker Swarm")
    p_dk.add_argument("action", nargs="?", default="status", choices=["status", "swarm-init", "ps"], help="Docker cluster action")
    p_dk.add_argument("--manager", default="", help="Manager node ID for swarm-init (default: Master or first Tier 3 node)")
    p_dk.add_argument("--advertise-addr", default="", help="LAN advertise IP for swarm-init")
    p_dk.add_argument("--target", default="tier:3", help="Target for `docker ps` (default: tier:3)")
    p_dk.add_argument("--timeout", type=float, default=15.0, help="Per-node command timeout in seconds")
    p_dk.add_argument("--json", action="store_true", help="Output raw JSON")
    p_dk.set_defaults(func=_cmd_docker)

    # transport (Dual-Plane Split: USB Control + Wi-Fi Data, automatic failover & hysteresis recovery)
    p_tr = sub.add_parser(
        "transport",
        help="Manage Dual-Plane communication (USB Control + Wi-Fi Data), failover thresholds, and active probes",
    )
    tr_sub = p_tr.add_subparsers(dest="transport_action")
    p_tr_status = tr_sub.add_parser("status", help="Show Dual-Plane transport status, active control/data planes, and failover events")
    p_tr_status.add_argument("--json", action="store_true", help="Output raw JSON")
    p_tr_mode = tr_sub.add_parser("mode", help="Switch cluster communication mode (dual_plane, auto, usb_only, wifi_only)")
    p_tr_mode.add_argument("mode_value", choices=list(VALID_TRANSPORT_MODES), help="Target transport mode")
    p_tr_mode.add_argument("--no-save", action="store_true", help="Preview mode change without saving to cluster.json")
    p_tr_mode.add_argument("--json", action="store_true", help="Output raw JSON")
    p_tr_probe = tr_sub.add_parser("probe", help="Actively probe USB and Wi-Fi planes across all (or one) nodes")
    p_tr_probe.add_argument("--node-id", default="", help="Optional single node ID to probe")
    p_tr_probe.add_argument("--json", action="store_true", help="Output raw JSON")
    p_tr_cfg = tr_sub.add_parser("config", help="Update probe interval, failover/recovery hysteresis thresholds, and timeout")
    p_tr_cfg.add_argument("--probe-interval", type=int, default=None, help="Probe interval in seconds (1..300)")
    p_tr_cfg.add_argument("--failover-threshold", type=int, default=None, help="Consecutive failures to trigger failover (1..20)")
    p_tr_cfg.add_argument("--recovery-threshold", type=int, default=None, help="Consecutive healthy probes to auto-recover (1..20)")
    p_tr_cfg.add_argument("--probe-timeout", type=float, default=None, help="Per-plane probe timeout in seconds (0.2..15.0)")
    p_tr_cfg.add_argument("--auto-failover", choices=["on", "off"], default=None, help="Enable or disable automatic failover")
    p_tr_cfg.add_argument("--auto-recover", choices=["on", "off"], default=None, help="Enable or disable hysteresis auto-recovery")
    p_tr_cfg.add_argument("--json", action="store_true", help="Output raw JSON")
    p_tr_node = tr_sub.add_parser("set-node", help="Configure Dual-Plane USB control & Wi-Fi data hosts for a node")
    p_tr_node.add_argument("node_id", help="Node ID from cluster.json")
    p_tr_node.add_argument("--usb-host", default=None, help="USB RNDIS or ADB control-plane IP/host (e.g. 10.77.1.2)")
    p_tr_node.add_argument("--wifi-host", default=None, help="Wi-Fi/LAN data-plane IP/host (e.g. 192.168.1.201)")
    p_tr_node.add_argument("--usb-worker-port", type=int, default=None, help="Optional USB worker port override (0 = inherit)")
    p_tr_node.add_argument("--wifi-worker-port", type=int, default=None, help="Optional Wi-Fi worker port override (0 = inherit)")
    p_tr_node.add_argument("--usb-ssh-port", type=int, default=None, help="Optional USB SSH port override (0 = inherit)")
    p_tr_node.add_argument("--clear-usb", action="store_true", help="Clear dedicated usb_host override")
    p_tr_node.add_argument("--clear-wifi", action="store_true", help="Clear dedicated wifi_host override")
    p_tr_node.add_argument("--json", action="store_true", help="Output raw JSON")
    p_tr.set_defaults(func=_cmd_transport)

    # usb-hub (Zero-Wi-Fi powered USB 3.0 hub routing & hardening for 2-6+ phones)
    p_usb = sub.add_parser("usb-hub", help="Discover, harden, isolate, and verify USB 3.0 hub routing (ADB mesh or RNDIS /30 router)")
    p_usb.add_argument(
        "action",
        nargs="?",
        default="scan",
        choices=["scan", "setup", "serve", "verify", "verify-reboot", "disable-adb", "systemd-unit", "pin-udev", "persist-phone", "isolate", "usbguard", "watchdog"],
        help="USB hub action",
    )
    p_usb.add_argument("subaction", nargs="?", default="", help="Sub-action or node ID (e.g. usbguard generate|status|audit, persist-phone <node>, verify-reboot <node>, disable-adb <node>, watchdog status|run-once|install-helper)")
    p_usb.add_argument("--node", "--target", dest="node", default="", help="Target node ID alias for node-scoped usb-hub actions")
    p_usb.add_argument("--timeout", type=float, default=120.0, help="Timeout in seconds for verify-reboot (default: 120)")
    p_usb.add_argument("--force", action="store_true", help="Override ADB-disable reboot-verification safety interlock")
    p_usb.add_argument("--mode", default="auto", choices=["auto", "adb", "rndis"], help="Routing mode: auto, adb (zero-root), or rndis (L3 /30)")
    p_usb.add_argument("--auto-detect", action="store_true", help="Probe each ADB phone for OS (Ubuntu Touch vs Termux), SSH port (22 vs 8022), and SSH user (default ON when adb is present)")
    p_usb.add_argument("--no-auto-detect", action="store_true", help="Skip ADB OS/SSH probing during setup")
    p_usb.add_argument("--probe-devices", action="store_true", help="During `scan`, probe attached ADB phones for OS, SSH port, and USB charging power")
    p_usb.add_argument("--subnet-prefix", "--prefix", dest="subnet_prefix", default=DEFAULT_USB_SUBNET_PREFIX, help="Private /16 prefix for rndis /30 subnets (default: 10.77)")
    p_usb.add_argument("--worker-base-port", type=int, default=DEFAULT_ADB_WORKER_BASE_PORT, help="Base local port for ADB worker forwards (default: 18760)")
    p_usb.add_argument("--ssh-base-port", type=int, default=DEFAULT_ADB_SSH_BASE_PORT, help="Base local port for ADB SSH forwards (default: 18020)")
    p_usb.add_argument("--remote-worker-port", type=int, default=8765, help="New ADB phones' worker listener port (default: 8765)")
    p_usb.add_argument("--remote-ssh-port", type=int, default=None, help="Phone SSH port override (default: auto-detect/8022 for ADB, 22 for RNDIS)")
    p_usb.add_argument("--gateway-port", type=int, default=8888, help="Master Network Guard port for ADB reverse (default: 8888)")
    p_usb.add_argument("--no-gateway-reverse", action="store_true", help="Disable ADB reverse tunnel to Master Network Guard")
    p_usb.add_argument("--no-peer-mesh", action="store_true", help="Disable phone-to-phone ADB peer mesh forwarding")
    p_usb.add_argument("--nat-wan", action="store_true", help="Include optional WAN NAT rules in rndis router output")
    p_usb.add_argument("--wan-iface", default="", help="WAN interface name for --nat-wan (e.g. eth0, wlan0)")
    p_usb.add_argument("--write-config", action="store_true", help="Save discovered USB hub phones into cluster.json")
    p_usb.add_argument("--apply", action="store_true", help="Apply udev rules, nftables isolation, or USBGuard policy")
    p_usb.add_argument("--remove", action="store_true", help="Remove dedicated table inet phonecluster_usb isolation rules")
    p_usb.add_argument("--status", action="store_true", help="Show live isolation status")
    p_usb.add_argument("--allow-ntp", action="store_true", help="Allow 123/udp NTP from pcusb* (recommended for air-gapped TLS/HMAC)")
    p_usb.add_argument("--allow-dns", action="store_true", help="Allow 53/udp,tcp DNS from pcusb*")
    p_usb.add_argument("--allow-mqtt", action="store_true", help="Allow configured MQTT port from pcusb*")
    p_usb.add_argument("--mqtt-port", type=int, default=1883, help="MQTT port for --allow-mqtt (default: 1883)")
    p_usb.add_argument("--allow-discovery", action="store_true", help="Allow 8766/udp discovery from pcusb*")
    p_usb.add_argument("--allow-swarm", action="store_true", help="Allow Docker Swarm overlay ports between pcusb* phones")
    p_usb.add_argument("--allow-adb", action="store_true", help="Include ff:42:01 ADB interface for Layer-3 phones in USBGuard policy")
    p_usb.add_argument("--test-seconds", type=int, default=0, help="Dead-man's rollback timer in seconds when applying USBGuard over SSH")
    p_usb.add_argument("--via-wifi", action="store_true", help="With `persist-phone`: trigger phone-side /30 reconcile over pinned-TLS Wi-Fi")
    p_usb.add_argument("--socket-group", default="phonecluster", help="Unix group for phonecluster-usb-recover.socket (default: phonecluster)")
    p_usb.add_argument("--dry-run", action="store_true", help="Print plan without modifying tunnels, system files, or cluster.json")
    p_usb.add_argument("--interval", type=float, default=5.0, help="Watchdog poll interval in seconds for `serve`")
    p_usb.add_argument("--json", action="store_true", help="Output raw JSON")
    p_usb.set_defaults(func=_cmd_usb_hub)

    # gateway (optional Master Network Guard / Watchguard proxy)
    p_gw = sub.add_parser(
        "gateway",
        help="Optional Master Network Guard (allowlist HTTP/HTTPS proxy, presets, creds & WAN isolation check)",
    )
    p_gw.add_argument("gw_action", nargs="?", choices=["preset", "creds"], default=None, help="Optional sub-action: `preset` (list/apply allowlist preset) or `creds` (print worker proxy credentials)")
    p_gw.add_argument("gw_arg", nargs="?", default="", help="Preset name (e.g. debian_apt, list) for `preset`, or worker node ID for `creds`")
    p_gw.add_argument("--enable", action="store_true", help="Enable Network Guard in cluster.json (and reload running Dashboard)")
    p_gw.add_argument("--disable", action="store_true", help="Disable Network Guard in cluster.json (OFF by default)")
    p_gw.add_argument(
        "--mode",
        choices=["allowlist", "monitor", "block_all"],
        default="",
        help="Policy mode: allowlist (default-deny), monitor (log-all), or block_all (air-gap)",
    )
    p_gw.add_argument("--bind", default="", help="Override bind address when running standalone")
    p_gw.add_argument("--port", type=int, default=None, help="Proxy port (default: 8888)")
    p_gw.add_argument("--serve", action="store_true", help="Also run standalone proxy in foreground after saving")
    p_gw.add_argument("--status", action="store_true", help="Show Network Guard configuration")
    p_gw.add_argument("--check-isolation", action="store_true", help="Test if router blocks direct WAN on workers")
    p_gw.add_argument("--apt-conf", action="store_true", help="With `creds <node_id>`: print raw `/etc/apt/apt.conf.d/99-phonecluster-proxy` drop-in")
    p_gw.add_argument("--json", action="store_true", help="Output raw JSON")
    p_gw.set_defaults(func=_cmd_gateway)

    # net-audit (Master & Worker network hardening, Raspberry Pi, AdGuard & Firewall generator)
    p_net = sub.add_parser(
        "net-audit",
        help="Audit Master/Worker network security, apply security profiles, or generate AdGuard & nftables/UFW rules",
    )
    p_net.add_argument(
        "--profile",
        choices=["standard", "airgap_workers", "lockdown"],
        default="",
        help="Apply a 1-click security profile to cluster.json",
    )
    p_net.add_argument(
        "--lan-subnet",
        default="",
        help="Save a custom LAN CIDR (e.g. 192.168.1.0/24) to cluster.json before generating rules",
    )
    p_net.add_argument("--firewall", action="store_true", help="Print hardened nftables rules for Raspberry Pi / Debian Master")
    p_net.add_argument("--ufw", action="store_true", help="Print hardened UFW commands for Raspberry Pi / Debian Master")
    p_net.add_argument("--router", action="store_true", help="Print personalized Home Router WAN-block checklist")
    p_net.add_argument("--adguard", action="store_true", help="Print native AdGuard Home .cluster YAML rewrites & telemetry block rules")
    p_net.add_argument("--json", action="store_true", help="Output full audit as JSON")
    p_net.set_defaults(func=_cmd_net_audit)

    # alerts (Zero-dependency push alerts & dead-man's switch)
    p_al = sub.add_parser(
        "alerts",
        help="Configure and test push alerting (ntfy, Telegram, Discord, HMAC webhook) & dead-man's switch",
    )
    al_sub = p_al.add_subparsers(dest="alerts_action")
    p_al_st = al_sub.add_parser("status", help="Show redacted alerting configuration, dead-man's switch & history count")
    p_al_st.add_argument("--json", action="store_true", help="Output raw JSON")
    p_al_test = al_sub.add_parser("test", help="Send a test alert across all configured channels")
    p_al_test.add_argument("--message", default="", help="Optional custom test message")
    p_al_test.add_argument("--json", action="store_true", help="Output raw JSON")
    p_al_hist = al_sub.add_parser("history", help="Show recent alert delivery history")
    p_al_hist.add_argument("--limit", type=int, default=25, help="Max entries to display (default: 25)")
    p_al_hist.add_argument("--json", action="store_true", help="Output raw JSON")
    for act_name, act_help in (
        ("enable", "Enable alerting engine and optionally configure channels"),
        ("config", "Update alerting channel settings without toggling enabled state"),
    ):
        p_al_cfg = al_sub.add_parser(act_name, help=act_help)
        p_al_cfg.add_argument("--ntfy-url", default=None, help="ntfy topic URL (e.g. https://ntfy.sh/my-cluster or local ntfy-alerts)")
        p_al_cfg.add_argument("--ntfy-token", default=None, help="Optional ntfy Bearer token")
        p_al_cfg.add_argument("--telegram-token", default=None, help="Telegram Bot API token")
        p_al_cfg.add_argument("--telegram-chat-id", default=None, help="Telegram target chat ID")
        p_al_cfg.add_argument("--discord-url", default=None, help="Discord webhook URL")
        p_al_cfg.add_argument("--webhook-url", default=None, help="Generic HTTPS JSON webhook URL")
        p_al_cfg.add_argument("--webhook-secret", default=None, help="Optional HMAC-SHA256 signing secret for generic webhook")
        p_al_cfg.add_argument("--deadman-url", default=None, help="Dead-man's switch heartbeat URL (e.g. Healthchecks.io / Uptime Kuma)")
        p_al_cfg.add_argument("--deadman-interval", type=int, default=None, help="Dead-man's ping interval in seconds (30..86400)")
        p_al_cfg.add_argument("--min-severity", choices=["info", "warning", "critical"], default=None, help="Minimum alert severity")
        p_al_cfg.add_argument("--cooldown", type=int, default=None, help="Per-event deduplication cooldown in seconds (0..86400)")
        p_al_cfg.add_argument("--json", action="store_true", help="Output raw JSON")
    p_al_ph = al_sub.add_parser("phone", help="Alerts on your phone via the ntfy app: private topic + QR code")
    p_al_ph.add_argument("--server", default=None, help="ntfy server (default: https://ntfy.sh, or your own https server)")
    p_al_ph.add_argument("--new-topic", action="store_true", help="Make a new private topic (old subscribers stop getting alerts)")
    p_al_ph.add_argument("--test", action="store_true", help="Send a test alert afterwards")
    p_al_dis = al_sub.add_parser("disable", help="Disable outbound alerting")
    p_al_dis.add_argument("--json", action="store_true", help="Output raw JSON")
    p_al.set_defaults(func=_cmd_alerts)

    # node (Cordon, Uncordon & App Drain for 24/7 maintenance & battery swell-risk protection)
    p_nd = sub.add_parser("node", help="Cordon, uncordon, or gracefully drain managed apps off a cluster node")
    nd_sub = p_nd.add_subparsers(dest="node_action")
    p_nd_nb = nd_sub.add_parser("no-battery", help="Mark a phone as running without a battery (regulator / dummy battery)")
    p_nd_nb.add_argument("node_id", help="Node ID from cluster.json")
    p_nd_nb.add_argument("state", nargs="?", choices=["on", "off"], default=None,
                         help="on: battery removed; off: has a battery (default: show)")
    p_nd_nb.add_argument("--json", action="store_true", help="Output raw JSON")
    p_nd_cor = nd_sub.add_parser("cordon", help="Mark node unschedulable (skipped by job scheduler & app smart placement)")
    p_nd_cor.add_argument("node_id", help="Node ID from cluster.json")
    p_nd_cor.add_argument("--reason", default="", help="Optional maintenance or safety reason")
    p_nd_cor.add_argument("--json", action="store_true", help="Output raw JSON")
    p_nd_unc = nd_sub.add_parser("uncordon", help="Re-enable scheduling on a cordoned node")
    p_nd_unc.add_argument("node_id", help="Node ID from cluster.json")
    p_nd_unc.add_argument("--json", action="store_true", help="Output raw JSON")
    p_nd_drn = nd_sub.add_parser("drain", help="Cordon node and migrate its managed apps to compatible uncordoned nodes")
    p_nd_drn.add_argument("node_id", help="Node ID to drain")
    p_nd_drn.add_argument("--target", default="", help="Optional explicit destination node ID for migrated apps")
    p_nd_drn.add_argument("--dry-run", action="store_true", help="Preview migration plan without cordoning or moving apps")
    p_nd_drn.add_argument("--json", action="store_true", help="Output raw JSON")
    p_nd_rm = nd_sub.add_parser("remove", help="Cleanly offboard and remove a node from cluster.json (with optional udev cleanup)")
    p_nd_rm.add_argument("node_id", help="Node ID to remove from cluster.json")
    p_nd_rm.add_argument("--purge-udev", action="store_true", help="Also remove its 75-phonecluster-usb.rules stanza and stop phonecluster-usb@pcusb*.service")
    p_nd_rm.add_argument("--dry-run", action="store_true", help="Preview removal and app warnings without modifying config or udev")
    p_nd_rm.add_argument("--json", action="store_true", help="Output raw JSON")
    p_nd.set_defaults(func=_cmd_node)

    # onboard (Unified single-command Master-driven device onboarding & repair)
    p_onb = sub.add_parser("onboard", help="Unified one-command Android, Ubuntu Touch, or Linux worker onboarding & repair")
    p_onb.add_argument("mode", nargs="?", choices=["usb", "wifi", "dual"], default="usb", help="Transport mode: usb (default), wifi, or dual (USB control + Wi-Fi data)")
    p_onb.add_argument(
        "--mode",
        dest="setup_mode",
        choices=["unrooted-termux", "rooted-termux", "tier2-debian"],
        default=None,
        help="Explicit 3-path Android setup mode: unrooted-termux (Path 1), rooted-termux (Path 2), or tier2-debian (Path 3 direct Debian 13, zero Termux)",
    )
    p_onb.add_argument("--tier", choices=["auto", "1", "2", "3"], default="auto", help="Target runtime tier: auto (default), 1 (Termux), 2 (Debian 13 chroot), or 3 (Ubuntu Touch / Docker)")
    p_onb.add_argument("--node-id", default="", help="Explicit node ID override (default: auto usb1/usb2/... or node1/...)")
    p_onb.add_argument("--subnet-prefix", "--prefix", dest="subnet_prefix", default=DEFAULT_USB_SUBNET_PREFIX, help="Private /16 subnet prefix for /30 USB links (default: 10.77)")
    p_onb.add_argument("--apk-dir", default="", help="Local Termux APK cache directory override (default: ~/.cache/phonecluster/apks)")
    p_onb.add_argument("--termux-mirror", default="", help="Optional Termux APT mirror URL (e.g. https://packages-cf.termux.dev/apt/termux-main)")
    p_onb.add_argument("--upgrade-tier2", default="", metavar="NODE_ID", help="Upgrade an existing rooted Android node to Tier 2 Debian 13 ARM64 chroot")
    p_onb.add_argument("--uninstall-termux", action="store_true", help="With --upgrade-tier2: uninstall Termux APKs via ADB after Debian 13 is verified live")
    p_onb.add_argument("--airgap-apt", dest="airgap_apt", action="store_true", default=None, help="Auto-configure Master Network Guard (:8888, debian_apt preset) for air-gapped USB Tier 2 APT (default ON for USB Tier 2)")
    p_onb.add_argument("--no-airgap-apt", dest="airgap_apt", action="store_false", help="Skip air-gapped USB APT proxy setup during Tier 2 Debian onboarding")
    p_onb.add_argument("--rootfs-cache", default="", help="Custom cached Debian 13 ARM64 rootfs tarball path (default: ~/.cache/phonecluster/debian13-arm64-rootfs.tar.gz)")
    p_onb.add_argument("--rebuild-rootfs", action="store_true", help="Force rebuilding the cached Debian 13 ARM64 rootfs tarball")
    p_onb.add_argument("--repair", default="", metavar="NODE_ID", help="Idempotently repair pre-flight, SSH, USB persistence, ACC, udev & pinned TLS for an existing node")
    p_onb.add_argument("--verify-reboot", action="store_true", help="Run automated 5-layer hands-free reboot verification after onboarding")
    p_onb.add_argument("--dry-run", action="store_true", help="Preview full onboarding plan without modifying phone, host, or cluster.json")
    p_onb.add_argument("--non-interactive", action="store_true", help="Run non-interactively without stdin prompts")
    p_onb.add_argument("--wifi-host", default="", help="Phone Wi-Fi/LAN IP (used for wifi or dual mode)")
    p_onb.add_argument("--serial", default="", help="Specific ADB device serial when multiple phones are attached")
    p_onb.add_argument("--all", dest="onboard_all", action="store_true", help="Onboard every newly attached (not yet enrolled) USB ADB phone sequentially")
    p_onb.add_argument("--ssh-user", default="", help="Optional SSH username override")
    p_onb.add_argument("--ssh-port", type=int, default=0, help="Optional SSH port override (0 = OS-aware default)")
    p_onb.add_argument("--master-lan-ip", default="", help="Override Master LAN IP for dual-plane allowlist")
    p_onb.add_argument("--device-type", choices=["auto", "android", "ubuntu-touch", "linux"], default="auto", help="Device OS type override (default: auto)")
    p_onb.add_argument("--chroot-path", default="", help="Debian 13 chroot directory on rooted Android (default: /data/local/debian for Tier 2 engine)")
    p_onb.add_argument("--json", action="store_true", help="Output raw JSON")
    p_onb.set_defaults(func=_cmd_onboard)

    # adb: one command per phone over USB or wireless ADB
    p_ssh = sub.add_parser("ssh-setup", help="Set up a Linux phone or board over SSH (postmarketOS, Mobian, Droidian, …) in one command")
    p_ssh.add_argument("target", help="user@phone-address, e.g. user@192.168.1.60")
    p_ssh.add_argument("--port", type=int, default=22, help="SSH port on the phone (default: 22)")
    p_ssh.add_argument("-i", "--identity", default="", help="SSH private key to log in with")
    p_ssh.add_argument("--master-host", default="", help="Master address the phone pairs with (default: this machine's LAN IP)")
    p_ssh.add_argument("--pair-port", type=int, default=0, help="Pairing port on the Master (default: 8767)")
    p_ssh.add_argument("--worker-port", type=int, default=8765, help="Worker port on the phone (default: 8765)")
    p_ssh.add_argument("--docker", action="store_true", help="Also install and enable Docker for Docker apps")
    p_ssh.add_argument("--force", action="store_true", help="Redo a phone that is already set up and answering")
    p_ssh.add_argument("--dry-run", action="store_true", help="Only log in, identify the phone and show the plan")
    p_ssh.add_argument("--no-verify", action="store_true", help="Skip the final worker health check")
    p_ssh.add_argument("--json", action="store_true", help="Print the result as JSON")
    p_ssh.set_defaults(func=_cmd_ssh_setup)

    p_adb = sub.add_parser(
        "adb",
        help="Set up every phone attached over USB or wireless ADB in one go (`pc adb setup`)",
    )
    adb_sub = p_adb.add_subparsers(dest="adb_action")
    p_adb_set = adb_sub.add_parser(
        "setup",
        help="Install PhoneCluster on every attached phone, pair it (pinned TLS, own token) and start it on boot",
    )
    p_adb_set.add_argument("--serial", action="append", default=[], help="Only this ADB serial (repeatable; default: all phones)")
    p_adb_set.add_argument("--connect", action="append", default=[], metavar="HOST:PORT", help="`adb connect` to a wireless-debugging phone first (repeatable)")
    p_adb_set.add_argument("--master-host", default="", help="Master address the phones pair with (default: this machine's LAN IP)")
    p_adb_set.add_argument("--pair-port", type=int, default=0, help=f"Pairing port on the Master (default: {DEFAULT_PAIR_PORT})")
    p_adb_set.add_argument("--worker-port", type=int, default=8765, help="Worker port on each phone (default: 8765)")
    p_adb_set.add_argument("--tier", type=int, choices=[0, 1, 2, 3], default=0, help="0=auto (default), 1=Termux, 2=Debian chroot (rooted), 3=Docker")
    chroot_grp = p_adb_set.add_mutually_exclusive_group()
    chroot_grp.add_argument("--chroot", default="", metavar="PATH", help="Use the Debian chroot at PATH on rooted phones")
    chroot_grp.add_argument("--no-chroot", action="store_true", help="Always use Termux, even on rooted phones with a chroot")
    p_adb_set.add_argument("--upgrade", action="store_true", help="Also run `pkg upgrade` in Termux")
    p_adb_set.add_argument("--no-install-apps", action="store_true", help="Do not install missing Termux apps; just report them")
    p_adb_set.add_argument("--apk-dir", default="", help="Folder with the Termux, Termux:Boot and Termux:API APKs to install")
    p_adb_set.add_argument("--force", action="store_true", help="Redo phones that are already set up and healthy")
    p_adb_set.add_argument("--no-verify", action="store_true", help="Skip the final worker health check")
    p_adb_set.add_argument("--dry-run", action="store_true", help="Only identify the phones and show what would happen")
    p_adb_set.add_argument("--adb", default="", help="adb binary to use (default: $PHONECLUSTER_ADB or adb on PATH)")
    p_adb_set.add_argument("--json", action="store_true", help="Print the result as JSON")
    p_adb_list = adb_sub.add_parser("list", help="Show attached phones, their OS and whether they are in the cluster")
    p_adb_list.add_argument("--adb", default="", help="adb binary to use")
    p_adb_list.add_argument("--json", action="store_true", help="Print JSON")
    p_adb_pair = adb_sub.add_parser(
        "pair",
        help="Pair this Master with a phone's Wireless debugging (Android 11+); asks for the 6-digit code",
    )
    p_adb_pair.add_argument("address", help="IP:port shown under 'Pair device with pairing code'")
    p_adb_pair.add_argument("--adb", default="", help="adb binary to use")
    p_adb_conn = adb_sub.add_parser("connect", help="Connect to a phone's Wireless debugging (IP:port on its main screen)")
    p_adb_conn.add_argument("address", help="IP:port shown under 'Wireless debugging' (default port 5555)")
    p_adb_conn.add_argument("--adb", default="", help="adb binary to use")
    p_adb.set_defaults(func=_cmd_adb)

    # stack (Declarative Cluster-as-Code export, plan & idempotent apply)
    p_stk = sub.add_parser("stack", help="Declarative Cluster-as-Code: export, plan, and apply secret-free cluster-stack.json")
    stk_sub = p_stk.add_subparsers(dest="stack_action")
    p_stk_exp = stk_sub.add_parser("export", help="Export secret-free cluster apps, ingress routes, thermal & backup config")
    p_stk_exp.add_argument("-o", "--output", default="", help="Write JSON to file path instead of stdout")
    p_stk_exp.add_argument("--json", action="store_true", help="Output raw JSON")
    p_stk_pln = stk_sub.add_parser("plan", help="Diff a cluster-stack.json file against live cluster state")
    p_stk_pln.add_argument("-f", "--file", required=True, help="Path to cluster-stack.json")
    p_stk_pln.add_argument("--json", action="store_true", help="Output raw JSON")
    p_stk_app = stk_sub.add_parser("apply", help="Idempotently deploy missing apps and reconcile Ingress routes from cluster-stack.json")
    p_stk_app.add_argument("-f", "--file", required=True, help="Path to cluster-stack.json")
    p_stk_app.add_argument("--restore-latest-backup", action="store_true", help="Restore newest verified Profile Vault snapshot onto rebuilt nodes")
    p_stk_app.add_argument("--yes", action="store_true", help="Confirm and apply changes (without --yes, previews plan)")
    p_stk_app.add_argument("--dry-run", action="store_true", help="Preview plan without applying")
    p_stk_app.add_argument("--json", action="store_true", help="Output raw JSON")
    p_stk.set_defaults(func=_cmd_stack)

    # net-config (MikroTik RouterOS & WireGuard VPN read-only config generator)
    p_nc = sub.add_parser("net-config", help="Generate read-only MikroTik RouterOS isolation rules or WireGuard wg0.conf templates")
    nc_sub = p_nc.add_subparsers(dest="net_config_action")
    p_nc_mk = nc_sub.add_parser("mikrotik", help="Generate RouterOS /ip firewall filter rules isolating the Cluster VLAN")
    p_nc_mk.add_argument("--vlan-subnet", default="10.50.0.0/24", help="Cluster VLAN CIDR (default: 10.50.0.0/24)")
    p_nc_mk.add_argument("--master-ip", default="", help="Master LAN/VLAN IP override (auto-detected if omitted)")
    p_nc_mk.add_argument("--vlan-interface", default="vlan50-cluster", help="RouterOS Cluster VLAN interface name")
    p_nc_mk.add_argument("--wan-list", default="WAN", help="RouterOS WAN interface-list name (default: WAN)")
    p_nc_mk.add_argument("--main-lan", default="192.168.88.0/24", help="Main LAN CIDR to isolate from Cluster VLAN")
    p_nc_mk.add_argument("--no-allow-ingress", action="store_true", help="Do not generate Main LAN -> Ingress accept rules")
    p_nc_mk.add_argument("-o", "--output", default="", help="Write RouterOS script to file path")
    p_nc_mk.add_argument("--json", action="store_true", help="Output raw JSON")
    p_nc_wg = nc_sub.add_parser("wireguard", help="Generate WireGuard wg0.conf server + client templates exposing only Master + Ingress")
    p_nc_wg.add_argument("--endpoint", default="vpn.example.com:51820", help="Public WireGuard endpoint host:port")
    p_nc_wg.add_argument("--subnet", default="10.66.0.0/24", help="WireGuard tunnel CIDR (default: 10.66.0.0/24)")
    p_nc_wg.add_argument("--listen-port", type=int, default=51820, help="Master WireGuard UDP listen port (default: 51820)")
    p_nc_wg.add_argument("-o", "--output", default="", help="Write WireGuard config templates to file path")
    p_nc_wg.add_argument("--json", action="store_true", help="Output raw JSON")
    p_nc.set_defaults(func=_cmd_net_config)

    # dashboard
    p_dash = sub.add_parser("dashboard", help="Start the Master web dashboard UI (or install its systemd service)")
    p_dash.add_argument("dash_action", nargs="?", choices=["serve", "install-service"], default="serve", help="Optional action: serve (default) or install-service (hardened systemd unit)")
    p_dash.add_argument("--bind", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    p_dash.add_argument("--port", type=int, default=None, help="Dashboard HTTP port (default from config: 8080)")
    p_dash.add_argument(
        "--require-auth",
        action="store_true",
        help="Keep dashboard login ON for this run, whatever cluster.json says (see `pc dashboard-login`)",
    )
    p_dash.add_argument(
        "--no-usb-watchdog",
        action="store_true",
        help="Disable automatic background ADB USB-hub tunnel auto-healing inside the dashboard",
    )
    p_dash.add_argument("--user", default="", help="With `install-service`: non-root Linux user for phonecluster-dashboard.service")
    p_dash.add_argument("--unit-path", default="", help="With `install-service`: custom systemd unit path (default: /etc/systemd/system/phonecluster-dashboard.service)")
    p_dash.add_argument("--apply", action="store_true", help="With `install-service`: write unit, enable & restart service, and wait for socket readiness")
    p_dash.add_argument("--dry-run", action="store_true", help="With `install-service`: preview rendered unit without modifying disk")
    p_dash.add_argument("--json", action="store_true", help="With `install-service`: output raw JSON")
    p_dash.set_defaults(func=_cmd_dashboard)

    # Wave 1 Ops CLI & Phone-Native Hardware Powers
    p_logs = sub.add_parser("logs", help="Merged time-sorted cluster log stream across nodes & apps")
    p_logs.add_argument("--all", action="store_true", help="Stream logs from all deployed apps across all nodes")
    p_logs.add_argument("--follow", "-f", action="store_true", help="Follow new log lines continuously")
    p_logs.add_argument("--stack", default="", help="Filter by app name or stack name")
    p_logs.add_argument("--node", default="", help="Filter by node ID")
    p_logs.add_argument("--level", choices=["debug", "info", "warn", "error"], default=None, help="Minimum log level")
    p_logs.add_argument("--tail", type=int, default=80, help="Lines per service tail (default: 80)")
    p_logs.add_argument("--limit", type=int, default=200, help="Max merged lines for snapshot (default: 200)")
    p_logs.add_argument("--interval", type=float, default=1.5, help="Follow poll interval in seconds (default: 1.5)")
    p_logs.add_argument("--json", action="store_true", help="Output JSON")
    p_logs.set_defaults(func=_cmd_logs)

    p_pow = sub.add_parser("power", help="Show live cluster wattage, rolling Wh/day, and estimated monthly cost")
    p_pow.add_argument("--kwh-rate", type=float, default=None, help="Electricity cost per kWh (default: 0.20)")
    p_pow.add_argument("--plug-type", choices=["shelly", "tasmota", "ha"], default="shelly", help="Optional LAN smart-plug type")
    p_pow.add_argument("--plug-url", default="", help="Optional LAN smart-plug JSON status URL")
    p_pow.add_argument("--plug-token-env", default="", help="Env var holding Home Assistant bearer token")
    p_pow.add_argument("--json", action="store_true", help="Output raw JSON")
    p_pow.set_defaults(func=_cmd_power)

    p_bench = sub.add_parser("bench", help="Run zero-dep CPU, wear-safe flash I/O, USB-vs-Wi-Fi & thermal soak benchmarks")
    p_bench.add_argument("--node", default="", help="Target node ID for transport/soak checks")
    p_bench.add_argument("--cpu-sec", type=float, default=1.0, help="CPU benchmark duration in seconds (default: 1.0)")
    p_bench.add_argument("--flash-kb", type=int, default=256, help="Flash I/O scratch size in KB (capped at 1024)")
    p_bench.add_argument("--usb-vs-wifi", action="store_true", help="Benchmark USB vs Wi-Fi control/data latency")
    p_bench.add_argument("--soak", default="", help="Thermal soak duration (e.g. 60s, 10m)")
    p_bench.add_argument("--abort-temp", type=float, default=45.0, help="Safety temperature ceiling during soak (default: 45C)")
    p_bench.add_argument("--markdown", action="store_true", help="Render benchmark summary as Markdown")
    p_bench.add_argument("--json", action="store_true", help="Output raw JSON")
    p_bench.set_defaults(func=_cmd_bench)

    p_bak = sub.add_parser("backup", help="Scheduled app backups: status, run now, verify by test restore, encrypted offsite copies")
    bak_sub = p_bak.add_subparsers(dest="backup_action")
    p_bak_st = bak_sub.add_parser("status", help="Last backup, size and last verified time for each app")
    p_bak_st.add_argument("--json", action="store_true", help="Output raw JSON")
    p_bak_r = bak_sub.add_parser("run", help="Back up an app's data now (all apps with data when omitted)")
    p_bak_r.add_argument("app", nargs="?", default="", help="App name (omit for every deployed app that keeps data)")
    p_bak_r.add_argument("--json", action="store_true", help="Output raw JSON")
    p_bak_v = bak_sub.add_parser(
        "verify",
        help="Test-restore the newest backup of an app into a throwaway folder (or check an archive file)",
    )
    p_bak_v.add_argument("archive", nargs="?", default="",
                         help="App name, or a backup archive path (omit to check every app's newest backup)")
    p_bak_v.add_argument("--vault-dir", default="", help="Vault directory to verify")
    p_bak_v.add_argument("--sha256", default="", help="Expected archive SHA-256 hex digest")
    p_bak_v.add_argument("--key-file", default="", help="External 0600 keyfile for PCENC1 encrypted archives")
    p_bak_v.add_argument("--json", action="store_true", help="Output raw JSON")
    p_bak_d = bak_sub.add_parser("delete", help="Delete the backups that a removed app or an earlier installation left on the Master")
    p_bak_d.add_argument("app", help="App name (see the end of `pc backup status`)")
    p_bak_d.add_argument("--yes", action="store_true", help="Do not ask")
    p_bak_d.add_argument("--json", action="store_true", help="Output raw JSON")
    p_bak_o = bak_sub.add_parser(
        "offsite", help="Encrypted, checked copies of the app backups on a drive, an SFTP server or S3 storage")
    off_sub = p_bak_o.add_subparsers(dest="offsite_action")
    p_off = off_sub.add_parser("config", help="Choose where the copies go", formatter_class=argparse.RawDescriptionHelpFormatter,
                               epilog="""examples:
  pc backup offsite config --type local --path /mnt/usb-backup/phonecluster
  pc backup offsite config --type sftp --host u12345.your-storagebox.de --port 23 --user u12345 --path phonecluster
  pc backup offsite config --type s3 --endpoint https://s3.eu-central-003.backblazeb2.com --region eu-central-003 \\
      --bucket my-backups --access-key-id 0031234

A backup key is needed first: pc auto-update backups init-key ~/.phonecluster/backup.key --enable-encryption""")
    _add_offsite_place(p_off)
    p_off.add_argument("--keep", type=int, default=None, help="Copies to keep per app (default 7)")
    p_off.add_argument("--include-settings", choices=["on", "off"], default=None,
                       help="Also store this Master itself, encrypted, for `pc master restore`: settings, app list, secrets, "
                            "certificate authority, schedules (default on)")
    on_off = p_off.add_mutually_exclusive_group()
    on_off.add_argument("--enable", action="store_true", help="Copy after each backup")
    on_off.add_argument("--disable", action="store_true", help="Stop copying; keeps the settings and the copies")
    p_off = off_sub.add_parser("status", help="Last copies per app, errors, and whether the key was saved")
    p_off.add_argument("--json", action="store_true", help="Output raw JSON")
    p_off = off_sub.add_parser("test", help="Store, read back and delete a tiny file")
    p_off.add_argument("--json", action="store_true", help="Output raw JSON")
    p_off = off_sub.add_parser("push", help="Copy what is missing now")
    p_off.add_argument("app", nargs="?", default="", help="App name (omit for all)")
    p_off.add_argument("--json", action="store_true", help="Output raw JSON")
    p_off = off_sub.add_parser("list", help="What is stored there. Works on a new Master too")
    p_off.add_argument("app", nargs="?", default="", help="App name (omit for all)")
    p_off.add_argument("--json", action="store_true", help="Output raw JSON")
    p_off = off_sub.add_parser("pull", help="Fetch and check one copy, ready for `pc failover restore`")
    p_off.add_argument("app", nargs="?", default="", help="App name (with --settings: optionally a snapshot ID)")
    p_off.add_argument("snapshot_id", nargs="?", default="", help="Snapshot ID from `pc backup offsite list`")
    p_off.add_argument("--extract-to", default="", help="Unpack the app's files into this new folder instead")
    p_off.add_argument("--settings", action="store_true", help="Fetch the settings of the old Master and use them here")
    p_off.add_argument("--yes", action="store_true", help="With --settings: do not ask before replacing files")
    p_off.add_argument("--json", action="store_true", help="Output raw JSON")
    p_off = off_sub.add_parser("key", help="Show the backup key to save it elsewhere, or type it in on a new Master")
    p_key = p_off.add_mutually_exclusive_group()
    p_key.add_argument("--show", action="store_true", help="Print the key even if the output is not a terminal")
    p_key.add_argument("--saved", action="store_true", help="Record that you keep a copy of the key file elsewhere")
    p_key.add_argument("--enter", metavar="FILE", default="", help="Type in the saved key and store it in this new file")
    p_bak_s = bak_sub.add_parser(
        "sync", help="Older: copy a whole folder with rclone or sftp, as it is. For app backups use `offsite`",
        description="Copies a folder of archives with rclone or sftp, unchecked and not encrypted by itself. "
                    "For the app backups use `pc backup offsite`: it encrypts, reads every copy back, keeps several "
                    "versions, runs by itself after each backup and can restore on a new Master.")
    p_bak_s.add_argument("--backend", choices=["rclone", "sftp"], required=True, help="Off-site sync backend")
    p_bak_s.add_argument("--dest", required=True, help="Remote destination path")
    p_bak_s.add_argument("--source-dir", default="", help="Local backup directory (default: ~/.phonecluster/vault)")
    p_bak_s.add_argument("--sync-config", default="", help="Path to 0600 rclone config or SSH key file")
    p_bak_s.add_argument("--dry-run", action="store_true", help="Preview sync without transferring files")
    p_bak_s.add_argument("--json", action="store_true", help="Output raw JSON")
    p_bak.set_defaults(func=_cmd_backup)

    p_fo = sub.add_parser("failover", help="Automatic app failover: status, events, restore an app on another phone")
    fo_sub = p_fo.add_subparsers(dest="failover_action")
    p_fo_st = fo_sub.add_parser("status", help="Which phones are reachable, what happens to each app, what is waiting")
    p_fo_st.add_argument("--json", action="store_true", help="Output raw JSON")
    p_fo_ev = fo_sub.add_parser("events", help="Recent failover events")
    p_fo_ev.add_argument("--limit", type=int, default=50, help="How many events to show (default: 50)")
    p_fo_ev.add_argument("--json", action="store_true", help="Output raw JSON")
    p_fo_rs = fo_sub.add_parser(
        "restore",
        help="Bring an app whose phone is offline back on another phone (from its newest verified backup)",
    )
    p_fo_rs.add_argument("app", help="App name")
    p_fo_rs.add_argument("--to", default="", help="Destination node (default: best placement)")
    p_fo_rs.add_argument("--snapshot", default="", help="Use this backup instead of the newest verified one")
    p_fo_rs.add_argument("--yes", action="store_true", help="Skip the data-loss confirmation")
    p_fo_rs.add_argument("--json", action="store_true", help="Output raw JSON")
    p_fo_rc = fo_sub.add_parser("reconcile", help="Check an interrupted failover without modifying worker data")
    p_fo_rc.add_argument("app", help="App name")
    p_fo_rc.add_argument("--yes", action="store_true",
                         help="Confirm no outstanding request and safe placement, then clear the incident if checks pass")
    p_fo_rc.add_argument("--json", action="store_true", help="Output raw JSON")
    p_fo.set_defaults(func=_cmd_failover)

    p_ups = sub.add_parser("ups", help="Power-cut protection: pause apps on battery, start them again afterwards")
    ups_sub = p_ups.add_subparsers(dest="ups_action")
    p_ups_st = ups_sub.add_parser("status", help="Show UPS blackout guard state")
    p_ups_st.add_argument("--json", action="store_true")
    p_ups_cfg = ups_sub.add_parser("config", help="Update UPS guard policy in cluster.json")
    p_ups_cfg.add_argument("--enable", action="store_true")
    p_ups_cfg.add_argument("--disable", action="store_true")
    p_ups_cfg.add_argument("--floor-pct", type=int, default=None, help="Stop every app cleanly at this battery level (default: 15)")
    p_ups_cfg.add_argument("--debounce", type=int, default=None, help="Consecutive polls before blackout (default: 2)")
    p_ups_cfg.add_argument("--min-usb-nodes", type=int, default=None, help="Minimum phones on battery (default: 1)")
    p_ups_cfg.add_argument("--grace", type=int, default=None, metavar="SEC", help="Seconds without power before anything is paused (default: 60)")
    p_ups_cfg.add_argument("--share", type=int, default=None, metavar="PCT", help="Share of phones on battery that counts as a power cut (default: 51)")
    p_ups_cfg.add_argument("--pause-below", type=int, default=None, metavar="PCT", help="Pause non-critical apps below this battery level (default: 60)")
    p_ups_cfg.add_argument("--resume-at", type=int, default=None, metavar="PCT", help="Start apps again once a phone is above this level (default: 20)")
    p_ups_cfg.add_argument("--auto-resume", choices=("on", "off"), default=None, help="Start paused apps by itself when the power is back")
    p_ups_cfg.add_argument("--phone-shutdown", choices=("on", "off"), default=None, help="Let a phone stop its apps itself when the Master is gone and its battery is low")
    p_ups_cfg.add_argument("--keep", default=None, metavar="APP,APP", help="Apps kept running as long as possible")
    p_ups_cfg.add_argument("--ups", default=None, metavar="NAME@HOST", help="Network UPS to ask (NUT), e.g. ups@localhost; \"\" to remove")
    for ups_act, ups_help in (("plan", "Show what a power cut would pause, without doing it"),
                              ("resume", "Start the apps a power cut paused now")):
        p_ups_a = ups_sub.add_parser(ups_act, help=ups_help)
        p_ups_a.add_argument("--json", action="store_true")
    p_ups_cfg.add_argument("--json", action="store_true")
    p_ups.set_defaults(func=_cmd_ups)

    p_cl = sub.add_parser("charge-loop", help="Master-driven smart-plug or uhubctl battery hysteresis (45-60 percent)")
    cl_sub = p_cl.add_subparsers(dest="charge_loop_action")
    p_cl_st = cl_sub.add_parser("status", help="Show charge-loop hysteresis status")
    p_cl_st.add_argument("--json", action="store_true")
    for cl_act in ("on", "off"):
        p_cl_t = cl_sub.add_parser(cl_act, help=f"Manually turn node charger power {cl_act.upper()}")
        p_cl_t.add_argument("--node", required=True, help="Target node ID")
        p_cl_t.add_argument("--json", action="store_true")
    p_cl_cfg = cl_sub.add_parser("config", help="Update charge-loop configuration in cluster.json")
    p_cl_cfg.add_argument("--enable", action="store_true")
    p_cl_cfg.add_argument("--disable", action="store_true")
    p_cl_cfg.add_argument("--high", type=int, default=None, help="Power-off battery percent (default: 60)")
    p_cl_cfg.add_argument("--low", type=int, default=None, help="Power-on battery percent (default: 45)")
    p_cl_cfg.add_argument("--backend", choices=["smart_plug", "uhubctl_socket"], default=None)
    p_cl_cfg.add_argument("--json", action="store_true")
    p_cl.set_defaults(func=_cmd_charge_loop)

    p_wf = sub.add_parser("wan-failover", help="Opt-in emergency cellular WAN failover with anti-flap & data cap")
    wf_sub = p_wf.add_subparsers(dest="wan_failover_action")
    p_wf_st = wf_sub.add_parser("status", help="Show WAN failover state and metered-data usage")
    p_wf_st.add_argument("--json", action="store_true")
    p_wf_cfg = wf_sub.add_parser("config", help="Update WAN failover policy in cluster.json")
    p_wf_cfg.add_argument("--enable", action="store_true")
    p_wf_cfg.add_argument("--disable", action="store_true")
    p_wf_cfg.add_argument("--sim-node", default="", help="Node ID of SIM-equipped USB phone")
    p_wf_cfg.add_argument("--data-cap-mb", type=int, default=None, help="Metered mobile data cap in MB (default: 500)")
    p_wf_cfg.add_argument("--json", action="store_true")
    p_wf_sc = wf_sub.add_parser("setup-script", help="Print explicit opt-in setup script for scoped SIM fallback route")
    p_wf_sc.add_argument("--sim-node", default="", help="SIM node ID override")
    p_wf.set_defaults(func=_cmd_wan_failover)

    p_sen = sub.add_parser("sensors", help="Manage opt-in phone hardware bridges (camera, IMU accelerometer, OLED HUD)")
    sen_sub = p_sen.add_subparsers(dest="sensors_action")
    p_sen_st = sen_sub.add_parser("status", help="List configured sensor bridges")
    p_sen_st.add_argument("--json", action="store_true")
    p_sen_go = sen_sub.add_parser("start", help="Start an opt-in sensor bridge on a phone node")
    p_sen_go.add_argument("--node", required=True, help="Target node ID")
    p_sen_go.add_argument("--kind", choices=["camera", "imu", "oled"], required=True, help="Sensor bridge kind")
    p_sen_go.add_argument("--target-url", default="", help="Optional LAN target URL (RTSP/HTTP endpoint)")
    p_sen_go.add_argument("--json", action="store_true")
    p_sen_sp = sen_sub.add_parser("stop", help="Stop a sensor bridge on a phone node")
    p_sen_sp.add_argument("--node", required=True, help="Target node ID")
    p_sen_sp.add_argument("--kind", choices=["camera", "imu", "oled"], required=True, help="Sensor bridge kind")
    p_sen_sp.add_argument("--json", action="store_true")
    p_sen.set_defaults(func=_cmd_sensors)

    # Wave 2 Resilience: Secrets Store, Thermal-Aware Cron, Warm Standby Master & Chaos Harness
    p_sec = sub.add_parser("secrets", help="Manage encrypted secret://<name> app credentials (PCENC1 vault)")
    sec_sub = p_sec.add_subparsers(dest="secrets_action")
    p_sec_l = sec_sub.add_parser("list", help="List secret metadata (never prints plaintext values)")
    p_sec_l.add_argument("--state-dir", default="")
    p_sec_l.add_argument("--key-file", default="")
    p_sec_l.add_argument("--json", action="store_true")
    for s_act, s_help in (("set", "Store an encrypted secret (reads from --value-env, --value-stdin, or prompt)"), ("rotate", "Rotate a secret and recreate affected Tier 3 containers")):
        p_sa_cmd = sec_sub.add_parser(s_act, help=s_help)
        p_sa_cmd.add_argument("name", help="Secret name (referenced as secret://<name>)")
        p_sa_cmd.add_argument("--value-env", default="", help="Read secret value from this environment variable")
        p_sa_cmd.add_argument("--value-stdin", action="store_true", help="Read secret value from stdin")
        p_sa_cmd.add_argument("--state-dir", default="")
        p_sa_cmd.add_argument("--key-file", default="")
        p_sa_cmd.add_argument("--json", action="store_true")
    p_sec_d = sec_sub.add_parser("delete", help="Delete an encrypted secret")
    p_sec_d.add_argument("name", help="Secret name")
    p_sec_d.add_argument("--state-dir", default="")
    p_sec_d.add_argument("--key-file", default="")
    p_sec_d.add_argument("--json", action="store_true")
    p_sec.set_defaults(func=_cmd_secrets)

    p_cr = sub.add_parser("cron", help="Manage cluster-wide thermal-aware cron jobs (dispatches to coolest node)")
    cr_sub = p_cr.add_subparsers(dest="cron_action")
    p_cr_l = cr_sub.add_parser("list", help="List scheduled cluster cron jobs")
    p_cr_l.add_argument("--json", action="store_true")
    p_cr_a = cr_sub.add_parser("add", help="Add a cron job (arbitrary shell commands are CLI-only)")
    p_cr_a.add_argument("id", help="Unique job ID")
    p_cr_a.add_argument("schedule", help="5-field cron schedule in the Master's local time (e.g. '0 3 * * *')")
    p_cr_a.add_argument("--kind", choices=["builtin", "command"], default="builtin")
    p_cr_a.add_argument("--builtin", default="", help="Built-in maintenance job: backup_verify, digest_audit, "
                        "health_check, standby_sync or storage_audit (default: the job ID)")
    p_cr_a.add_argument("--command", default="", help="Shell command (CLI-only)")
    p_cr_a.add_argument("--json", action="store_true")
    for cr_act in ("remove", "pause", "resume"):
        p_cr_m = cr_sub.add_parser(cr_act, help=f"{cr_act.title()} a cluster cron job")
        p_cr_m.add_argument("id", help="Job ID")
        p_cr_m.add_argument("--json", action="store_true")
    for cr_tog in ("enable", "disable"):
        p_cr_t = cr_sub.add_parser(cr_tog, help=f"{cr_tog.title()} cluster cron scheduler")
        p_cr_t.add_argument("--json", action="store_true")
    p_cr.set_defaults(func=_cmd_cron)

    p_ms = sub.add_parser("master", help="Master Warm Standby sync and explicit operator promotion")
    ms_sub = p_ms.add_subparsers(dest="master_action")
    p_ms_sb = ms_sub.add_parser("standby", help="Initialize key, sync encrypted snapshots, or check standby status")
    sb_sub = p_ms_sb.add_subparsers(dest="standby_action")
    p_sb_init = sb_sub.add_parser("init", help="Generate a 0600 pre-shared standby vault keyfile")
    p_sb_init.add_argument("--key-file", required=True, help="Output path for 0600 keyfile (outside git repo)")
    p_sb_init.add_argument("--json", action="store_true")
    p_sb_sync = sb_sub.add_parser("sync", help="Push HMAC-verified encrypted Master snapshot to passive Standby")
    p_sb_sync.add_argument("--key-file", default="", help="Pre-shared keyfile path")
    p_sb_sync.add_argument("--json", action="store_true")
    p_sb_st = sb_sub.add_parser("status", help="Show Master Warm Standby configuration & status")
    p_sb_st.add_argument("--json", action="store_true")
    p_ms_rs = ms_sub.add_parser(
        "restore", help="The old Master broke: make this machine the Master, from an offsite copy and the backup key",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog="""examples:
  pc master restore --from /mnt/usb-backup/phonecluster
  pc master restore --type sftp --host u12345.your-storagebox.de --port 23 --user u12345 --path phonecluster
  pc master restore --type s3 --endpoint https://s3.eu-central-003.backblazeb2.com --region eu-central-003 \\
      --bucket my-backups --access-key-id 0031234

It asks for the backup key. Phones, apps, logins, secrets, certificates and schedules come back, and the phones refuse
the old Master from then on. It can be repeated if it was interrupted.""")
    p_ms_rs.add_argument("--from", dest="folder", default="", help="Folder with the copies, on any drive (same as --type local --path)")
    _add_offsite_place(p_ms_rs)
    p_ms_rs.add_argument("--key-file", default="", help="Read the backup key from this file instead of asking")
    p_ms_rs.add_argument("--snapshot", default="", help="Use this copy (ID from `pc backup offsite list`) instead of the newest")
    p_ms_rs.add_argument("--address", default="", help="Address of this machine in your network (default: found by itself)")
    p_ms_rs.add_argument("--replace-cluster", action="store_true",
                         help="Do not ask, even if this machine already is the Master of other phones")
    p_ms_to = ms_sub.add_parser(
        "takeover", help="Put this Master in charge of its phones again, after another one had taken them over")
    p_ms_to.add_argument("--yes", action="store_true", help="Do not ask")
    p_ms_pr = ms_sub.add_parser("promote", help="Explicitly promote passive Standby snapshot to active Master")
    p_ms_pr.add_argument("--bundle", required=True, help="Path to standby-latest.pcenc bundle")
    p_ms_pr.add_argument("--key-file", required=True, help="Path to pre-shared 0600 standby keyfile")
    p_ms_pr.add_argument("--target-config-dir", required=True, help="Destination config directory")
    p_ms_pr.add_argument("--ca-dir", default="", help="Optional Local CA restore directory")
    p_ms_pr.add_argument("--standby-ip", default="", help="Standby Master IP for allowlist audit")
    pr_grp = p_ms_pr.add_mutually_exclusive_group()
    pr_grp.add_argument("--switch-to-wifi", action="store_true", help="Route workers via wifi_host (default)")
    pr_grp.add_argument("--keep-usb", action="store_true", help="Keep USB /30 hosts instead of switching to Wi-Fi")
    p_ms_pr.add_argument("--json", action="store_true")
    p_ms.set_defaults(func=_cmd_master)

    p_ch = sub.add_parser("chaos", help="Run local offline chaos/failure-injection regression harness")
    p_ch.add_argument("--drop-usb", action="store_true", help="Test Dual-Plane USB drop -> Wi-Fi failover")
    p_ch.add_argument("--kill-mid-move", action="store_true", help="Test two-step app move interruption recovery")
    p_ch.add_argument("--spike-temp", type=float, default=None, help="Test thermal gate spike at given Celsius (e.g. 48)")
    p_ch.add_argument("--corrupt-vault", action="store_true", help="Test PCENC1 HMAC corruption rejection")
    p_ch.add_argument("--allow-from", action="store_true", help="Test allow_from + ::ffff: IPv6 canonicalization")
    p_ch.add_argument("--all", action="store_true", help="Run all local chaos scenarios")
    p_ch.add_argument("--json", action="store_true", help="Output raw JSON")
    p_ch.set_defaults(func=_cmd_chaos)

    return parser


def _pc_command() -> str | list[str]:
    """How a system service starts `pc`. Under sudo, `pc` in the user's ~/.local/bin is not on the PATH."""
    found = shutil.which("pc")
    if found:
        return found
    script = REPO_ROOT / "phonecluster_cli.py"
    return [sys.executable, str(script)] if script.is_file() else [sys.executable, "-m", "phonecluster.cli"]


def _changes_the_system(args: argparse.Namespace) -> bool:
    """True for the few commands that write to /etc, or read the firewall, and so need root."""
    if getattr(args, "dry_run", False):
        return False
    sub, action = getattr(args, "subcommand", ""), str(getattr(args, "action", "") or "")
    apply = bool(getattr(args, "apply", False))
    if sub == "dashboard":
        unit = str(getattr(args, "unit_path", "") or "/etc/")
        return getattr(args, "dash_action", "") == "install-service" and apply and unit.startswith("/etc/")
    if sub == "serial-bridge":
        return getattr(args, "sb_action", action) == "service" and apply
    if sub == "remote":
        return getattr(args, "remote_action", action) in {"setup", "off"} and apply
    if sub == "usb-hub":
        if action == "isolate":
            return apply or bool(getattr(args, "remove", False)) or bool(getattr(args, "status", False))
        return action in {"pin-udev", "usbguard"} and apply
    return False


def _run_again_as_root(args: argparse.Namespace, arg_list: list[str]) -> int:
    """Start this command again through sudo.

    `sudo pc` fails with "command not found" on Debian: sudo only looks in system folders, and the installer puts
    `pc` into the user's home. sudo also drops the variable that says where the cluster config is.
    """
    script = REPO_ROOT / "phonecluster_cli.py"
    program = [str(script)] if script.is_file() else ["-m", "phonecluster.cli"]
    command = ["sudo", "env", f"PHONECLUSTER_CONFIG={resolve_config_path(getattr(args, 'config', None)).absolute()}",
               "PYTHONDONTWRITEBYTECODE=1",  # no root-owned files in the user's folder
               *([] if script.is_file() else [f"PYTHONPATH={REPO_ROOT}"]), sys.executable, *program, *arg_list]
    if shutil.which("sudo") and sys.stdin.isatty():
        print("This needs administrator rights, so it runs with sudo, which may ask for your password.", file=sys.stderr)
        sys.stdout.flush()
        sys.stderr.flush()
        os.execvp(command[0], command)
    error = "This needs root. Run it in a terminal, or as root: " + shlex.join(command[1:])
    if getattr(args, "json", False):
        print(json.dumps({"ok": False, "error": error}, indent=2))
    else:
        print(f"Error: {error}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    arg_list = list(sys.argv[1:] if argv is None else argv)
    if argv is None:
        # Python searches everything for reference cycles as it exits, ~8% of a short command. The process ends
        # anyway, so set the objects aside. Only for the program itself, not for code that calls main().
        atexit.register(gc.freeze)
    if arg_list == ["--version"]:
        # Same output and exit code as argparse's version action, without building all ~200 subcommands.
        print(f"phonecluster {__version__}")
        raise SystemExit(0)
    if arg_list in (["-h"], ["--help"]):
        print(QUICK_HELP, end="")  # the grouped overview; `pc help all` prints every command
        raise SystemExit(0)
    args = _parse_args(arg_list)
    if argv is None:
        gc.freeze()  # what is loaded by now stays until the end: no need to search it again and again
        gc.enable()
    subcmd = getattr(args, "subcommand", None)
    # Only for the program itself. The menu and the live view draw the whole screen and clean what phones send.
    if argv is None and subcmd not in {None, "menu", "top", "btop"}:
        _protect_terminal()
    _configure_logging(args.verbose, is_daemon=subcmd in {"worker", "dashboard", "gateway", "ingress"})
    if not subcmd:
        if sys.stdin.isatty():
            _load_modules("wizard")
            return run_interactive_menu(args.config)
        build_parser().print_help()
        return 0
    try:
        # Only for the program itself, never for code (or a test) that calls main() with its own arguments.
        if argv is None and hasattr(os, "geteuid") and os.geteuid() != 0 and _changes_the_system(args):
            return _run_again_as_root(args, arg_list)
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
