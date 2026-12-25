"""Accessible, offline-first, btop-inspired Web Control Center + Interactive Web Terminal."""

from __future__ import annotations

import concurrent.futures
import copy
import dataclasses
import functools
import gzip
import hashlib
import html
import http.client
import ipaddress
import json
import logging
import math
import re
import shlex
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from .alerts import redact_alerts_config, validate_alert_url
from .allowfrom import validate_allow_from
from .apps import MAX_PROFILE_BYTES, AppCatalog, AppManager
from .autoupdate import AutoUpdateEngine
from .battery_guard import cordon_node, drain_node, uncordon_node
from .auth import (
    AuthRateLimiter,
    _is_webhook_ip_disallowed,
    build_webhook_opener,
    is_allowed_http_host,
    is_webhook_target_unsafe,
    parse_strict_content_length,
    safe_json_dumps,
    verify_token,
)
from .bundled import bundled_script
from .categories import CATEGORIES, DEFAULT_CATEGORY, categories_for_ui
from .config import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_SSH_PORT,
    DEFAULT_WORKER_PORT,
    VALID_ALERT_SEVERITIES,
    AlertsConfig,
    ClusterConfig,
    ConfigAutoReloader,
    ConfigConflictError,
    GatewayConfig,
    IngressRouteConfig,
    NetworkHardeningConfig,
    NodeConfig,
    SafetyConfig,
    TransportConfig,
    UsbWatchdogConfig,
    format_host_port,
    generate_auth_token,
    is_loopback_or_unspecified_host,
    load_config,
    normalize_host,
    save_config,
    validate_allowed_master_entry,
    validate_app_name,
    validate_domain_pattern,
    validate_host,
    validate_node_id,
    validate_pool_name,
    validate_ssh_user,
    validate_thermal_policy,
    validate_tls_fingerprint,
)
from .discovery import detect_local_ip, discover_lan_nodes
from .doctor import run_doctor
from .gateway import GATEWAY_PRESETS, GatewayManager, _rndis_master_host_for_node
from .ingress import IngressManager
from .master import JobSpec, MasterController, NodeSnapshot
from .netguard import apply_security_profile, audit_cluster_network, infer_lan_subnet
from .pairing import NoLookupHTTPServer, PairingManager
from .routing import resolve_node_tier_and_pool
from .stack_sync import apply_cluster_stack, export_cluster_stack, plan_cluster_stack
from .usb_hardening import (
    collect_usb_security_audit,
    generate_udev_pin_artifacts,
    generate_usb_isolation_rules,
    generate_usbguard_policy,
)
from .usb_watchdog import UsbFreezeWatchdog, generate_socket_helper_units
from .usbhub import (
    DEFAULT_USB_SUBNET_PREFIX,
    UsbHubWatchdog,
    apply_adb_usb_hub,
    build_rndis_router_commands,
    detect_usb_hub_topology,
    plan_adb_usb_hub,
    plan_rndis_usb_hub,
    probe_adb_device_profile,
    revoke_adb_device_reverses,
    sync_usb_hub_into_config,
    validate_subnet_prefix,
    verify_usb_hub_connectivity,
)
from .workertls import (
    MODE_LEGACY_HTTP,
    MODE_LOCAL_HTTP,
    MODE_TLS,
    MODE_UNPINNED,
    TRANSPORT_MODE_LABELS,
    TLSIdentityError,
    format_fingerprint,
    http_fallback_targets,
    is_adb_forwarded,
    is_same_host_endpoint,
    load_worker_identity,
    node_transport_modes,
    node_transport_summary,
    pin_node,
    require_tls_blockers,
    set_http_fallback,
    short_fingerprint,
    unpinned_error_message,
)

LOG = logging.getLogger("phonecluster.dashboard")

MAX_DASHBOARD_BODY = 2 * 1024 * 1024
MAX_PAIR_COMPLETE_BODY = 64 * 1024
OFFSITE_TEST_MAX_SEC = 25
MAX_CUSTOM_SERVICES = 64
MAX_CLUSTER_NODES = 256
MAX_GATEWAY_RULES = 500
_WEBHOOK_OPENER = build_webhook_opener()
_CTRL_CHARS_STRIP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _is_endpoint_host_unsafe(host: str, port: int = 80) -> bool:
    """Block link-local/cloud metadata (169.254/16, fe80::/10), 0/8, unspecified, or multicast endpoints."""
    clean = normalize_host(host).rstrip(".")
    if not clean or "%" in clean:
        return True
    try:
        lit = ipaddress.ip_address(clean)
        return _is_webhook_ip_disallowed(lit)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(clean, port, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for _fam, _type, _proto, _cname, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            if _is_webhook_ip_disallowed(ipaddress.ip_address(ip_str)):
                return True
        except ValueError:
            return True
    return False


def _redact_unauthenticated_summary(summary: dict[str, Any]) -> dict[str, Any]:
    """Strip host usernames and local filesystem paths from Read-Only unauthenticated `/api/status` & `/api/live`."""
    if not isinstance(summary, dict):
        return summary
    out = dict(summary)
    raw_nodes = summary.get("nodes")
    if isinstance(raw_nodes, list):
        redacted_nodes: list[Any] = []
        for n in raw_nodes:
            if not isinstance(n, dict):
                redacted_nodes.append(n)
                continue
            nc = dict(n)
            nc.pop("ssh_user", None)
            h = nc.get("health")
            if isinstance(h, dict):
                hc = dict(h)
                hc.pop("docker_volume_root", None)
                # Command lines can carry secrets and user names; mount points can show home folders.
                if isinstance(hc.get("top_processes"), list):
                    hc["top_processes"] = [
                        {k: v for k, v in p.items() if k not in {"command", "user"}}
                        for p in hc["top_processes"]
                        if isinstance(p, dict)
                    ]
                if isinstance(hc.get("disks"), list):
                    hc["disks"] = [
                        {k: v for k, v in d.items() if k != "mount"} for d in hc["disks"] if isinstance(d, dict)
                    ]
                nc["health"] = hc
            redacted_nodes.append(nc)
        out["nodes"] = redacted_nodes
    raw_tr = summary.get("transport")
    if isinstance(raw_tr, dict):
        out["transport"] = {
            "mode": raw_tr.get("mode", "auto"),
            "dual_plane_nodes": raw_tr.get("dual_plane_nodes", 0),
            "single_plane_nodes": raw_tr.get("single_plane_nodes", 0),
            "failover_nodes": raw_tr.get("failover_nodes", 0),
            "offline_nodes": raw_tr.get("offline_nodes", 0),
            "auto_failover": raw_tr.get("auto_failover", True),
            "auto_recover": raw_tr.get("auto_recover", True),
            "failover_threshold": raw_tr.get("failover_threshold", 2),
            "recovery_threshold": raw_tr.get("recovery_threshold", 2),
        }
    return out


_LEGACY_HTTP_WARNING = (
    "Plain HTTP: commands, job output and deploy env (including generated app passwords) sent to this phone "
    "are readable by anyone on the same Wi-Fi. Pin its certificate as soon as possible."
)
_PIN_NEXT_STEP = (
    "Pin {node_id}'s TLS certificate before the Master will send it commands: run `pc sync --node-id {node_id}` "
    "on the Master (it also provisions the worker token), then click 'Reload Config from Disk'. Or re-pair the "
    "phone, or type the fingerprint that `pc tls show` prints on the phone into its TLS panel."
)


def _node_is_same_host(node: NodeConfig) -> bool:
    """True when every endpoint of `node` is on this machine (never for ADB forwards, which cross USB)."""
    if is_adb_forwarded(node):
        return False
    hosts = node.all_hosts()
    return bool(hosts) and all(is_same_host_endpoint(h) for h in hosts)


def _worker_tls_info(node: NodeConfig, require_worker_tls: bool) -> dict[str, Any]:
    """Master -> worker transport of one node, as shown on node cards and in `/api/status`."""
    planes = node_transport_modes(node)
    mode = node_transport_summary(node)
    fp = node.tls_fingerprint
    info: dict[str, Any] = {
        "mode": mode,
        "label": TRANSPORT_MODE_LABELS.get(mode, mode),
        "encrypted": mode == MODE_TLS,
        "planes": planes,
        "fingerprint": fp,
        "fingerprint_short": short_fingerprint(fp) if fp else "",
        "fingerprint_display": format_fingerprint(fp) if fp else "",
        "legacy_http": bool(node.legacy_http),
        "same_host": _node_is_same_host(node),
    }
    if mode == MODE_UNPINNED:
        endpoint = format_host_port(node.host, node.worker_port)
        for plane, plane_mode in planes.items():
            if plane_mode == MODE_UNPINNED and plane in {"usb", "wifi"}:
                p_host, p_port = node.plane_endpoint(plane)
                if p_host and p_port:
                    endpoint = format_host_port(p_host, p_port)
                    break
        info["error"] = unpinned_error_message(node.id, endpoint)
    elif mode == MODE_LEGACY_HTTP:
        info["warning"] = _LEGACY_HTTP_WARNING + (
            " network.require_worker_tls is on, so this worker refuses plain HTTP until it is pinned."
            if require_worker_tls
            else ""
        )
    elif mode == MODE_LOCAL_HTTP and require_worker_tls:
        info["warning"] = (
            "network.require_worker_tls is on, so this same-host worker refuses the Master's plain HTTP. "
            f"Pin it with this machine's certificate (`pc tls pin {node.id} --local`)."
        )
    return info


def _attach_worker_tls(controller: MasterController, summary: dict[str, Any]) -> dict[str, Any]:
    """Add per-node `worker_tls` and a cluster-wide `worker_tls` block to a fresh `cluster_summary()`."""
    if not isinstance(summary, dict):
        return summary
    with controller.config_lock:
        require = bool(controller.config.network.require_worker_tls)
        infos = {n.id: _worker_tls_info(n, require) for n in controller.config.nodes}
    counts = {mode: 0 for mode in (MODE_TLS, MODE_LEGACY_HTTP, MODE_LOCAL_HTTP, MODE_UNPINNED)}
    for info in infos.values():
        counts[info["mode"]] = counts.get(info["mode"], 0) + 1
    raw_nodes = summary.get("nodes")
    if isinstance(raw_nodes, list):
        for nd in raw_nodes:
            if isinstance(nd, dict) and nd.get("id") in infos:
                nd["worker_tls"] = infos[nd["id"]]
    summary["worker_tls"] = {
        "require_worker_tls": require,
        "counts": counts,
        "not_pinned": [nid for nid, i in infos.items() if i["mode"] == MODE_UNPINNED],
        "legacy_http": [nid for nid, i in infos.items() if i["mode"] == MODE_LEGACY_HTTP],
        "require_blockers": [nid for nid, i in infos.items() if i["mode"] != MODE_TLS],
    }
    return summary


def _cluster_summary_with_tls(controller: MasterController) -> dict[str, Any]:
    return _attach_worker_tls(controller, controller.cluster_summary())


def _host_with_default_port(netloc: str, scheme: str) -> str:
    """Normalize `host[:port]` lowercased with implicit default port stripped for exact origin comparison."""
    raw = str(netloc or "").strip().lower()
    if not raw:
        return ""
    default_p = "443" if scheme == "https" else "80"
    if raw.startswith("["):
        if "]:" in raw:
            h, p = raw.rsplit(":", 1)
            return h if p == default_p else raw
        return raw
    if ":" in raw:
        h, p = raw.rsplit(":", 1)
        return h if p == default_p else raw
    return raw

LIVE_SAMPLE_SEC = 4.0  # how often the phones are polled while a dashboard is open or something is happening
QUIET_SAMPLE_SEC = 15.0  # ... and when nobody looks and all is quiet
LIVE_VIEWER_SEC = 60.0  # a dashboard counts as open this long after its last request
FLEET_SETTLE_SEC = 180.0  # poll quickly this long after a phone changed (gone, back, too hot, on battery)
SAMPLE_REUSE_SEC = 2 * LIVE_SAMPLE_SEC  # other panels may use a live sample up to this old

DASHBOARD_HTML = r"""<!doctype html>
<html lang="en" data-theme="dark" data-scale="normal">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
<meta name="theme-color" content="#101920" />
<link rel="manifest" href="/pwa/manifest.json" />
<link rel="icon" type="image/svg+xml" href="/pwa/icon.svg" />
<link rel="icon" type="image/png" sizes="192x192" href="/pwa/icon-192.png" />
<link rel="apple-touch-icon" href="/pwa/apple-touch-icon.png" />
<meta name="apple-mobile-web-app-capable" content="yes" />
<meta name="mobile-web-app-capable" content="yes" />
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
<meta name="apple-mobile-web-app-title" content="PhoneCluster" />
<script data-early>
// Puts on the look you chose before anything is drawn, so that the page is not drawn in one look and then in another.
const BACKLIGHTS = [['lime', 'Lime', '#b9c95f', '#1b250d'], ['amber', 'Amber', '#e6b45a', '#291a05'], ['ice', 'Ice', '#8fcfe0', '#0a222b'], ['paper', 'Paper', '#cdd4ce', '#1a201d']];

function safeStoreGet(storeName, key, fallback) {
  try {
    const s = storeName === 'session' ? sessionStorage : localStorage;
    const v = s.getItem(key);
    return v == null ? (fallback ?? '') : v;
  } catch (_e) {
    return fallback ?? '';
  }
}

(function applyLook() {
  const look = document.documentElement.dataset;
  const lcd = safeStoreGet('local', 'pc_lcd', '');
  look.theme = safeStoreGet('local', 'pc_theme', '') ||
    (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
  look.scale = safeStoreGet('local', 'pc_scale', '') || 'normal';
  look.lcd = BACKLIGHTS.some(b => b[0] === lcd) ? lcd : 'lime';
})();

// Asks for the live data now, so that it is on its way while the big script is loaded. refreshLive() uses the answer.
let earlyLive = null;
(function askLiveEarly() {
  if (!window.fetch || !window.AbortController) return;
  const token = safeStoreGet('session', 'pc_token', '') || safeStoreGet('local', 'pc_token', '');
  const ctrl = new AbortController();
  const tid = setTimeout(() => ctrl.abort(), 15000);
  const early = earlyLive = { token, arrivedMs: 0 };
  early.reply = fetch('/api/live', { headers: token ? { 'Authorization': 'Bearer ' + token } : {}, signal: ctrl.signal });
  early.reply.then(() => { clearTimeout(tid); early.arrivedMs = performance.now(); }, () => clearTimeout(tid));
})();

// The big script did not arrive: the Wi-Fi or the Master went away, or this is a kept copy of the page from before
// an update. Loads the page again as soon as the Master answers.
function scriptMissing() {
  const note = document.getElementById('last-updated');
  if (note) note.textContent = 'Could not load the dashboard, trying again…';
  setTimeout(() => fetch('/', { method: 'HEAD' }).then(() => location.reload(), scriptMissing), 2000);
}
</script>
<link rel="stylesheet" href="/pwa/mobile.css" />
<title>PhoneCluster</title>
<style>
  /* "Standby": the dashboard borrows from the phones it is made of. One lit LCD panel sums up the cluster like an
     old standby screen, every phone is drawn as a small handset, and buttons are keypad keys (green = go, red = stop).
     Tokens first; every component below uses only these names. */
  :root {
    --font-size: 16px;
    --bg: #101920;
    --surface: #18242d;
    --surface-2: #213039;
    --surface-3: #0c141a;
    --border: #2a3b46;
    --border-hi: #4a6271;
    --fg: #e7eef2;
    --muted: #9bafbb;
    --accent: #86c3e6;
    --accent-fill: #c2d264;
    --accent-2: #b9a7f2;
    --accent-fg: #161d0a;
    --ok: #6fd391;
    --ok-bg: rgba(111, 211, 145, 0.13);
    --warn: #f1bd55;
    --warn-bg: rgba(241, 189, 85, 0.13);
    --bad: #ff7d70;
    --bad-bg: rgba(255, 125, 112, 0.13);
    --focus: #86c3e6;
    --term-bg: #0a1116;
    --term-input-bg: #111c23;
    --term-fg: #dfe8ec;
    --term-prompt: #c2d264;
    --term-err: #ff8d81;
    --term-muted: #8299a6;
    --shadow: 0 1px 0 rgba(255, 255, 255, 0.04) inset, 0 6px 18px -12px rgba(0, 0, 0, 0.7);
    --shadow-pop: 0 24px 60px rgba(0, 0, 0, 0.55);
    --key-edge: rgba(0, 0, 0, 0.32);
    /* the lit panel */
    --lcd: #b9c95f;
    --lcd-lo: #a5b64d;
    --lcd-ink: #1b250d;
    --lcd-ghost: rgba(27, 37, 13, 0.12);
    --lcd-off: #3a4638;
    --lcd-warm: #e2a950;
    --shell: #2c3f4c;
    --shell-hi: #46606f;
    /* one colour per measure, used the same way in every chart */
    --c-cpu: #5fb7a0;
    --c-mem: #d982b5;
    --c-net-down: #6485e6;
    --c-net-up: #c98a45;
    --c-temp: #e58a5b;
    --c-disk: #7fa9c4;
    --radius: 18px;
    --radius-s: 11px;
    --font-ui: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --font-head: ui-rounded, "SF Pro Rounded", "Arial Rounded MT Bold", "Nunito", "Varela Round", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Roboto Mono", monospace;
    --ease: cubic-bezier(0.2, 0.7, 0.2, 1);
    --tabbar-h: 0px;
    color-scheme: dark;
  }
  [data-theme="light"] {
    --bg: #dfe6ea;
    --surface: #f7fafb;
    --surface-2: #e9eff2;
    --surface-3: #dde5e9;
    --border: #c6d2d9;
    --border-hi: #8fa3af;
    --fg: #14212a;
    --muted: #4d616d;
    --accent: #1a5f86;
    --accent-fill: #1f4257;
    --accent-2: #5b45b0;
    --accent-fg: #ffffff;
    --ok: #17693a;
    --ok-bg: #dcefe2;
    --warn: #7d5205;
    --warn-bg: #f8ebcd;
    --bad: #ad2b20;
    --bad-bg: #f9e0dc;
    --focus: #1a5f86;
    --term-bg: #16232b;
    --term-input-bg: #1e2e38;
    --shadow: 0 1px 0 rgba(255, 255, 255, 0.9) inset, 0 8px 20px -16px rgba(20, 45, 60, 0.55);
    --shadow-pop: 0 24px 60px rgba(20, 40, 55, 0.35);
    --key-edge: rgba(20, 45, 60, 0.16);
    --lcd: #b3bf83;
    --lcd-lo: #a2af72;
    --lcd-ink: #1a220f;
    --lcd-ghost: rgba(26, 34, 15, 0.11);
    --lcd-off: #97a29a;
    --lcd-warm: #dba95c;
    --shell: #2f4a5b;
    --shell-hi: #58788b;
    --c-cpu: #1f7f69;
    --c-mem: #ab3f80;
    --c-net-down: #3b5bc4;
    --c-net-up: #a5641c;
    --c-temp: #bb5421;
    --c-disk: #3d7396;
    color-scheme: light;
  }
  [data-theme="contrast"] {
    --bg: #000000;
    --surface: #0a0a0a;
    --surface-2: #171717;
    --surface-3: #000000;
    --border: #ffffff;
    --border-hi: #ffea00;
    --fg: #ffffff;
    --muted: #e5e5e5;
    --accent: #ffea00;
    --accent-fill: #ffea00;
    --accent-2: #00ffff;
    --accent-fg: #000000;
    --ok: #00ff66;
    --ok-bg: #003314;
    --warn: #ffea00;
    --warn-bg: #332e00;
    --bad: #ff6b6b;
    --bad-bg: #3b0000;
    --focus: #00ffff;
    --term-bg: #000000;
    --term-input-bg: #0f0f0f;
    --term-fg: #ffffff;
    --term-prompt: #00ff66;
    --term-err: #ff8080;
    --term-muted: #d4d4d4;
    --shadow: none;
    --shadow-pop: none;
    --key-edge: transparent;
    --lcd: #ffea00;
    --lcd-lo: #ffea00;
    --lcd-ink: #000000;
    --lcd-ghost: transparent;
    --lcd-off: #333333;
    --lcd-warm: #ffb000;
    --shell: #000000;
    --shell-hi: #ffffff;
    --c-cpu: #00ff66;
    --c-mem: #ff66cc;
    --c-net-down: #00ffff;
    --c-net-up: #ffea00;
    --c-temp: #ffaa00;
    --c-disk: #66d9ff;
  }
  /* Backlight: the lit colour of every little screen (Settings > Appearance). High Contrast keeps its own. */
  [data-theme="dark"][data-lcd="amber"] { --lcd: #e6b45a; --lcd-lo: #d3a048; --lcd-ink: #291a05; --lcd-ghost: rgba(41, 26, 5, 0.13); --lcd-warm: #ee8468; --accent-fill: #e6b45a; --accent-fg: #221503; }
  [data-theme="dark"][data-lcd="ice"] { --lcd: #8fcfe0; --lcd-lo: #7bbdce; --lcd-ink: #0a222b; --lcd-ghost: rgba(10, 34, 43, 0.13); --accent-fill: #8fcfe0; --accent-fg: #08202a; }
  [data-theme="dark"][data-lcd="paper"] { --lcd: #cdd4ce; --lcd-lo: #bac2bb; --lcd-ink: #1a201d; --lcd-ghost: rgba(26, 32, 29, 0.12); --accent-fill: #cdd4ce; --accent-fg: #151a17; }
  [data-theme="light"][data-lcd="amber"] { --lcd: #dfb767; --lcd-lo: #cfa655; --lcd-ink: #2a1b06; --lcd-ghost: rgba(42, 27, 6, 0.12); --lcd-warm: #e58b70; }
  [data-theme="light"][data-lcd="ice"] { --lcd: #9cc9d6; --lcd-lo: #8ab8c6; --lcd-ink: #0d242d; --lcd-ghost: rgba(13, 36, 45, 0.12); }
  [data-theme="light"][data-lcd="paper"] { --lcd: #d3d9d3; --lcd-lo: #c1c8c1; --lcd-ink: #1a201d; --lcd-ghost: rgba(26, 32, 29, 0.11); }
  [data-scale="large"] { --font-size: 18px; }
  [data-scale="xl"] { --font-size: 20px; }

  /* ---- Base ---- */
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  html { font-size: var(--font-size); -webkit-text-size-adjust: 100%; scroll-padding-top: 76px; }
  body {
    margin: 0; min-height: 100vh; font-family: var(--font-ui); line-height: 1.48;
    background: var(--bg); color: var(--fg); -webkit-tap-highlight-color: transparent;
  }
  body.modal-open { overflow: hidden; }
  a { color: var(--accent); text-underline-offset: 3px; text-decoration-thickness: 1px; }
  a:hover { color: var(--fg); }
  h1, h2, h3 { font-family: var(--font-head); font-weight: 700; letter-spacing: -0.005em; text-wrap: balance; }
  .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
  .hint { color: var(--muted); font-size: 0.86rem; margin-top: 4px; }
  p.hint { max-width: 96ch; }
  .hint .mono, code.mono { font-size: 0.93em; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; }
  .skip-link {
    position: absolute; left: -9999px; top: 8px; z-index: 2000; background: var(--accent-fill); color: var(--accent-fg);
    padding: 9px 15px; border-radius: 10px; font-weight: 700;
  }
  .skip-link:focus { left: 12px; }
  :focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; }
  ::selection { background: var(--lcd); color: var(--lcd-ink); }
  .wrap { max-width: 1240px; margin: 0 auto; padding: 14px 20px 56px; }
  .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; }

  /* ---- Keys: buttons and fields ---- */
  button, input, select, textarea {
    font: inherit; color: var(--fg); background: var(--surface-2);
    border: 1px solid var(--border); border-radius: var(--radius-s); padding: 7px 12px;
  }
  input, select, textarea { max-width: 100%; background: var(--surface-3); }
  input::placeholder, textarea::placeholder { color: var(--muted); opacity: 0.85; }
  input:hover, select:hover, textarea:hover { border-color: var(--border-hi); }
  input[type="checkbox"], input[type="radio"] { accent-color: var(--accent); }
  textarea { width: 100%; min-height: 115px; font-family: var(--font-mono); font-size: 0.86rem; }
  button {
    cursor: pointer; font-weight: 600; touch-action: manipulation; user-select: none; -webkit-user-select: none;
    box-shadow: inset 0 -2px 0 var(--key-edge);
    transition: transform .08s, box-shadow .08s, background-color .15s, border-color .15s, color .15s, opacity .15s;
  }
  button:hover { border-color: var(--border-hi); }
  button:active:not(:disabled) { transform: translateY(1px); box-shadow: inset 0 1px 0 var(--key-edge); }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  button.primary { background: var(--accent-fill); color: var(--accent-fg); border-color: transparent; }
  /* One filled button per view stands out; a column of them does not */
  td button.primary { background: var(--surface-3); color: var(--fg); border-color: var(--border); }
  button.primary:hover { filter: brightness(1.07); }
  button.danger { background: transparent; color: var(--bad); border-color: color-mix(in srgb, var(--bad) 45%, var(--border)); }
  button.danger:hover { background: var(--bad-bg); border-color: var(--bad); }
  button.ghost { background: transparent; box-shadow: none; }
  button.ghost:hover { background: var(--surface-2); }
  button.small { padding: 5px 11px; font-size: 0.84rem; }
  button.linklike, .node-name-btn {
    background: none; border: none; box-shadow: none; padding: 0; min-height: 0; font: inherit; text-align: left;
    user-select: text; -webkit-user-select: text;
  }
  button.linklike { color: var(--accent); text-decoration: underline; text-underline-offset: 3px; }
  /* A key that is working: the label stays, three dots run beside it. */
  button[aria-busy="true"] { opacity: 1; cursor: progress; }
  button[aria-busy="true"]::after {
    content: ''; display: inline-block; width: 1.1em; height: 0.3em; margin-left: 0.5em; vertical-align: 0.15em;
    background: radial-gradient(circle closest-side, currentColor 90%, transparent) 0 0 / 33.3% 100%;
    animation: dots 0.9s steps(4, jump-none) infinite;
  }
  @keyframes dots { from { clip-path: inset(0 100% 0 0); } to { clip-path: inset(0 0 0 0); } }
  .kbd {
    display: inline-block; padding: 1px 7px; border-radius: 6px; background: var(--surface-2); border: 1px solid var(--border);
    box-shadow: inset 0 -2px 0 var(--key-edge); font-family: var(--font-mono); font-size: 0.78rem; font-weight: 700;
  }
  .file-btn {
    display: inline-flex; align-items: center; gap: 6px; position: relative; cursor: pointer; border: 1px solid var(--border);
    border-radius: var(--radius-s); padding: 5px 11px; font-size: 0.84rem; font-weight: 600; background: var(--surface-2);
    box-shadow: inset 0 -2px 0 var(--key-edge);
  }
  .file-btn:focus-within { outline: 3px solid var(--focus); outline-offset: 2px; }

  /* ---- Header ---- */
  header.topbar { display: flex; flex-wrap: wrap; gap: 10px 16px; align-items: center; justify-content: space-between; padding: 6px 0 12px; }
  .brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
  .brand > div:last-child { min-width: 0; }
  .logo-badge {
    position: relative; width: 28px; height: 44px; border-radius: 8px; flex-shrink: 0; background: var(--shell);
    border: 1px solid var(--shell-hi); display: grid; grid-template-columns: repeat(3, 4px); gap: 2.5px 3px;
    align-content: end; justify-content: center; padding-bottom: 5px;
  }
  .logo-badge::before { content: ''; position: absolute; left: 4px; right: 4px; top: 6px; height: 14px; border-radius: 3px; background: var(--lcd); }
  .logo-badge i { height: 3px; border-radius: 1px; background: var(--shell-hi); }
  .brand h1 { margin: 0; font-size: 1.22rem; line-height: 1.2; display: flex; align-items: center; gap: 8px; }
  #cluster-title { overflow: hidden; text-overflow: ellipsis; overflow-wrap: anywhere; }
  .brand .sub { color: var(--muted); font-size: 0.83rem; margin-top: 2px; }
  .live-dot { position: relative; width: 9px; height: 9px; border-radius: 50%; background: var(--ok); flex: none; }
  /* It runs all day, so only transform and opacity change: those need no style, layout or paint work per frame. */
  .live-dot::after { content: ''; position: absolute; inset: 0; border-radius: 50%; background: var(--ok); opacity: 0; animation: pulse 2.4s infinite; }
  .live-dot.paused { background: var(--warn); }
  .live-dot.paused::after { display: none; }
  @keyframes pulse { 0% { opacity: 0.55; } 60%, 100% { opacity: 0; transform: scale(2.55); } }
  .controls { display: flex; flex-wrap: wrap; gap: 7px; align-items: center; }
  .controls select { padding: 5px 8px; font-size: 0.84rem; background: var(--surface-2); }
  .login-chip { cursor: pointer; font-family: inherit; box-shadow: none; }
  .icon { width: 1.15em; height: 1.15em; flex: none; fill: none; stroke: currentColor; stroke-width: 1.9; stroke-linecap: round; stroke-linejoin: round; vertical-align: -0.2em; }
  .auth-bar {
    background: var(--surface); border: 1px solid var(--accent); border-radius: var(--radius); padding: 11px 16px; margin-bottom: 12px;
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between;
  }
  .auth-bar-title { font-size: 0.95rem; }

  /* ---- Tabs ---- */
  nav.tabs { position: sticky; top: 0; z-index: 60; margin: 0 -20px 18px; padding: 8px 20px; background: var(--bg); }
  nav.tabs::after { content: ''; position: absolute; left: 20px; right: 20px; bottom: 0; height: 1px; background: var(--border); }
  .tabs-main { display: flex; gap: 8px; align-items: center; justify-content: space-between; }
  .tabs-primary { display: flex; gap: 4px; }
  nav.tabs button[role="tab"], .adv-toggle {
    display: inline-flex; align-items: center; gap: 8px; background: transparent; border: 1px solid transparent; box-shadow: none;
    color: var(--muted); border-radius: var(--radius-s); padding: 8px 14px; font-size: 0.95rem; font-weight: 600;
  }
  nav.tabs button[role="tab"]:hover, .adv-toggle:hover { color: var(--fg); background: var(--surface); }
  nav.tabs button[role="tab"][aria-selected="true"] {
    background: var(--surface-2); color: var(--fg); border-color: var(--border); box-shadow: inset 0 -3px 0 var(--accent-fill);
  }
  .adv-toggle { font-size: 0.88rem; }
  .adv-toggle[aria-expanded="true"] { color: var(--fg); }
  .tabs-advanced { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; margin-top: 6px; }
  nav.tabs .tabs-advanced button[role="tab"] { font-size: 0.86rem; padding: 6px 11px; }
  .adv-label { color: var(--muted); font-size: 0.82rem; margin-right: 4px; }
  .panel { display: none; }
  .panel.active { display: block; animation: panel-in .2s var(--ease); }
  /* A tab you have just left keeps its finished layout, so coming back to it (769 app cards, say) is quick. Its content
     is as absent as with display: none: no space, no focus, no find-in-page, no painting. */
  @supports (content-visibility: hidden) {
    .panel.kept:not(.active) { display: block; content-visibility: hidden; }
  }
  @keyframes panel-in { from { opacity: 0; transform: translateY(6px); } }

  /* ---- Banners and toast ---- */
  .banner {
    border-radius: var(--radius); padding: 11px 16px; margin-bottom: 12px; border: 1px solid var(--border);
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 14px; font-size: 0.92rem;
  }
  .banner > div:first-child { flex: 1 1 260px; }
  .banner .row { margin: 0; flex-wrap: nowrap; }
  .banner.warn { background: var(--warn-bg); border-color: color-mix(in srgb, var(--warn) 55%, transparent); }
  .banner.hidden, .toast.hidden { display: none; }
  .toast {
    position: fixed; bottom: calc(18px + var(--tabbar-h)); right: 18px; max-width: min(440px, calc(100vw - 24px)); z-index: 1200;
    background: var(--surface-2); border: 1px solid var(--border-hi); border-left: 5px solid var(--accent); border-radius: 14px;
    padding: 11px 14px; box-shadow: var(--shadow-pop); display: flex; align-items: center; justify-content: space-between; gap: 12px;
    overflow-wrap: anywhere; animation: toast-in .22s var(--ease);
  }
  @keyframes toast-in { from { opacity: 0; transform: translateY(14px); } }
  .toast.ok { border-left-color: var(--ok); }
  .toast.warn { border-left-color: var(--warn); }
  .toast.bad { border-left-color: var(--bad); }
  .toast.neutral { border-left-color: var(--border-hi); }
  /* The Master stopped answering: the backlight goes out, so nobody mistakes old numbers for live ones. */
  body.conn-lost #nodes-grid, body.conn-lost #tasks-board-wrap { opacity: 0.55; transition: opacity 0.3s; }
  body.conn-lost .lcd, body.conn-lost .handset .screen { background: var(--lcd-off); }

  /* ---- Cards ---- */
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 18px 20px;
    margin-bottom: 16px; box-shadow: var(--shadow); min-width: 0;
  }
  .card h2, .card h3 { margin: 0 0 10px; font-size: 1.12rem; line-height: 1.25; }
  .card h3 { font-size: 1rem; }
  details.card > summary { cursor: pointer; list-style-position: inside; }
  details.card[open] > summary { margin-bottom: 10px; }
  details.adv-group > summary { cursor: pointer; list-style: none; padding: 4px 0; }
  details.adv-group > summary::-webkit-details-marker, details.node-more > summary::-webkit-details-marker, details.more-steps > summary::-webkit-details-marker { display: none; }
  details.adv-group > summary::before, details.node-more > summary::before, details.more-steps > summary::before {
    content: ''; display: inline-block; width: 0.42em; height: 0.42em; margin: 0 0.65em 0.12em 0.1em; border: solid currentColor;
    border-width: 0 2px 2px 0; transform: rotate(-45deg); transition: transform .15s;
  }
  details.adv-group[open] > summary::before, details.node-more[open] > summary::before, details.more-steps[open] > summary::before { transform: rotate(45deg); }
  details.adv-group[open] > summary { margin-bottom: 10px; }
  details.adv-group > .card { margin-top: 12px; background: var(--surface-3); box-shadow: none; }
  .col-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr)); gap: 16px; margin-bottom: 16px; }
  .col-grid > .card { margin-bottom: 0; }
  @media (min-width: 900px) { #panel-settings > .col-grid:first-child { grid-template-columns: 1fr 1fr; } }
  .form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 160px), 1fr)); gap: 10px; margin-bottom: 10px; }
  .field { min-width: 0; }
  .field label { display: block; font-size: 0.82rem; color: var(--muted); margin-bottom: 4px; }
  .field input, .field select { width: 100%; }
  .field input[type="checkbox"], .field input[type="radio"] { width: auto; }
  .plain-list { margin: 6px 0; padding-left: 20px; font-size: 0.9rem; }
  .plain-list li { margin: 3px 0; }
  .check-item, .wl-summary-box, .tier-edit-box, .app-callout {
    border: 1px solid var(--border); border-radius: 12px; padding: 10px 13px; margin-bottom: 8px; background: var(--surface-3);
  }
  .wl-summary-box { margin-top: 8px; font-size: 0.86rem; }
  .tier-edit-box { margin-top: 10px; }
  .app-callout { margin: 8px 0; font-size: 0.86rem; }
  .hint table { color: var(--fg); }
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  tbody tr:last-child td { border-bottom: none; }
  th { color: var(--muted); font-weight: 600; font-size: 0.82rem; }
  tbody tr { transition: background-color .12s; }
  @media (hover: hover) { tbody tr:hover { background: color-mix(in srgb, var(--surface-2) 60%, transparent); } }
  .bar { height: 7px; background: var(--surface-3); border-radius: 999px; overflow: hidden; }
  .bar > span { display: block; height: 100%; background: var(--accent); border-radius: 999px; transition: width .6s var(--ease), background-color .3s; }
  .bar.disk > span { background: var(--c-disk); }
  .bar.ok > span { background: var(--ok); }
  .bar.warn > span { background: var(--warn); }
  .bar.bad > span { background: var(--bad); }

  /* ---- Pills ---- */
  .pill {
    display: inline-flex; align-items: center; gap: 5px; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    padding: 2px 9px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; border: 1px solid transparent;
    background: var(--surface-2); color: var(--muted);
  }
  .pill.ok { background: var(--ok-bg); color: var(--ok); }
  .pill.warn { background: var(--warn-bg); color: var(--warn); }
  .pill.bad { background: var(--bad-bg); color: var(--bad); }
  .pill.accent { background: color-mix(in srgb, var(--accent) 15%, transparent); color: var(--accent); }
  .pill.purple { background: color-mix(in srgb, var(--accent-2) 16%, transparent); color: var(--accent-2); }
  .pill.neutral { background: var(--surface-2); color: var(--muted); border-color: var(--border); }
  [data-theme="contrast"] .pill { border-color: currentColor; }
  .pill.copyable { cursor: pointer; }
  .pill.copyable:hover, .pill.copyable:focus-visible { border-color: var(--accent); color: var(--fg); }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .ups-phones { display: grid; gap: 6px; }
  .ups-phone { display: grid; grid-template-columns: minmax(70px, 130px) 1fr auto; gap: 10px; align-items: center; }
  .ups-phone .mono { overflow: hidden; text-overflow: ellipsis; }
  .ups-phone .hint { margin: 0; }
  .ups-bar { height: 8px; border-radius: 4px; background: var(--border); overflow: hidden; }
  .ups-bar i { display: block; height: 100%; background: var(--ok); }
  .ups-phone.on-battery .ups-bar i { background: var(--warn); }
  .ups-phone.low .ups-bar i { background: var(--bad); }
  .copy-chip, .open-link, .var-chip {
    display: inline-flex; align-items: center; gap: 4px; padding: 4px 11px; border-radius: 999px; font-size: 0.82rem; font-weight: 600;
    border: 1px solid var(--border-hi); background: transparent; color: var(--fg); cursor: pointer; box-shadow: none;
  }
  .copy-chip:hover, .var-chip:hover { border-color: var(--accent); color: var(--accent); }
  .var-chip { font-family: var(--font-mono); font-size: 0.78rem; padding: 3px 9px; border-color: var(--border); color: var(--accent); }
  .open-link { color: var(--accent); border-color: var(--accent); text-decoration: none; }
  .open-link:hover { background: var(--accent); color: var(--bg); }

  /* ---- The lit panel: the cluster's standby screen ---- */
  .overview-top { display: flex; flex-wrap: wrap; gap: 16px; align-items: stretch; margin-bottom: 16px; }
  .overview-top > .handset-hero { flex: 999 1 600px; min-width: 0; }
  .overview-top > #attention-card { flex: 1 1 345px; margin: 0; }
  .overview-top button { white-space: nowrap; }
  .overview-top > #attention-card.calm { flex-basis: 100%; padding-block: 12px; }
  .handset-hero {
    background: var(--shell); border: 1px solid var(--shell-hi); border-radius: 26px; padding: 12px;
    box-shadow: 0 1px 0 rgba(255, 255, 255, 0.12) inset, var(--shadow); display: flex; flex-direction: column;
  }
  .lcd {
    position: relative; flex: 1; color: var(--lcd-ink); background: var(--lcd); border-radius: 16px; padding: 14px 18px 12px;
    box-shadow: inset 0 2px 7px rgba(0, 0, 0, 0.38); transition: background-color .7s var(--ease); display: flex; flex-direction: column;
  }
  .lcd.cold { background: var(--lcd-off); }
  .lcd .mono, .lcd { font-variant-numeric: tabular-nums; }
  .lcd-status { display: flex; align-items: flex-end; justify-content: space-between; gap: 14px; }
  .lcd-status > div { flex: 1 1 0; display: flex; align-items: flex-end; gap: 9px; min-width: 0; font-size: 0.84rem; font-weight: 600; line-height: 1.2; }
  .lcd-status > div:last-child { justify-content: flex-end; text-align: right; }
  .lcd-status > .lcd-name { flex: 0 1 auto; justify-content: center; }
  .seg { display: inline-flex; align-items: flex-end; gap: 2px; height: 22px; flex: none; }
  .seg i { width: 5px; background: var(--lcd-ghost); transition: background-color .4s; }
  .seg i.on { background: var(--lcd-ink); }
  .seg.batt i { height: 100%; width: 5px; }
  .seg.batt { border: 2px solid var(--lcd-ink); border-radius: 3px; padding: 2px; }
  .lcd-main { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 0 22px; margin-top: 16px; flex: 1; }
  .lcd-cell { min-width: 0; display: flex; flex-direction: column; }
  .lcd-label > :last-child { text-align: right; }
  .lcd-label > * { white-space: nowrap; }
  .lcd-label { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 0.84rem; font-weight: 600; min-height: 1.5em; }
  .lcd-label .pill { background: transparent; color: var(--lcd-ink); padding: 0; font-size: 0.8rem; border: none; }
  .lcd-label .pill.warn, .lcd-label .pill.bad { background: var(--lcd-ink); color: var(--lcd); padding: 1px 7px; border-radius: 4px; }
  .lcd-val { height: 28px; margin: 6px 0 9px; font-weight: 800; font-size: 1.4rem; line-height: 28px; white-space: nowrap; overflow: hidden; }
  .px { height: 100%; max-width: 100%; display: block; fill: currentColor; }
  .chart-box { position: relative; touch-action: pan-y; cursor: crosshair; }
  .lcd .chart-box { flex: 1; min-height: 76px; border-bottom: 2px solid var(--lcd-ink); }
  .ink { position: absolute; inset: 0; width: 100%; height: 100%; display: block; fill: var(--lcd-ink); }
  .ink .ghost { fill: var(--lcd-ghost); }
  .ink line { stroke: var(--lcd-ink); stroke-width: 1.5; stroke-dasharray: 3 3; }
  .chart-cursor { position: absolute; top: 0; bottom: 0; width: 2px; background: currentColor; pointer-events: none; }
  .chart-tip {
    position: absolute; bottom: calc(100% + 4px); transform: translateX(-50%); padding: 3px 8px; border-radius: 6px; white-space: nowrap;
    font-size: 0.78rem; font-weight: 600; pointer-events: none; z-index: 5; background: var(--lcd-ink); color: var(--lcd);
  }
  .phone-chart .chart-tip { background: var(--fg); color: var(--bg); }
  .lcd-foot { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 2px 16px; margin-top: 9px; font-size: 0.82rem; font-weight: 600; }
  .lcd-foot .pill { background: transparent; border: none; color: inherit; padding: 0; font-size: inherit; }
  .quick-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 8px; padding: 10px 2px 0; }
  .quick-strip button { background: var(--surface-2); border-radius: 14px; padding: 8px 12px; font-size: 0.9rem; }
  [data-theme="light"] .quick-strip button { background: var(--surface); }
  .quick-strip button.go { background: #1f7a45; border-color: transparent; color: #fff; }
  .quick-strip button.go:hover { background: #238a4e; }

  /* ---- Attention and set-up ---- */
  .att-item { padding: 10px 0; border-top: 1px solid var(--border); display: flex; flex-wrap: wrap; gap: 4px 12px; align-items: flex-start; justify-content: space-between; }
  .att-item:first-child { border-top: none; padding-top: 2px; }
  .att-text { flex: 1 1 200px; min-width: 0; }
  .att-text strong::before { content: ''; display: inline-block; width: 9px; height: 9px; margin-right: 8px; border-radius: 3px; background: var(--warn); }
  .att-item.bad .att-text strong::before { background: var(--bad); border-radius: 50%; }
  .att-item.info .att-text strong::before { background: var(--muted); }
  .att-item .hint { margin: 1px 0 0 17px; overflow-wrap: anywhere; }
  .att-item .row { margin: 0 0 0 11px; gap: 4px; }
  .progress { height: 6px; border-radius: 6px; background: var(--surface-3); overflow: hidden; margin: 2px 0 12px; }
  .progress > div { height: 100%; width: 0; background: var(--ok); border-radius: 6px; transition: width .5s var(--ease); }
  .steps { list-style: none; padding: 0; margin: 0; }
  .step { display: flex; gap: 10px; align-items: flex-start; padding: 7px 0; }
  .step-mark { flex: none; width: 20px; height: 20px; margin-top: 1px; border-radius: 6px; border: 2px solid var(--border-hi); display: grid; place-items: center; font-size: 0.78rem; font-weight: 800; }
  .step.done .step-mark { background: var(--ok); border-color: var(--ok); color: var(--bg); }
  .step.done strong { font-weight: 500; color: var(--muted); }
  .step > div { flex: 1; min-width: 0; }
  .step .row { margin: 7px 0 0; gap: 6px; }
  details.more-steps { margin-top: 4px; }
  details.more-steps > summary { cursor: pointer; list-style: none; color: var(--muted); font-size: 0.88rem; font-weight: 600; padding: 6px 0; }

  /* ---- Phones ---- */
  .section-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 14px; margin: 26px 0 12px; }
  .section-head h2 { margin: 0; font-size: 1.3rem; }
  .pool-strip { display: flex; flex-wrap: wrap; gap: 6px; }
  .pool-chip { display: inline-flex; align-items: center; gap: 7px; background: transparent; border-radius: 999px; padding: 5px 12px; font-size: 0.86rem; box-shadow: none; }
  .pool-chip .n { color: var(--muted); font-weight: 500; }
  .pool-chip:hover { background: var(--surface); }
  .pool-chip.active { background: var(--surface-2); border-color: var(--accent-fill); box-shadow: inset 0 0 0 1px var(--accent-fill); }
  .filter-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 14px; }
  .filter-bar input[type="search"] { flex: 1 1 220px; min-width: 0; }
  .nodes-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 16px; margin-bottom: 26px; align-items: start; }
  .nodes-grid > .card { grid-column: 1 / -1; margin: 0; }
  .node-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 16px 16px 12px; min-width: 0;
    box-shadow: var(--shadow); transition: border-color .25s; contain-intrinsic-size: auto 385px;
  }
  /* Cards out of view cost nothing once they were all drawn, so that their real heights are known and jumps land right. */
  .nodes-grid.drawn > .node-card { content-visibility: auto; }
  .node-card:hover { border-color: var(--border-hi); }
  .node-card.hot { border-color: color-mix(in srgb, var(--warn) 55%, var(--border)); }
  .node-card.offline { background: color-mix(in srgb, var(--surface) 55%, var(--bg)); border-style: dashed; }
  .node-main { display: grid; grid-template-columns: 84px minmax(0, 1fr); gap: 0 16px; }
  .node-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; margin-bottom: 8px; }
  .node-head > :first-child { min-width: 0; flex: 1 1 auto; }
  .node-head > .pill { flex-shrink: 0; max-width: 60%; }
  .node-title { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 6px; }
  .node-name-btn { font-family: var(--font-head); font-size: 1.12rem; font-weight: 700; color: var(--fg); overflow-wrap: anywhere; cursor: pointer; }
  .node-name-btn:hover { color: var(--accent); text-decoration: underline; text-underline-offset: 3px; }
  .node-meta { color: var(--muted); font-size: 0.8rem; margin-top: 2px; overflow-wrap: anywhere; }
  .node-note { color: var(--muted); font-size: 0.84rem; margin-top: 2px; overflow-wrap: anywhere; }
  .offline-why { margin: 6px 0 0; }
  .offline-why strong { color: var(--bad); }
  /* The handset: backlight = ready, amber = too warm, dark = off. Bars are its CPU cores, the icon its battery. */
  .handset {
    position: relative; width: 84px; height: 158px; padding: 13px 6px 15px; border-radius: 15px; background: var(--shell);
    border: 1px solid var(--shell-hi); box-shadow: 0 1px 0 rgba(255, 255, 255, 0.14) inset; cursor: pointer; display: block;
    transition: transform .18s var(--ease);
  }
  .handset:hover { transform: translateY(-2px); border-color: var(--shell-hi); }
  .handset::before { content: ''; position: absolute; top: 6px; left: 50%; width: 20px; height: 2px; margin-left: -10px; border-radius: 2px; background: var(--shell-hi); }
  .handset::after { content: ''; position: absolute; bottom: 5px; left: 50%; width: 22px; height: 4px; margin-left: -11px; border-radius: 4px; background: var(--shell-hi); }
  .handset .screen {
    height: 100%; border-radius: 6px; background: var(--lcd); color: var(--lcd-ink); padding: 5px 6px 0; display: flex; flex-direction: column;
    box-shadow: inset 0 1px 4px rgba(0, 0, 0, 0.4); transition: background-color .6s var(--ease); overflow: hidden; position: relative;
  }
  .handset.warm .screen { background: var(--lcd-warm); }
  .handset.off .screen { background: var(--lcd-off); color: var(--shell-hi); }
  .handset.board { border-radius: 5px; }
  .handset.board::before, .handset.board::after { left: 6px; right: 6px; width: auto; margin: 0; height: 4px; border-radius: 0; background: repeating-linear-gradient(90deg, var(--shell-hi) 0 3px, transparent 3px 6px); }
  .hs-top { display: flex; justify-content: space-between; align-items: center; height: 10px; }
  .hs-sig { display: flex; align-items: flex-end; gap: 1px; height: 9px; }
  .hs-sig i { width: 3px; background: currentColor; opacity: 0.22; }
  .hs-sig i.on { opacity: 1; }
  .hs-bat { width: 17px; height: 9px; border: 1.5px solid currentColor; border-radius: 2px; padding: 1px; }
  .hs-bat > span { display: block; height: 100%; background: currentColor; transition: width .6s var(--ease); }
  /* The shelf: every phone at a glance, standing on a ledge with its name on the edge. One background draws all ledges,
     so a half-empty last row still has a whole shelf. A phone that is off leans over. */
  .nodes-grid.shelf {
    --shelf-row: calc(194px + 4.4rem); grid-template-columns: repeat(auto-fill, minmax(min(33.3%, 118px), 1fr)); grid-auto-rows: var(--shelf-row); gap: 0;
    padding: 0 8px; border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow);
    background: linear-gradient(transparent 176px, var(--shell-hi) 176px 178px, var(--shell) 178px 187px, transparent 187px) 0 0 / 100% var(--shelf-row) repeat-y, var(--surface-3);
  }
  .shelf-phone {
    display: grid; grid-template-rows: 176px 11px minmax(0, 1fr); justify-items: center; min-width: 0; padding: 0; border: none; border-radius: 0;
    background: none; box-shadow: none; font-weight: 400; text-align: center; content-visibility: auto; contain-intrinsic-size: auto 260px;
  }
  .shelf-phone:active:not(:disabled) { transform: none; box-shadow: none; }
  .shelf-phone:focus-visible { outline-offset: -4px; border-radius: 16px; }
  .shelf-phone .handset { align-self: end; box-shadow: 0 1px 0 rgba(255, 255, 255, 0.14) inset, 5px -2px 12px -4px rgba(0, 0, 0, 0.4); }
  .shelf-phone .handset.off { transform: rotate(-4deg); transform-origin: 0 100%; }
  .shelf-phone:hover .handset { transform: translateY(-5px); }
  .shelf-tag { grid-row: 3; width: 100%; min-width: 0; padding: 6px 4px 0; line-height: 1.3; }
  .shelf-tag strong, .shelf-state { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .shelf-tag strong { font-family: var(--font-head); font-size: 0.92rem; }
  .shelf-phone:hover strong { color: var(--accent); }
  .shelf-state { font-size: 0.78rem; color: var(--muted); }
  .shelf-state.warn { color: var(--warn); } .shelf-state.bad { color: var(--bad); }
  .shelf-apps { display: flex; justify-content: center; align-items: center; gap: 3px; margin-top: 5px; font-size: 0.72rem; color: var(--muted); }
  .seg-toggle { display: inline-flex; padding: 3px; gap: 2px; border-radius: 999px; background: var(--surface-3); border: 1px solid var(--border); }
  .seg-toggle button { border: none; border-radius: 999px; background: none; box-shadow: none; padding: 4px 13px; min-height: 32px; font-size: 0.84rem; color: var(--muted); }
  .seg-toggle button[aria-pressed="true"] { background: var(--surface-2); color: var(--fg); box-shadow: inset 0 0 0 1px var(--accent-fill); }
  .section-title { display: flex; align-items: center; gap: 14px; }
  .hs-num { height: 21px; margin: 13px auto 0; }
  .hs-num .px { margin: 0 auto; }
  .hs-cap { text-align: center; font-size: 10px; font-weight: 700; line-height: 1.2; margin-top: 5px; }
  .core-grid { display: flex; align-items: flex-end; gap: 2px; flex: 1; min-height: 0; margin-top: 6px; }
  .core-col { flex: 1; height: 100%; min-width: 1px; }
  .core-col > span { height: 100%; display: block; background: var(--lcd-ink); transform-origin: bottom; transition: transform .7s var(--ease); }
  .meters { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: 5px 10px; align-items: center; font-size: 0.84rem; }
  .mini-chart { display: contents; }
  .meters .k { color: var(--muted); }
  .meters .v { text-align: right; font-weight: 600; white-space: nowrap; font-size: 0.82rem; min-width: 5.6em; }
  .meters .v.warn { color: var(--warn); } .meters .v.bad { color: var(--bad); }
  .mini-chart-box { height: 22px; min-width: 0; }
  .job-line { margin-top: 10px; padding: 6px 10px; border-radius: 9px; background: var(--surface-3); font-size: 0.8rem; display: flex; gap: 8px; }
  .job-line > span:first-child { min-width: 0; flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .job-line > span:last-child { color: var(--muted); }
  .node-actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }
  details.node-more { margin-top: 6px; }
  details.node-more > summary { cursor: pointer; color: var(--muted); font-size: 0.86rem; font-weight: 600; list-style: none; padding: 8px 0 4px; }
  details.node-more > summary:hover { color: var(--fg); }
  details.node-tech-details { margin-top: 6px; }
  details.node-tech-details > summary { cursor: pointer; color: var(--muted); font-size: 0.84rem; font-weight: 600; }
  .mini-procs { margin-top: 8px; font-size: 0.8rem; }
  .mini-procs-head { color: var(--muted); font-weight: 600; display: flex; justify-content: space-between; margin-bottom: 3px; }
  .proc-line { display: flex; justify-content: space-between; gap: 8px; padding: 3px 0; border-top: 1px solid var(--border); }
  .add-cmd { cursor: pointer; }
  .add-cmd:hover { color: var(--accent); }
  .add-phone-list { list-style: none; margin: 8px 0 0; padding: 0; }
  .add-phone-list li { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 4px 12px; padding: 9px 0; border-top: 1px solid var(--border); }
  .add-phone-list li span { flex: 1 1 260px; min-width: 0; overflow-wrap: anywhere; }
  .add-phone-list li code { overflow-wrap: anywhere; }

  /* ---- Charts on ordinary surfaces ---- */
  .spark-wrap { height: 34px; width: 100%; position: relative; }
  .chart-svg { width: 100%; height: 100%; display: block; overflow: visible; }

  /* ---- App catalog: the launcher ---- */
  .catalog-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 300px), 1fr)); gap: 10px; }
  .cat-head {
    grid-column: 1 / -1; display: flex; align-items: baseline; gap: 9px; margin: 20px 0 2px; font-family: var(--font-head); font-weight: 700; font-size: 1.12rem;
  }
  .cat-head:first-child { margin-top: 4px; }
  .app-card {
    background: var(--surface-3); border: 1px solid transparent; border-radius: 16px; padding: 13px; min-width: 0; cursor: pointer;
    display: grid; grid-template-columns: 46px minmax(0, 1fr) auto; gap: 2px 12px; align-items: start; align-content: start;
    content-visibility: auto; contain-intrinsic-size: auto 118px; transition: border-color .15s, background-color .15s, transform .1s;
  }
  .app-card:hover, .app-card:focus-within { border-color: var(--border-hi); background: var(--surface-2); }
  .app-card:active { transform: scale(0.99); }
  .app-card.selected { border-color: var(--accent-fill); }
  .app-icon {
    grid-row: 1 / 4; width: 46px; height: 46px; border-radius: 14px; display: grid; place-items: center;
    font: 700 1.05rem/1 var(--font-head); letter-spacing: 0.02em; color: hsl(var(--h, 200) 60% 84%);
    background: hsl(var(--h, 200) 32% 27%); box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.16);
  }
  [data-theme="light"] .app-icon { background: hsl(var(--h, 200) 42% 82%); color: hsl(var(--h, 200) 60% 22%); }
  [data-theme="contrast"] .app-icon { background: #000; color: #fff; border: 1px solid #fff; }
  .app-icon.mini { width: 20px; height: 20px; border-radius: 6px; font-size: 0.56rem; letter-spacing: 0; }
  /* The home screen: what is installed, one tap away */
  .home-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(84px, 1fr)); gap: 16px 4px; }
  .home-app {
    display: flex; flex-direction: column; align-items: center; gap: 7px; padding: 4px 2px; min-width: 0; border: none; border-radius: 16px;
    background: none; box-shadow: none; color: var(--fg); font-weight: 600; font-size: 0.82rem; line-height: 1.2; text-align: center; text-decoration: none;
  }
  .home-app .app-icon { position: relative; width: 62px; height: 62px; border-radius: 18px; font-size: 1.35rem; transition: transform .16s var(--ease); }
  .home-app:hover .app-icon { transform: translateY(-3px); }
  .home-app:active .app-icon { transform: scale(0.93); }
  .home-app .lbl { max-width: 100%; overflow: hidden; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow-wrap: anywhere; }
  .home-app .sub { display: block; font-weight: 400; font-size: 0.74rem; color: var(--muted); }
  .home-app.stopped .app-icon { filter: grayscale(1); opacity: 0.6; }
  .home-app .mark {
    position: absolute; top: -5px; right: -5px; min-width: 21px; height: 21px; border-radius: 11px; display: grid; place-items: center;
    font: 800 0.74rem/1 var(--font-ui); background: var(--bad); color: var(--bg); border: 2px solid var(--surface);
  }
  .home-app .mark.warn { background: var(--warn); }
  .app-card-head { grid-column: 2; min-width: 0; }
  .app-card-head strong { overflow-wrap: anywhere; font-size: 0.98rem; line-height: 1.25; }
  .app-card .desc {
    grid-column: 2 / -1; margin: 2px 0 0; color: var(--muted); font-size: 0.85rem; line-height: 1.38;
    display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden;
  }
  .app-card .facts { grid-column: 2 / -1; font-size: 0.76rem; color: var(--muted); margin-top: 4px; overflow-wrap: anywhere; }
  .app-badges { grid-column: 2 / -1; display: flex; flex-wrap: wrap; gap: 4px; margin-top: 5px; }
  .app-badges:empty { display: none; }
  .app-card .get { grid-column: 3; grid-row: 1; display: flex; gap: 6px; }
  .app-card .get button { border-radius: 999px; padding: 4px 13px; font-size: 0.82rem; }
  .app-card:hover .get button:first-child { background: var(--accent-fill); color: var(--accent-fg); border-color: transparent; }
  .cat-pills button { border-radius: 999px; padding: 5px 12px; box-shadow: none; background: transparent; font-weight: 500; }
  .cat-pills button.primary { background: var(--accent-fill); font-weight: 700; }
  .cat-pills.sub-pills { margin-top: -2px; }

  /* ---- Dialogs ---- */
  .modal-backdrop, .detail-backdrop { position: fixed; inset: 0; background: rgba(5, 11, 15, 0.66); animation: fade-in .16s; }
  .modal-backdrop { z-index: 1050; display: grid; place-items: center; padding: 16px; }
  .detail-backdrop { z-index: 890; }
  @keyframes fade-in { from { opacity: 0; } }
  @keyframes dialog-in { from { opacity: 0; transform: translateY(18px); } }
  .modal-card, .app-detail:not([hidden]) {
    background: var(--surface); border: 1px solid var(--border-hi); border-radius: 22px; padding: 20px 22px; box-shadow: var(--shadow-pop);
    max-height: calc(100vh - 32px); max-height: calc(100dvh - 32px); overflow-y: auto; overscroll-behavior: contain;
  }
  .modal-card { max-width: 540px; width: 100%; animation: dialog-in .22s var(--ease); }
  .app-detail:not([hidden]) { position: fixed; z-index: 900; inset: 0; margin: auto; width: min(720px, calc(100vw - 24px)); height: fit-content; animation: dialog-in .22s var(--ease); }
  .app-detail > .row:first-of-type h3 { font-size: 1.25rem; }
  .app-detail dl { display: grid; grid-template-columns: max-content 1fr; gap: 5px 16px; margin: 10px 0; font-size: 0.9rem; }
  .app-detail dt { color: var(--muted); }
  .app-detail dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
  .app-detail ol { margin: 4px 0 0; padding-left: 22px; font-size: 0.9rem; }
  .app-detail ol li { margin: 2px 0; }
  .search-card { max-width: 640px; padding: 12px; align-self: start; margin-top: 8vh; }
  .search-card input { width: 100%; font-size: 1.08rem; padding: 12px 14px; }
  .search-results { list-style: none; margin: 8px 0 0; padding: 0; max-height: min(60vh, 520px); overflow-y: auto; }
  .search-results li { display: flex; gap: 10px; align-items: baseline; padding: 9px 11px; border-radius: 10px; cursor: pointer; }
  .search-results li[aria-selected="true"] { background: var(--surface-2); box-shadow: inset 3px 0 0 var(--accent-fill); }
  .search-kind { flex: 0 0 4.6em; font-size: 0.8rem; color: var(--muted); }
  .search-label { font-weight: 600; overflow-wrap: anywhere; }
  .search-hint { color: var(--muted); font-size: 0.85rem; overflow-wrap: anywhere; }
  .search-flash { outline: 3px solid var(--accent-fill); outline-offset: 3px; transition: outline-color 1.2s; }
  .backup-card { max-width: 640px; overflow-wrap: anywhere; }
  .backup-card h3 { margin: 18px 0 6px; font-size: 1.05rem; }
  .backup-card h3:focus { outline: none; }
  .backup-card p { margin: 6px 0; }
  .copy-list { list-style: none; margin: 10px 0 0; padding: 0; }
  .copy-list > li { padding: 10px 0; border-top: 1px solid var(--border); }
  .copy-list .row { margin: 0; gap: 6px 10px; }
  .attest { display: flex; gap: 11px; align-items: flex-start; padding: 11px 0; border-top: 1px solid var(--border); cursor: pointer; color: var(--fg); font-size: 1rem; font-weight: 400; }
  .attest input { flex: none; width: 20px; height: 20px; min-height: 0; margin: 2px 0 0; padding: 0; }
  .phone-card { max-width: 780px; }
  .phone-card h2 { font-size: 1.4rem; }
  .phone-card h3 { margin: 22px 0 8px; font-size: 1.05rem; }
  .phone-portrait { float: left; margin: 6px 18px 8px 0; }
  .phone-portrait .handset, .phone-portrait .handset:hover { cursor: default; transform: none; }
  .phone-card h3, .phone-card .phone-chart, .phone-card .place-list { clear: both; }
  .phone-nav { display: flex; gap: 6px; flex: none; }
  .phone-nav button { min-width: 40px; }
  ::view-transition-group(pc-handset) { animation-duration: .3s; animation-timing-function: cubic-bezier(0.2, 0.7, 0.2, 1); }
  ::view-transition-old(root), ::view-transition-new(root) { animation-duration: .2s; }
  .phone-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(104px, 1fr)); gap: 8px; margin: 12px 0; }
  .phone-stat { background: var(--surface-3); border-radius: 13px; padding: 10px 13px; }
  .phone-stat .v { font-size: 1.3rem; font-weight: 700; line-height: 1.25; }
  .phone-stat .hint { margin: 0; font-size: 0.82rem; }
  .phone-chart { background: var(--surface-3); border-radius: 13px; padding: 10px 13px; margin: 8px 0; }
  .phone-card .deploy-result, .deploy-result { border-left: 4px solid var(--border-hi); }
  .deploy-result.ok { border-left-color: var(--ok); }
  .deploy-result.bad { border-left-color: var(--bad); }
  .place-list { list-style: none; padding-left: 0; }
  .place-list li { margin: 2px 0; }
  .place-list .place-ok::first-letter { color: var(--ok); }
  .place-list .place-bad { color: var(--bad); }
  .place-list details { color: var(--muted); margin: 2px 0 4px 18px; }
  .place-list summary { cursor: pointer; font-size: 0.84rem; }
  .place-warn { margin: 10px 0; }
  .login-box { margin-top: 10px; padding-top: 8px; border-top: 1px solid var(--border); display: grid; gap: 6px; }
  #app-logins-list .login-box { border-top: none; margin-top: 0; }
  .login-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .login-row code { background: var(--surface-3); border-radius: 7px; padding: 3px 9px; user-select: all; -webkit-user-select: all; overflow-wrap: anywhere; max-width: 100%; }

  /* ---- Empty, locked and loading states ---- */
  .empty-state { text-align: center; padding: 26px 16px; }
  .empty-icon { font-size: 1.7rem; line-height: 1; width: 58px; height: 84px; margin: 0 auto 14px; border-radius: 12px; display: grid; place-items: center;
    background: var(--lcd-off); border: 5px solid var(--shell); border-width: 9px 5px 11px; }
  .empty-title { font-family: var(--font-head); font-weight: 700; font-size: 1.15rem; margin-bottom: 4px; }
  .empty-state .hint { max-width: 460px; margin: 0 auto 12px; }
  .locked-card { text-align: center; padding: 36px 18px; }
  .locked-card h3 { margin: 0 0 8px; font-size: 1.2rem; }
  body.locked .overview-top, body.locked #setup-card, body.locked #fleet-filter-bar, body.locked #pool-strip,
  body.locked #panel-overview .section-head, body.locked #panel-overview > .card { display: none; }
  .skeleton { display: grid; gap: 10px; }
  .skeleton i { display: block; height: 58px; border-radius: 14px; background: var(--surface-3); animation: breathe 1.3s ease-in-out infinite alternate; }
  .skeleton i:nth-child(2) { animation-delay: .15s; } .skeleton i:nth-child(3) { animation-delay: .3s; }
  .catalog-grid .skeleton { grid-column: 1 / -1; grid-template-columns: repeat(auto-fill, minmax(min(100%, 300px), 1fr)); }
  .catalog-grid .skeleton i { height: 104px; }
  @keyframes breathe { to { background: var(--surface-2); } }

  /* ---- Apps, logs, pipelines, services ---- */
  .svc-sub { color: var(--muted); font-size: 0.78rem; }
  .svc-actions { white-space: nowrap; }
  .svc-actions button { margin: 2px 0; }
  .rel-table .svc-actions > * { margin-right: 4px; white-space: nowrap; }
  @media (max-width: 1100px) { .rel-table .svc-actions, .rel-table .svc-actions > * { white-space: normal; } }
  .svc-more { display: inline-block; vertical-align: top; }
  .svc-more > summary {
    display: inline-block; list-style: none; cursor: pointer; margin: 2px 0; padding: 5px 11px; border: 1px solid transparent; border-radius: var(--radius-s);
    color: var(--muted); font-size: 0.84rem; font-weight: 600;
  }
  .svc-more > summary::-webkit-details-marker { display: none; }
  .svc-more > summary::after { content: ' ▾'; }
  .svc-more[open] > summary::after { content: ' ▴'; }
  .svc-more > summary:hover { color: var(--fg); background: var(--surface-2); }
  /* Jump links on the long pages */
  .jump { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 14px; }
  .jump button { border-radius: 999px; padding: 5px 13px; font-size: 0.86rem; background: transparent; box-shadow: none; color: var(--muted); white-space: nowrap; }
  .jump button:hover { background: var(--surface); color: var(--fg); }
  .jump button[aria-current="true"] { background: var(--surface-2); color: var(--fg); border-color: var(--accent-fill); }
  /* Backlight picker: four small lit screens */
  .lcd-pick { border: none; margin: 0 0 14px; padding: 0; min-width: 0; }
  .lcd-pick legend { padding: 0; margin-bottom: 5px; font-size: 0.86rem; font-weight: 600; }
  .lcd-pick > div { display: grid; grid-template-columns: repeat(4, minmax(0, 104px)); gap: 8px; }
  .lcd-pick label { cursor: pointer; text-align: center; font-size: 0.84rem; min-width: 0; }
  .lcd-pick .swatch {
    display: grid; place-items: center; height: 46px; margin-bottom: 4px; border-radius: 10px; background: var(--sw); color: var(--sw-ink);
    border: 4px solid var(--shell); box-shadow: inset 0 1px 4px rgba(0, 0, 0, 0.35);
  }
  .lcd-pick .swatch .px { height: 14px; }
  .lcd-pick input:checked + .swatch { outline: 2px solid var(--accent); outline-offset: 2px; }
  .lcd-pick input:focus-visible + .swatch { outline: 3px solid var(--focus); outline-offset: 2px; }
  [data-theme="contrast"] .lcd-pick { display: none; }
  body[data-tab]:not([data-tab="overview"]) #battery-banner { display: none; }
  .svc-summary { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
  .import-mode-bar { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px; }
  pre.code {
    background: var(--term-bg); color: var(--term-fg); border: 1px solid var(--border); border-radius: 12px; padding: 13px 14px;
    overflow: auto; max-height: 360px; margin: 8px 0 0; font-family: var(--font-mono); font-size: 0.84rem; white-space: pre-wrap;
  }
  pre.code.cmd-list { white-space: pre; overflow-x: auto; }
  .log-box { max-height: 400px; min-height: 120px; }
  .log-box.nowrap { white-space: pre; overflow-x: auto; }
  .log-line { display: block; }
  .log-line.warn { color: #f1bd55; }
  .log-line.error { color: var(--term-err); }
  .log-line.debug, .log-ts { color: var(--term-muted); }
  .log-src { color: #b9a7f2; }
  #app-logs-viewer:empty { display: none; }
  #app-logs-box:has(#app-logs-viewer:empty) #btn-copy-app-logs { display: none; }
  #app-logs-box:has(#app-logs-viewer:empty):has(#app-logins-list:empty) .row .row { display: none; }
  #app-logs-box:has(#app-logs-viewer:empty):has(#app-logins-list:empty) #app-logs-title { font-weight: 500; color: var(--muted); }
  .term-window { background: var(--term-bg); color: var(--term-fg); border: 1px solid var(--border-hi); border-radius: var(--radius); overflow: hidden; box-shadow: var(--shadow); }
  .term-titlebar { background: var(--surface-2); border-bottom: 1px solid var(--border); padding: 10px 14px; display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; }
  .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
  .term-screen { padding: 14px 16px; height: min(56vh, 520px); overflow-y: auto; font-family: var(--font-mono); font-size: 0.87rem; line-height: 1.5; white-space: pre-wrap; word-break: break-word; }
  .term-entry { margin-bottom: 12px; }
  .term-entry-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; }
  .term-cmd-line { color: var(--term-prompt); font-weight: 700; }
  .term-meta { color: var(--term-muted); font-size: 0.78rem; margin-left: 8px; font-weight: 400; }
  .term-err { color: var(--term-err); }
  .term-node-block { margin-top: 6px; padding: 6px 12px; border-left: 3px solid #86c3e6; background: rgba(255, 255, 255, 0.03); border-radius: 0 8px 8px 0; }
  .term-node-block.bad { border-left-color: #ff7d70; }
  .term-node-block.warn { border-left-color: #f1bd55; }
  .term-copy-btn { padding: 2px 8px; font-size: 0.76rem; background: rgba(255,255,255,0.06); color: var(--term-muted); border: 1px solid rgba(255,255,255,0.14); box-shadow: none; }
  .term-copy-btn:hover { color: var(--term-fg); }
  .term-input-bar { display: flex; gap: 8px; align-items: center; padding: 10px 14px; border-top: 1px solid var(--border); background: var(--term-input-bg); }
  .term-input-bar:focus-within { box-shadow: inset 0 0 0 2px var(--term-prompt); }
  .term-prompt-label { color: var(--term-prompt); font-weight: 700; white-space: nowrap; font-size: 0.88rem; }
  .term-input-bar input { flex: 1; min-width: 0; background: transparent; border: none; color: var(--term-fg); padding: 6px 4px; font-family: var(--font-mono); font-size: 1rem; }
  .term-input-bar input:focus { outline: none; }
  .pipe-flow { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 11px 13px; margin-bottom: 12px; border-radius: 13px; background: var(--surface-3); }
  .pipe-flow-node { display: inline-flex; align-items: center; gap: 6px; padding: 5px 11px; border-radius: 9px; background: var(--surface-2); border: 1px solid var(--border); font-size: 0.84rem; font-weight: 600; }
  .pipe-flow-node.ok { border-color: var(--ok); background: var(--ok-bg); }
  .pipe-flow-node.bad { border-color: var(--bad); background: var(--bad-bg); }
  .pipe-flow-arrow { color: var(--muted); }
  .step-card, .pipe-res-card, .mesh-tier-box { background: var(--surface-3); border: 1px solid var(--border); border-radius: 14px; padding: 13px 15px; margin-bottom: 10px; }
  .step-card-head { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin-bottom: 8px; }
  .step-num { width: 26px; height: 26px; border-radius: 8px; display: inline-grid; place-items: center; background: var(--lcd); color: var(--lcd-ink); font-weight: 800; font-size: 0.84rem; flex-shrink: 0; }
  .pipe-res-card { margin: 8px 0 0; }
  .pipe-res-card.ok { border-color: var(--ok); }
  .pipe-res-card.bad { border-color: var(--bad); }
  .mesh-diagram { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 10px; margin-bottom: 14px; }
  .mesh-tier-box { margin: 0; }
  .profile-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 230px), 1fr)); gap: 10px; margin: 10px 0 12px; }
  .profile-btn { background: var(--surface-3); border-radius: 14px; padding: 13px 15px; text-align: left; display: flex; flex-direction: column; gap: 4px; font-weight: 400; }
  .profile-btn:hover { background: var(--surface-2); }
  .profile-btn.active-profile { border-color: var(--ok); background: var(--ok-bg); }
  .profile-btn strong { font-size: 0.97rem; }
  .profile-btn span { font-size: 0.83rem; color: var(--muted); line-height: 1.38; }
  #panel-network .pill { white-space: normal; }
  #btn-shortcuts, button.small[aria-label^="Move step"], button.small[aria-label="Remove step"] { min-width: 40px; }

  /* ---- Medium and small screens ---- */
  @media (max-width: 900px) {
    .lcd-main { gap: 16px 22px; grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .lcd .chart-box { min-height: 52px; }
  }
  @media (max-width: 760px) {
    .wrap { padding: 10px 12px calc(28px + var(--tabbar-h)); }
    :root { --tabbar-h: calc(62px + env(safe-area-inset-bottom, 0px)); }
    /* Main sections sit under the thumb, like a phone's own tab bar. */
    nav.tabs { position: static; margin: 0 0 12px; padding: 0; }
    nav.tabs::after { display: none; }
    .tabs-main { display: block; }
    .tabs-primary {
      position: fixed; left: 0; right: 0; bottom: 0; z-index: 700; display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 2px;
      padding: 5px 6px calc(5px + env(safe-area-inset-bottom, 0px)); background: var(--surface); border-top: 1px solid var(--border);
    }
    nav.tabs .tabs-primary button[role="tab"] { flex-direction: column; justify-content: center; gap: 2px; padding: 4px 0; min-height: 52px; font-size: 0.72rem; line-height: 1.15; }
    nav.tabs .tabs-primary button[role="tab"][aria-selected="true"] { box-shadow: inset 0 3px 0 var(--accent-fill); }
    .tabs-primary .icon { width: 22px; height: 22px; }
    .adv-toggle { width: 100%; justify-content: center; border-color: var(--border); min-height: 40px; }
    /* On a phone the advanced tools live under Settings, so every other screen starts with its content. */
    body:is([data-tab="overview"], [data-tab="apps"], [data-tab="deploy"], [data-tab="logs"]) nav.tabs :is(.adv-toggle, .tabs-advanced) { display: none; }
    body:is([data-tab="overview"], [data-tab="apps"], [data-tab="deploy"], [data-tab="logs"]) nav.tabs { margin: 0; }
    .jump {
      position: sticky; top: 0; z-index: 50; flex-wrap: nowrap; overflow-x: auto; scrollbar-width: none; margin: 0 -12px 10px; padding: 8px 12px;
      background: var(--bg); border-bottom: 1px solid var(--border);
    }
    .jump::-webkit-scrollbar { display: none; }
    .jump button { flex: none; }
    .tabs-advanced { flex-wrap: nowrap; overflow-x: auto; scrollbar-width: none; margin: 8px -12px 0; padding: 2px 12px; }
    .tabs-advanced::-webkit-scrollbar { display: none; }
    nav.tabs .tabs-advanced button[role="tab"] { flex: none; border-color: var(--border); min-height: 40px; }
    .adv-label { display: none; }
    .toast { left: 12px; right: 12px; bottom: calc(10px + var(--tabbar-h)); max-width: none; }
  }
  @media (max-width: 640px) {
    header.topbar { gap: 8px; padding: 4px 0 10px; }
    .controls { width: 100%; flex-wrap: nowrap; gap: 6px; }
    .controls select { flex: 1 1 60px; min-width: 0; }
    .search-btn-label, .refresh-label, #btn-shortcuts, #auth-pill.ok, #btn-header-install { display: none; }
    .card { padding: 15px 14px; }
    .handset-hero { border-radius: 22px; padding: 9px; }
    .lcd { padding: 12px 13px 10px; border-radius: 14px; }
    .lcd-name { display: none !important; }
    .lcd-main { gap: 14px 18px; margin-top: 13px; }
    .lcd-val { height: 21px; line-height: 21px; font-size: 1.2rem; margin: 4px 0 7px; }
    .quick-strip { grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 6px; }
    .quick-strip button { padding: 8px 4px; font-size: 0.84rem; min-height: 44px; line-height: 1.15; }
    .node-card { padding: 14px 13px 10px; }
    .node-main { grid-template-columns: 76px minmax(0, 1fr); gap: 0 13px; }
    .handset { width: 76px; }
    .nodes-grid.shelf { padding: 0 4px; }
    .section-title { flex: 1 1 100%; justify-content: space-between; }
    .home-grid { grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px 2px; }
    .home-app { font-size: 0.76rem; }
    .home-app .app-icon { width: 58px; height: 58px; }
    .bat-why { display: none; }
    .banner { padding: 9px 13px; }
    .phone-portrait { margin-right: 13px; }
    .node-actions { display: grid; grid-template-columns: repeat(auto-fit, minmax(74px, 1fr)); }
    .node-actions button { padding-left: 4px; padding-right: 4px; }
    .pool-strip, .cat-pills { flex-wrap: nowrap; overflow-x: auto; margin-left: -14px; margin-right: -14px; padding: 2px 14px 4px; scrollbar-width: none; -webkit-overflow-scrolling: touch; }
    .pool-strip { margin-left: -12px; margin-right: -12px; padding: 2px 12px 4px; max-width: 100vw; }
    .pool-strip::-webkit-scrollbar, .cat-pills::-webkit-scrollbar { display: none; }
    .pool-strip button, .cat-pills button { flex: 0 0 auto; }
    .filter-bar select { flex: 1 1 130px; min-width: 0; }
    .app-detail dl { grid-template-columns: 1fr; gap: 1px; }
    .app-detail dt { margin-top: 7px; }
    .term-prompt-label { display: none; }
    .term-screen { height: 46vh; }
    .term-titlebar select { width: 100%; }
    /* dialogs become sheets */
    .modal-backdrop:not(#search-modal) { place-items: end stretch; padding: 0; }
    .modal-backdrop:not(#search-modal) .modal-card, .app-detail:not([hidden]) {
      max-width: none; width: 100%; border-radius: 22px 22px 0 0; border-width: 1px 0 0; padding: 18px 16px calc(18px + env(safe-area-inset-bottom, 0px));
      max-height: 92vh; max-height: 92dvh; animation-name: sheet-in;
    }
    .app-detail:not([hidden]) { inset: auto 0 0; margin: 0; z-index: 1000; }
    .detail-backdrop { z-index: 990; }
    .search-card { margin-top: 0; }
    /* deployed apps: each row becomes a card */
    .svc-table, .svc-table tbody { display: block; }
    .svc-table thead { display: none; }
    .svc-table tr { display: grid; grid-template-columns: 1fr 1fr; gap: 6px 12px; padding: 13px 0; border-bottom: 1px solid var(--border); }
    .svc-table td { display: block; border: none; padding: 0; min-width: 0; }
    .svc-table td:first-child, .svc-table td.svc-actions { grid-column: 1 / -1; }
    .svc-table td[data-label]::before { content: attr(data-label); display: block; font-size: 0.78rem; color: var(--muted); font-family: var(--font-ui); }
    .svc-table td.svc-actions { white-space: normal !important; display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px; }
    .svc-table td { white-space: normal; }
    .svc-table .svc-actions button { margin: 0; }
    .rel-table td.svc-actions { grid-template-columns: repeat(auto-fit, minmax(92px, 1fr)); }
    .rel-table .svc-actions > * { margin-right: 0; }
    .svc-more { text-align: center; }
    .svc-more[open] { grid-column: 1 / -1; display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; }
    .svc-more > summary { grid-column: 1 / -1; padding: 7px 0; }
    /* jobs: phone and result on top, the command under them, details last */
    .jobs-table, .jobs-table tbody { display: block; }
    .jobs-table thead { display: none; }
    .jobs-table tr { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; gap: 4px 12px; align-items: center; padding: 11px 0; border-bottom: 1px solid var(--border); }
    .jobs-table td { display: block; border: none; padding: 0; min-width: 0; }
    .jobs-table td.cmd { grid-column: 1 / -1; grid-row: 2; overflow-wrap: anywhere; }
    .jobs-table td.job-id { grid-row: 3; color: var(--muted); font-size: 0.78rem; overflow: hidden; text-overflow: ellipsis; }
    .jobs-table td.job-act { grid-column: 2 / -1; grid-row: 3; text-align: right; }
  }
  @keyframes sheet-in { from { transform: translateY(60px); opacity: 0.4; } }
  @media (pointer: coarse) {
    button, input:not([type="checkbox"]):not([type="radio"]), select { min-height: 42px; }
    button.small { min-height: 38px; }
    button.linklike, .node-name-btn { min-height: 0; }
    .copy-chip, .open-link, .var-chip { min-height: 34px; }
    input, select, textarea { font-size: max(1rem, 16px); }
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { transition: none !important; animation: none !important; }
    button:active:not(:disabled), .app-card:active, .handset:hover { transform: none; }
  }
</style>
</head>
<body data-tab="overview">
<a href="#main-content" class="skip-link">Skip to main content</a>
<div id="toast" class="toast hidden" role="status" aria-live="polite">
  <span id="toast-msg"></span>
  <button class="small ghost" onclick="hideToast()" aria-label="Dismiss notification">✕</button>
</div>
<div id="search-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-label="Search the dashboard" hidden onclick="if(event.target===this)closeSearch()">
  <div class="modal-card search-card">
    <label class="sr-only" for="search-input">Search apps, phones, settings and tabs</label>
    <input id="search-input" type="search" role="combobox" aria-expanded="false" aria-haspopup="listbox" autocomplete="off" spellcheck="false" placeholder="Search apps, phones, settings, actions…" aria-controls="search-results" aria-autocomplete="list" />
    <ul id="search-results" class="search-results" role="listbox" aria-label="Results"></ul>
    <p class="hint" style="margin:8px 2px 0; font-size:0.8rem;">↑ ↓ to choose · Enter to open · Esc to close · <span class="kbd">Ctrl</span>/<span class="kbd">Cmd</span>+<span class="kbd">K</span> anywhere</p>
  </div>
</div>

<div id="backup-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="backup-title" hidden onclick="if(event.target===this)closeBackupDialog()">
  <div class="modal-card backup-card">
    <div class="row" style="justify-content:space-between; margin-bottom:4px; gap:8px; flex-wrap:nowrap; align-items:flex-start;">
      <h2 id="backup-title" style="margin:0; flex:1 1 0; min-width:0;">Backups</h2>
      <button id="backup-close" class="small ghost" onclick="closeBackupDialog()" aria-label="Close">✕</button>
    </div>
    <div id="backup-body"></div>
  </div>
</div>

<div id="phone-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="phone-title" hidden onclick="if(event.target===this)closePhonePage()">
  <div class="modal-card phone-card">
    <div class="row" style="justify-content:space-between; margin-bottom:4px; gap:8px; flex-wrap:wrap;">
      <h2 id="phone-title" style="margin:0; flex:1 1 0; min-width:0; overflow-wrap:anywhere;" aria-live="polite">Phone</h2>
      <div class="phone-nav">
        <button id="phone-prev" class="small ghost" onclick="stepPhone(-1)" aria-label="Previous phone" title="Previous phone (←)">‹</button>
        <button id="phone-next" class="small ghost" onclick="stepPhone(1)" aria-label="Next phone" title="Next phone (→)">›</button>
        <button id="phone-close" class="small ghost" onclick="closePhonePage()" aria-label="Close phone page">✕</button>
      </div>
    </div>
    <div id="phone-body"></div>
  </div>
</div>

<div id="upgrade-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="upgrade-title" hidden onclick="if(event.target===this)closeUpgradeDialog()">
  <div class="modal-card">
    <div class="row" style="justify-content:space-between; margin-bottom:6px; gap:8px; flex-wrap:nowrap;">
      <h2 id="upgrade-title" style="margin:0; min-width:0; overflow-wrap:anywhere;" tabindex="-1">Version</h2>
      <button id="upgrade-close" class="small ghost" onclick="closeUpgradeDialog()" aria-label="Close version dialog">✕</button>
    </div>
    <div id="upgrade-body" aria-live="polite"></div>
  </div>
</div>

<div id="shortcuts-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="shortcuts-title" hidden onclick="if(event.target===this)toggleShortcutsModal(false)">
  <div class="modal-card">
    <div class="row" style="justify-content:space-between; margin-bottom:10px;">
      <h2 id="shortcuts-title" style="margin:0;">Keyboard Shortcuts</h2>
      <button class="small ghost" onclick="toggleShortcutsModal(false)" aria-label="Close shortcuts">✕</button>
    </div>
    <div style="overflow-x:auto;">
    <table>
      <tbody>
        <tr><td><span class="kbd">1</span> – <span class="kbd">5</span></td><td>Health, Apps, Deploy, Logs &amp; logins, Settings</td></tr>
        <tr><td><span class="kbd">←</span> / <span class="kbd">→</span></td><td>Move between tabs (when a tab is focused)</td></tr>
        <tr><td><span class="kbd">/</span></td><td>Focus search on the current screen (Health, Apps, Deploy, Logs, Terminal)</td></tr>
        <tr><td><span class="kbd">r</span></td><td>Refresh cluster telemetry</td></tr>
        <tr><td><span class="kbd">Ctrl</span>+<span class="kbd">Enter</span></td><td>Run Parallel Batch or Pipeline step command</td></tr>
        <tr><td><span class="kbd">Ctrl</span>+<span class="kbd">L</span></td><td>Clear terminal screen (when focused in terminal)</td></tr>
        <tr><td><span class="kbd">Ctrl</span>+<span class="kbd">C</span></td><td>Cancel running terminal command (when focused in terminal)</td></tr>
        <tr><td><span class="kbd">Esc</span></td><td>Close overlays, editors, or toast notifications</td></tr>
        <tr><td><span class="kbd">Ctrl</span>/<span class="kbd">Cmd</span>+<span class="kbd">K</span></td><td>Search apps, phones, settings and tabs</td></tr>
        <tr><td><span class="kbd">?</span></td><td>Toggle this shortcuts dialog</td></tr>
      </tbody>
    </table>
    </div>
    <p class="hint" style="margin:10px 0 0;">Single-key shortcuts are ignored while typing inside inputs, textareas, or dropdowns.</p>
  </div>
</div>

<div class="wrap">
  <header class="topbar">
    <div class="brand">
      <div class="logo-badge" aria-hidden="true"><i></i><i></i><i></i><i></i><i></i><i></i></div>
      <div>
        <h1>
          <span id="live-dot" class="live-dot" aria-hidden="true"></span>
          <span id="cluster-title">PhoneCluster</span>
        </h1>
        <div class="sub" id="last-updated">Connecting to cluster...</div>
      </div>
    </div>
    <div class="controls" aria-label="Login and refresh controls">
      <button id="login-chip" class="pill neutral login-chip" onclick="openLoginSettings()" title="Dashboard login: click for details">Login: checking</button>
      <span id="auth-pill" class="pill neutral">Read-only</span>
      <button id="btn-auth-lock" class="small ghost" onclick="clearToken()" hidden>Lock</button>
      <button id="btn-search" class="small" onclick="openSearch()" title="Search apps, phones and settings (Ctrl+K)" aria-label="Search"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6.5"/><path d="M15.5 15.5L21 21"/></svg><span class="search-btn-label"> Search</span></button>
      <button id="btn-header-install" class="small" onclick="installDashboardApp()" title="Add the dashboard to your home screen" hidden>Install app</button>
      <label class="sr-only" for="poll-select">Refresh rate</label>
      <select id="poll-select" aria-label="Refresh rate">
        <option value="2000">Live: 2s</option>
        <option value="3000" selected>Live: 3s</option>
        <option value="5000">Live: 5s</option>
        <option value="10000">Live: 10s</option>
        <option value="0">Paused</option>
      </select>
      <button class="small" onclick="refreshAll()" aria-label="Refresh"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 11a8 8 0 1 0-2.3 6.3M20 4.5V11h-6.5"/></svg><span class="refresh-label"> Refresh</span></button>
      <button id="btn-shortcuts" class="small ghost" onclick="toggleShortcutsModal()" title="Keyboard shortcuts (?)" aria-label="Keyboard shortcuts">?</button>
    </div>
  </header>

  <section id="auth-bar" class="auth-bar" aria-label="Log in">
    <div class="row" style="margin:0; flex:1; min-width:240px;">
      <strong class="auth-bar-title">Log in to make changes</strong>
      <label class="sr-only" for="auth-token">Dashboard token</label>
      <input id="auth-token" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Paste the token from: pc dashboard-login show" style="flex:1; min-width:180px" />
      <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:4px;">
        <input id="remember-token" type="checkbox" style="width:auto; padding:0;" /> Remember
      </label>
      <button id="btn-auth-unlock" class="small primary" onclick="verifyAndSaveToken()">Unlock</button>
    </div>
    <div class="hint" id="auth-tip-line" style="margin:0;">No token? On the Master run <code class="mono">pc dashboard-login show</code>.</div>
  </section>

  <div id="conn-banner" class="banner warn hidden" role="alert" aria-live="assertive">
    <div><strong id="conn-banner-title">Can't reach the Master.</strong> <span id="conn-banner-text"></span></div>
    <button class="small" onclick="refreshLive({ fresh: true })">Retry now</button>
  </div>

  <div id="battery-banner" class="banner warn hidden" role="status" aria-live="polite">
    <div><strong>Battery care:</strong> <span id="battery-banner-text"></span></div>
    <div class="row"><button class="small" onclick="openBatterySettings()">How to fix</button><button class="small ghost" onclick="dismissBatteryBanner()">Hide</button></div>
  </div>

  <div id="config-conflict-banner" class="banner warn hidden" role="status" aria-live="polite">
    <div><strong>Config Changed on Disk:</strong> <span id="config-conflict-text">Another CLI or script updated cluster.json.</span></div>
    <button class="small primary" onclick="reloadConfigFromDisk()">🔄 Reload Config from Disk</button>
  </div>

  <nav class="tabs" aria-label="Dashboard sections">
    <div class="tabs-main">
      <div class="tabs-primary" role="tablist" aria-label="Main sections">
        <button role="tab" id="tab-overview" aria-selected="true" aria-controls="panel-overview" onclick="selectTab('overview', { fromUser: true })"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M10 14.5v2M12 11v5.5M14 8v8.5"/></svg>Health</button>
        <button role="tab" id="tab-apps" aria-selected="false" tabindex="-1" aria-controls="panel-apps" onclick="selectTab('apps', { fromUser: true })"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="4" width="6.5" height="6.5" rx="1.6"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.6"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.6"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.6"/></svg>Apps</button>
        <button role="tab" id="tab-deploy" aria-selected="false" tabindex="-1" aria-controls="panel-deploy" onclick="selectTab('deploy', { fromUser: true })"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5v11M7.5 10.5l4.5 4.5 4.5-4.5M4.5 16.5v2a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-2"/></svg>Deploy</button>
        <button role="tab" id="tab-logs" aria-selected="false" tabindex="-1" aria-controls="panel-logs" onclick="selectTab('logs', { fromUser: true })"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 5.5h14M5 10h14M5 14.5h8"/><circle cx="17" cy="17.5" r="2.5"/><path d="M19.5 17.5h2"/></svg>Logs &amp; logins</button>
        <button role="tab" id="tab-settings" aria-selected="false" tabindex="-1" aria-controls="panel-settings" onclick="selectTab('settings', { fromUser: true })"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h9M18 7h2M4 17h2M11 17h9"/><circle cx="15.5" cy="7" r="2.5"/><circle cx="8.5" cy="17" r="2.5"/></svg>Settings</button>
      </div>
      <button id="btn-advanced-toggle" class="adv-toggle" aria-expanded="false" aria-controls="tabs-advanced" onclick="toggleAdvancedTabs()">Advanced tools ▾</button>
    </div>
    <div id="tabs-advanced" class="tabs-advanced" role="tablist" aria-label="Advanced tools" hidden>
      <span class="adv-label" aria-hidden="true">Advanced</span>
      <button role="tab" id="tab-terminal" aria-selected="false" tabindex="-1" aria-controls="panel-terminal" onclick="selectTab('terminal', { pushHistory: true })">Terminal</button>
      <button role="tab" id="tab-jobs" aria-selected="false" tabindex="-1" aria-controls="panel-jobs" onclick="selectTab('jobs', { pushHistory: true })">Batch &amp; pipelines</button>
      <button role="tab" id="tab-workloads" aria-selected="false" tabindex="-1" aria-controls="panel-workloads" onclick="selectTab('workloads', { pushHistory: true })">Services &amp; mesh</button>
      <button role="tab" id="tab-network" aria-selected="false" tabindex="-1" aria-controls="panel-network" onclick="selectTab('network', { pushHistory: true })">Network, gateway &amp; USB</button>
      <button role="tab" id="tab-setup" aria-selected="false" tabindex="-1" aria-controls="panel-setup" onclick="selectTab('setup', { pushHistory: true })">Phones &amp; alerts</button>
      <button role="tab" id="tab-ingress" aria-selected="false" tabindex="-1" aria-controls="panel-ingress" onclick="selectTab('ingress', { pushHistory: true })">Ingress ports</button>
    </div>
  </nav>

  <main id="main-content">
    <section id="panel-overview" class="panel active" role="tabpanel" aria-labelledby="tab-overview">
      <div class="overview-top">
        <section class="handset-hero" aria-label="The whole cluster at a glance">
          <div id="cluster-graphs" class="lcd cold">
            <div class="lcd-status">
              <div><span id="lcd-signal" class="seg" aria-hidden="true"></span><span><span id="k-nodes">-</span> phones ready</span></div>
              <div id="lcd-clock" class="lcd-name mono"></div>
              <div><span id="lcd-batt-text"></span><span id="lcd-batt" class="seg batt" aria-hidden="true" hidden></span></div>
            </div>
            <div class="lcd-main">
          <div class="lcd-cell">
            <div class="lcd-label"><span>CPU</span><span id="k-cores"></span></div>
            <div class="lcd-val" id="k-cpu">-</div>
            <div id="chart-cpu" class="chart-box" role="img" aria-label="CPU history"></div>
          </div>
          <div class="lcd-cell">
            <div class="lcd-label"><span>Memory</span><span id="k-ram">-</span></div>
            <div class="lcd-val" id="k-ram-pct">-</div>
            <div id="chart-mem" class="chart-box" role="img" aria-label="Memory history"></div>
          </div>
          <div class="lcd-cell">
            <div class="lcd-label"><span>Network</span><span id="k-net-up"></span></div>
            <div class="lcd-val" id="k-net">-</div>
            <div id="chart-net" class="chart-box" role="img" aria-label="Network history"></div>
          </div>
          <div class="lcd-cell">
            <div class="lcd-label"><span>Hottest</span><span id="k-temp-pill" class="pill"></span></div>
            <div class="lcd-val" id="k-temp">-</div>
            <div id="chart-temp" class="chart-box" role="img" aria-label="Hottest history"></div>
          </div>
            </div>
            <div class="lcd-foot">
              <span><span id="k-tasks">0</span> <span id="k-tasks-sub">jobs running</span></span>
              <span id="k-nodes-sub"></span>
              <span id="k-ping"></span>
              <span id="graphs-span">waiting for the first sample</span>
            </div>
          </div>
          <div class="quick-strip" aria-label="Shortcuts">
            <button class="go" onclick="selectTab('deploy', { fromUser: true })">Deploy an app</button>
            <button onclick="selectTab('setup', { pushHistory: true })">Add a phone</button>
            <button onclick="selectTab('logs', { fromUser: true })">Logs &amp; logins</button>
            <button id="overview-transport-pill" style="display:none" onclick="openTransportCard()"></button>
          </div>
        </section>
        <div class="card" id="attention-card" style="display:none;" aria-live="polite">
          <div class="row" style="justify-content:space-between; flex-wrap:nowrap;">
            <h2 id="attention-title" style="margin:0;">Needs attention</h2>
            <button class="small ghost" onclick="loadAttentionPanel(true)">Check again</button>
          </div>
          <div id="attention-list"></div>
        </div>
      </div>
      <div class="card" id="setup-card" style="display:none;">
        <div class="row" style="justify-content:space-between;">
          <h2 id="setup-title" style="margin:0;">Get set up</h2>
          <button class="small ghost" onclick="hideSetupChecklist()" title="You can bring it back from Settings → Appearance">Hide</button>
        </div>
        <div id="setup-progress" class="progress"><div id="setup-progress-bar"></div></div>
        <ol id="setup-steps" class="steps"></ol>
        <details class="more-steps"><summary id="setup-more-label">Show the other steps</summary><ol id="setup-rest" class="steps"></ol></details>
      </div>

      <div class="section-head">
        <div class="section-title">
          <h2>Phones</h2>
          <div id="phone-view" class="seg-toggle" role="group" aria-label="How phones are shown" hidden>
            <button type="button" data-view="shelf" aria-pressed="false" onclick="setPhoneView('shelf')" title="Every phone at a glance">Shelf</button>
            <button type="button" data-view="cards" aria-pressed="true" onclick="setPhoneView('cards')" title="Charts and actions for each phone">Cards</button>
          </div>
        </div>
        <div id="pool-strip" class="pool-strip" role="group" aria-label="Filter phones by Tier and Pool"></div>
      </div>
      <div id="fleet-filter-bar" class="filter-bar" aria-label="Search and sort phones">
        <label class="sr-only" for="node-search">Search phones</label>
        <input id="node-search" type="search" placeholder="Filter phones by name, IP, OS, service, note... (press /)" aria-label="Filter phones" oninput="onNodeFilterChange()" />
        <label class="sr-only" for="node-status-filter">Status filter</label>
        <select id="node-status-filter" aria-label="Filter phones by status" onchange="onNodeFilterChange()">
          <option value="all">Any status</option>
          <option value="ready">Ready</option>
          <option value="attention">Warm, offline or quarantined</option>
          <option value="usb">On the USB hub</option>
          <option value="dual_plane">On USB and Wi-Fi</option>
        </select>
        <label class="sr-only" for="node-sort">Sort phones</label>
        <select id="node-sort" aria-label="Sort phones" onchange="onNodeFilterChange()">
          <option value="default">Cluster order</option>
          <option value="cpu">Busiest first</option>
          <option value="temp">Hottest first</option>
          <option value="ram">Most memory used first</option>
          <option value="name">Name A–Z</option>
        </select>
        <span id="node-filter-count" class="hint mono" style="margin:0;"></span>
      </div>
      <div id="node-tier-editor" class="card" style="display:none" aria-live="polite"></div>
      <div id="node-tls-editor" class="card" style="display:none" aria-live="polite"></div>

      <div id="nodes-grid" class="nodes-grid"><div class="card skeleton" aria-hidden="true"><i></i><i></i><i></i></div></div>

      <div class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:10px;">
          <h2 style="margin:0;">Jobs and processes</h2>
          <div class="row" style="margin:0;">
            <button id="btn-board-tasks" class="small primary" aria-pressed="true" onclick="setBoardView('tasks')">Jobs</button>
            <button id="btn-board-procs" class="small" aria-pressed="false" onclick="setBoardView('procs')">Processes on all phones</button>
          </div>
        </div>
        <div id="tasks-board-wrap" class="hint">Loading cluster tasks...</div>
      </div>

      <div id="doctor-card" class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;">Health check (doctor)</h2>
        </div>
        <div class="row">
          <button id="btn-run-doctor" class="primary" onclick="runDoctorUi()">Run Doctor Now</button>
          <span id="doctor-summary-chips" class="chips" style="margin:0;"></span>
        </div>
        <div id="doctor-toolbar" class="row" style="display:none; margin-bottom:8px;">
          <button id="btn-doc-all" class="small primary" onclick="setDoctorFilter('all')">All Checks</button>
          <button id="btn-doc-issues" class="small" onclick="setDoctorFilter('issues')">Issues Only</button>
          <button class="small" onclick="copyDoctorReport()">Copy Report</button>
        </div>
        <div id="doctor-list" aria-live="polite" class="hint">Click "Run Doctor Now" to inspect SSH, Termux:API, thermal, and battery safety.</div>
      </div>
    </section>

    <!-- APPS: what is deployed -->
    <section id="panel-apps" class="panel" role="tabpanel" aria-labelledby="tab-apps">
      <div id="apps-home" class="card" hidden>
        <h2>Open an app</h2>
        <div id="apps-home-grid" class="home-grid"></div>
      </div>
      <div class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;">Deployed apps</h2>
          <div class="row" style="margin:0;">
            <button class="small primary" onclick="selectTab('deploy')">+ Deploy an app</button>
            <button class="small" onclick="openAutoUpdateVaultTab()">Backups &amp; updates</button>
            <button class="small" onclick="loadDeployedServices()">Refresh Services</button>
          </div>
        </div>
        <p class="hint" style="margin-top:0;">Every app restarts by itself if it crashes, survives reboots, and heavy apps pause while a phone is too hot. Logs and generated logins: <strong>Logs &amp; logins</strong>. Terminal: <code class="mono">pc apps ps</code>.</p>
        <div id="apps-deployed-summary" class="svc-summary" hidden></div>
        <div id="apps-deployed-filter-bar" class="filter-bar" style="margin-bottom:10px;" hidden aria-label="Filter deployed apps">
          <label class="sr-only" for="apps-deployed-search">Search deployed apps</label>
          <input id="apps-deployed-search" type="search" placeholder="Filter deployed apps by name, phone or port... (press /)" aria-label="Filter deployed apps" oninput="renderDeployedServices()" />
          <label class="sr-only" for="apps-deployed-node-filter">Filter by phone</label>
          <select id="apps-deployed-node-filter" aria-label="Filter by phone" onchange="renderDeployedServices()">
            <option value="all">All phones</option>
          </select>
          <label class="sr-only" for="apps-deployed-status-filter">Filter by status</label>
          <select id="apps-deployed-status-filter" aria-label="Filter by status" onchange="renderDeployedServices()">
            <option value="all">All status</option>
            <option value="running">Running</option>
            <option value="stopped">Stopped / Failed</option>
            <option value="thermal_paused">Thermal paused</option>
          </select>
        </div>
        <div id="apps-deployed-table" class="hint" style="margin-bottom:10px;">Log in (top of the page) to inspect and manage supervised services.</div>
      </div>
      <div class="card" id="reliability-card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;">Backups &amp; failover</h2>
          <button class="small" onclick="loadReliabilityPanel()">Refresh</button>
        </div>
        <p class="hint" style="margin-top:0;">Scheduled backups are checked by restoring them into a throwaway folder. If a phone stays offline, apps without data move automatically; apps with data wait for <code class="mono">pc failover restore &lt;app&gt; --to &lt;node&gt;</code>. Settings: <code class="mono">"backups"</code> and <code class="mono">"failover"</code> in cluster.json.</p>
        <div id="reliability-chips" class="row" style="margin:0 0 8px 0;"></div>
        <div id="reliability-waiting" style="margin-bottom:8px;"></div>
        <div id="reliability-backups" class="hint">Log in to see backup and failover status.</div>
        <div id="reliability-offsite" style="margin-top:10px;"></div>
        <div id="offsite-test-result" class="hint" role="status"></div>
        <div id="reliability-events" style="margin-top:8px;"></div>
      </div>
      <div class="card" id="radios-card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;">USB radios on the Master</h2>
          <button class="small" onclick="loadRadiosPanel()">Refresh</button>
        </div>
        <p class="hint" style="margin-top:0;">A Zigbee, Z-Wave or LoRa stick in the Master's USB hub, shared with apps on the phones over the network. Only the cluster's own phones can connect, and one app uses a radio at a time. Terminal: <code class="mono">pc serial-bridge list</code>.</p>
        <div id="radios-chips" class="row" style="margin:0 0 8px 0;"></div>
        <div id="radios-bridges" class="hint">Log in to see the shared radios.</div>
        <div id="radios-adapters" style="margin-top:8px;"></div>
      </div>
    </section>

    <!-- DEPLOY: catalog, profile details, custom import -->
    <section id="panel-deploy" class="panel" role="tabpanel" aria-labelledby="tab-deploy">
      <div class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;">Deploy an app or stack</h2>
          <div class="row" style="margin:0;">
            <button class="small" onclick="openImportCard('compose')">+ Import Compose / Custom</button>
            <button class="small" onclick="loadAppCatalog()">Refresh catalog</button>
          </div>
        </div>
        <p class="hint" style="margin-top:0;">Pick a profile to see its ports, where it can run, the logins it creates and exactly what will happen — then deploy. Same as <code class="mono">pc apps info &lt;name&gt;</code> and <code class="mono">pc apps deploy &lt;name&gt;</code> in a terminal.</p>
        <div class="filter-bar" style="margin-bottom:8px;">
          <label class="sr-only" for="apps-catalog-search">Search app catalog</label>
          <input id="apps-catalog-search" type="search" placeholder="Search by name, tag or purpose (mqtt, minecraft, ps2, office, ai...)" aria-label="Search app catalog" oninput="onAppCatalogFilterChange()" />
          <label class="sr-only" for="apps-kind-filter">Profile type</label>
          <select id="apps-kind-filter" aria-label="Profile type" onchange="onAppCatalogFilterChange()">
            <option value="all">Apps, stacks &amp; toolchains</option>
            <option value="app">Apps only</option>
            <option value="stack">Stacks only</option>
            <option value="toolchain">Toolchains only</option>
          </select>
          <label class="sr-only" for="apps-arch-filter">Hardware compatibility</label>
          <select id="apps-arch-filter" aria-label="Hardware compatibility" onchange="onAppCatalogFilterChange()">
            <option value="all">All hardware</option>
            <option value="fits">Fits my cluster</option>
            <option value="arm64">Phones (ARM64)</option>
            <option value="amd64">PC only (amd64)</option>
          </select>
          <label class="sr-only" for="apps-ram-filter">Memory requirement</label>
          <select id="apps-ram-filter" aria-label="Memory requirement" onchange="onAppCatalogFilterChange()">
            <option value="all">Any RAM</option>
            <option value="512">≤ 512 MB</option>
            <option value="1024">≤ 1 GB</option>
            <option value="2048">≤ 2 GB</option>
            <option value="2049">&gt; 2 GB</option>
          </select>
          <span id="apps-catalog-count" class="hint mono" style="margin:0;" aria-live="polite"></span>
        </div>
        <div id="apps-category-pills" class="chips cat-pills" style="margin-bottom:8px;" role="group" aria-label="Filter apps by category">
          <button type="button" class="small primary" data-cat="all" aria-pressed="true" onclick="setAppCategory('all')">All</button>
<!--APP_CATEGORY_PILLS-->
          <button type="button" class="small" data-cat="custom" aria-pressed="false" onclick="setAppCategory('custom')">Custom</button>
        </div>
        <div id="apps-collection-pills" class="chips cat-pills sub-pills" style="margin-bottom:10px;" role="group" aria-label="Quick collections">
          <button type="button" class="small primary" data-col="all" aria-pressed="true" onclick="setAppCollection('all')">All collections</button>
          <button type="button" class="small" data-col="starters" aria-pressed="false" onclick="setAppCollection('starters')">★ Starter Stacks</button>
          <button type="button" class="small" data-col="browser_gui" aria-pressed="false" onclick="setAppCollection('browser_gui')">🖥️ Browser Desktop &amp; Office</button>
        </div>
        <div id="app-detail-backdrop" class="detail-backdrop" hidden onclick="closeAppDetail()"></div>
        <div id="app-detail" class="app-detail" hidden aria-live="polite" role="dialog" aria-modal="true" aria-labelledby="app-detail-title">
          <div class="row" style="justify-content:space-between; margin-bottom:4px;">
            <h3 id="app-detail-title" style="margin:0;">Profile</h3>
            <button class="small ghost" onclick="closeAppDetail()" aria-label="Close profile details">✕</button>
          </div>
          <div id="app-detail-body" class="hint">Loading...</div>
          <h3 style="margin:12px 0 6px;">Deploy options</h3>
        <div class="form-grid" style="margin-bottom:10px;">
          <div class="field">
            <label for="app-deploy-node">Phone (optional)</label>
            <select id="app-deploy-node" onchange="onAppDeployNodeChange()">
              <option value="">⚡ Auto-Place (Smart RAM/Thermal/Tier)</option>
            </select>
          </div>
          <div class="field">
            <label for="app-deploy-env">Settings (optional <code class="mono">KEY=VAL</code>, comma-separated)</label>
            <input id="app-deploy-env" placeholder="EULA=TRUE, MEMORY=2G" />
          </div>
          <div class="field">
            <label for="app-deploy-allow-from">Allow from CIDRs (optional, comma-separated)</label>
            <input id="app-deploy-allow-from" placeholder="e.g. 192.168.1.0/24, 100.64.0.0/10" />
          </div>
          <div id="app-deploy-radio" class="field" style="display:none;"></div>
          <div class="field" style="justify-content:flex-end;">
            <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:6px; margin-top:20px;">
              <input id="app-deploy-expose" type="checkbox" checked style="width:auto; padding:0;" /> Publish its ports on the Master
            </label>
          </div>
        </div>
          <div class="row" style="margin:6px 0 0;">
            <button id="btn-app-detail-deploy" class="primary" onclick="deployFromDetail(this)">Deploy now</button>
            <code id="app-detail-cli" class="mono hint" style="margin:0;"></code>
          </div>
          <div id="app-detail-result" class="check-item" style="display:none; margin-top:10px;" aria-live="polite"></div>
        </div>
        <div id="apps-catalog-grid" class="catalog-grid"><div class="skeleton" aria-hidden="true"><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i></div></div>
      </div>

        <details id="app-import-card" class="card">
          <summary><strong>Import your own app or Docker Compose</strong> <span class="hint">(paste a docker-compose.yml or JSON profile, reviewed before saving)</span></summary>
          <p class="hint" style="margin-top:0;">Paste a <code class="mono">docker-compose.yml</code> or PhoneCluster JSON manifest (max <strong>64 KB</strong>). Compose files convert automatically into hardened profiles (capabilities dropped, secrets turned into placeholders, Snap-safe mounts) and then run through Step 1 Security Review before saving to <code class="mono">apps/custom/</code>.</p>
          <div class="import-mode-bar" role="group" aria-label="Import format">
            <button id="btn-import-mode-compose" type="button" class="small" aria-pressed="false" onclick="setImportMode('compose')">Docker Compose YAML</button>
            <button id="btn-import-mode-json" type="button" class="small primary" aria-pressed="true" onclick="setImportMode('json')">PhoneCluster Profile JSON</button>
          </div>
          <div id="compose-import-opts" class="form-grid" style="display:none; margin-bottom:8px;">
            <div class="field">
              <label for="compose-service-name">Service name (only needed if file has multiple services)</label>
              <input id="compose-service-name" placeholder="Leave blank for single-service files" />
            </div>
            <div class="field">
              <label for="compose-app-name">Profile name (optional)</label>
              <input id="compose-app-name" placeholder="Defaults to service name" />
            </div>
            <div class="field">
              <label for="compose-category">Category</label>
              <select id="compose-category">
<!--APP_CATEGORY_OPTIONS-->
              </select>
            </div>
          </div>
          <div class="row" style="justify-content:space-between; margin-bottom:6px;">
            <label class="file-btn">
              Load .json / .yml File <input id="app-import-file" class="sr-only" type="file" accept=".json,.yml,.yaml" onchange="loadCustomProfileFile(this)" />
            </label>
            <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
              <input id="app-import-overwrite" type="checkbox" style="width:auto; padding:0;" /> Allow overwriting existing custom profile
            </label>
          </div>
          <label for="app-import-json" class="sr-only">Custom app profile JSON or Docker Compose YAML</label>
          <textarea id="app-import-json" style="min-height:130px;" oninput="onCustomProfileJsonInput()" placeholder='{"name": "my-service", "type": "app", "description": "Custom HTTP service", "preferred_tiers": [3, 2, 1], "min_ram_mb": 256, "ports": [{"internal": 8000, "expose": 8000, "proto": "tcp"}], "adapters": {"tier1_termux": {"start_cmd": "python3 -m http.server 8000"}}}'></textarea>
          <div class="row" style="margin-top:8px;">
            <button id="btn-convert-compose" type="button" class="small primary" style="display:none;" onclick="convertComposeInput()">Convert Compose → Profile JSON</button>
            <button id="btn-review-import" class="small primary" onclick="reviewCustomProfile()">Step 1: Security Review</button>
            <button id="btn-confirm-import" class="small" onclick="confirmImportProfile()" disabled>Step 2: Confirm &amp; Save Profile</button>
          </div>
          <div id="app-import-review-box" class="check-item" style="display:none; margin-top:8px;"></div>
        </details>
    </section>

    <!-- LOGS & LOGINS -->
    <section id="panel-logs" class="panel" role="tabpanel" aria-labelledby="tab-logs">
      <div id="logs-card" class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;">App logs &amp; logins</h2>
          <button class="small" onclick="loadLogsTab()">Refresh list</button>
        </div>
        <p class="hint" style="margin-top:0;">Logins are the passwords PhoneCluster generated for an app (the same as <code class="mono">pc apps credentials &lt;app&gt;</code>). Logs: <code class="mono">pc apps logs &lt;app&gt;</code>.</p>
        <div class="form-grid">
          <div class="field">
            <label for="logs-service">Deployed app</label>
            <select id="logs-service"><option value="">Log in to list apps</option></select>
          </div>
          <div class="field">
            <label for="logs-tail">Lines</label>
            <select id="logs-tail">
              <option value="100">Last 100</option>
              <option value="200" selected>Last 200</option>
              <option value="500">Last 500</option>
              <option value="1000">Last 1000</option>
            </select>
          </div>
        </div>
        <div class="row">
          <button class="small primary" onclick="showSelectedAppLogs()">Show logs</button>
          <button class="small" onclick="showSelectedAppLogins()">Show logins</button>
        </div>
      <div id="app-logs-box" style="margin-top:10px;">
        <div class="row" style="justify-content:space-between; margin-bottom:4px; gap:8px;">
          <strong id="app-logs-title">Pick an app above</strong>
          <div class="row" style="margin:0; gap:6px;">
            <label class="sr-only" for="app-logs-search">Filter app log lines</label>
            <input id="app-logs-search" type="search" placeholder="Filter lines..." style="padding:4px 8px; font-size:0.82rem; min-width:130px;" oninput="renderAppLogView()" />
            <button id="btn-app-logs-refresh" class="small" onclick="refreshCurrentAppLogs()" hidden>Refresh</button>
            <button id="btn-app-logs-wrap" class="small" aria-pressed="true" onclick="toggleLogWrap('app-logs-viewer', this)">Wrap</button>
            <button id="btn-copy-app-logs" class="small" onclick="copyEl('app-logs-viewer')">Copy</button>
            <button id="btn-app-logs-dl" class="small" onclick="downloadAppLogs()" hidden>Download</button>
            <button class="small ghost" onclick="closeAppLogs()">Close</button>
          </div>
        </div>
        <div id="app-logins-list"></div>
        <pre id="app-logs-viewer" class="code log-box"></pre>
      </div>
      </div>

      <div id="cluster-logs-card" class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px; gap:8px;">
          <h2 style="margin:0;">Cluster log stream</h2>
          <span id="ops-log-status" class="pill neutral">Idle</span>
        </div>
        <p class="hint" style="margin-top:0;">Merged, time-sorted logs from every phone and app (<code class="mono">pc logs</code>).</p>
        <datalist id="ops-log-nodes-list"></datalist>
        <datalist id="ops-log-apps-list"></datalist>
        <div class="form-grid" style="margin-bottom:10px;">
          <div class="field">
            <label for="ops-log-node">Log Filter: Node ID (optional)</label>
            <input id="ops-log-node" type="text" list="ops-log-nodes-list" placeholder="All nodes" onkeydown="if(event.key==='Enter'){event.preventDefault();loadRecentClusterLogs();}" />
          </div>
          <div class="field">
            <label for="ops-log-app">Log Filter: App or Stack (optional)</label>
            <input id="ops-log-app" type="text" list="ops-log-apps-list" placeholder="All apps" onkeydown="if(event.key==='Enter'){event.preventDefault();loadRecentClusterLogs();}" />
          </div>
          <div class="field">
            <label for="ops-log-level">Minimum Log Level</label>
            <select id="ops-log-level">
              <option value="">All levels</option>
              <option value="info">info+</option>
              <option value="warn">warn+</option>
              <option value="error">error</option>
            </select>
          </div>
          <div class="field">
            <label for="ops-log-search">Search output (press /)</label>
            <input id="ops-log-search" type="search" placeholder="Filter shown lines..." oninput="renderClusterLogLines()" />
          </div>
        </div>
        <div class="row" style="margin-bottom:10px;">
          <button id="btn-logs-recent" class="small" onclick="loadRecentClusterLogs()">Fetch Recent Logs</button>
          <button id="btn-logs-stream" class="primary small" onclick="toggleClusterLogStream()">Start Live Stream</button>
          <button id="btn-ops-log-pause" class="small" aria-pressed="false" onclick="toggleClusterLogPause()" hidden>Pause</button>
          <button id="btn-ops-log-wrap" class="small" aria-pressed="true" onclick="toggleLogWrap('ops-live-logs-box', this)">Wrap</button>
          <button id="btn-ops-log-copy" class="small" onclick="copyClusterLogs()">Copy</button>
          <button id="btn-ops-log-dl" class="small" onclick="downloadClusterLogs()">Download .log</button>
          <button id="btn-ops-log-clear" class="small ghost" onclick="clearClusterLogs()">Clear</button>
        </div>
        <pre id="ops-live-logs-box" class="code log-box">Click "Fetch Recent Logs" or "Start Live Stream" to view merged cluster logs.</pre>
      </div>
    </section>

    <!-- SETTINGS -->
    <section id="panel-settings" class="panel" role="tabpanel" aria-labelledby="tab-settings">
      <div class="col-grid">
        <div id="login-card" class="card">
          <div class="row" style="justify-content:space-between; margin-bottom:6px;">
            <h2 style="margin:0;">Dashboard login</h2>
            <span id="login-status-pill" class="pill neutral">Checking...</span>
          </div>
          <p id="login-status-text" class="hint" style="margin-top:0;">Checking whether login is required...</p>
          <ul class="plain-list">
            <li><strong>Changes</strong> (deploying, terminal, settings) always need the dashboard token.</li>
            <li><strong>With login ON</strong> every page needs the token too, and the auto-update, backup, power and HTTPS-hostname controls unlock.</li>
            <li>The token is the cluster <code class="mono">auth_token</code>. Keep it secret.</li>
          </ul>
          <div class="row" style="margin:10px 0;">
            <button id="btn-login-on" class="small primary" onclick="setDashboardLogin(true)">Turn login on</button>
            <button id="btn-login-off" class="small danger" onclick="setDashboardLogin(false)">Turn login off</button>
          </div>
          <p id="login-forced-note" class="hint" hidden>This dashboard was started with <code class="mono">--require-auth</code>, so login stays on until it is restarted without it.</p>
          <h3 style="margin:12px 0 6px;">From the Master's terminal</h3>
          <pre class="code cmd-list">pc dashboard-login on      # turn login on
pc dashboard-login show    # print the token
pc dashboard-login rotate  # make a new token
pc dashboard-login status  # check</pre>
        </div>
        <div id="app-install-card" class="card">
          <div class="row" style="justify-content:space-between; margin-bottom:6px;">
            <h2 style="margin:0;">Phone app</h2>
            <span id="app-install-pill" class="pill neutral">Checking...</span>
          </div>
          <p class="hint" style="margin-top:0;">Put the dashboard on your phone's home screen. It opens in its own window, its icon shows a badge when something needs attention, and a long press on the icon jumps straight to Apps, Deploy, Logs or Remote access.</p>
          <div id="app-install-body" class="hint"></div>
          <div class="row" style="margin:10px 0 0 0;">
            <button id="btn-app-install" class="small primary" onclick="installDashboardApp()" hidden>Install the app</button>
          </div>
        </div>
        <div id="notify-card" class="card">
          <div class="row" style="justify-content:space-between; margin-bottom:6px;">
            <h2 style="margin:0;">Notify my phone</h2>
            <span id="notify-pill" class="pill neutral">Checking...</span>
          </div>
          <p class="hint" style="margin-top:0;">Get the cluster's alerts on your lock screen, even with the dashboard closed: a phone going offline, a failed backup, an app moved by failover, battery or update trouble. Uses the free <strong>ntfy</strong> app (Android and iPhone).</p>
          <div id="notify-body" class="hint">Log in to set up notifications.</div>
        </div>
        <div id="appearance-card" class="card">
          <h2>Appearance</h2>
          <div class="form-grid">
            <div class="field">
              <label for="theme-select">Color theme</label>
              <select id="theme-select" aria-label="Color theme">
                <option value="dark">Night (dark)</option>
                <option value="light">Daylight (light)</option>
                <option value="contrast">High Contrast</option>
              </select>
            </div>
            <div class="field">
              <label for="scale-select">Text size</label>
              <select id="scale-select" aria-label="Text size">
                <option value="normal">Normal</option>
                <option value="large">Large</option>
                <option value="xl">Extra large</option>
              </select>
            </div>
          </div>
          <fieldset class="lcd-pick" id="lcd-pick"><legend>Screen backlight</legend><div></div></fieldset>
          <div class="row" style="margin:0;">
            <button class="small ghost" onclick="showSetupChecklist()">Show the setup checklist</button>
            <button id="btn-setup-reload-cfg" class="small ghost" onclick="reloadConfigFromDisk()" title="Reload cluster.json if edited via CLI">🔄 Reload config from disk</button>
          </div>
        </div>
      </div>
      <div class="card">
        <h2 data-jump="Heat &amp; battery">Heat &amp; battery safety</h2>
        <p class="hint">Adjust automatic overheat throttling, heavy-app auto-pause limits, and unrooted smart-plug / Home Assistant webhook alerts.</p>
        <div id="thermal-lipo-warn" class="banner warn hidden" role="status" aria-live="polite" style="margin-bottom:10px;">
          <div><strong>Li-Po Battery Warning:</strong> <span id="thermal-lipo-warn-text"></span></div>
        </div>
        <div class="form-grid">
          <div class="field"><label for="set-max-temp">Block New Jobs At (°C)</label><input id="set-max-temp" type="number" step="0.5" value="40.0" /></div>
          <div class="field"><label for="set-res-temp">Resume Jobs/Apps At (°C)</label><input id="set-res-temp" type="number" step="0.5" value="37.0" /></div>
          <div class="field"><label for="set-pause-temp">Auto-Pause Heavy Apps At (°C)</label><input id="set-pause-temp" type="number" step="0.5" value="45.0" /></div>
          <div class="field"><label for="set-bat-low">Charge On Below (%)</label><input id="set-bat-low" type="number" min="10" max="80" value="45" /></div>
          <div class="field"><label for="set-bat-high">Cut Charge Above (%)</label><input id="set-bat-high" type="number" min="40" max="95" value="60" /></div>
        </div>
        <div class="field" style="margin-bottom:10px;">
          <label for="set-webhook">Battery Webhook URL (Home Assistant / ntfy.sh / smart plug)</label>
          <input id="set-webhook" type="url" placeholder="http://192.168.1.201:8123/api/webhook/phonecluster_battery" />
        </div>
        <div class="row">
          <button class="small primary" onclick="saveSafetySettings()">Save Safety Settings</button>
          <button class="small" onclick="testSafetyWebhook()">Send Test Webhook</button>
          <button class="small" onclick="loadThermalControls()">Refresh Thermal Overrides</button>
        </div>

        <h3 style="margin:14px 0 6px;">Per-Phone Thermal Overrides (Live Worker Sync)</h3>
        <p class="hint" style="margin-top:0;">Override block/resume/auto-pause thresholds for individual phones (e.g. passively cooled phone vs. fan-cooled phone) and push live via <code class="mono">POST /config/thermal</code>.</p>
        <div id="thermal-nodes-table" class="hint">Log in (top of the page) to configure per-phone thermal limits.</div>

      </div>

      <div id="autoupdate-card" class="card">
        <div class="row" style="justify-content:space-between; align-items:center; margin-bottom:6px;">
          <div>
            <h2 style="margin:0;">Updates &amp; backups</h2>
            <p class="hint" style="margin:2px 0 0;">Opt-in, signed-tag canary updates with automatic pre-update snapshots across <strong>Master</strong>, <strong>Worker / Slave</strong>, <strong>Both</strong>, or a <strong>Storage Node</strong> — active apps (<code class="mono">homestack</code>, <code class="mono">apps/custom/</code>, volumes, TLS keys) are never deleted or overwritten.</p>
          </div>
          <div class="row" style="margin:0;">
            <span id="au-mode-pill" class="pill neutral">DISABLED</span>
            <button class="small" onclick="loadAutoUpdateSection()">Refresh Vault</button>
          </div>
        </div>

        <div id="au-auth-lockout-banner" class="banner warn hidden" role="alert" aria-live="polite" style="margin-bottom:10px;">
          <div><strong>Mutating Auto-Update &amp; Backup Controls Locked (HTTP 403):</strong> Turn on dashboard login (<code class="mono">pc dashboard-login on</code>, or Settings → Dashboard login) to modify auto-update settings, run updates, create snapshots, or restore backups from the Web UI. Read-only status and path probing remain available.</div>
        </div>

        <div id="au-status-chips" class="chips" style="margin-bottom:10px;"></div>

        <h3 style="margin:8px 0 6px;">Zero-Trust Canary Policy</h3>
        <div class="form-grid" style="margin-bottom:8px; grid-template-columns:repeat(auto-fit, minmax(230px, 1fr)); align-items:end;">
          <div class="field">
            <label for="au-enabled">Unattended Auto-Updates</label>
            <select id="au-enabled">
              <option value="false">OFF — Manual Only (Default)</option>
              <option value="true">ON — Signed Semver Tags Only (vX.Y.Z)</option>
            </select>
          </div>
          <div class="field">
            <label for="au-schedule">Schedule</label>
            <select id="au-schedule">
              <option value="daily">Daily</option>
              <option value="hourly">Hourly</option>
              <option value="weekly">Weekly</option>
              <option value="manual">Manual Only</option>
            </select>
          </div>
          <div class="field">
            <label for="au-window">Maintenance Window (<code class="mono">HH:MM-HH:MM</code>)</label>
            <input id="au-window" placeholder="02:00-05:00 (blank = anytime)" />
          </div>
          <div class="field">
            <label for="au-canary-node">Canary Worker Node</label>
            <select id="au-canary-node">
              <option value="">Auto (First Online Pinned Worker)</option>
            </select>
          </div>
          <div class="field">
            <label for="au-signers-file">OpenSSH <code class="mono">allowed_signers</code> File (outside repo)</label>
            <input id="au-signers-file" placeholder="/etc/phonecluster/allowed_signers (blank = GPG)" />
          </div>
          <div class="field">
            <label for="au-health-timeout">Worker Health Timeout (sec)</label>
            <input id="au-health-timeout" type="number" min="10" max="600" value="45" />
          </div>
        </div>

        <div class="row" style="margin-bottom:10px;">
          <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
            <input id="au-signed-tags" type="checkbox" checked style="width:auto; padding:0;" /> Require cryptographic tag signatures (Zero-Trust)
          </label>
          <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
            <input id="au-defer-jobs" type="checkbox" checked style="width:auto; padding:0;" /> Defer if active cluster jobs are running
          </label>
          <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
            <input id="au-verify-profiles" type="checkbox" checked style="width:auto; padding:0;" /> Verify running profiles (<code class="mono">/services</code>) after reload
          </label>
          <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
            <input id="au-rollback-fail" type="checkbox" checked style="width:auto; padding:0;" /> Auto-rollback Master &amp; Workers on canary failure
          </label>
        </div>

        <h3 style="margin:12px 0 6px;">Profile Backup Save Location (Master / Worker / Both / Storage Node)</h3>
        <div class="form-grid" style="margin-bottom:8px; grid-template-columns:repeat(auto-fit, minmax(230px, 1fr)); align-items:end;">
          <div class="field">
            <label for="au-backup-target">Profile Save Location</label>
            <select id="au-backup-target" onchange="onAuBackupTargetChange()">
              <option value="both">Both Master &amp; Workers (Recommended)</option>
              <option value="master">Master Only (Centralized)</option>
              <option value="worker">Worker / Slave Local Storage Only</option>
              <option value="storage_node">Dedicated Storage Node</option>
            </select>
          </div>
          <div id="au-master-dir-wrap" class="field">
            <label for="au-master-dir">Master Backup Directory</label>
            <input id="au-master-dir" placeholder="~/.phonecluster/backups" />
          </div>
          <div id="au-worker-dir-wrap" class="field">
            <label for="au-worker-dir">Worker / Slave Backup Directory</label>
            <input id="au-worker-dir" placeholder="~/.phonecluster/backups" />
          </div>
          <div id="au-storage-node-wrap" class="field" style="display:none;">
            <label for="au-storage-node">Dedicated Storage Node</label>
            <select id="au-storage-node">
              <option value="">Select storage worker...</option>
            </select>
          </div>
          <div class="field">
            <label for="au-probe-node">Worker for Path Probe (optional)</label>
            <select id="au-probe-node">
              <option value="">Master Host (Local)</option>
            </select>
          </div>
          <div class="field">
            <label for="au-keep-backups">Keep Last N Snapshots</label>
            <input id="au-keep-backups" type="number" min="1" max="100" value="7" />
          </div>
          <div class="field">
            <label for="au-min-disk-mb">Min Free Disk Space (MB)</label>
            <input id="au-min-disk-mb" type="number" min="32" max="102400" value="256" />
          </div>
          <div class="field">
            <label for="au-max-app-mb">Max App Data Per Backup (MB)</label>
            <input id="au-max-app-mb" type="number" min="1" max="16384" value="256" />
          </div>
        </div>

        <div class="row" style="margin-bottom:8px;">
          <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
            <input id="au-backup-appdata" type="checkbox" checked style="width:auto; padding:0;" /> Include persistent app data volumes (<code class="mono">docker-data</code> / service configs)
          </label>
        </div>

        <div class="row" style="margin-bottom:10px;">
          <button id="btn-au-probe-master" class="small" onclick="probeAuBackupPath('master')">Test Master Path &amp; Free Space</button>
          <button id="btn-au-probe-worker" class="small" onclick="probeAuBackupPath('worker')">Test Worker Path &amp; Free Space</button>
        </div>
        <div id="au-probe-feedback" class="check-item" style="display:none; margin-bottom:10px;" aria-live="polite"></div>

        <div class="row" style="margin-bottom:10px;">
          <button id="btn-au-save" class="primary small" onclick="saveAutoUpdateConfig()">Save Auto-Update &amp; Backup Settings</button>
          <button id="btn-au-snapshot" class="small" onclick="createProfileSnapshotNow()">Create Profile Snapshot Now</button>
          <button id="btn-au-dryrun" class="small" onclick="runAutoUpdateUi(true)">Check / Dry-Run Update</button>
          <button id="btn-au-run" class="small" onclick="runAutoUpdateUi(false)">Run Canary Update Now</button>
          <button id="btn-au-rollback" class="small danger" onclick="rollbackAutoUpdateUi()">Rollback Previous Version</button>
          <span id="au-unsaved-pill" class="pill warn" style="display:none">Unsaved edits</span>
        </div>

        <div id="au-run-output" class="check-item" style="display:none; margin-bottom:10px;" aria-live="polite"></div>
        <div id="au-alerts-box" style="margin-bottom:10px;"></div>

        <h3 style="margin:10px 0 6px;">Recorded Profile Vault Snapshots</h3>
        <div id="au-snapshots-table" class="hint">Log in (top of the page) to inspect Auto-Update status and Profile Backup Vault snapshots.</div>
      </div>
    </section>

    <!-- TAB 2: INTERACTIVE MULTI-NODE WEB TERMINAL -->
    <section id="panel-terminal" class="panel" role="tabpanel" aria-labelledby="tab-terminal">
      <div class="term-window">
        <div class="term-titlebar">
          <div class="row" style="margin:0;">
            <label for="term-target" class="sr-only">Terminal target phone</label>
            <select id="term-target" onchange="onTermTargetChange()" aria-label="Terminal target phone or tier">
              <option value="auto">⚡ Auto-Route by Workload (Smart Tier)</option>
              <option value="tier:1">Tier 1 · Termux Compute &amp; AI</option>
              <option value="tier:2">Tier 2 · Debian 13 Services</option>
              <option value="tier:3">Tier 3 · Docker &amp; Containers</option>
              <option value="best">Best Coolest Phone (Any Tier)</option>
              <option value="all">ALL READY PHONES (Broadcast)</option>
            </select>
            <span id="term-cwd-pill" class="pill neutral mono">~</span>
            <span id="term-status-pill" class="pill neutral">Smart Routing</span>
          </div>
          <div class="row" style="margin:0;">
            <button id="btn-term-cancel" class="small danger" onclick="cancelActiveTermJob()" title="Cancel the running command on a specifically selected phone" disabled>Cancel command</button>
            <button class="small" onclick="copyTermLog()">Copy Log</button>
            <button class="small" onclick="clearTerminal()">Clear</button>
            <button class="small" onclick="downloadTermLog()">Save Log</button>
          </div>
        </div>
        <div id="term-screen" class="term-screen" aria-live="polite" onclick="onTermScreenClick()"><div class="term-entry"><span class="term-cmd-line">PhoneCluster Unified Terminal (Auto-Routing Across Tiers)</span><div class="hint" style="color:var(--term-muted);">In Auto-Route mode, commands are automatically routed to the right tier (Docker → Tier 3, Debian services/MQTT → Tier 2, compute/AI → Tier 1) with live <code class="mono">$PHONECLUSTER_*</code> cross-tier service env vars injected.</div></div></div>
        <div class="term-input-bar">
          <span id="term-prompt" class="term-prompt-label mono">auto:~ $</span>
          <label class="sr-only" for="term-input">Terminal command input</label>
          <input id="term-input" type="text" autocomplete="off" spellcheck="false" placeholder="Type any command (docker ps, mosquitto_pub, python3 ..., uname -a)..." />
          <button id="btn-term-run" class="small primary" onclick="submitTerminalCommand()">Run</button>
        </div>
      </div>
      <div class="chips" style="margin-top:10px;" aria-label="Quick terminal commands">
        <span class="hint" style="margin:0 4px 0 0;">Quick commands:</span>
        <button class="small" onclick="runTermPreset('uname -a && nproc')">System Info</button>
        <button class="small" onclick="runTermPreset('env | grep ^PHONECLUSTER_ | sort')">Cross-Tier Env</button>
        <button class="small" onclick="runTermPreset('docker ps 2>&1')">Docker Status (Tier 3)</button>
        <button class="small" onclick="runTermPreset('df -h ~')">Disk Space</button>
        <button class="small" onclick="runTermPreset('uptime && head -n 5 /proc/meminfo')">Load &amp; RAM</button>
        <button class="small" onclick="runTermPreset('cat /sys/class/power_supply/battery/capacity /sys/class/power_supply/battery/temp 2>/dev/null || termux-battery-status 2>/dev/null || echo No battery sysfs')">Battery &amp; Temp</button>
        <button class="small" onclick="runTermPreset('ip -br a 2>/dev/null || ifconfig')">Network IPs</button>
        <button class="small" onclick="runTermPreset('ps -eo pid,pcpu,pmem,comm --sort=-pcpu 2>/dev/null | head -n 12 || ps | head -n 12')">Top Processes</button>
      </div>
    </section>

    <!-- TAB 3: PARALLEL BATCH & CROSS-TIER PIPELINES -->
    <section id="panel-jobs" class="panel" role="tabpanel" aria-labelledby="tab-jobs">
      <div class="card">
        <h2>Run a command on many phones at once</h2>
        <div class="row">
          <label for="map-mode">Mode:</label>
          <select id="map-mode" onchange="toggleMapMode()">
            <option value="commands">Shell Command List (1 per line)</option>
            <option value="script">Ship &amp; Run Script + Arguments</option>
          </select>
          <label for="map-target">Target Tier/Pool:</label>
          <select id="map-target" aria-label="Batch target tier or pool">
            <option value="auto">⚡ Auto-Route Each Job</option>
            <option value="tier:1">Tier 1 · Termux Compute</option>
            <option value="tier:2">Tier 2 · Debian 13 Services</option>
            <option value="tier:3">Tier 3 · Docker / Containers</option>
            <option value="all">All Ready Phones (Any Tier)</option>
          </select>
          <label class="sr-only" for="map-template">Load sample template</label>
          <select id="map-template" onchange="applyMapTemplate(this.value)" aria-label="Load sample template">
            <option value="">Templates...</option>
            <option value="mixed">Mixed Multi-Tier Auto-Route</option>
            <option value="primes">Prime Benchmark (Python)</option>
            <option value="audit">Hardware Audit (Shell)</option>
            <option value="squares">Quick Square Test (Python)</option>
            <option value="pid_tuning">Mechatronics · PID Motor Tuning Sweep</option>
            <option value="enclosure_sim">Print Farm · Enclosure Thermal &amp; VOC Purge</option>
            <option value="tmr_reliability">FRI UNIZA · 2oo3 TMR Reliability Monte Carlo</option>
            <option value="solar_sweep">Electrical · Solar + Battery Microgrid Sweep</option>
          </select>
        </div>

        <div id="map-commands-box">
          <div class="row" style="justify-content:space-between; margin-bottom:4px;">
            <label for="map-commands" class="hint" style="margin:0;">Commands (one per line · Ctrl+Enter to run):</label>
            <label class="file-btn">
              Load .txt <input type="file" accept=".txt,.sh" class="sr-only" onchange="loadFileInto(this, 'map-commands')" />
            </label>
          </div>
          <textarea id="map-commands">echo "Job 1 on $PHONECLUSTER_NODE_ID"
echo "Job 2 on $PHONECLUSTER_NODE_ID"
echo "Job 3 on $PHONECLUSTER_NODE_ID"
echo "Job 4 on $PHONECLUSTER_NODE_ID"</textarea>
        </div>

        <div id="map-script-box" style="display:none">
          <div class="row" style="justify-content:space-between;">
            <div>
              <label for="map-interp">Interpreter:</label>
              <select id="map-interp">
                <option value="python3">python3</option>
                <option value="bash">bash</option>
                <option value="sh">sh</option>
              </select>
            </div>
            <label class="small" style="cursor:pointer; border:1px solid var(--border); border-radius:6px; padding:4px 8px;">
              Upload Script <input type="file" accept=".py,.sh,.bash" class="sr-only" onchange="loadFileInto(this, 'map-script')" />
            </label>
          </div>
          <label for="map-script" class="hint">Script source (automatically shipped to every ready phone):</label>
          <textarea id="map-script">import os, sys
n = int(sys.argv[1])
print(f"node={os.environ.get('PHONECLUSTER_NODE_ID')} square({n})={n*n}")</textarea>
          <label for="map-args" class="hint">Arguments list (one parallel job per line):</label>
          <textarea id="map-args" style="min-height:80px">10
20
30
40</textarea>
        </div>

        <div class="row" style="margin-top:10px;">
          <button id="btn-run-map" class="primary" onclick="runParallelMap()">Run Batch Across Cluster</button>
          <span id="map-job-count" class="pill neutral mono">4 jobs</span>
          <button class="small" onclick="copyEl('map-out')">Copy Output</button>
          <button id="btn-dl-map" class="small" onclick="downloadLastMapJson()" disabled>Download JSON</button>
        </div>
        <div id="map-summary-chips" class="chips"></div>
        <div id="map-filter-bar" class="row" style="display:none; margin-top:8px; margin-bottom:4px;">
          <span class="hint" style="margin:0;">Filter output:</span>
          <button id="btn-map-f-all" class="small primary" onclick="setMapOutFilter('all')">All</button>
          <button id="btn-map-f-fail" class="small" onclick="setMapOutFilter('fail')">Failed &amp; Unknown</button>
          <button id="btn-map-f-ok" class="small" onclick="setMapOutFilter('ok')">OK Only</button>
        </div>
        <pre id="map-out" class="code" aria-live="polite">Batch results will appear here.</pre>
      </div>

      <div class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;">Pipelines: chain steps across phones</h2>
          <div class="row" style="margin:0;">
            <label class="file-btn">
              Import .json <input id="pipe-import" type="file" accept=".json" class="sr-only" onchange="importPipeJsonFile(this)" />
            </label>
            <button id="pipe-export" class="small" onclick="downloadPipeJson()">Export .json</button>
            <button class="small ghost" id="btn-toggle-pipe-json" aria-controls="pipe-json-drawer" aria-expanded="false" onclick="togglePipeJsonDrawer()">Advanced JSON</button>
          </div>
        </div>
        <p class="hint" style="margin-top:0;">Build a multi-step workflow across <strong>Tier 1 (Termux)</strong> → <strong>Tier 2 (Debian Services)</strong> → <strong>Tier 3 (Docker)</strong>. Each step automatically gets the previous step's output (<code class="mono">$PHONECLUSTER_PREV_STDOUT</code>) and every live cluster service URL.</p>

        <fieldset id="pipe-visual-controls" aria-label="Visual pipeline editor" style="border:0; padding:0; margin:0; min-width:0;">
        <div class="row">
          <label for="pipe-template">Starter Templates:</label>
          <select id="pipe-template" onchange="applyPipeTemplate(this.value)" aria-label="Cross-tier pipeline template">
            <option value="">Load a starter workflow...</option>
            <option value="tiers">Tier 1 Compute → Tier 2 Debian Services → Tier 3 Docker</option>
            <option value="mqtt">Tier 1 AI / Metric → Tier 2 Authenticated Mosquitto MQTT</option>
            <option value="printfarm">Print Farm · Fleet &amp; Air-Quality Audit → MQTT</option>
            <option value="mechatronics">Mechatronics · Vibration FFT Shaper → PLC / MQTT</option>
            <option value="embedded">Embedded / FRI · DSP Filter &amp; CAN-Bus ECU Check</option>
            <option value="security_tls">Security · Worker TLS Certs &amp; Listening Ports Audit</option>
            <option value="mesh">Inspect Live Cross-Tier Service Mesh</option>
            <option value="health">Quick Check Across All Ready Phones</option>
          </select>
          <button class="small" onclick="addPipeStep()">+ Add Step</button>
          <button id="btn-run-pipe" class="primary" onclick="runCrossTierPipeline()">▶ Run Cross-Tier Pipeline</button>
        </div>

        <div id="pipe-flow" class="pipe-flow" aria-label="Visual pipeline flow preview"></div>
        <div id="pipe-steps-list"></div>
        </fieldset>

        <div id="pipe-json-drawer" style="display:none; margin-top:10px; padding-top:10px; border-top:1px dashed var(--border);">
          <div class="row" style="justify-content:space-between; margin-bottom:4px;">
            <label for="pipe-json" class="hint" style="margin:0;">Pipeline JSON draft. Apply edits to enable the visual controls.</label>
            <button class="small primary" onclick="applyPipeJsonFromDrawer()">Apply JSON to Visual Steps</button>
          </div>
          <textarea id="pipe-json" style="min-height:140px"></textarea>
        </div>

        <h3 id="pipe-result-heading" hidden>Last submitted pipeline</h3>
        <div id="pipe-summary-chips" class="chips"></div>
        <div id="pipe-results-cards" aria-live="polite"></div>
        <details id="pipe-details" hidden><summary>Full result JSON</summary><pre id="pipe-out" class="code"></pre></details>
      </div>
    </section>

    <!-- TAB 4: WORKLOADS & CROSS-TIER SERVICE MESH -->
    <section id="panel-workloads" class="panel" role="tabpanel" aria-labelledby="tab-workloads">
      <div class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:8px;">
          <h2 style="margin:0;" data-jump="Services">Services running on the phones</h2>
          <button class="small primary" onclick="loadWorkloads()">Rescan Services</button>
        </div>
        <p class="hint" style="margin-top:0;">Every tier sees every other tier's live services automatically — zero hardcoded IPs. Click <strong>Test</strong> to verify live reachability from your Master, or register extra custom apps below.</p>

        <div id="mesh-tier-diagram" class="mesh-diagram" aria-label="Cross-tier architecture overview"></div>
        <div id="mesh-services-table" class="hint" style="margin-bottom:12px;">Scanning cluster services...</div>

        <div class="tier-edit-box" style="margin-bottom:14px;">
          <strong style="font-size:0.9rem;">+ Register Custom Service in Mesh (optional)</strong>
          <p class="hint" style="margin:2px 0 8px;">Add any extra app (e.g. <code class="mono">portainer</code>, <code class="mono">jellyfin</code>, <code class="mono">ollama</code>) — it is immediately injected as <code class="mono">$PHONECLUSTER_SVC_&lt;NAME&gt;</code> into every job and added to <code class="mono">.cluster</code> DNS hosts.</p>
          <div class="form-grid" style="margin-bottom:6px;">
            <div class="field"><label for="custom-svc-name">Service Name</label><input id="custom-svc-name" placeholder="portainer" /></div>
            <div class="field"><label for="custom-svc-url">Endpoint URL</label><input id="custom-svc-url" placeholder="http://192.168.1.206:9000" /></div>
          </div>
          <button class="small primary" onclick="addCustomService()">+ Add to Service Mesh</button>
        </div>

        <div class="col-grid">
          <div>
            <div class="row" style="justify-content:space-between; margin-bottom:4px;">
              <strong>Auto-Injected Cross-Tier Env Vars</strong>
              <button class="small" onclick="copyEl('mesh-env-code')">Copy .env</button>
            </div>
            <pre id="mesh-env-code" class="code">Loading...</pre>
          </div>
          <div>
            <div class="row" style="justify-content:space-between; margin-bottom:4px;">
              <strong>Friendly .cluster DNS Rewrites (AdGuard / /etc/hosts)</strong>
              <button class="small" onclick="copyEl('mesh-hosts-code')">Copy Hosts</button>
            </div>
            <pre id="mesh-hosts-code" class="code">Loading...</pre>
          </div>
        </div>
      </div>

      <div class="col-grid">
        <div class="card">
          <h2 data-jump="distcc">Compile faster with the phones (distcc)</h2>
          <p class="hint">Spread C/C++ builds across all healthy ARM64 cores.</p>
          <div class="row">
            <input id="distcc-cidr" type="text" value="192.168.1.0/24" aria-label="Allowed LAN subnet" style="width:165px" oninput="this.dataset.edited='user'" />
            <button class="small primary" onclick="workloadAction('distcc-start')">Start All</button>
            <button class="small danger" onclick="workloadAction('distcc-stop')">Stop All</button>
            <button class="small" onclick="copyEl('wl-distcc')">Copy Export</button>
          </div>
          <pre id="wl-distcc" class="code">Loading...</pre>
        </div>

        <div class="card">
          <h2 data-jump="Local AI">Local AI across the phones (llama.cpp)</h2>
          <p class="hint">Pool phone RAM via RPC, or use Parallel Batch to run compact 1.5B–3B models per phone.</p>
          <div class="row">
            <button class="small primary" onclick="workloadAction('llama-rpc-start')">Start RPC Workers</button>
            <button class="small danger" onclick="workloadAction('llama-rpc-stop')">Stop All</button>
            <button class="small" onclick="copyEl('wl-llama')">Copy Flag</button>
          </div>
          <pre id="wl-llama" class="code">Loading...</pre>
        </div>

        <div class="card">
          <h2>OpenMPI hostfile</h2>
          <div class="row">
            <button class="small" onclick="copyEl('wl-mpi')">Copy Hostfile</button>
          </div>
          <pre id="wl-mpi" class="code">Loading...</pre>
        </div>

        <div class="card">
          <h2 data-jump="Home Assistant">Home Assistant, Ubuntu Touch &amp; Snap Docker</h2>
          <div id="wl-services" class="hint">Checking cluster services...</div>
          <div class="row" style="margin-top:8px;">
            <button class="small primary" onclick="workloadAction('docker-status')">Check Docker Containers</button>
            <button class="small" onclick="workloadAction('docker-swarm-init')">Init 2-Phone Docker Swarm</button>
          </div>
          <div id="wl-action-summary" class="wl-summary-box" style="display:none"></div>
          <pre id="wl-action-out" class="code" style="display:none"></pre>
        </div>
      </div>
    </section>

    <!-- TAB 5: NETWORK & PI GUARD (MASTER/WORKER HARDENING, ADGUARD HOME, WATCHGUARD PROXY) -->
    <section id="panel-network" class="panel" role="tabpanel" aria-labelledby="tab-network">
      <div class="card" id="remote-card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;">Remote access</h2>
          <button class="small" onclick="loadRemotePanel()">Refresh</button>
        </div>
        <p class="hint" style="margin-top:0;">Reach this dashboard and your exposed apps from outside home, without opening them to the internet. Devices on the VPN reach only the Master, never the phones directly. Terminal: <code class="mono">pc remote status</code>.</p>
        <div id="remote-chips" class="row" style="margin:0 0 8px 0;"></div>
        <div id="remote-body" class="hint">Log in to see remote access.</div>
        <div id="remote-new-device" style="display:none; margin-top:10px; border:1px solid var(--border); border-radius:10px; padding:12px;"></div>
      </div>
      <div class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;">Network &amp; security</h2>
          <button class="small primary" onclick="loadNetworkCenter()">Check again</button>
        </div>
        <div id="net-hero-chips" class="chips" style="margin-bottom:10px;">
          <span class="pill neutral">Scanning Master controller &amp; cluster security posture...</span>
        </div>
        <p class="hint" style="margin:0 0 8px;">How locked down should the cluster be? Pick one; you can switch back any time.</p>
        <div class="profile-grid">
          <button type="button" id="btn-prof-standard" class="profile-btn" onclick="applySecurityProfile('standard')">
            <strong>🟢 Home Wi-Fi (default)</strong>
            <span>Phones talk directly on your home network. The easiest choice on a Wi-Fi you trust.</span>
          </button>
          <button type="button" id="btn-prof-airgap_workers" class="profile-btn" onclick="applySecurityProfile('airgap_workers')">
            <strong>🛡️ Keep old phones off the internet</strong>
            <span>Recommended for phones that no longer get security updates. Phones reach only approved sites, through the Master. Block their internet on your router too.</span>
          </button>
          <button type="button" id="btn-prof-lockdown" class="profile-btn" onclick="applySecurityProfile('lockdown')">
            <strong>🔒 Strictest</strong>
            <span>No internet for the phones at all, dashboard login needed even to look, and phones accept commands only from the Master.</span>
          </button>
        </div>
      </div>

      <div class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:8px;">
          <h2 style="margin:0;" data-jump="Open ports">What each phone exposes</h2>
          <button class="small primary" onclick="checkWanIsolation()">Check phones can't reach the internet</button>
        </div>
        <p class="hint" style="margin-top:0;">For each phone: does it have its own login token, does it accept commands only from the Master, and does it have unexpected open ports? <strong>Quarantine</strong> cuts a suspicious phone off with one click.</p>
        <div id="net-nodes-table" class="hint">Loading cluster network posture...</div>
        <div id="gw-isolation-box" class="hint" style="margin-top:10px;"></div>
      </div>

      <details class="card adv-group" id="net-advanced">
        <summary><strong>Advanced network tools</strong> <span class="hint">internet filter for phones, AdGuard Home, firewall rules, USB hub networking, USB + Wi-Fi failover, USB watchdog</span></summary>
      <div class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;" data-jump="Internet filter">Internet filter for phones (Network Guard)</h2>
          <div class="row" style="margin:0;">
            <span id="gw-status-pill" class="pill neutral">OFF (Direct LAN)</span>
            <button class="small" onclick="loadGatewayStatus()">Refresh Log</button>
          </div>
        </div>
        <p class="hint" style="margin-top:0;"><strong>Optional (OFF by default):</strong> Block direct internet (WAN) on your router for old unrooted worker phones, then route approved package/API traffic through your updated Master phone or Raspberry Pi Zero 2 W.</p>
        <div class="chips" id="gw-stats-chips" style="margin-bottom:12px;"></div>

        <div class="form-grid">
          <div class="field">
            <label for="gw-enabled">Network Guard State</label>
            <select id="gw-enabled">
              <option value="false">OFF — Disabled (Default)</option>
              <option value="true">ON — Filter &amp; Monitor Worker WAN</option>
            </select>
          </div>
          <div class="field">
            <label for="gw-mode">Firewall Policy Mode</label>
            <select id="gw-mode">
              <option value="allowlist">Allowlist Only (Recommended · Default-Deny)</option>
              <option value="monitor">Monitor &amp; Log All (Discover domains first)</option>
              <option value="block_all">Strict Air-Gap (Block ALL WAN traffic)</option>
            </select>
          </div>
          <div class="field">
            <label for="gw-port">Proxy Port on Master</label>
            <input id="gw-port" type="number" min="1024" max="65535" value="8888" />
          </div>
          <div class="field">
            <label for="gw-rpm">Max Req/Min per Phone (0=off)</label>
            <input id="gw-rpm" type="number" min="0" max="10000" value="120" />
          </div>
        </div>

        <div class="row" style="margin-bottom:8px;">
          <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
            <input id="gw-ssrf" type="checkbox" checked style="width:auto; padding:0;" /> Block private/LAN IPs via proxy (SSRF Guard)
          </label>
          <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
            <input id="gw-inject" type="checkbox" checked style="width:auto; padding:0;" /> Auto-inject <code class="mono">HTTP_PROXY/NO_PROXY</code> into worker jobs
          </label>
        </div>

        <div class="row" style="margin-bottom:8px;">
          <span class="hint" style="margin:0;">1-Click Domain Presets:</span>
          <div id="gw-preset-chips" class="chips" style="margin:0;"></div>
        </div>

        <div class="col-grid" style="margin-bottom:10px;">
          <div>
            <label for="gw-allowed" class="hint">Allowed Domains (one per line · supports <code class="mono">*.domain.com</code>):</label>
            <textarea id="gw-allowed" style="min-height:95px;"></textarea>
          </div>
          <div>
            <label for="gw-blocked" class="hint">Always-Blocked Domains (one per line · overrides Monitor mode):</label>
            <textarea id="gw-blocked" style="min-height:95px;" placeholder="ads.example.com&#10;*.telemetry.vendor.com"></textarea>
          </div>
        </div>

        <div class="row">
          <button id="btn-save-gw" class="primary" onclick="saveGatewaySettings()">Save &amp; Apply Network Guard</button>
          <button class="small danger" onclick="clearGatewayLogs()">Clear Audit Log</button>
          <span id="gw-unsaved-pill" class="pill warn" style="display:none">Unsaved edits</span>
        </div>

        <h3 style="margin:12px 0 6px;">Live Worker Traffic Audit Log</h3>
        <div class="filter-bar" style="margin-bottom:8px;">
          <label class="sr-only" for="gw-log-search">Filter traffic log</label>
          <input id="gw-log-search" type="search" placeholder="Filter traffic log by domain, phone, reason..." aria-label="Filter traffic log" oninput="renderGatewayEventsTable()" />
          <label class="sr-only" for="gw-log-action">Filter traffic action</label>
          <select id="gw-log-action" aria-label="Filter traffic action" onchange="renderGatewayEventsTable()">
            <option value="all">All Actions</option>
            <option value="block">Blocked Only</option>
            <option value="allow">Allowed Only</option>
            <option value="auth_denied">Auth Denied</option>
          </select>
          <button class="small" onclick="copyGatewayLog()">Copy Log</button>
        </div>
        <div id="gw-events-table" class="hint">Network Guard is currently OFF.</div>
      </div>

      <div class="col-grid">
        <div class="card">
          <h2 data-jump="Ad blocking">AdGuard Home: ad blocking for the whole network</h2>
          <p class="hint" style="margin-top:0;"><strong>No Docker required:</strong> AdGuard Home is a single ~12 MB native Go binary (~30–60 MB RAM) — runs effortlessly on a <strong>Raspberry Pi Zero 2 W</strong> or <strong>Tier 2 Debian 13</strong> phone.</p>
          <div id="net-adguard-status" class="check-item" style="margin-bottom:10px;">Checking AdGuard Home status...</div>
          <div class="row" style="justify-content:space-between; margin-bottom:4px;">
            <strong>1-Line Pi Zero 2 W + Native AdGuard Installer</strong>
            <button class="small" onclick="copyEl('net-ag-install')">Copy</button>
          </div>
          <pre id="net-ag-install" class="code">Loading...</pre>

          <div class="row" style="justify-content:space-between; margin:10px 0 4px;">
            <strong>AdGuard .cluster DNS Rewrites (YAML)</strong>
            <button class="small" onclick="copyEl('net-ag-rewrites')">Copy YAML</button>
          </div>
          <pre id="net-ag-rewrites" class="code" style="max-height:170px;">Loading...</pre>

          <div class="row" style="justify-content:space-between; margin:10px 0 4px;">
            <strong>Old-Phone Telemetry / Ad Block Rules</strong>
            <button class="small" onclick="copyEl('net-ag-blocks')">Copy Rules</button>
          </div>
          <pre id="net-ag-blocks" class="code" style="max-height:170px;">Loading...</pre>
        </div>

        <div class="card">
          <h2 data-jump="Firewall">Firewall rules for the Master and phones</h2>
          <div class="form-grid" style="margin-bottom:8px;">
            <div class="field"><label for="hard-subnet">Home LAN Subnet (CIDR)</label><input id="hard-subnet" placeholder="192.168.1.0/24" /></div>
            <div class="field"><label for="hard-ag-url">Custom AdGuard URL (optional)</label><input id="hard-ag-url" placeholder="http://192.168.1.200:3000" /></div>
          </div>
          <div class="row" style="margin-bottom:8px;">
            <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
              <input id="hard-req-auth" type="checkbox" style="width:auto; padding:0;" /> Lock read-only Dashboard stats behind token (<code class="mono">dashboard_require_auth</code>)
            </label>
          </div>
          <div class="row" style="margin-bottom:8px;">
            <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
              <input id="hard-src-ip" type="checkbox" style="width:auto; padding:0;" /> Workers accept HTTP <code class="mono">:8765</code> ONLY from Master IP (pushed live to online workers automatically)
            </label>
          </div>
          <div class="row" style="margin-bottom:10px;">
            <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
              <input id="hard-signed-only" type="checkbox" style="width:auto; padding:0;" /> Strict replay-proof HMAC-SHA256 only on workers (disable legacy raw <code class="mono">Bearer</code> fallback)
            </label>
          </div>
          <div class="row" style="margin-bottom:4px;">
            <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
              <input id="hard-require-tls" type="checkbox" style="width:auto; padding:0;" /> <span>Workers refuse plain HTTP on <code class="mono">:8765</code>, pinned TLS only (<code class="mono">network.require_worker_tls</code>)</span>
            </label>
          </div>
          <div id="hard-tls-status" class="hint" style="margin:0 0 10px;"></div>
          <div class="row">
            <button id="btn-save-hardening" class="primary small" onclick="saveHardeningSettings()">Save &amp; Push Hardening</button>
            <button class="small" onclick="pushLivePolicyToWorkers()">📡 Push Live Policy to All Workers</button>
            <span id="hard-unsaved-pill" class="pill warn" style="display:none">Unsaved edits</span>
          </div>

          <h3 style="margin:12px 0 6px;">Hardening Checklist</h3>
          <div id="net-checks-list" class="hint" style="margin-bottom:12px;">Loading checklist...</div>

          <div class="row" style="justify-content:space-between; margin-bottom:4px;">
            <div class="row" style="margin:0;">
              <button id="btn-fw-router" class="small primary" onclick="setFwTab('router')">Router Checklist</button>
              <button id="btn-fw-nft" class="small" onclick="setFwTab('nft')">Pi / Debian nftables</button>
              <button id="btn-fw-ufw" class="small" onclick="setFwTab('ufw')">UFW</button>
            </div>
            <button class="small" onclick="copyEl('net-fw-code')">Copy Rules</button>
          </div>
          <pre id="net-fw-code" class="code" style="max-height:240px;">Loading...</pre>
        </div>
      </div>

      <div class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:8px;">
          <h2 style="margin:0;" data-jump="USB networking">USB hub networking (phones without Wi-Fi)</h2>
          <div class="row" style="margin:0;">
            <button class="small primary" onclick="loadUsbHub()">Scan USB Hub</button>
            <button class="small" onclick="applyUsbHubSetup('adb')">Apply ADB Hub</button>
            <button class="small" onclick="verifyUsbHubUi()">Verify Peer Links</button>
            <button class="small ghost" onclick="openUsbHubSetupTab()">Full USB Setup →</button>
          </div>
        </div>
        <p class="hint" style="margin-top:0;">Plug 2–6 phones into a <strong>powered USB 3.0 hub</strong> connected to your Master Host (Raspberry Pi / Linux PC). Phones communicate with Master and each other over USB with Wi-Fi OFF — using either zero-root <strong>ADB Peer Mesh</strong> or Layer-3 <strong>RNDIS /30 Subnets</strong> (ideal for Ubuntu Touch + Snap Docker Swarm).</p>
        <div id="usb-hub-status" class="check-item" style="margin-bottom:10px;">Click <strong>Scan USB Hub</strong> to inspect attached ADB devices &amp; USB-Ethernet gadgets...</div>
        <div id="net-usb-verify-out" class="check-item" style="display:none; margin-bottom:10px;"></div>
        <div class="row" style="justify-content:space-between; margin-bottom:4px;">
          <strong>Quick USB Hub Commands</strong>
          <button class="small" onclick="copyEl('usb-hub-cmds')">Copy</button>
        </div>
        <pre id="usb-hub-cmds" class="code">pc usb-hub scan
# Mode 1 (Zero-root ADB Mesh — Android &amp; Ubuntu Touch):
pc usb-hub setup --mode adb --write-config
pc usb-hub serve
# Mode 2 (Layer-3 /30 Subnets — Ubuntu Touch + Snap Docker Swarm):
sudo bash scripts/07_usb_hub_router.sh setup-rndis --dual-plane</pre>
      </div>

      <div id="transport-card" class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;" data-jump="USB + Wi-Fi">USB and Wi-Fi together, with automatic failover</h2>
          <div class="row" style="margin:0;">
            <span id="tr-status-pill" class="pill neutral">AUTO</span>
            <button id="btn-tr-probe" class="small primary" onclick="probeTransportNow()">Probe Both Planes Now</button>
            <button id="btn-tr-recover" class="small" onclick="recoverTransportAll()">Recover All</button>
          </div>
        </div>
        <p class="hint" style="margin-top:0;">Route low-latency control &amp; health checks over <strong>USB RNDIS / ADB</strong> while sending high-bandwidth workloads (<code class="mono">distcc</code>, <code class="mono">llama.cpp RPC</code>, OpenMPI, Docker Swarm, Service Mesh) over <strong>Wi-Fi</strong>. If either plane drops for <code class="mono">failover_threshold</code> probes, PhoneCluster automatically fails over and auto-recovers once healthy for <code class="mono">recovery_threshold</code> probes.</p>
        <div id="tr-stats-chips" class="chips" style="margin-bottom:10px;"></div>

        <div class="form-grid" style="margin-bottom:8px;">
          <div class="field">
            <label for="tr-mode">Communication Mode</label>
            <select id="tr-mode">
              <option value="dual_plane">Dual-Plane Split (USB Control + Wi-Fi Data)</option>
              <option value="auto">Auto (Dual-Plane when configured, else single-host)</option>
              <option value="usb_only">USB Only (Force Control &amp; Data over USB)</option>
              <option value="wifi_only">Wi-Fi Only (Force Control &amp; Data over Wi-Fi)</option>
            </select>
          </div>
          <div class="field">
            <label for="tr-probe-interval">Probe Interval (sec)</label>
            <input id="tr-probe-interval" type="number" min="1" max="300" value="10" />
          </div>
          <div class="field">
            <label for="tr-failover-th">Failover Threshold (failures)</label>
            <input id="tr-failover-th" type="number" min="1" max="20" value="2" />
          </div>
          <div class="field">
            <label for="tr-recovery-th">Recovery Threshold (healthy)</label>
            <input id="tr-recovery-th" type="number" min="1" max="20" value="2" />
          </div>
          <div class="field">
            <label for="tr-probe-timeout">Probe Timeout (sec)</label>
            <input id="tr-probe-timeout" type="number" min="0.2" max="15" step="0.1" value="2.0" />
          </div>
        </div>

        <div class="row" style="margin-bottom:10px;">
          <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
            <input id="tr-auto-failover" type="checkbox" checked style="width:auto; padding:0;" /> Automatic Failover on Plane Drop
          </label>
          <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
            <input id="tr-auto-recover" type="checkbox" checked style="width:auto; padding:0;" /> Automatic Hysteresis Recovery back to Dual-Plane
          </label>
        </div>

        <div class="row" style="margin-bottom:10px;">
          <button id="btn-save-tr" class="primary small" onclick="saveTransportConfig()">Save Transport Policy</button>
          <button class="small" onclick="loadTransportStatus()">Refresh Transport Status</button>
          <span id="tr-unsaved-pill" class="pill warn" style="display:none">Unsaved edits</span>
        </div>

        <h3 style="margin:10px 0 6px;">Per-Phone Control &amp; Data Plane Health</h3>
        <p class="hint" style="margin-top:0;">Tip: Edit any phone's <strong>USB Control Host</strong> &amp; <strong>Wi-Fi Data Host</strong> in Health → <em>Tier / Pool</em> on the phone's card, or run <code class="mono">pc transport set-node &lt;id&gt; --usb-host 10.77.1.2 --wifi-host 192.168.1.201</code>.</p>
        <div id="tr-nodes-table" class="hint" style="margin-bottom:10px;">Log in (top of the page) to inspect Dual-Plane transport status.</div>

        <h3 style="margin:10px 0 6px;">Failover &amp; Auto-Recovery Event Log</h3>
        <div id="tr-events-table" class="hint">No failover or recovery transitions recorded yet.</div>
      </div>

      <div id="usb-hardening-card" class="card">
        <div class="row" style="justify-content:space-between; align-items:center; margin-bottom:6px;">
          <div>
            <h2 style="margin:0;" data-jump="USB hub health">USB hub health and watchdog</h2>
            <p class="hint" style="margin:2px 0 0;">Serial-pinned <code class="mono">pcusb*</code> interfaces (<code class="mono">75-phonecluster-usb.rules</code>), dedicated IPv4/IPv6 <code class="mono">nftables</code> isolation, BadUSB USBGuard protection, and zero-<code class="mono">sudo</code> rate-limited freeze recovery.</p>
          </div>
          <div class="row" style="margin:0;">
            <span id="usbh-wd-pill" class="pill neutral">WATCHDOG: OFF</span>
            <button id="btn-usbh-refresh" class="small primary" onclick="loadUsbHardening()">Refresh USB Security</button>
          </div>
        </div>

        <div id="usbh-lockout-banner" class="banner warn hidden" role="alert" aria-live="polite" style="margin-bottom:10px;">
          <div><strong>Mutating USB Watchdog Controls Locked (HTTP 403):</strong> Turn on dashboard login (<code class="mono">pc dashboard-login on</code>, or Settings → Dashboard login) to modify USB freeze watchdog settings or trigger manual recovery checks from the Web UI. Read-only link telemetry and policy previews remain available.</div>
        </div>

        <div id="usbh-status-chips" class="chips" style="margin-bottom:10px;"></div>

        <h3 style="margin:8px 0 6px;">Enrolled USB Nodes — Mode, Serial, Driver &amp; Cable Telemetry</h3>
        <div id="usbh-nodes-table" class="hint" style="margin-bottom:12px;">Log in (top of the page) to inspect USB link health and hardening posture.</div>

        <h3 style="margin:10px 0 6px;">Opt-In Socket-Isolated USB Freeze Watchdog (<code class="mono">SO_PEERCRED</code>, zero <code class="mono">sudo</code>)</h3>
        <div class="form-grid" style="margin-bottom:8px; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); align-items:end;">
          <div class="field">
            <label for="usbh-wd-enabled">USB Freeze Watchdog</label>
            <select id="usbh-wd-enabled">
              <option value="false">OFF — Disabled (Default)</option>
              <option value="true">ON — Rate-Limited 3-Stage Recovery</option>
            </select>
          </div>
          <div class="field">
            <label for="usbh-wd-threshold">Consecutive USB Fail Threshold</label>
            <input id="usbh-wd-threshold" type="number" min="1" max="20" value="4" />
          </div>
          <div class="field">
            <label for="usbh-wd-cooldown">Per-Node Cooldown (sec)</label>
            <input id="usbh-wd-cooldown" type="number" min="10" max="86400" value="300" />
          </div>
          <div class="field">
            <label for="usbh-wd-max-hr">Max Resets / Hour / Node</label>
            <input id="usbh-wd-max-hr" type="number" min="1" max="20" value="3" />
          </div>
          <div class="field">
            <label for="usbh-wd-poll">Poll Interval (sec)</label>
            <input id="usbh-wd-poll" type="number" min="5" max="300" value="15" />
          </div>
        </div>

        <div class="row" style="margin-bottom:10px;">
          <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
            <input id="usbh-wd-wifi-rec" type="checkbox" checked style="width:auto; padding:0;" /> Reconcile phone <code class="mono">/30</code> IP over pinned-TLS Wi-Fi after USB reset
          </label>
          <label style="font-size:0.84rem; display:inline-flex; align-items:center; gap:5px;">
            <input id="usbh-wd-uhubctl" type="checkbox" style="width:auto; padding:0;" /> Allow Stage 3 per-port <code class="mono">uhubctl</code> (strictly refuses ganged hubs &amp; shared NIC/disks)
          </label>
        </div>

        <div class="row" style="margin-bottom:10px;">
          <button id="btn-usbh-save" class="primary small" onclick="saveUsbWatchdogConfig()">Save Watchdog Policy</button>
          <button id="btn-usbh-run-wd" class="small" onclick="runUsbWatchdogNow()">Run Watchdog Check Now</button>
          <button id="btn-usbh-preview-udev" class="small" onclick="previewUsbHardeningArtifact('udev')">Preview 75-udev</button>
          <button id="btn-usbh-preview-nft" class="small" onclick="previewUsbHardeningArtifact('nft')">Preview nftables</button>
          <button id="btn-usbh-preview-ug" class="small" onclick="previewUsbHardeningArtifact('usbguard')">Preview USBGuard</button>
          <button id="btn-usbh-preview-helper" class="small" onclick="previewUsbHardeningArtifact('helper')">Preview Socket Helper</button>
          <span id="usbh-unsaved-pill" class="pill warn" style="display:none">Unsaved edits</span>
        </div>

        <div id="usbh-preview-wrap" style="display:none; margin-bottom:10px;">
          <div class="row" style="justify-content:space-between; margin-bottom:4px;">
            <strong id="usbh-preview-title">Generated Policy Preview</strong>
            <div class="row" style="margin:0;">
              <button id="btn-usbh-copy-preview" class="small" onclick="copyEl('usbh-preview-code')">Copy</button>
              <button class="small ghost" onclick="closeUsbHardeningPreview()">Close</button>
            </div>
          </div>
          <pre id="usbh-preview-code" class="code" style="max-height:260px;"></pre>
        </div>

        <h3 style="margin:10px 0 6px;">Recent USB Watchdog Events</h3>
        <div id="usbh-events-table" class="hint">No USB freeze watchdog events recorded yet.</div>
      </div>
      </details>
    </section>

    <!-- ADVANCED: phones, pairing, USB hub, alerts, TLS, power, secrets -->
    <section id="panel-setup" class="panel" role="tabpanel" aria-labelledby="tab-setup">
      <div class="card" style="margin-bottom:14px;">
        <div class="row" style="justify-content:space-between; align-items:center; margin-bottom:6px;">
          <div>
            <h2 style="margin:0;">Add a phone</h2>
            <p class="hint" style="margin:2px 0 0;">The quickest way is one command on the Master. Or pair from this page over Wi-Fi, or through a powered USB hub.</p>
          </div>
          <div class="row" style="margin:0;">
            <button id="btn-setup-mode-wifi" class="primary" aria-pressed="true" onclick="setSetupConnectionMode('wifi')">📶 Pair over Wi-Fi</button>
            <button id="btn-setup-mode-usb" aria-pressed="false" onclick="setSetupConnectionMode('usb')">🔌 USB hub (no Wi-Fi)</button>
          </div>
        </div>
        <ul class="add-phone-list">
          <li><span>Quickest: guided setup for any Android, Ubuntu Touch, or Linux phone</span><code class="mono add-cmd" role="button" tabindex="0" title="Click or press Enter to copy">pc add</code></li>
          <li><span>Android (rooted or not), Ubuntu Touch, on USB or Wireless debugging</span><code class="mono add-cmd" role="button" tabindex="0" title="Click or press Enter to copy">pc adb setup</code></li>
          <li><span>postmarketOS, Mobian, Droidian, any Linux phone or board with SSH</span><code class="mono add-cmd" role="button" tabindex="0" title="Click or press Enter to copy">pc ssh-setup user@&lt;phone-ip&gt;</code></li>
          <li><span>Android with a full Debian (rooted)</span><code class="mono add-cmd" role="button" tabindex="0" title="Click or press Enter to copy">pc onboard usb --mode tier2-debian</code></li>
        </ul>
        <p class="hint" style="margin:6px 0 0;">Click a command to copy it. Step-by-step for every phone type: <a href="https://github.com/andreasNosalSK/phonecluster/blob/main/docs/PHONES.md" target="_blank" rel="noopener noreferrer">Set Up a Phone</a>.</p>
      </div>

      <div class="col-grid">
        <div id="setup-wireless-card" class="card">
          <h2 data-jump="Pair over Wi-Fi">Pair a phone over Wi-Fi</h2>
          <p class="hint">Opens a 2-minute window. On the new phone, run the join command below and type the 6-digit PIN shown here. The connection is encrypted, the PIN works once, and each phone gets its own login token.</p>
          <div class="row">
            <label for="pair-slots" class="sr-only">How many phones to pair</label>
            <select id="pair-slots" aria-label="How many phones to pair">
              <option value="1" selected>Pair 1 Phone (Single-Use)</option>
              <option value="2">Pair up to 2 Phones</option>
              <option value="3">Pair up to 3 Phones</option>
            </select>
            <button id="btn-pair-open" class="primary" onclick="openPairingWindow()">Open Pairing Window (2 min)</button>
            <button id="btn-pair-close" class="small danger" onclick="closePairingWindow()" style="display:none">Close Window Now</button>
          </div>
          <div id="pair-active-box" class="check-item" style="display:none; border-color:var(--ok);">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
              <div>
                <div class="stat-label">Type this 6-Digit Code on the New Phone (<code class="mono">pc join</code>)</div>
                <div id="pair-pin" class="mono" style="font-size:2rem; font-weight:800; letter-spacing:0.12em; color:var(--ok); margin:4px 0;">--- ---</div>
                <div class="hint">Master Fingerprint: <strong id="pair-fp" class="mono">-</strong> · Attempts left: <strong id="pair-att">5</strong> · Slots left: <strong id="pair-rem">1</strong></div>
              </div>
              <div class="row" style="margin:0;">
                <button id="btn-pair-copy" class="small" onclick="copyPairPin()">Copy PIN</button>
                <span id="pair-timer" class="pill warn mono" style="font-size:0.95rem;">120s</span>
              </div>
            </div>
          </div>

          <h3 style="margin-top:16px;">On the new phone</h3>
          <div class="row" style="margin-bottom:4px;">
            <span class="hint" style="margin:0;">In Termux, Ubuntu Touch's Terminal or any Linux terminal. It finds the Master while the window is open:</span>
            <button class="small" onclick="copyEl('install-snippet')">Copy</button>
          </div>
          <pre id="install-snippet" class="code">curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash</pre>

          <details style="margin-top:16px;">
          <summary><strong>Add a phone by its address</strong> <span class="hint">(advanced: Tailscale or a fixed IP, over SSH)</span></summary>
          <div class="form-grid">
            <div class="field"><label for="add-host">IP or Tailscale IP</label><input id="add-host" placeholder="192.168.1.204" /></div>
            <div class="field"><label for="add-user">SSH User</label><input id="add-user" placeholder="u0_a250" /></div>
            <div class="field"><label for="add-ssh-port">SSH Port</label><input id="add-ssh-port" type="number" value="8022" /></div>
            <div class="field"><label for="add-conc">Max Parallel Jobs</label><input id="add-conc" type="number" min="1" max="8" value="2" /></div>
            <div class="field">
              <label for="add-tier">Tier / Role</label>
              <select id="add-tier">
                <option value="0" selected>Auto-Detect</option>
                <option value="1">Tier 1 · Termux Compute</option>
                <option value="2">Tier 2 · Debian 13 Services</option>
                <option value="3">Tier 3 · Docker (Ubuntu Touch / Linux)</option>
              </select>
            </div>
            <div class="field"><label for="add-pool">Pool Name</label><input id="add-pool" value="auto" placeholder="auto / compute / services / docker" /></div>
          </div>
          <p class="hint">New phones start <strong>not pinned</strong>: the Master refuses to send them commands until their TLS certificate is pinned. After adding one, run <code class="mono">pc sync --node-id &lt;id&gt;</code> on the Master (pins it over SSH and provisions its token), then click Reload Config. Pairing over Wi-Fi above pins it automatically.</p>
          <div class="row">
            <button class="small primary" onclick="addManualNode()">+ Add Phone Manually</button>
            <button class="small" onclick="scanLan()">Scan Opt-In Workers</button>
          </div>
          </details>
          <div id="add-node-next" aria-live="polite" class="hint" style="display:none;"></div>
          <div id="discover-list" aria-live="polite" class="hint"></div>
        </div>

        <div id="setup-usb-card" class="card" style="display:none;">
          <div class="row" style="justify-content:space-between; align-items:center; margin-bottom:6px;">
            <h2 style="margin:0;" data-jump="USB hub">USB hub setup (no Wi-Fi)</h2>
            <span id="setup-usb-wd-badge" class="pill neutral">Watchdog: OFF</span>
          </div>
          <p class="hint" style="margin-top:0;">Plug 2–6 phones into a <strong>powered USB 3.0 hub</strong> attached to your Master Host. Phones talk to Master <em>and to each other</em> over USB with Wi-Fi OFF.</p>
          <div class="chips" style="margin-bottom:10px;">
            <span class="pill ok">✓ Zero Wi-Fi Needed</span>
            <span class="pill ok">✓ Phone-to-Phone Peer Mesh</span>
            <span class="pill neutral">Auto-Detects Termux &amp; Ubuntu Touch</span>
          </div>
          <div class="row" style="margin-bottom:10px;">
            <button class="small primary" onclick="loadUsbHub()">Scan USB Hub</button>
            <button class="small primary" onclick="applyUsbHubSetup('adb')">⚡ Apply ADB Hub &amp; Save</button>
            <button class="small" onclick="applyUsbHubSetup('rndis')">🌐 Save RNDIS /30 Phones</button>
            <button class="small" onclick="verifyUsbHubUi()">✓ Verify Hub &amp; Peer Links</button>
            <button id="btn-usb-wd-toggle" class="small" onclick="toggleUsbWatchdog()">Enable Auto-Heal Watchdog</button>
          </div>
          <div id="setup-usb-status" class="check-item" style="margin-bottom:10px;">Click <strong>Scan USB Hub</strong> to detect attached ADB devices and USB-Ethernet gadgets...</div>
          <div id="setup-usb-verify-out" class="check-item" style="display:none; margin-bottom:10px;"></div>
          <div class="row" style="justify-content:space-between; margin-bottom:4px;">
            <strong>USB Hub Host &amp; Phone Commands</strong>
            <button class="small" onclick="copyEl('setup-usb-cmds')">Copy</button>
          </div>
          <pre id="setup-usb-cmds" class="code">pc wizard --transport usb
pc usb-hub scan --probe-devices
pc usb-hub setup --mode adb --auto-detect --write-config
pc usb-hub verify</pre>
        </div>

      </div>

      <div id="ops-alerts-card" class="card" style="margin-top:14px;">
        <div class="row" style="justify-content:space-between; align-items:center; margin-bottom:6px;">
          <div>
            <h2 style="margin:0;" data-jump="Alerts">Alerts, dead-man&#39;s switch &amp; cluster-as-code</h2>
            <p class="hint" style="margin:2px 0 0;">Just want alerts on your phone? Use <button type="button" class="linklike" onclick="openNotifyCard()">Settings → Notify my phone</button>: one tap. Here: Telegram, Discord, webhooks, a dead-man's switch that warns when the Master itself goes quiet, and exporting the cluster's setup as a file.</p>
          </div>
          <div class="row" style="margin:0;">
            <span id="ops-alerts-pill" class="pill neutral">ALERTS: OFF</span>
            <button class="small" onclick="loadAlertsSection()">Refresh Alerts</button>
          </div>
        </div>

        <div id="ops-alerts-lockout-banner" class="banner warn hidden" role="alert" aria-live="polite" style="margin-bottom:10px;">
          <div><strong>Mutating Alerts, Node Cordon/Drain &amp; Stack Apply Locked (HTTP 403):</strong> Turn on dashboard login (<code class="mono">pc dashboard-login on</code>, or Settings → Dashboard login) to modify alert channels, send test alerts, cordon/drain nodes, or apply cluster stacks from the Web UI. Read-only status, history, and stack export/plan previews remain available.</div>
        </div>

        <div id="ops-alerts-chips" class="chips" style="margin-bottom:10px;"></div>

        <h3 style="margin:8px 0 6px;">Push Channels &amp; Dead-Man&#39;s Switch (Secrets Redacted)</h3>
        <div class="form-grid" style="margin-bottom:8px; grid-template-columns:repeat(auto-fit, minmax(230px, 1fr)); align-items:end;">
          <div class="field">
            <label for="al-enabled">Alerting Engine</label>
            <select id="al-enabled">
              <option value="false">OFF — Disabled (Default)</option>
              <option value="true">ON — Async Push Alerts Active</option>
            </select>
          </div>
          <div class="field">
            <label for="al-severity">Minimum Severity</label>
            <select id="al-severity">
              <option value="info">info (all events + recoveries)</option>
              <option value="warning">warning (default)</option>
              <option value="critical">critical only</option>
            </select>
          </div>
          <div class="field">
            <label for="al-cooldown">Per-Event Cooldown (sec)</label>
            <input id="al-cooldown" type="number" min="0" max="86400" value="300" />
          </div>
          <div class="field">
            <label for="al-ntfy-url">ntfy Topic URL (remote HTTPS or local <code class="mono">ntfy-alerts</code>)</label>
            <input id="al-ntfy-url" type="url" placeholder="https://ntfy.sh/my-cluster" />
          </div>
          <div class="field">
            <label for="al-ntfy-token">ntfy Bearer Token (optional)</label>
            <input id="al-ntfy-token" type="password" autocomplete="off" placeholder="Leave blank to keep existing" />
          </div>
          <div class="field">
            <label for="al-tg-token">Telegram Bot Token (optional)</label>
            <input id="al-tg-token" type="password" autocomplete="off" placeholder="Leave blank to keep existing" />
          </div>
          <div class="field">
            <label for="al-tg-chat">Telegram Chat ID</label>
            <input id="al-tg-chat" type="text" placeholder="e.g. -1001234567890" />
          </div>
          <div class="field">
            <label for="al-discord-url">Discord Webhook URL (optional)</label>
            <input id="al-discord-url" type="url" placeholder="https://discord.com/api/webhooks/..." />
          </div>
          <div class="field">
            <label for="al-webhook-url">Generic JSON Webhook URL (optional)</label>
            <input id="al-webhook-url" type="url" placeholder="https://hooks.example.com/phonecluster" />
          </div>
          <div class="field">
            <label for="al-webhook-secret">Webhook HMAC-SHA256 Secret (optional)</label>
            <input id="al-webhook-secret" type="password" autocomplete="off" placeholder="Leave blank to keep existing" />
          </div>
          <div class="field">
            <label for="al-deadman-url">Dead-Man&#39;s Switch Ping URL (Healthchecks / Uptime Kuma)</label>
            <input id="al-deadman-url" type="url" placeholder="https://hc-ping.com/..." />
          </div>
          <div class="field">
            <label for="al-deadman-interval">Dead-Man&#39;s Interval (sec)</label>
            <input id="al-deadman-interval" type="number" min="30" max="86400" value="300" />
          </div>
        </div>

        <div class="row" style="margin-bottom:10px;">
          <button id="btn-al-save" class="primary small" onclick="saveAlertsConfig()">Save Alerts Policy</button>
          <button id="btn-al-test" class="small" onclick="sendTestAlertUi()">Send Test Alert</button>
          <span id="al-unsaved-pill" class="pill warn" style="display:none">Unsaved edits</span>
        </div>

        <h3 style="margin:10px 0 6px;">Recent Alert Delivery History</h3>
        <div id="al-history-table" class="hint" style="margin-bottom:12px;">Log in (top of the page) to inspect alerting status and delivery history.</div>

        <h3 style="margin:10px 0 6px;">Declarative Cluster-as-Code (<code class="mono">pc stack</code> — Secret-Free)</h3>
        <div class="row" style="margin-bottom:8px;">
          <button id="btn-stack-export" class="small" onclick="exportClusterStackUi()">Export Stack JSON</button>
          <button id="btn-stack-plan" class="small" onclick="planClusterStackUi()">Preview Plan Diff</button>
          <button id="btn-stack-copy" class="small" onclick="copyEl('ops-stack-preview')">Copy</button>
          <button id="btn-stack-dl" class="small" onclick="downloadClusterStackUi()">Download cluster-stack.json</button>
        </div>
        <pre id="ops-stack-preview" class="code" style="display:none; max-height:240px;"></pre>
      </div>

      <div id="ops-ups-card" class="card" style="margin-top:14px;">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;" data-jump="Power cuts">Power cuts</h2>
          <span id="ups-state-pill" class="pill neutral">Loading</span>
        </div>
        <p class="hint" id="ups-summary" style="margin-top:0;">Your phones keep running on battery when the power fails. This saves their battery for the apps that matter and starts everything again afterwards.</p>
        <div id="ups-phones" class="ups-phones"></div>
        <div id="ups-paused" class="hint" hidden></div>
        <div class="row" style="margin:10px 0 0;">
          <button id="btn-ups-toggle" class="small" onclick="toggleUpsGuardUi()">Turn on</button>
          <button id="btn-ups-resume" class="small primary" onclick="resumeAfterPowerCutUi()" hidden>Start paused apps now</button>
        </div>
        <details id="ups-settings" style="margin-top:10px;">
          <summary>Settings</summary>
          <div class="form-grid" style="margin-top:10px;">
            <div class="field"><label for="ups-grace">Wait before pausing (seconds)</label><input id="ups-grace" type="number" min="0" max="3600" /></div>
            <div class="field"><label for="ups-start">Pause other apps below (% battery)</label><input id="ups-start" type="number" min="1" max="100" /></div>
            <div class="field"><label for="ups-floor">Stop everything safely at (% battery)</label><input id="ups-floor" type="number" min="1" max="95" /></div>
            <div class="field"><label for="ups-resume">Start again above (% battery)</label><input id="ups-resume" type="number" min="0" max="95" /></div>
            <div class="field"><label for="ups-keep">Keep these running longest</label><input id="ups-keep" type="text" placeholder="adguard-home, vaultwarden" /></div>
            <div class="field"><label for="ups-nut">Network UPS (optional)</label><input id="ups-nut" type="text" placeholder="ups@localhost" /></div>
          </div>
          <label class="hint" style="display:flex; gap:8px; align-items:center;"><input id="ups-auto" type="checkbox" style="width:auto; padding:0;" /> Start paused apps by itself when the power is back</label>
          <button id="btn-ups-save" class="small" style="margin-top:8px;" onclick="saveUpsSettingsUi()">Save</button>
        </details>
        <div id="ups-history" class="hint" style="margin-top:10px;"></div>
      </div>

      <details class="card adv-group" id="setup-advanced" style="margin-top:14px;">
        <summary><strong>Advanced</strong> <span class="hint">certificates and HTTPS, microSD wear, power use, encrypted secrets, scheduled jobs, a standby Master</span></summary>
      <div id="ops-tls-storage-card" class="card" style="margin-top:14px;">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;" data-jump="Certificates">Certificates, HTTPS and microSD wear</h2>
          <div class="row" style="margin:0;">
            <span id="ops-ca-pill" class="pill neutral">CA: checking...</span>
            <button class="small" onclick="loadHardeningSuiteSection()">Refresh</button>
          </div>
        </div>
        <div id="ops-hardening-lockout-banner" class="banner warn hidden" role="alert" aria-live="polite" style="margin-bottom:10px;">
          <div><strong>Mutating CA &amp; TLS Rotation Locked (HTTP 403):</strong> Turn on dashboard login (<code class="mono">pc dashboard-login on</code>, or Settings → Dashboard login) to initialize the Local Cluster CA, toggle route TLS, or rotate worker TLS certificates from the Web UI. Read-only CA trust info, Caddyfile export, storage wear audit, and image digest checks remain available.</div>
        </div>
        <div id="ops-hardening-chips" class="chips" style="margin-bottom:10px;"></div>
        <div class="form-grid" style="margin-bottom:10px;">
          <div class="field">
            <label for="ops-ca-sans">Extra Local CA SANs (comma-separated DNS or IPs)</label>
            <input id="ops-ca-sans" type="text" placeholder="e.g. lab.local, 192.168.1.200" />
          </div>
          <div class="field">
            <label for="ops-tls-rot-node">Worker TLS Rotation Target</label>
            <input id="ops-tls-rot-node" type="text" placeholder="Leave blank for --all pinned workers" />
          </div>
        </div>
        <div class="row" style="margin-bottom:10px;">
          <button id="btn-ca-init" class="primary small" onclick="initLocalCaUi(false)">Init / Renew Local CA</button>
          <button id="btn-ca-caddy" class="small" onclick="exportCaddyfileUi()">Preview Caddyfile</button>
          <button id="btn-tls-rot-dry" class="small" onclick="rotateWorkerTlsUi(true)">Dry-Run TLS Rotate</button>
          <button id="btn-tls-rot-run" class="small" onclick="rotateWorkerTlsUi(false)">Rotate Worker TLS</button>
        </div>
        <pre id="ops-hardening-preview" class="code" style="display:none; max-height:240px;"></pre>
      </div>

      <div id="ops-wave1-card" class="card" style="margin-top:14px;">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;" data-jump="Power">Power use and phone guards</h2>
          <div class="row" style="margin:0;">
            <span id="ops-power-pill" class="pill neutral">Power: --</span>
            <button class="small" onclick="loadWave1OpsSection()">Refresh</button>
          </div>
        </div>
        <div id="ops-wave1-lockout-banner" class="banner warn hidden" role="alert" aria-live="polite" style="margin-bottom:10px;">
          <div><strong>Phone-Native Power/UPS Controls Locked (HTTP 403):</strong> Turn on dashboard login (<code class="mono">pc dashboard-login on</code>, or Settings → Dashboard login) to modify UPS blackout shedding, charge-loop hysteresis, or WAN failover settings. Read-only power telemetry and live log streaming remain available.</div>
        </div>
        <div id="ops-wave1-chips" class="chips" style="margin-bottom:10px;"></div>
        <div class="row" style="margin-bottom:10px;">
          <button id="btn-charge-loop-toggle" class="small" onclick="toggleChargeLoopUi()">Toggle Charge-Loop</button>
          <button id="btn-wan-failover-toggle" class="small" onclick="toggleWanFailoverUi()">Toggle WAN Failover</button>
        </div>
      </div>

      <div id="ops-wave2-card" class="card" style="margin-top:14px;">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;" data-jump="Secrets &amp; schedules">Secrets, scheduled jobs, standby Master and HTTPS names</h2>
          <div class="row" style="margin:0;">
            <span id="ops-w2-https-pill" class="pill neutral">HTTPS Hostnames: --</span>
            <button class="small" onclick="loadWave2ResilienceSection()">Refresh</button>
          </div>
        </div>
        <div id="ops-wave2-lockout-banner" class="banner warn hidden" role="alert" aria-live="polite" style="margin-bottom:10px;">
          <div><strong>Hostname Routing &amp; Built-In Cron Triggers Locked (HTTP 403):</strong> Turn on dashboard login (<code class="mono">pc dashboard-login on</code>, or Settings → Dashboard login) to register HTTPS hostnames or trigger/pause built-in maintenance jobs. Arbitrary shell cron jobs and secret plaintext values are strictly CLI-only.</div>
        </div>
        <div id="ops-wave2-chips" class="chips" style="margin-bottom:10px;"></div>
        <div class="form-grid" style="margin-bottom:10px;">
          <div class="field">
            <label for="ops-w2-hostname">Friendly Hostname (e.g. grafana.home.arpa)</label>
            <input id="ops-w2-hostname" type="text" placeholder="app.home.arpa" />
          </div>
          <div class="field">
            <label for="ops-w2-app">App Name</label>
            <input id="ops-w2-app" type="text" placeholder="e.g. grafana" />
          </div>
          <div class="field">
            <label for="ops-w2-target-host">Target Node IP</label>
            <input id="ops-w2-target-host" type="text" placeholder="e.g. 10.77.1.2" />
          </div>
          <div class="field">
            <label for="ops-w2-target-port">Target Port</label>
            <input id="ops-w2-target-port" type="number" min="1" max="65535" placeholder="3002" />
          </div>
        </div>
        <div class="row" style="margin-bottom:10px;">
          <label class="row" style="gap:6px; margin:0; font-size:0.9rem;">
            <input id="ops-w2-req-login" type="checkbox" />
            <span>Require Cluster Login (Forward-Auth, browser UIs only)</span>
          </label>
          <button id="btn-w2-host-reg" class="primary small" onclick="registerHostnameRouteUi()">Register HTTPS Hostname</button>
          <button id="btn-w2-dns-preview" class="small" onclick="previewDnsRewritesUi()">Preview AdGuard DNS Rewrites</button>
        </div>
        <pre id="ops-wave2-preview" class="code" style="display:none; max-height:220px;"></pre>
      </div>
      </details>
    </section>

    <!-- ADVANCED: Master ingress ports -->
    <section id="panel-ingress" class="panel" role="tabpanel" aria-labelledby="tab-ingress">
      <div id="ingress-card" class="card">
        <div class="row" style="justify-content:space-between; margin-bottom:6px;">
          <h2 style="margin:0;">Master ports (TCP &amp; UDP ingress)</h2>
          <button class="small" onclick="loadIngressRoutes()">Refresh Routes</button>
        </div>
        <p class="hint" style="margin-top:0;">Expose apps running on private USB <code class="mono">/30</code> subnets or Dual-Plane nodes via <code class="mono">&lt;Master-IP&gt;:&lt;port&gt;</code> — zero manual <code class="mono">iptables</code>/<code class="mono">socat</code>. SSRF-locked to registered cluster nodes with FD/session caps.</p>
        <div class="form-grid" style="margin-bottom:8px;">
          <div class="field"><label for="ing-listen-port">Master Port</label><input id="ing-listen-port" type="number" min="1" max="65535" placeholder="25565" /></div>
          <div class="field">
            <label for="ing-proto">Protocol</label>
            <select id="ing-proto">
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
          </div>
          <div class="field">
            <label for="ing-target-node">Cluster Node</label>
            <select id="ing-target-node"></select>
          </div>
          <div class="field"><label for="ing-target-port">Node App Port</label><input id="ing-target-port" type="number" min="1" max="65535" placeholder="25565" /></div>
          <div class="field"><label for="ing-max-conn">Max Conn / Sessions</label><input id="ing-max-conn" type="number" min="1" max="2048" value="128" /></div>
          <div class="field"><label for="ing-app-name">Label (optional)</label><input id="ing-app-name" placeholder="minecraft-paper" /></div>
        </div>
        <div class="row" style="margin-bottom:10px;">
          <button id="btn-expose-ingress" class="small primary" onclick="exposeIngressPort()">+ Expose Port on Master</button>
        </div>
        <div id="ingress-routes-table" class="hint">Log in (top of the page) to manage Master Ingress routes.</div>
      </div>
    </section>
  </main>
</div>

<script>
let pollMs = 3000;
let refreshTimer = null;
let lastLive = null;
let overviewStale = false;  // new data came in while another tab was open
let lastMapData = null;
let toastTimer = null;
let boardView = 'tasks';
let activePoolFilter = 'all';
let authLockedByServer = false;
let authRateLimitUntil = 0;
let mapOutFilter = 'all';
let lastDoctorChecks = [];
let doctorFilter = 'all';
let lastGwEvents = [];
let gwFormDirty = false;
let hardFormDirty = false;
let trFormDirty = false;
let auFormDirty = false;
let auAuthLockout = false;
let usbhFormDirty = false;
let alFormDirty = false;
let lastExportedStack = null;
const inFlightActions = new Set();
const MAX_UPLOAD_BYTES = 1024 * 1024;
const MAX_TERM_DOM_ENTRIES = 150;
const MAX_TERM_TRANSCRIPT_ENTRIES = 300;
const DEFAULT_TOKEN_PLACEHOLDER = 'Paste the token from: pc dashboard-login show';
const MAIN_TABS = ['overview', 'apps', 'deploy', 'logs', 'settings'];
const ADVANCED_TABS = ['terminal', 'jobs', 'workloads', 'network', 'setup', 'ingress'];
let loginStatus = null;

function hasOwn(obj, key) {
  return Boolean(obj && Object.prototype.hasOwnProperty.call(obj, key));
}

function safePort(val) {
  const n = Number(val);
  return (Number.isInteger(n) && n >= 1 && n <= 65535) ? n : 0;
}

function safeHttpUrl(raw) {
  const s = String(raw || '').trim();
  if (!s || /[\x00-\x1f\x7f\s]/.test(s)) return null;
  try {
    const u = new URL(s);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    if (!u.hostname || u.username || u.password) return null;
    return u.href;
  } catch (_e) {
    return null;
  }
}

function confirmAction(message) {
  return typeof confirm === 'function' ? confirm(message) : true;
}

function parseJsonSafe(txt) {
  try {
    return txt ? JSON.parse(txt) : null;
  } catch (_e) {
    return null;
  }
}

async function readJsonSafe(resp) {
  try {
    return parseJsonSafe(await resp.text());
  } catch (_e) {
    return null;
  }
}

let _lastKey = null;  // the button pressed last, so an action can show it is working without being handed it
document.addEventListener('click', (e) => {
  const b = e.target && e.target.closest ? e.target.closest('button') : null;
  _lastKey = b ? { el: b, at: performance.now() } : null;
}, true);

async function withBusyAction(key, btnOrId, busyText, fn) {
  if (inFlightActions.has(key)) return;
  const btn = typeof btnOrId === 'string' ? document.getElementById(btnOrId) : btnOrId;
  const pressed = !btn && _lastKey && performance.now() - _lastKey.at < 1500 && _lastKey.el.isConnected ? _lastKey.el : null;
  const prevText = btn ? btn.textContent : '';
  inFlightActions.add(key);
  if (btn) {
    btn.disabled = true;
    if (busyText) btn.textContent = busyText;
  }
  (btn || pressed)?.setAttribute('aria-busy', 'true');
  try {
    return await fn();
  } finally {
    inFlightActions.delete(key);
    (btn || pressed)?.removeAttribute('aria-busy');
    if (btn) {
      btn.disabled = false;
      if (busyText && prevText) btn.textContent = prevText;
    }
  }
}

// Runs fn after the next frame, so that what is on the page already is shown first.
function afterPaint(fn) {
  requestAnimationFrame(() => setTimeout(fn, 0));
}

/* ---------------- Updating in place ---------------- */
// The screens refresh every few seconds. New markup is compared with the page and only what differs is changed, so
// focus, scroll position, open sections, half-typed text and a click in progress all survive a refresh.
const PATCH_PROPS = ['onclick', 'onkeydown', 'onchange', '_plot'];

function _patchKey(el) {
  return el.nodeType === 1 ? (el.dataset.key || el.dataset.nodeId || el.dataset.phoneFocus || el.id || '') : '';
}

// asText: `want` was parsed from markup, so its attributes say everything there is to know about it.
function patchNode(have, want, asText) {
  if (asText && have.isEqualNode(want)) return;
  if (have.nodeType !== 1) {
    if (have.nodeValue !== want.nodeValue) have.nodeValue = want.nodeValue;
    return;
  }
  if (have.getAttribute('aria-busy') === 'true') return;  // a button that is still working keeps its state
  for (const a of Array.from(have.attributes)) {
    if (!want.hasAttribute(a.name) && !(a.name === 'open' && have.nodeName === 'DETAILS')) have.removeAttribute(a.name);
  }
  for (const a of Array.from(want.attributes)) {
    if (a.name === 'open' && have.nodeName === 'DETAILS') continue;  // the reader decides what is open
    if (have.getAttribute(a.name) !== a.value) have.setAttribute(a.name, a.value);
  }
  for (const p of PATCH_PROPS) {
    if (want.hasAttribute(p)) continue;
    if (have[p] !== want[p]) have[p] = want[p];
  }
  if (have.type === 'checkbox' && have.checked !== want.checked) have.checked = want.checked;
  if (have.nodeName === 'TEXTAREA' || have.nodeName === 'SELECT') return;
  patchChildren(have, want, asText);
}

function patchChildren(parent, src, asText) {
  const keyed = new Map();
  for (const el of parent.children) { const k = _patchKey(el); if (k) keyed.set(k, el); }
  let cur = parent.firstChild;
  for (const want of Array.from(src.childNodes)) {
    while (cur && cur._keep) cur = cur.nextSibling;
    const k = _patchKey(want);
    const have = k ? keyed.get(k) : (cur && !_patchKey(cur) ? cur : null);
    if (have && have.nodeName === want.nodeName) {
      if (k) keyed.delete(k);
      if (have === cur) cur = cur.nextSibling; else parent.insertBefore(have, cur);
      patchNode(have, want, asText);
    } else {
      parent.insertBefore(asText ? document.importNode(want, true) : want, cur);
    }
  }
  while (cur) {
    const next = cur.nextSibling;
    if (!cur._keep) parent.removeChild(cur);
    cur = next;
  }
}

function patchInto(el, src, asText) {
  const active = el.contains(document.activeElement) ? document.activeElement : null;
  patchChildren(el, src, asText);
  if (active && active.isConnected && document.activeElement !== active) active.focus({ preventScroll: true });
}

function patchHtml(el, html) {
  if (!el) return;
  const t = document.createElement('template');
  t.innerHTML = html;
  patchInto(el, t.content, true);
}

/* ---------------- LCD numerals ---------------- */
// Each glyph: width in pixels, then seven rows as base-32 digits (one bit per pixel).
const PX_GLYPHS = {
  '0': '5ehjlphe', '1': '32622227', '2': '5eh1248v', '3': '5u11e11u', '4': '526aiv22', '5': '5vgu11he',
  '6': '5egguhhe', '7': '5v124888', '8': '5ehhehhe', '9': '5ehhf11e', '.': '20000033', ':': '10010100',
  '-': '30007000', '/': '511248gg', '%': '5pp248jj', '°': '37570000', 'C': '5ehggghe', 'K': '5hikokih',
  'M': '5hrllhhh', 'G': '5ehgnhhe', 'B': '5uhhuhhu', 'N': '5hpljhhh', 'A': '5ehhvhhh', 'O': '5ehhhhhe',
  'F': '5vgguggg', '?': '5eh16404', '↓': '54444ve4', '↑': '54ev4444', ' ': '20000000',
};

function pxSvg(text) {
  let x = 0;
  let d = '';
  for (const ch of String(text)) {
    const g = PX_GLYPHS[ch];
    if (!g) return '';
    const w = Number(g[0]);
    for (let r = 0; r < 7; r++) {
      const bits = parseInt(g[r + 1], 32);
      for (let c = 0; c < w; c++) {
        if (!(bits >> (w - 1 - c) & 1)) continue;
        let run = 1;
        while (c + run < w && (bits >> (w - 1 - c - run) & 1)) run++;
        d += 'M' + (x + c) + ' ' + r + 'h' + run + 'v1h-' + run + 'z';
        c += run;
      }
    }
    x += w + 1;
  }
  return '<svg class="px" viewBox="0 0 ' + Math.max(1, x - 1) + ' 7" preserveAspectRatio="xMinYMid" shape-rendering="crispEdges" aria-hidden="true"><path d="' + d + '"/></svg>';
}

function setPx(id, text) {
  const el = document.getElementById(id);
  if (!el) return;
  const svg = pxSvg(text);
  patchHtml(el, svg ? '<span class="sr-only">' + esc(text) + '</span>' + svg : esc(text));
}

function safeStoreSet(storeName, key, val) {
  try {
    const s = storeName === 'session' ? sessionStorage : localStorage;
    s.setItem(key, String(val));
  } catch (_e) { /* private or restricted storage */ }
}

function safeStoreRemove(storeName, key) {
  try {
    const s = storeName === 'session' ? sessionStorage : localStorage;
    s.removeItem(key);
  } catch (_e) { /* private or restricted storage */ }
}

function prefersReducedMotion() {
  try {
    return Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  } catch (_e) {
    return false;
  }
}

function smoothScrollIntoView(el, block) {
  if (!el || typeof el.scrollIntoView !== 'function') return;
  el.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: block || 'start' });
}

function syncThemeColorMeta(theme) {
  const meta = document.querySelector('meta[name="theme-color"]');
  if (!meta) return;
  const map = { dark: '#101920', light: '#dfe6ea', contrast: '#000000' };
  meta.setAttribute('content', map[theme] || '#101920');
}

function _makeCopyable(el, text, okMsg) {
  if (!el) return el;
  el.style.cursor = 'pointer';
  el.setAttribute('role', 'button');
  el.tabIndex = 0;
  const run = () => copyText(text, okMsg || ('Copied: ' + text));
  el.onclick = run;
  el.onkeydown = (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      run();
    }
  };
  return el;
}

function _syncModalBodyLock() {
  const modalIds = ['search-modal', 'phone-modal', 'shortcuts-modal', 'backup-modal', 'upgrade-modal', 'app-detail'];
  const anyOpen = modalIds.some(id => {
    const el = document.getElementById(id);
    return Boolean(el && !el.hidden);
  });
  document.body.classList.toggle('modal-open', anyOpen);
}

function _activeTopModal() {
  for (const id of ['search-modal', 'shortcuts-modal', 'phone-modal', 'backup-modal', 'upgrade-modal', 'app-detail']) {
    const el = document.getElementById(id);
    if (el && !el.hidden) return el;
  }
  return null;
}

let _shortcutsReturnFocus = null;
function toggleShortcutsModal(force) {
  const modal = document.getElementById('shortcuts-modal');
  if (!modal) return;
  const nextOpen = typeof force === 'boolean' ? force : modal.hidden;
  if (nextOpen && modal.hidden) _shortcutsReturnFocus = document.activeElement;
  modal.hidden = !nextOpen;
  _syncModalBodyLock();
  if (nextOpen) {
    const closeBtn = modal.querySelector('button');
    if (closeBtn) closeBtn.focus();
  } else {
    const ret = (_shortcutsReturnFocus && _shortcutsReturnFocus.isConnected && _shortcutsReturnFocus.focus)
      ? _shortcutsReturnFocus
      : document.getElementById('btn-shortcuts');
    _shortcutsReturnFocus = null;
    if (ret) ret.focus();
  }
}

function tierPillHtml(tier, pool) {
  const rawT = Number(tier);
  const t = (rawT === 1 || rawT === 2 || rawT === 3) ? rawT : 1;
  const p = String(pool || 'compute').toUpperCase();
  const cls = t === 3 ? 'neutral' : (t === 2 ? 'purple' : 'accent');  // colours of status stay free for status
  return '<span class="pill ' + cls + '">T' + t + ' · ' + esc(p) + '</span>';
}

function setPoolFilter(filterKey) {
  activePoolFilter = filterKey || 'all';
  if (lastLive) {
    renderPoolStrip(lastLive.summary);
    renderNodesGrid(lastLive);
  }
}

function onNodeFilterChange() {
  try {
    localStorage.setItem('pc_node_view', JSON.stringify({
      status: document.getElementById('node-status-filter')?.value || 'all',
      sort: document.getElementById('node-sort')?.value || 'default',
    }));
  } catch (_e) { /* private mode */ }
  if (lastLive) renderNodesGrid(lastLive);
}

function _restoreSelect(id, value) {
  const sel = document.getElementById(id);
  if (sel && value && Array.from(sel.options).some(o => o.value === String(value))) sel.value = String(value);
  return sel ? sel.value : '';
}

// ---- "Updated 5 s ago": how fresh the numbers on screen are ----
let _lastSampleRecvMs = 0;  // browser time at which the shown sample was taken
let _sampleMonotonicMs = 0;
let _lastSampleNote = '';

function _fmtAge(sec) {
  if (sec < 5) return 'just now';
  if (sec < 90) return Math.round(sec) + ' s ago';
  if (sec < 5400) return Math.round(sec / 60) + ' min ago';
  return Math.round(sec / 3600) + ' h ago';
}

function renderLastUpdated() {
  const el = document.getElementById('last-updated');
  // Leave error and status messages alone until the next good sample replaces them.
  if (!el || !_lastSampleRecvMs || !(el.textContent === '' || el.textContent.startsWith('Updated '))) return;
  // Wall time accounts for sleep on devices whose monotonic clock pauses. A
  // backwards date correction must never make this same sample look younger.
  const age = Math.max(0, Date.now() - _lastSampleRecvMs, performance.now() - _sampleMonotonicMs) / 1000;
  el.textContent = 'Updated ' + _fmtAge(age) + (_lastSampleNote ? ' · ' + _lastSampleNote : '');
}

function renderPoolStrip(summary) {
  const strip = document.getElementById('pool-strip');
  if (!strip) return;
  const gb = mb => ((Number(mb) || 0) / 1024).toFixed(1) + ' GB';
  const chip = (key, label, count, title) => {
    const on = activePoolFilter === key;
    return '<button class="pool-chip' + (on ? ' active' : '') + '" data-key="' + esc(key) + '" aria-pressed="' + on + '" title="' + esc(title)
      + '" onclick="setPoolFilter(' + jsArg(key) + ')">' + label + ' <span class="n">' + esc(count) + '</span></button>';
  };
  patchHtml(strip, chip('all', 'All phones', summary.nodes_ready + '/' + summary.nodes_total,
    summary.total_cores + ' cores · ' + gb(summary.mem_total_mb) + ' memory')
    + (Array.isArray(summary.pools) ? summary.pools : []).map(p =>
      chip('pool:' + p.pool, 'T' + esc(p.tier) + ' · ' + esc(p.pool), p.nodes_ready + '/' + p.nodes_total,
        p.total_cores + ' cores · ' + gb(p.mem_total_mb) + ' · ' + (p.node_ids || []).join(', '))).join(''));
}

function openNodeTierEditor(nodeId) {
  if (!lastLive) return;
  const n = (lastLive.summary.nodes || []).find(x => x.id === nodeId);
  if (!n) return;
  const ed = document.getElementById('node-tier-editor');
  const cfgTier = Number(n.configured_tier || 0);
  const cfgPool = String(n.configured_pool || 'auto');
  ed.style.display = 'block';
  ed.innerHTML = '<div class="row" style="justify-content:space-between; margin-bottom:8px;">'
    + '<h3 style="margin:0;">Configure Tier, Pool &amp; Dual-Plane for <span class="mono">' + esc(n.id) + '</span> (' + esc(n.host) + ')</h3>'
    + '<button class="small ghost" onclick="closeNodeTierEditor()">✕ Close</button></div>'
    + '<div class="form-grid">'
    + '<div class="field"><label for="ed-tier">Tier Role</label><select id="ed-tier">'
    + '<option value="0"' + (cfgTier === 0 ? ' selected' : '') + '>Auto-Detect (from OS/Docker)</option>'
    + '<option value="1"' + (cfgTier === 1 ? ' selected' : '') + '>Tier 1 · Termux Compute &amp; AI</option>'
    + '<option value="2"' + (cfgTier === 2 ? ' selected' : '') + '>Tier 2 · Debian 13 Services</option>'
    + '<option value="3"' + (cfgTier === 3 ? ' selected' : '') + '>Tier 3 · Docker (Ubuntu Touch / Linux)</option>'
    + '</select></div>'
    + '<div class="field"><label for="ed-pool">Workload Pool</label>'
    + '<input id="ed-pool" value="' + esc(cfgPool) + '" placeholder="auto / compute / services / docker" /></div>'
    + '<div class="field"><label for="ed-conc">Max Parallel Jobs</label>'
    + '<input id="ed-conc" type="number" min="1" max="32" value="' + esc(n.max_concurrency || 2) + '" /></div>'
    + '<div class="field"><label for="ed-notes">Phone Label / Notes</label>'
    + '<input id="ed-notes" maxlength="240" value="' + esc(n.notes || '') + '" placeholder="e.g. Shelf 2 · USB Port 3" /></div>'
    + '<div class="field"><label for="ed-usb-host">USB Control Host (optional Dual-Plane)</label>'
    + '<input id="ed-usb-host" value="' + esc(n.usb_host || '') + '" placeholder="e.g. 10.77.1.2 (leave blank for single-plane)" /></div>'
    + '<div class="field"><label for="ed-wifi-host">Wi-Fi Data Host (optional Dual-Plane)</label>'
    + '<input id="ed-wifi-host" value="' + esc(n.wifi_host || '') + '" placeholder="e.g. 192.168.1.201 (leave blank for single-plane)" /></div>'
    + '</div>'
    + '<div class="row" style="margin:0;">'
    + '<button id="btn-save-node-tier" class="small primary" onclick="saveNodeTier(' + jsArg(n.id) + ')">Save Changes</button>'
    + '<span class="hint" style="margin:0;">Effective now: ' + tierPillHtml(n.tier, n.pool) + '</span>'
    + '</div>';
}

function closeNodeTierEditor() {
  const ed = document.getElementById('node-tier-editor');
  if (ed) {
    ed.style.display = 'none';
    ed.innerHTML = '';
  }
}

async function saveNodeTier(nodeId) {
  await withBusyAction('node-tier:' + nodeId, 'btn-save-node-tier', 'Saving...', async () => {
    const tier = Number(document.getElementById('ed-tier').value || 0);
    const pool = document.getElementById('ed-pool').value.trim() || 'auto';
    const max_concurrency = Number(document.getElementById('ed-conc').value || 2);
    const notesEl = document.getElementById('ed-notes');
    const notes = notesEl ? notesEl.value.trim() : undefined;
    const usbEl = document.getElementById('ed-usb-host');
    const wifiEl = document.getElementById('ed-wifi-host');
    const payload = { id: nodeId, tier, pool, max_concurrency };
    if (notes !== undefined) payload.notes = notes;
    if (usbEl) payload.usb_host = usbEl.value.trim();
    if (wifiEl) payload.wifi_host = wifiEl.value.trim();
    const data = await authPost('/api/nodes/update', payload);
    if (data.error) { showToast('Update failed: ' + data.error, 'bad'); return; }
    closeNodeTierEditor();
    showPolicyResult('Saved tier ' + (tier || 'auto') + ' and pool ' + pool + ' for ' + nodeId + '.', data.pushed);
    refreshLive({ fresh: true });
    if (document.getElementById('panel-network')?.classList.contains('active')) loadTransportStatus();
  });
}

/* ---------------- Master -> Worker pinned TLS (mirrors `pc tls pin|unpin|allow-http|deny-http`) ---------------- */
const TLS_LEGACY_WARNING = 'Plain HTTP is readable by anyone on the same Wi-Fi: commands, job output and deploy env (including generated app passwords).';

function workerTlsPill(wt) {
  if (!wt || typeof wt !== 'object') return '';
  const mode = String(wt.mode || '');
  if (mode === 'tls') {
    const fpTitle = wt.fingerprint_display ? ('Pinned TLS · SHA-256 ' + wt.fingerprint_display) : 'Pinned TLS';
    return ' <span class="pill ok" title="' + esc(fpTitle) + '">🔒 TLS</span>';
  }
  if (mode === 'legacy-http') {
    return ' <span class="pill warn" title="' + esc(TLS_LEGACY_WARNING) + '">⚠ PLAIN HTTP</span>';
  }
  if (mode === 'local-http') {
    return ' <span class="pill neutral" title="Same machine as the Master: control traffic never leaves this machine">⌂ SAME HOST</span>';
  }
  return ' <span class="pill bad" title="' + esc(wt.error || 'No pinned TLS certificate: the Master refuses to send it commands') + '">✕ NOT PINNED</span>';
}

function findLiveNode(nodeId) {
  if (!lastLive || !lastLive.summary) return null;
  return (lastLive.summary.nodes || []).find(x => x.id === nodeId) || null;
}

function openNodeTlsEditor(nodeId) {
  const n = findLiveNode(nodeId);
  const ed = document.getElementById('node-tls-editor');
  if (!n || !ed) return;
  const wt = (n.worker_tls && typeof n.worker_tls === 'object') ? n.worker_tls : {};
  const mode = String(wt.mode || 'unpinned');
  let html = '<div class="row" style="justify-content:space-between; margin-bottom:8px;">'
    + '<h3 style="margin:0;">Master→Worker TLS for <span class="mono">' + esc(n.id) + '</span> (' + esc(n.host) + ')</h3>'
    + '<button class="small ghost" onclick="closeNodeTlsEditor()">✕ Close</button></div>'
    + '<p class="hint" style="margin:0 0 6px;">Transport:' + workerTlsPill(wt) + ' ' + esc(wt.label || mode) + '</p>';
  if (wt.fingerprint_display) {
    html += '<p class="hint mono" style="margin:0 0 6px; overflow-wrap:anywhere;">Pinned SHA-256: ' + esc(wt.fingerprint_display) + '</p>';
  }
  if (wt.error) html += '<p class="hint" style="color:var(--bad); margin:0 0 6px;">' + esc(wt.error) + '</p>';
  if (wt.warning) html += '<p class="hint" style="color:var(--warn); margin:0 0 6px;">⚠ ' + esc(wt.warning) + '</p>';
  html += '<div class="field"><label for="tls-fp-input">SHA-256 fingerprint shown by <code class="mono">pc tls show</code> on the phone itself</label>'
    + '<input id="tls-fp-input" class="mono" autocomplete="off" spellcheck="false" placeholder="AB:CD:EF:… (64 hex characters, colons optional)" /></div>'
    + '<p class="hint" style="margin:0 0 8px;">Run <code class="mono">pc tls show</code> in Termux on that phone and type what it prints. '
    + 'Never copy a fingerprint from what the network presents: only the phone itself proves which certificate is genuine. '
    + 'Easier: <code class="mono">pc sync --node-id ' + esc(n.id) + '</code> on the Master pins it over SSH (then click Reload Config from Disk).</p>'
    + '<div class="row" style="margin:0;">'
    + '<button id="btn-tls-pin" class="small primary" onclick="pinNodeTls(' + jsArg(n.id) + ', false)">' + (wt.fingerprint ? 'Replace Pinned Certificate' : 'Pin Certificate') + '</button>';
  if (wt.same_host) {
    html += '<button id="btn-tls-pin-local" class="small" onclick="pinNodeTls(' + jsArg(n.id) + ', true)" title="Reads this machine’s own worker certificate from disk (pc tls pin --local)">Pin This Machine’s Certificate</button>';
  }
  if (wt.fingerprint) {
    html += '<button id="btn-tls-unpin" class="small danger" onclick="unpinNodeTls(' + jsArg(n.id) + ')">Unpin</button>';
  }
  if (wt.legacy_http) {
    html += '<button id="btn-tls-deny-http" class="small" onclick="setNodeHttpFallback(' + jsArg(n.id) + ', false)">Remove Plain-HTTP Fallback</button>';
  } else if (mode === 'unpinned') {
    html += '<button id="btn-tls-allow-http" class="small danger" onclick="setNodeHttpFallback(' + jsArg(n.id) + ', true)">Allow Plain HTTP (Legacy)</button>';
  }
  html += '</div>';
  if (mode === 'unpinned') {
    html += '<p class="hint" style="color:var(--warn); margin:8px 0 0;">⚠ Allow plain HTTP only as a short stopgap for a phone without openssl. ' + esc(TLS_LEGACY_WARNING) + '</p>';
  }
  ed.style.display = 'block';
  ed.innerHTML = html;
}

function closeNodeTlsEditor() {
  const ed = document.getElementById('node-tls-editor');
  if (ed) {
    ed.style.display = 'none';
    ed.innerHTML = '';
  }
}

function _normTlsFingerprint(raw) {
  return String(raw || '').trim().toLowerCase().replace(/^sha256( fingerprint)?\s*[:=]\s*/, '').replace(/[:\s]/g, '');
}

async function pinNodeTls(nodeId, useLocal) {
  const n = findLiveNode(nodeId);
  const wt = (n && n.worker_tls && typeof n.worker_tls === 'object') ? n.worker_tls : {};
  let payload;
  if (useLocal) {
    payload = { node_id: nodeId, local: true };
  } else {
    const raw = (document.getElementById('tls-fp-input')?.value || '').trim();
    if (!raw) { showToast('Type the fingerprint that pc tls show prints on the phone first.', 'warn'); return; }
    const clean = _normTlsFingerprint(raw);
    if (wt.fingerprint && clean !== wt.fingerprint
        && !confirmAction('Replace the pinned certificate of ' + nodeId + '? Do this only if the phone was reinstalled or its ~/.phonecluster/tls was reset, and the new fingerprint came from pc tls show on the phone itself.')) return;
    payload = { node_id: nodeId, fingerprint: raw };
  }
  await withBusyAction('tls-pin:' + nodeId, useLocal ? 'btn-tls-pin-local' : 'btn-tls-pin', 'Pinning...', async () => {
    const data = await authPost('/api/tls/pin', payload);
    if (data.error) { showToast('Pin failed: ' + data.error, 'bad'); return; }
    closeNodeTlsEditor();
    const verb = data.status === 'changed' ? 'Re-pinned' : (data.status === 'unchanged' ? 'Already pinned' : 'Pinned');
    showToast(verb + ' ' + nodeId + ': SHA-256 ' + (data.fingerprint_display || ''), 'ok');
    refreshLive({ fresh: true });
  });
}

async function unpinNodeTls(nodeId) {
  const requireOn = Boolean(lastLive && lastLive.summary && lastLive.summary.worker_tls && lastLive.summary.worker_tls.require_worker_tls);
  if (!confirmAction('Unpin ' + nodeId + '? The Master refuses to send it commands until it is pinned again'
      + (requireOn ? ', and its worker refuses plain HTTP.' : '.'))) return;
  await withBusyAction('tls-unpin:' + nodeId, 'btn-tls-unpin', 'Unpinning...', async () => {
    const data = await authPost('/api/tls/unpin', { node_id: nodeId });
    if (data.error) { showToast('Unpin failed: ' + data.error, 'bad'); return; }
    closeNodeTlsEditor();
    showToast('Unpinned ' + nodeId + '. ' + (data.warning || 'The Master refuses it until it is pinned again.'), 'warn');
    refreshLive({ fresh: true });
  });
}

async function setNodeHttpFallback(nodeId, allow) {
  const n = findLiveNode(nodeId);
  const pinned = Boolean(n && n.worker_tls && n.worker_tls.fingerprint);
  if (allow) {
    if (!confirmAction('Allow PLAIN HTTP to ' + nodeId + '? ' + TLS_LEGACY_WARNING + ' Use it only until the phone can be pinned.')) return;
  } else if (!pinned && !confirmAction('Remove the plain-HTTP fallback for ' + nodeId + '? Without a pinned certificate the Master refuses it.')) {
    return;
  }
  await withBusyAction('tls-http:' + nodeId, allow ? 'btn-tls-allow-http' : 'btn-tls-deny-http', 'Saving...', async () => {
    const data = await authPost(allow ? '/api/tls/allow-http' : '/api/tls/deny-http', { node_ids: [nodeId] });
    if (data.error) { showToast('Update failed: ' + data.error, 'bad'); return; }
    closeNodeTlsEditor();
    if (allow) {
      showToast(data.warning || ('Plain HTTP allowed for ' + nodeId + '.'), 'warn');
    } else {
      const refused = Array.isArray(data.now_refused) && data.now_refused.length > 0;
      showToast('Plain-HTTP fallback removed for ' + nodeId + '.' + (refused ? ' The Master refuses it until it is pinned.' : ''), refused ? 'warn' : 'ok');
    }
    refreshLive({ fresh: true });
  });
}

// Interactive Web Terminal state
const termCwds = {};
const termHistory = [];
let termHistIdx = -1;
let termDraft = '';
let termTranscript = [];
let activeTermJob = null;
let termElapsedTimer = null;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function jsArg(s) {
  return esc(JSON.stringify(String(s ?? '')).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029'));
}

function fmtUptime(sec) {
  if (sec == null) return '-';
  const num = Number(sec);
  if (!Number.isFinite(num) || num < 0) return '-';
  const d = Math.floor(num / 86400);
  const h = Math.floor((num % 86400) / 3600);
  const m = Math.floor((num % 3600) / 60);
  if (d > 0) return d + 'd ' + h + 'h';
  if (h > 0) return h + 'h ' + m + 'm';
  return m + 'm';
}

// Line chart. series: [{values, color}], colour being a CSS variable name, so switching theme needs no redraw.
// opts: {max, height, points, limit, fill}. A missing value leaves a gap.
function chartSvg(series, opts) {
  const o = opts || {};
  const w = 300, h = o.height || 22, pad = 2;
  const cap = Math.max(2, o.points || CHART_POINTS);
  const max = Number(o.max) > 0 ? Number(o.max) : 1;
  const step = w / (cap - 1);
  const yOf = v => h - pad - Math.max(0, Math.min(1, Number(v) / max)) * (h - 2 * pad);
  let body = '';
  for (const s of series) {
    const vals = (Array.isArray(s.values) ? s.values : []).slice(-cap);
    const off = cap - vals.length;
    const color = 'var(' + esc(s.color) + ')';
    let line = '';
    let area = '';
    let start = -1;
    vals.concat([null]).forEach((v, i) => {
      const ok = v !== null && v !== undefined && Number.isFinite(Number(v));
      if (ok) {
        const x = ((off + i) * step).toFixed(1), y = yOf(v).toFixed(1);
        if (start < 0) {
          start = (off + i) * step;
          line += 'M' + (start > step ? start - step : start).toFixed(1) + ',' + y;
          area += 'M' + (start > step ? start - step : start).toFixed(1) + ',' + h + 'V' + y;
        }
        line += 'L' + x + ',' + y;
        area += 'L' + x + ',' + y;
      } else if (start >= 0) {
        area += 'V' + h + 'Z';
        start = -1;
      }
    });
    if (!line) continue;
    if (o.fill !== false) body += '<path d="' + area + '" fill="' + color + '" fill-opacity="0.16"/>';
    body += '<path d="' + line + '" fill="none" stroke="' + color + '" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" vector-effect="non-scaling-stroke"/>';
  }
  if (Number(o.limit) > 0 && Number(o.limit) <= max) {
    const y = yOf(o.limit).toFixed(1);
    body += '<line x1="0" x2="' + w + '" y1="' + y + '" y2="' + y + '" stroke="var(--bad)" stroke-width="1" stroke-dasharray="4 4" vector-effect="non-scaling-stroke"/>';
  }
  return '<svg class="chart-svg" viewBox="0 0 ' + w + ' ' + h + '" preserveAspectRatio="none" aria-hidden="true">' + body + '</svg>';
}

const CHART_POINTS = 60;
const INK_COLS = 48;
const INK_ROWS = 16;

// The LCD's own graph: one column per sample, whole pixels only, unlit segments faintly visible behind.
// kind: 'bars' (share of max), 'trace' (one lit pixel per sample between min and max), 'mirror' (a up, b down).
function inkSvg(kind, a, b, opts) {
  const col = (i, row, n) => 'M' + (i * 4) + ' ' + (row * 4) + 'h3v' + (n * 4) + 'h-3z';
  const lo = Number(opts.min) || 0, max = Math.max(lo + 1e-6, Number(opts.max) || 1);
  const off = INK_COLS - a.length;
  const half = kind === 'mirror' ? INK_ROWS / 2 : INK_ROWS;
  const level = v => (v === null || v === undefined || !Number.isFinite(Number(v))) ? 0
    : Math.min(half, Math.max(Number(v) > lo ? 1 : 0, Math.round((Number(v) - lo) / (max - lo) * half)));
  let ghost = '';
  for (let i = 0; i < INK_COLS; i++) ghost += col(i, 0, INK_ROWS);
  let on = '';
  a.forEach((v, i) => {
    const n = level(v);
    if (n) on += kind === 'trace' ? col(off + i, INK_ROWS - n, 1) : col(off + i, half - n, n);
  });
  if (kind === 'mirror') b.forEach((v, i) => { const n = level(v); if (n) on += col(off + i, half, n); });
  let limit = '';
  if (Number(opts.limit) > lo && Number(opts.limit) < max) {
    const y = Math.round(INK_ROWS * 4 * (1 - (Number(opts.limit) - lo) / (max - lo)));
    limit = '<line x1="0" x2="' + (INK_COLS * 4 - 1) + '" y1="' + y + '" y2="' + y + '" vector-effect="non-scaling-stroke"/>';
  }
  return '<svg class="ink" viewBox="0 0 ' + (INK_COLS * 4 - 1) + ' ' + (INK_ROWS * 4) + '" preserveAspectRatio="none" aria-hidden="true">'
    + '<path class="ghost" d="' + ghost + '"/><path d="' + on + '"/>' + limit + '</svg>';
}

// Point at (or touch) any chart to read the sample under the finger. A chart describes itself in el._plot:
// {cols, off, n, text(i)}: how many columns it has, how many are empty on the left, and what to say about sample i.
function _chartPoint(e) {
  const box = e.target && e.target.closest ? e.target.closest('.chart-box') : null;
  for (const old of document.querySelectorAll('.chart-cursor, .chart-tip')) if (!box || old.parentNode !== box) old.remove();
  const plot = box && box._plot;
  if (!plot || !plot.n) return;
  const r = box.getBoundingClientRect();
  const i = Math.max(0, Math.min(plot.n - 1, Math.floor((e.clientX - r.left) / r.width * plot.cols) - plot.off));
  let cur = box.querySelector('.chart-cursor'), tip = box.querySelector('.chart-tip');
  if (!cur) {
    cur = document.createElement('i');
    cur.className = 'chart-cursor';
    tip = document.createElement('span');
    tip.className = 'chart-tip mono';
    cur._keep = tip._keep = true;
    box.append(cur, tip);
  }
  tip.textContent = plot.text(i);
  const x = (plot.off + i + 0.5) / plot.cols * r.width;
  const half = tip.offsetWidth / 2;
  cur.style.left = (x - 1) + 'px';
  tip.style.left = Math.max(half - 8, Math.min(r.width - half + 8, x)) + 'px';
}
document.addEventListener('pointermove', _chartPoint, { passive: true });
document.addEventListener('pointerdown', _chartPoint, { passive: true });

function _sampleAge(pts, i) {
  const sec = Math.max(0, Number(pts[pts.length - 1].ts || 0) - Number(pts[i].ts || 0));
  return sec < 3 ? 'now' : (sec < 90 ? Math.round(sec) + ' s ago' : Math.round(sec / 60) + ' min ago');
}

function fmtKbps(v) {
  const n = Number(v) || 0;
  if (n >= 1024) return (n / 1024).toFixed(1) + ' MB/s';
  return (n >= 10 ? Math.round(n) : n.toFixed(1)) + ' KB/s';
}

function fmtRateShort(v) {
  const n = Number(v) || 0;
  return n >= 1024 ? (n / 1024).toFixed(1) + 'M' : Math.round(n) + 'K';
}

function _segHtml(on, total, stepped) {
  let out = '';
  for (let i = 0; i < total; i++) {
    out += '<i' + (i < on ? ' class="on"' : '') + (stepped ? ' style="height:' + Math.round(100 * (i + 1) / total) + '%"' : '') + '></i>';
  }
  return out;
}

// The status line of the lit panel: signal = phones ready for work, battery = average charge.
function renderLcdStatus(d, nodes) {
  document.getElementById('cluster-graphs')?.classList.remove('cold');
  const total = Number(d.nodes_total ?? nodes.length) || 0, ready = Number(d.nodes_ready) || 0;
  patchHtml(document.getElementById('lcd-signal'), _segHtml(total ? Math.ceil(5 * ready / total) : 0, 5, true));
  const charge = nodes.filter(n => n.online && n.health && n.health.has_battery !== false && !n.no_battery && n.health.battery_pct != null)
    .map(n => Number(n.health.battery_pct)).filter(Number.isFinite);
  const avg = charge.length ? charge.reduce((a, b) => a + b, 0) / charge.length : null;
  const batt = document.getElementById('lcd-batt');
  batt.hidden = avg == null;
  patchHtml(batt, _segHtml(avg == null ? 0 : Math.round(avg / 20), 5, false));
  document.getElementById('lcd-batt-text').textContent = avg == null ? '' : Math.round(avg) + '% average charge';
}

function renderClusterGraphs(cHist, d, tempLimit) {
  if (!document.getElementById('cluster-graphs')) return;
  const pts = (Array.isArray(cHist) ? cHist : []).slice(-INK_COLS);
  const span = pts.length > 1 ? Math.max(0, Number(pts[pts.length - 1].ts || 0) - Number(pts[0].ts || 0)) : 0;
  document.getElementById('graphs-span').textContent = span
    ? 'last ' + (span >= 120 ? Math.round(span / 60) + ' min' : Math.round(span) + ' s') : 'collecting samples';
  const draw = (id, label, kind, a, b, opts, text) => {
    const box = document.getElementById(id);
    if (!box) return;
    box._plot = { cols: INK_COLS, off: INK_COLS - pts.length, n: pts.length, text: i => text(i) + ' · ' + _sampleAge(pts, i) };
    box.setAttribute('aria-label', label);
    patchHtml(box, inkSvg(kind, a, b, opts));
  };
  const pct = v => (Number(v) || 0).toFixed(0) + '%';
  const peak = vals => vals.length ? Math.max(...vals) : 0;
  const cpu = pts.map(p => Number(p.cpu_pct) || 0), ram = pts.map(p => Number(p.ram_pct) || 0);
  draw('chart-cpu', 'CPU history, peak ' + pct(peak(cpu)), 'bars', cpu, null, { max: 100 }, i => pct(cpu[i]));
  draw('chart-mem', 'Memory history, peak ' + pct(peak(ram)), 'bars', ram, null, { max: 100 }, i => pct(ram[i]));
  const down = pts.map(p => Number(p.net_rx_kbps) || 0), up = pts.map(p => Number(p.net_tx_kbps) || 0);
  draw('chart-net', 'Network history, peak ' + fmtKbps(peak(down)) + ' down and ' + fmtKbps(peak(up)) + ' up', 'mirror', down, up,
    { max: Math.max(1, peak(down), peak(up)) }, i => '↓' + fmtKbps(down[i]) + ' ↑' + fmtKbps(up[i]));
  const temps = pts.map(p => (p.max_temp_c == null ? null : Number(p.max_temp_c)));
  const known = temps.filter(v => v != null);
  draw('chart-temp', known.length ? 'Hottest phone history, peak ' + peak(known).toFixed(1) + ' °C' : 'No temperature reported', 'trace', temps, null,
    { min: Math.min(20, ...known), max: Math.max(Number(tempLimit) + 8 || 50, ...known), limit: tempLimit },
    i => temps[i] == null ? 'not reported' : temps[i].toFixed(1) + ' °C');
}

// One line of a phone card: label | picture | value, all on the card's shared grid.
function meterRow(label, picture, value, tone, title) {
  return '<div class="mini-chart"' + (title ? ' title="' + esc(title) + '"' : '') + '><span class="k">' + esc(label) + '</span>' + picture
    + '<span class="v mono ' + esc(tone || '') + '">' + esc(value) + '</span></div>';
}

function nodeMiniCharts(n, h, nHist, info) {
  const net = { rx: nHist.map(p => p.net_rx_kbps ?? null), tx: nHist.map(p => p.net_tx_kbps ?? null) };
  const row = (label, value, series, opts, tone, title) => meterRow(label, '<div class="mini-chart-box">'
    + (series ? chartSvg(series, opts) : '') + '</div>', value, tone, title);
  return row('CPU', info.cpuPct.toFixed(0) + '%', [{ values: nHist.map(p => p.cpu_pct), color: '--c-cpu' }], { max: 100 },
    info.cpuPct >= 85 ? 'bad' : (info.cpuPct >= 60 ? 'warn' : ''), 'Load ' + (h.load_1m ?? 0) + ' on ' + info.cores + ' cores')
    + row('Memory', info.ramUsedPct.toFixed(0) + '%', [{ values: nHist.map(p => p.ram_pct), color: '--c-mem' }], { max: 100 },
      info.ramUsedPct > 85 ? 'bad' : '', (info.ramUsedMb / 1024).toFixed(1) + ' of ' + (info.memTotNum / 1024).toFixed(1) + ' GB used')
    + row('Network', h.net_rx_kbps == null ? 'n/a' : '↓' + fmtRateShort(h.net_rx_kbps) + ' ↑' + fmtRateShort(h.net_tx_kbps),
      net.rx.length ? [{ values: net.rx, color: '--c-net-down' }, { values: net.tx, color: '--c-net-up' }] : null,
      { max: Math.max(1, ...net.rx, ...net.tx) * 1.1, fill: false }, '', 'Download and upload per second')
    + row('Temp', info.hasTemp ? info.tempNum.toFixed(1) + '°C' : 'no sensor',
      info.hasTemp ? [{ values: nHist.map(p => p.temp_c), color: '--c-temp' }] : null,
      { max: Math.max(50, info.effBlock + 10), limit: info.effBlock, fill: false }, info.tempTone === 'ok' ? '' : info.tempTone,
      'Pauses new work at ' + info.effBlock + '°C');
}

function nodeDiskBars(h) {
  let disks = Array.isArray(h.disks) ? h.disks.filter(dk => dk && typeof dk === 'object' && Number(dk.total_gb) > 0) : [];
  if (!disks.length && Number(h.disk_total_gb) > 0) {
    disks = [{ mount: '', total_gb: Number(h.disk_total_gb), used_gb: Math.max(0, Number(h.disk_total_gb) - Number(h.disk_free_gb || 0)) }];
  }
  return disks.slice(0, 2).map((dk, i) => {
    const tot = Number(dk.total_gb) || 0, used = Number(dk.used_gb) || 0;
    const pct = tot ? Math.min(100, (used / tot) * 100) : 0;
    const tone = pct > 90 ? 'bad' : (pct > 75 ? 'warn' : '');
    return meterRow(i ? 'Disk ' + (i + 1) : 'Storage', barHtml(pct, tone || 'disk'), used.toFixed(0) + '/' + tot.toFixed(0) + ' GB', tone,
      String(dk.mount || dk.device || 'storage') + ': ' + pct.toFixed(0) + '% used');
  }).join('');
}

let _toastDurationMs = 4500;
function showToast(msg, tone) {
  const el = document.getElementById('toast');
  if (!el) return;
  document.getElementById('toast-msg').textContent = msg;
  const cleanTone = tone || 'ok';
  el.className = 'toast ' + cleanTone;
  _toastDurationMs = (cleanTone === 'bad' || cleanTone === 'warn') ? 7000 : 4500;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(hideToast, _toastDurationMs);
}
function hideToast() {
  if (toastTimer) { clearTimeout(toastTimer); toastTimer = null; }
  document.getElementById('toast')?.classList.add('hidden');
}
(function wireToastPause() {
  const el = document.getElementById('toast');
  if (!el) return;
  const pause = () => { if (toastTimer) { clearTimeout(toastTimer); toastTimer = null; } };
  const resume = () => {
    if (el.classList.contains('hidden')) return;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(hideToast, 2500);
  };
  el.addEventListener('mouseenter', pause);
  el.addEventListener('focusin', pause);
  el.addEventListener('mouseleave', resume);
  el.addEventListener('focusout', resume);
})();

function showPolicyResult(message, push) {
  if (!push || !Number.isInteger(push.total)) {
    showToast(message + ' Worker status unavailable.', 'warn');
    return;
  }
  if (!push.total) {
    showToast(message + ' No workers targeted.', 'warn');
    return;
  }
  const disk = Number.isInteger(push.persisted_count)
    ? push.persisted_count + '/' + push.total + ' saved to disk' : 'disk status unavailable';
  const confirmed = push.ok_count === push.total && push.persisted_count === push.total;
  showToast(message + ' ' + push.ok_count + '/' + push.total + ' applied live, ' + disk + '.', confirmed ? 'ok' : 'warn');
}

function getToken() {
  return safeStoreGet('session', 'pc_token', '') || safeStoreGet('local', 'pc_token', '') || '';
}
function updateAuthBadge() {
  const pill = document.getElementById('auth-pill');
  const inp = document.getElementById('auth-token');
  const rem = document.getElementById('remember-token');
  if (rem) rem.checked = Boolean(safeStoreGet('local', 'pc_token', ''));
  const bar = document.getElementById('auth-bar');
  const lockBtn = document.getElementById('btn-auth-lock');
  if (getToken()) {
    if (pill) { pill.textContent = '✓ Unlocked'; pill.className = 'pill ok'; }
    if (inp) { inp.value = ''; inp.placeholder = 'Unlocked — paste a new token to replace, or click Lock'; }
    if (bar) bar.hidden = true;
    if (lockBtn) lockBtn.hidden = false;
  } else {
    if (pill) { pill.textContent = 'Read-only'; pill.className = 'pill neutral'; }
    if (inp) { inp.value = ''; inp.placeholder = DEFAULT_TOKEN_PLACEHOLDER; }
    if (bar) bar.hidden = false;
    if (lockBtn) lockBtn.hidden = true;
  }
}

function renderLoginStatus() {
  const chip = document.getElementById('login-chip');
  const pill = document.getElementById('login-status-pill');
  const text = document.getElementById('login-status-text');
  const forced = document.getElementById('login-forced-note');
  const btnOn = document.getElementById('btn-login-on');
  const btnOff = document.getElementById('btn-login-off');
  if (!loginStatus) {
    if (chip) { chip.textContent = 'Login: unknown'; chip.className = 'pill neutral login-chip'; }
    return;
  }
  const on = Boolean(loginStatus.login_required);
  if (chip) {
    chip.textContent = on ? '🔒 Login on' : '⚠ Login off';
    chip.className = 'pill ' + (on ? 'ok' : 'warn') + ' login-chip';
    chip.title = on
      ? 'Dashboard login is ON: every page needs the token. Click for details.'
      : 'Dashboard login is OFF: anyone on your network can view status. Click to see how to turn it on.';
  }
  if (pill) { pill.textContent = on ? 'ON' : 'OFF'; pill.className = 'pill ' + (on ? 'ok' : 'warn'); }
  if (text) {
    text.textContent = on
      ? 'Login is ON. Every page and API call needs the dashboard token.'
      : 'Login is OFF. Anyone on your network can view cluster status (changes still need the token). Turn it on below or run: pc dashboard-login on';
  }
  if (forced) forced.hidden = !loginStatus.forced_by_flag;
  if (btnOn) btnOn.disabled = on;
  if (btnOff) btnOff.disabled = !on || Boolean(loginStatus.forced_by_flag);
}

async function loadLoginStatus() {
  try {
    const r = await apiFetch('/api/auth/status', { timeoutMs: 8000 });
    const d = await readJsonSafe(r);
    if (r.ok && d && typeof d.login_required === 'boolean') loginStatus = d;
  } catch (_e) {
    // Keep the last known state; the chip says "unknown" until the first answer.
  }
  renderLoginStatus();
}

function openLoginSettings() {
  selectTab('settings', { fromUser: true });
  smoothScrollIntoView(document.getElementById('login-card'), 'start');
}

async function setDashboardLogin(enable) {
  if (!getToken()) {
    showToast('Log in first (paste the token at the top of the page).', 'warn');
    return;
  }
  if (!enable && !confirmAction('Turn dashboard login OFF? Anyone on your network will be able to view cluster status.')) return;
  await withBusyAction('login-toggle', enable ? 'btn-login-on' : 'btn-login-off', 'Saving...', async () => {
    const data = await authPost('/api/network/hardening', { dashboard_require_auth: Boolean(enable) });
    if (!data || data.error) {
      showToast('Could not change login: ' + ((data && data.error) || 'unknown error'), 'bad');
      return;
    }
    showToast(enable ? 'Dashboard login is now ON.' : 'Dashboard login is now OFF.', enable ? 'ok' : 'warn');
  });
  await loadLoginStatus();  // after the busy helper restores the buttons, so ON/OFF disables the right one
}

function openBatterySettings() {
  selectTab('settings', { fromUser: true });
  const h = [...document.querySelectorAll('#panel-settings h2')].find(e => /battery/i.test(e.textContent));
  smoothScrollIntoView(h, 'start');
}

function dismissBatteryBanner() {
  const banner = document.getElementById('battery-banner');
  if (!banner) return;
  try { sessionStorage.setItem('pc_bat_dismissed', banner.dataset.key || ''); } catch (_e) { /* private mode */ }
  banner.classList.add('hidden');
}

function toggleAdvancedTabs(force) {
  const box = document.getElementById('tabs-advanced');
  const btn = document.getElementById('btn-advanced-toggle');
  if (!box) return;
  const open = typeof force === 'boolean' ? force : box.hidden;
  box.hidden = !open;
  if (btn) {
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    btn.textContent = open ? 'Advanced tools ▴' : 'Advanced tools ▾';
  }
  try { localStorage.setItem('pc_advanced_open', open ? '1' : '0'); } catch (_e) { /* private mode */ }
}

// A lock followed by an unlock with the same token is still a new session.
let appSession = 0;
function appRequestGuard(allowAnonymous = false) {
  const session = appSession;
  const token = getToken();
  return () => (allowAnonymous || !!token) && session === appSession && token === getToken();
}

function scrubSensitiveDom(scrubFleet) {
  appSession++;
  liveTag = '';
  clearTimeout(toastTimer);
  hideToast();
  const toastMsg = document.getElementById('toast-msg');
  if (toastMsg) toastMsg.textContent = '';
  if (_phonePageId) closePhonePage();
  closeBackupDialog();
  _relData = null;
  closeAppDetail();
  clearAppUpgrades();
  closeNodeTlsEditor();
  if (_wave1LogAbort) {
    try { _wave1LogAbort.abort(); } catch (_e) { /* already aborted */ }
    _wave1LogAbort = null;
  }
  _clusterLogEntries = [];
  _clusterLogPaused = false;
  _clusterLogQueue = [];
  _clusterLogBehind = false;
  const logBtn = document.getElementById('btn-logs-stream');
  if (logBtn) logBtn.textContent = 'Start Live Stream';
  const logPauseBtn = document.getElementById('btn-ops-log-pause');
  if (logPauseBtn) { logPauseBtn.hidden = true; logPauseBtn.textContent = 'Pause'; logPauseBtn.setAttribute('aria-pressed', 'false'); }
  const logStatus = document.getElementById('ops-log-status');
  if (logStatus) { logStatus.textContent = 'Locked'; logStatus.className = 'pill neutral'; }
  const logBox = document.getElementById('ops-live-logs-box');
  if (logBox) { logBox.replaceChildren(); logBox.textContent = 'Log in to view merged cluster logs.'; }
  document.getElementById('ops-log-apps-list')?.replaceChildren();
  clearTimeout(_relPollTimer); _relPollTimer = null;
  clearTimeout(_radioPollTimer); _radioPollTimer = null;
  clearTimeout(_remotePollTimer); _remotePollTimer = null;
  _radioView = null;
  _notifyView = null;
  _attentionBusy = null;
  _attentionLoadedAt = 0;
  _setupLoadedAt = 0;
  _attentionCount = 0;
  setAppBadgeCount(0);
  _liveFailures = 0;
  _liveFailSince = 0;
  document.body.classList.remove('conn-lost');
  document.getElementById('conn-banner')?.classList.add('hidden');
  const attCard = document.getElementById('attention-card');
  if (attCard) {
    attCard.style.display = 'none';
    attCard.style.borderColor = '';
    const attTitle = document.getElementById('attention-title');
    if (attTitle) attTitle.textContent = 'Needs attention';
  }
  document.getElementById('attention-list')?.replaceChildren();
  const setupCard = document.getElementById('setup-card');
  if (setupCard) {
    setupCard.style.display = 'none';
    const setupTitle = document.getElementById('setup-title');
    if (setupTitle) setupTitle.textContent = 'Get set up';
    const setupBar = document.getElementById('setup-progress-bar');
    if (setupBar) setupBar.style.width = '0%';
  }
  document.getElementById('setup-steps')?.replaceChildren();
  const remNew = document.getElementById('remote-new-device');
  if (remNew) { remNew.replaceChildren(); remNew.style.display = 'none'; }
  document.getElementById('remote-chips')?.replaceChildren();
  const remBody = document.getElementById('remote-body');
  if (remBody) { remBody.replaceChildren(); remBody.textContent = 'Log in to see remote access.'; }
  const notifyPill = document.getElementById('notify-pill');
  if (notifyPill) { notifyPill.textContent = 'Locked'; notifyPill.className = 'pill neutral'; }
  const notifyBody = document.getElementById('notify-body');
  if (notifyBody) { notifyBody.replaceChildren(); notifyBody.textContent = 'Log in to set up notifications.'; }
  document.getElementById('reliability-chips')?.replaceChildren();
  const relBak = document.getElementById('reliability-backups');
  if (relBak) { relBak.replaceChildren(); relBak.textContent = 'Log in to see backup and failover status.'; }
  document.getElementById('reliability-waiting')?.replaceChildren();
  document.getElementById('reliability-offsite')?.replaceChildren();
  document.getElementById('offsite-test-result')?.replaceChildren();
  document.getElementById('reliability-events')?.replaceChildren();
  document.getElementById('radios-chips')?.replaceChildren();
  const radBr = document.getElementById('radios-bridges');
  if (radBr) { radBr.replaceChildren(); radBr.textContent = 'Log in to see the shared radios.'; }
  document.getElementById('radios-adapters')?.replaceChildren();
  const depSum = document.getElementById('apps-deployed-summary');
  if (depSum) { depSum.replaceChildren(); depSum.hidden = true; }
  const depBar = document.getElementById('apps-deployed-filter-bar');
  if (depBar) depBar.hidden = true;
  closeSearch(false);
  _searchItems = [];
  _searchReturnFocus = null;
  const search = document.getElementById('search-input');
  if (search) search.value = '';
  document.getElementById('search-results')?.replaceChildren();
  if (pairPollTimer) { clearInterval(pairPollTimer); pairPollTimer = null; }
  lastPairedKey = null;
  const pairBox = document.getElementById('pair-active-box');
  if (pairBox) pairBox.style.display = 'none';
  const btnClose = document.getElementById('btn-pair-close');
  if (btnClose) btnClose.style.display = 'none';
  const pinEl = document.getElementById('pair-pin');
  if (pinEl) pinEl.textContent = '------';
  const wbEl = document.getElementById('set-webhook');
  if (wbEl) wbEl.value = '';

  termTranscript = [];
  termHistory.length = 0;
  termHistIdx = -1;
  termDraft = '';
  const termScr = document.getElementById('term-screen');
  if (termScr) {
    termScr.innerHTML = '<div class="term-entry"><span class="term-cmd-line">PhoneCluster Unified Terminal</span>'
      + '<div class="hint" style="color:var(--term-muted);">Session cleared on lock. Paste the dashboard token above to log in again.</div></div>';
  }

  lastMapData = null;
  const mapOut = document.getElementById('map-out');
  if (mapOut) mapOut.textContent = 'Batch results will appear here.';
  const mapChips = document.getElementById('map-summary-chips');
  if (mapChips) mapChips.innerHTML = '';
  const mapFbar = document.getElementById('map-filter-bar');
  if (mapFbar) mapFbar.style.display = 'none';
  const btnDlMap = document.getElementById('btn-dl-map');
  if (btnDlMap) btnDlMap.disabled = true;

  lastPipeResults = [];
  const pipeCards = document.getElementById('pipe-results-cards');
  if (pipeCards) pipeCards.innerHTML = '';
  const pipeOut = document.getElementById('pipe-out');
  if (pipeOut) pipeOut.textContent = '';
  const pipeDetails = document.getElementById('pipe-details');
  if (pipeDetails) pipeDetails.hidden = true;

  const wlOut = document.getElementById('wl-action-out');
  if (wlOut) { wlOut.textContent = ''; wlOut.style.display = 'none'; }
  const wlSum = document.getElementById('wl-action-summary');
  if (wlSum) { wlSum.innerHTML = ''; wlSum.style.display = 'none'; }
  const envEl = document.getElementById('mesh-env-code');
  if (envEl) envEl.textContent = '# Unlock or refresh to view cluster env variables.';
  const hostsEl = document.getElementById('mesh-hosts-code');
  if (hostsEl) hostsEl.textContent = '# Unlock or refresh to view .cluster hosts.';

  lastGwEvents = [];
  lastNetAudit = null;
  const gwTbl = document.getElementById('gw-events-table');
  if (gwTbl) gwTbl.innerHTML = '<p class="hint">Log in (top of the page) to inspect Network Guard traffic logs.</p>';
  const netTbl = document.getElementById('net-nodes-table');
  if (netTbl) netTbl.innerHTML = '<p class="hint">Log in (top of the page) to view cluster network posture.</p>';
  const netChk = document.getElementById('net-checks-list');
  if (netChk) netChk.innerHTML = '<p class="hint">Log in (top of the page) to view hardening checks.</p>';
  const gwIso = document.getElementById('gw-isolation-box');
  if (gwIso) gwIso.innerHTML = '';
  const appDep = document.getElementById('apps-deployed-table');
  if (appDep) appDep.innerHTML = '<p class="hint">Log in (top of the page) to manage supervised services.</p>';
  appCatalogCache = [];
  _catalogEtag = '';
  deployedServicesCache = [];
  renderAppsHome([]);
  populateLogsPicker();
  pendingCustomProfileObj = null;
  const appGrid = document.getElementById('apps-catalog-grid');
  if (appGrid) appGrid.replaceChildren();
  const appCnt = document.getElementById('apps-catalog-count');
  if (appCnt) appCnt.textContent = '';
  const appImpBox = document.getElementById('app-import-review-box');
  if (appImpBox) { appImpBox.innerHTML = ''; appImpBox.style.display = 'none'; }
  const btnImp2 = document.getElementById('btn-confirm-import');
  if (btnImp2) btnImp2.disabled = true;
  closeAppLogs();
  document.querySelectorAll('.login-box').forEach(box => box.remove());
  const appLogsB = document.getElementById('app-logs-box');
  if (appLogsB) appLogsB.style.display = 'none';
  const ingTbl = document.getElementById('ingress-routes-table');
  if (ingTbl) ingTbl.innerHTML = '<p class="hint">Log in (top of the page) to manage Master Ingress routes.</p>';
  const thTbl = document.getElementById('thermal-nodes-table');
  if (thTbl) thTbl.innerHTML = '<p class="hint">Log in (top of the page) to configure per-phone thermal limits.</p>';
  const auSnaps = document.getElementById('au-snapshots-table');
  if (auSnaps) auSnaps.innerHTML = '<p class="hint">Log in (top of the page) to inspect Auto-Update status and Profile Backup Vault snapshots.</p>';
  const auAlerts = document.getElementById('au-alerts-box');
  if (auAlerts) auAlerts.innerHTML = '';
  const auRunOut = document.getElementById('au-run-output');
  if (auRunOut) { auRunOut.innerHTML = ''; auRunOut.style.display = 'none'; }
  const auProbe = document.getElementById('au-probe-feedback');
  if (auProbe) { auProbe.innerHTML = ''; auProbe.style.display = 'none'; }
  const usbhNodes = document.getElementById('usbh-nodes-table');
  if (usbhNodes) { usbhNodes.replaceChildren(); usbhNodes.textContent = 'Log in (top of the page) to inspect USB link health and hardening posture.'; }
  const usbhEvents = document.getElementById('usbh-events-table');
  if (usbhEvents) { usbhEvents.replaceChildren(); usbhEvents.textContent = 'No USB freeze watchdog events recorded yet.'; }
  const usbhPrevWrap = document.getElementById('usbh-preview-wrap');
  if (usbhPrevWrap) usbhPrevWrap.style.display = 'none';
  const usbhPrevCode = document.getElementById('usbh-preview-code');
  if (usbhPrevCode) usbhPrevCode.textContent = '';
  for (const alSecretId of ['al-ntfy-token', 'al-tg-token', 'al-webhook-secret', 'al-discord-url', 'al-deadman-url']) {
    const alInp = document.getElementById(alSecretId);
    if (alInp) alInp.value = '';
  }
  const alHist = document.getElementById('al-history-table');
  if (alHist) { alHist.replaceChildren(); alHist.textContent = 'Log in (top of the page) to inspect alerting status and delivery history.'; }
  const alChips = document.getElementById('ops-alerts-chips');
  if (alChips) alChips.replaceChildren();
  lastExportedStack = null;
  const stkPrev = document.getElementById('ops-stack-preview');
  if (stkPrev) { stkPrev.textContent = ''; stkPrev.style.display = 'none'; }

  closeNodeTierEditor();
  lastDoctorChecks = [];
  const docBox = document.getElementById('doctor-list');
  if (docBox) docBox.innerHTML = '<p class="hint">Log in (top of the page), then click "Run Doctor Now".</p>';
  const docBar = document.getElementById('doctor-toolbar');
  if (docBar) docBar.style.display = 'none';
  const docChips = document.getElementById('doctor-summary-chips');
  if (docChips) docChips.innerHTML = '';
  const discBox = document.getElementById('discover-list');
  if (discBox) discBox.innerHTML = '';

  if (scrubFleet) {
    lastLive = null;
    for (const id of ['k-cpu', 'k-ram', 'k-ram-pct', 'k-net', 'k-net-up', 'k-temp', 'k-tasks', 'k-nodes', 'lcd-batt-text']) {
      const el = document.getElementById(id);
      if (el) el.textContent = '-';
    }
    const strip = document.getElementById('pool-strip');
    if (strip) strip.innerHTML = '';
    const logNodesList = document.getElementById('ops-log-nodes-list');
    if (logNodesList) { logNodesList.replaceChildren(); delete logNodesList.dataset.sig; }
  }
  updateDocTitle();
}

function handleAuthFailure(status, retryAfterSec) {
  authLockedByServer = true;
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
  if (pairPollTimer) { clearInterval(pairPollTimer); pairPollTimer = null; }
  const dot = document.getElementById('live-dot');
  if (dot) dot.classList.add('paused');
  const pill = document.getElementById('auth-pill');
  if (status === 429) {
    const wait = Number(retryAfterSec) > 0 ? Math.ceil(Number(retryAfterSec)) : 60;
    authRateLimitUntil = Date.now() + wait * 1000;
    if (pill) { pill.textContent = '⏳ Rate Limited (' + wait + 's)'; pill.className = 'pill bad'; }
    const lu = document.getElementById('last-updated');
    if (lu) lu.textContent = 'Auth rate-limited — auto-refresh paused for ' + wait + 's to prevent lockout.';
    showToast('Too many failed auth attempts — wait ' + wait + 's before retrying.', 'bad');
    return;
  }
  const hadToken = Boolean(getToken());
  if (hadToken) {
    safeStoreRemove('session', 'pc_token');
    safeStoreRemove('local', 'pc_token');
  }
  scrubSensitiveDom(true);
  updateAuthBadge();
  if (pill) {
    pill.textContent = hadToken ? '✕ Token rejected' : '🔒 Locked';
    pill.className = hadToken ? 'pill bad' : 'pill warn';
  }
  const lu = document.getElementById('last-updated');
  if (lu) lu.textContent = 'Login required — paste the dashboard token at the top and press Unlock (auto-refresh paused).';
}

async function verifyAndSaveToken() {
  await withBusyAction('auth-verify', 'btn-auth-unlock', 'Checking...', async () => {
    const inp = document.getElementById('auth-token');
    const raw = inp ? inp.value.trim() : '';
    const candidate = raw || getToken();
    if (!candidate) {
      showToast('Paste the dashboard token first (run `pc dashboard-login show` on the Master).', 'warn');
      return;
    }
    try {
      const r = await apiFetch('/api/auth/verify', {
        headers: { 'Authorization': 'Bearer ' + candidate },
        timeoutMs: 10000,
      });
      if (r.status === 429) {
        const body = await readJsonSafe(r);
        handleAuthFailure(429, body && body.retry_after_sec);
        return;
      }
      if (!r.ok) {
        const body = await readJsonSafe(r);
        showToast((body && body.error) ? body.error : 'That token was rejected. Print the right one with `pc dashboard-login show` on the Master.', 'bad');
        return;
      }
      if (document.getElementById('remember-token').checked) {
        safeStoreSet('local', 'pc_token', candidate);
        safeStoreRemove('session', 'pc_token');
      } else {
        safeStoreSet('session', 'pc_token', candidate);
        safeStoreRemove('local', 'pc_token');
      }
      authLockedByServer = false;
      authRateLimitUntil = 0;
      updateAuthBadge();
      scheduleRefresh();
      loadSafetySettings();
      refreshAll();
      showToast('Token verified — Terminal & Cluster controls unlocked!', 'ok');
    } catch (e) {
      showToast('Could not reach Master to verify token: ' + (e && e.message ? e.message : String(e)), 'bad');
    }
  });
}

function clearToken(silent) {
  safeStoreRemove('session', 'pc_token');
  safeStoreRemove('local', 'pc_token');
  scrubSensitiveDom(false);
  updateAuthBadge();
  if (!silent) {
    refreshAll();
    showToast('Controls locked (Read-Only Mode).', 'neutral');
  }
}

// For repeating work: what falls due while the page is hidden runs once, when it is shown again.
const _dueWhenShown = new Set();
function whenShown(fn) {
  if (document.hidden) _dueWhenShown.add(fn); else fn();
}

function scheduleRefresh() {
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
  const dot = document.getElementById('live-dot');
  const shouldRun = pollMs > 0 && !authLockedByServer && !document.hidden;
  if (shouldRun) {
    if (dot) dot.classList.remove('paused');
    refreshTimer = setInterval(() => refreshLive({ fresh: false }), pollMs);
  } else {
    if (dot) dot.classList.add('paused');
  }
}

function initBacklightPicker() {
  const now = document.documentElement.dataset.lcd;
  const box = document.querySelector('#lcd-pick > div');
  if (!box) return;
  box.innerHTML = BACKLIGHTS.map(([id, name, bg, ink]) => '<label><input type="radio" class="sr-only" name="lcd" value="' + id + '"' + (id === now ? ' checked' : '')
    + '><span class="swatch" style="--sw:' + bg + ';--sw-ink:' + ink + '" aria-hidden="true">' + pxSvg('12:30') + '</span>' + name + '</label>').join('');
  box.addEventListener('change', e => {
    document.documentElement.dataset.lcd = e.target.value;
    safeStoreSet('local', 'pc_lcd', e.target.value);
  });
}

function initPreferences() {
  const { theme: savedTheme, scale: savedScale } = document.documentElement.dataset;
  syncThemeColorMeta(savedTheme);
  initBacklightPicker();
  document.getElementById('theme-select').value = savedTheme;
  document.getElementById('scale-select').value = savedScale;

  document.getElementById('theme-select').addEventListener('change', e => {
    document.documentElement.dataset.theme = e.target.value;
    safeStoreSet('local', 'pc_theme', e.target.value);
    syncThemeColorMeta(e.target.value);
  });
  document.getElementById('scale-select').addEventListener('change', e => {
    document.documentElement.dataset.scale = e.target.value;
    safeStoreSet('local', 'pc_scale', e.target.value);
  });
  document.getElementById('poll-select').addEventListener('change', e => {
    pollMs = Number(e.target.value);
    if (pollMs > 0) safeStoreSet('local', 'pc_poll_ms', String(pollMs));
    else safeStoreRemove('local', 'pc_poll_ms');
    scheduleRefresh();
  });
  try {
    const savedPoll = safeStoreGet('local', 'pc_poll_ms', '');
    if (savedPoll && savedPoll !== '0') pollMs = Number(_restoreSelect('poll-select', savedPoll)) || pollMs;
    const view = JSON.parse(safeStoreGet('local', 'pc_node_view', '{}') || '{}');
    _restoreSelect('node-status-filter', view.status);
    _restoreSelect('node-sort', view.sort);
  } catch (_e) { /* private mode or an old saved value */ }
  setInterval(() => { if (!document.hidden) renderLastUpdated(); }, 1000);

  // Pause background polling when browser tab is hidden to save battery & Master CPU
  document.addEventListener('visibilitychange', () => {
    scheduleRefresh();
    if (document.hidden) return;
    renderLastUpdated();
    if (pollMs > 0 && !authLockedByServer) refreshLive({ fresh: false });
    const due = Array.from(_dueWhenShown);
    _dueWhenShown.clear();
    due.forEach(fn => fn());
  });

  // Enter submits auth token
  const authInp = document.getElementById('auth-token');
  if (authInp) {
    authInp.addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); verifyAndSaveToken(); }
    });
  }

  // Enter submits custom service form & manual node add form
  for (const id of ['custom-svc-name', 'custom-svc-url']) {
    const el = document.getElementById(id);
    if (el) el.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); addCustomService(); } });
  }
  for (const id of ['add-host', 'add-user', 'add-pool']) {
    const el = document.getElementById(id);
    if (el) el.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); addManualNode(); } });
  }

  // Track unsaved edits on Network Guard & Hardening forms so Refresh does not clobber them
  for (const id of ['gw-enabled', 'gw-mode', 'gw-port', 'gw-rpm', 'gw-ssrf', 'gw-inject', 'gw-allowed', 'gw-blocked']) {
    const el = document.getElementById(id);
    if (el) {
      const markGwDirty = () => {
        gwFormDirty = true;
        const p = document.getElementById('gw-unsaved-pill');
        if (p) p.style.display = 'inline-flex';
      };
      el.addEventListener('input', markGwDirty);
      el.addEventListener('change', markGwDirty);
    }
  }
  for (const id of ['hard-subnet', 'hard-ag-url', 'hard-req-auth', 'hard-src-ip', 'hard-signed-only', 'hard-require-tls']) {
    const el = document.getElementById(id);
    if (el) {
      const markHardDirty = () => {
        hardFormDirty = true;
        const p = document.getElementById('hard-unsaved-pill');
        if (p) p.style.display = 'inline-flex';
      };
      el.addEventListener('input', markHardDirty);
      el.addEventListener('change', markHardDirty);
    }
  }
  for (const id of ['tr-mode', 'tr-probe-interval', 'tr-failover-th', 'tr-recovery-th', 'tr-probe-timeout', 'tr-auto-failover', 'tr-auto-recover']) {
    const el = document.getElementById(id);
    if (el) {
      const markTrDirty = () => {
        trFormDirty = true;
        const p = document.getElementById('tr-unsaved-pill');
        if (p) p.style.display = 'inline-flex';
      };
      el.addEventListener('input', markTrDirty);
      el.addEventListener('change', markTrDirty);
    }
  }
  for (const id of ['usbh-wd-enabled', 'usbh-wd-threshold', 'usbh-wd-cooldown', 'usbh-wd-max-hr', 'usbh-wd-poll', 'usbh-wd-wifi-rec', 'usbh-wd-uhubctl']) {
    const el = document.getElementById(id);
    if (el) {
      const markUsbhDirty = () => {
        usbhFormDirty = true;
        const p = document.getElementById('usbh-unsaved-pill');
        if (p) p.style.display = 'inline-flex';
      };
      el.addEventListener('input', markUsbhDirty);
      el.addEventListener('change', markUsbhDirty);
    }
  }
  for (const id of ['au-enabled', 'au-schedule', 'au-window', 'au-canary-node', 'au-signers-file', 'au-health-timeout', 'au-signed-tags', 'au-defer-jobs', 'au-verify-profiles', 'au-rollback-fail', 'au-backup-target', 'au-master-dir', 'au-worker-dir', 'au-storage-node', 'au-keep-backups', 'au-min-disk-mb', 'au-max-app-mb', 'au-backup-appdata']) {
    const el = document.getElementById(id);
    if (el) {
      const markAuDirty = () => {
        auFormDirty = true;
        const p = document.getElementById('au-unsaved-pill');
        if (p) p.style.display = 'inline-flex';
      };
      el.addEventListener('input', markAuDirty);
      el.addEventListener('change', markAuDirty);
    }
  }
  for (const id of ['al-enabled', 'al-severity', 'al-cooldown', 'al-ntfy-url', 'al-ntfy-token', 'al-tg-token', 'al-tg-chat', 'al-discord-url', 'al-webhook-url', 'al-webhook-secret', 'al-deadman-url', 'al-deadman-interval']) {
    const el = document.getElementById(id);
    if (el) {
      const markAlDirty = () => {
        alFormDirty = true;
        const p = document.getElementById('al-unsaved-pill');
        if (p) p.style.display = 'inline-flex';
      };
      el.addEventListener('input', markAlDirty);
      el.addEventListener('change', markAlDirty);
    }
  }

  // Terminal keyboard shortcuts (Enter, Up/Down history preserving draft, Ctrl+L clear, Ctrl+C cancel)
  const termInp = document.getElementById('term-input');
  termInp.addEventListener('keydown', e => {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitTerminalCommand();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (termHistory.length && termHistIdx < termHistory.length - 1) {
        if (termHistIdx === -1) termDraft = termInp.value;
        termHistIdx++;
        termInp.value = termHistory[termHistory.length - 1 - termHistIdx];
      }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (termHistIdx > 0) {
        termHistIdx--;
        termInp.value = termHistory[termHistory.length - 1 - termHistIdx];
      } else if (termHistIdx === 0) {
        termHistIdx = -1;
        termInp.value = termDraft;
      }
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') {
      e.preventDefault();
      clearTerminal();
    } else if (e.ctrlKey && !e.metaKey && e.key.toLowerCase() === 'c') {
      if (activeTermJob) {
        e.preventDefault();
        cancelActiveTermJob();
      } else if (termInp.value && !window.getSelection().toString()) {
        e.preventDefault();
        termInp.value = '';
        termHistIdx = -1;
        termDraft = '';
      }
    }
  });

  for (const id of ['map-commands', 'map-script', 'map-args']) {
    const el = document.getElementById(id);
    if (!el) continue;
    el.addEventListener('input', updateMapJobCount);
    el.addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        if (!e.repeat) runParallelMap();
      }
    });
  }

  // Global keyboard shortcuts (1-5 main sections, / search or terminal, r refresh, Esc close, Tab trap, ? help)
  document.addEventListener('keydown', e => {
    if (e.key === 'Tab') {
      const topModal = _activeTopModal();
      if (topModal) {
        const focusables = Array.from(topModal.querySelectorAll(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
        )).filter(el => !el.hidden && el.offsetParent !== null);
        if (focusables.length) {
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          if (e.shiftKey && (document.activeElement === first || !topModal.contains(document.activeElement))) {
            e.preventDefault();
            last.focus();
          } else if (!e.shiftKey && (document.activeElement === last || !topModal.contains(document.activeElement))) {
            e.preventDefault();
            first.focus();
          }
        }
      }
      return;
    }
    if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 'k' || e.key === 'K')) {
      e.preventDefault();
      openSearch();
      return;
    }
    if (e.key === 'Escape') {
      const searchModal = document.getElementById('search-modal');
      if (searchModal && !searchModal.hidden) { closeSearch(); return; }
      const modal = document.getElementById('shortcuts-modal');
      if (modal && !modal.hidden) { toggleShortcutsModal(false); return; }
      const upg = document.getElementById('upgrade-modal');
      if (upg && !upg.hidden) { closeUpgradeDialog(); return; }
      const phone = document.getElementById('phone-modal');
      if (phone && !phone.hidden) { closePhonePage(); return; }
      if (_relDialog) { closeBackupDialog(); return; }
      const detail = document.getElementById('app-detail');
      if (detail && !detail.hidden) { closeAppDetail(); return; }
      const tlsEd = document.getElementById('node-tls-editor');
      if (tlsEd && tlsEd.style.display !== 'none') { closeNodeTlsEditor(); return; }
      const ed = document.getElementById('node-tier-editor');
      if (ed && ed.style.display !== 'none') { closeNodeTierEditor(); return; }
      hideToast();
      return;
    }
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const tag = (e.target && e.target.tagName) ? e.target.tagName.toUpperCase() : '';
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (e.target && e.target.isContentEditable)) return;
    const tabMap = { '1': 'overview', '2': 'apps', '3': 'deploy', '4': 'logs', '5': 'settings' };
    if (hasOwn(tabMap, e.key)) {
      e.preventDefault();
      selectTab(tabMap[e.key], { fromUser: true });
    } else if (e.key === '?') {
      e.preventDefault();
      toggleShortcutsModal();
    } else if (e.key === '/') {
      e.preventDefault();
      if (document.getElementById('panel-terminal')?.classList.contains('active')) {
        document.getElementById('term-input')?.focus();
      } else if (document.getElementById('panel-deploy')?.classList.contains('active')) {
        document.getElementById('apps-catalog-search')?.focus();
      } else if (document.getElementById('panel-apps')?.classList.contains('active')) {
        const dfb = document.getElementById('apps-deployed-filter-bar');
        if (dfb && deployedServicesCache.length) dfb.hidden = false;
        document.getElementById('apps-deployed-search')?.focus();
      } else if (document.getElementById('panel-logs')?.classList.contains('active')) {
        document.getElementById('ops-log-search')?.focus();
      } else {
        selectTab('overview', { fromUser: true });
        const fb = document.getElementById('fleet-filter-bar');
        if (fb) fb.hidden = false;
        const srch = document.getElementById('node-search');
        if (srch) srch.focus();
      }
    } else if (e.key === 'r') {
      e.preventDefault();
      refreshAll();
    }
  });

  // Restore saved setup mode (wifi / usb)
  const savedSetupMode = safeStoreGet('local', 'pc_setup_mode', '');
  if (savedSetupMode === 'usb' || savedSetupMode === 'wifi') {
    setSetupConnectionMode(savedSetupMode, { skipScan: true, skipSave: true });
  }
  updateMapJobCount();
}

// ---- Connection state and the browser tab title ----
let _liveFailures = 0;
let _liveFailSince = 0;
let _attentionCount = 0;

function updateDocTitle() {
  const name = (lastLive && lastLive.summary && lastLive.summary.cluster_name) || '';
  const base = name && name !== 'PhoneCluster' ? name + ' · PhoneCluster' : 'PhoneCluster';
  let prefix = '';
  if (document.body.classList.contains('conn-lost')) prefix = '⚠ ';
  else if (_attentionCount > 0) prefix = '(' + _attentionCount + ') ';
  if (document.title !== prefix + base) document.title = prefix + base;
}

function setConnectionLost(lost, reason) {
  const was = document.body.classList.contains('conn-lost');
  document.body.classList.toggle('conn-lost', !!lost);
  document.getElementById('conn-banner')?.classList.toggle('hidden', !lost);
  if (lost) {
    const offline = navigator.onLine === false;
    const since = _liveFailSince ? new Date(_liveFailSince).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
    const title = document.getElementById('conn-banner-title');
    const text = document.getElementById('conn-banner-text');
    if (title) title.textContent = offline ? "You're offline." : (reason || "Can't reach the Master") + (since ? ' since ' + since : '') + '.';
    if (text) text.textContent = offline
      ? 'What you see is from before; it updates when the connection is back.'
      : 'Retrying by itself. What you see may be out of date.';
  }
  if (was && !lost) showToast('Connected to the Master again', 'ok');
  updateDocTitle();
}

function noteLiveResult(ok, reason) {
  if (ok) {
    _liveFailures = 0;
    _liveFailSince = 0;
    if (document.body.classList.contains('conn-lost')) setConnectionLost(false);
    return;
  }
  _liveFailures += 1;
  if (_liveFailures === 1) _liveFailSince = Date.now();
  if (_liveFailures >= 2 || navigator.onLine === false) setConnectionLost(true, reason);  // one miss is just a blip
}

window.addEventListener('offline', () => {
  if (!_liveFailSince) _liveFailSince = Date.now();
  setConnectionLost(true);
});
window.addEventListener('online', () => refreshLive({ fresh: true }));

// ---- Links and the Back button: #<tab> and #phone/<id> ----
var _applyingRoute = false;  // var, not let: selectTab may run before this line during startup

function _hashRoute() {
  let h = String(location.hash || '').replace(/^#/, '');
  try { h = decodeURIComponent(h); } catch (_e) { return {}; }
  if (h.startsWith('phone/') && h.length > 6) return { phone: h.slice(6) };
  return MAIN_TABS.concat(ADVANCED_TABS).includes(h) ? { tab: h } : {};
}

function _currentTab() {
  return MAIN_TABS.concat(ADVANCED_TABS).find(t => document.getElementById('panel-' + t)?.classList.contains('active')) || 'overview';
}

try { history.scrollRestoration = 'manual'; } catch (_e) { /* old browser */ }  // selectTab remembers each tab's position
window.addEventListener('popstate', (ev) => {
  const route = _hashRoute();
  const stateTab = ev.state && ev.state.pcTab;
  _applyingRoute = true;
  try {
    if (route.phone) {
      if (_phonePageId !== route.phone) openPhonePage(route.phone);
    } else {
      if (_phonePageId) closePhonePage({ fromHistory: true });
      const tab = route.tab || stateTab || 'overview';
      if (tab !== _currentTab()) selectTab(tab, { fromUser: true });
    }
  } finally {
    _applyingRoute = false;
  }
});

// Long pages start with links to their sections; the one you are reading is marked.
const JUMP_TABS = ['settings', 'workloads', 'network', 'setup'];
let _jumpHeads = [];

function buildJumpLinks(name) {
  _jumpHeads = [];
  const panel = document.getElementById('panel-' + name);
  if (!panel || !JUMP_TABS.includes(name)) return;
  let nav = panel.querySelector('.jump');
  if (!nav) {
    nav = document.createElement('nav');
    nav.className = 'jump';
    nav.setAttribute('aria-label', 'Sections on this page');
    panel.prepend(nav);
  }
  _jumpHeads = Array.from(panel.querySelectorAll('h2')).filter(h => h.offsetParent !== null);
  nav.hidden = _jumpHeads.length < 3;
  patchHtml(nav, _jumpHeads.map((h, i) => '<button type="button" onclick="jumpTo(' + i + ')">' + esc(h.dataset.jump || h.textContent.trim()) + '</button>').join(''));
  markJumpLink();
}

function jumpTo(i) {
  const h = _jumpHeads[i];
  if (h) smoothScrollIntoView(h.closest('.card') || h, 'start');
}

function markJumpLink() {
  if (!_jumpHeads.length) return;
  const nav = document.querySelector('.panel.active > .jump');
  if (!nav || nav.hidden) return;
  let at = 0;
  _jumpHeads.forEach((h, i) => { if (h.getBoundingClientRect().top < 150) at = i; });
  if (window.scrollY > 0 && window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) at = _jumpHeads.length - 1;
  Array.from(nav.children).forEach((b, i) => {
    if ((b.getAttribute('aria-current') === 'true') === (i === at)) return;
    if (i !== at) { b.removeAttribute('aria-current'); return; }
    b.setAttribute('aria-current', 'true');
    nav.scrollLeft = b.offsetLeft - (nav.clientWidth - b.offsetWidth) / 2;
  });
}

let _jumpFrame = 0;
window.addEventListener('scroll', () => {
  if (_jumpHeads.length && !_jumpFrame) _jumpFrame = requestAnimationFrame(() => { _jumpFrame = 0; markJumpLink(); });
}, { passive: true });

const _tabScroll = {};
const TAB_KEPT_MS = 60000;
const _tabKeptTimers = {};

// People flip between tabs, so the layout of one you left stays for a minute. Not longer: it takes memory, and the
// browser looks at every card on it whenever the page scrolls.
function _keepPanel(panel, name) {
  panel.classList.add('kept');
  clearTimeout(_tabKeptTimers[name]);
  _tabKeptTimers[name] = setTimeout(() => {
    if (panel.classList.contains('active')) return;
    panel.classList.remove('kept');
    if (name === 'deploy') trimAppCatalog();
  }, TAB_KEPT_MS);
}

function selectTab(name, opts) {
  const tabs = MAIN_TABS.concat(ADVANCED_TABS);
  if (!tabs.includes(name)) name = 'overview';
  const from = _currentTab();
  if (from !== name) _tabScroll[from] = window.scrollY;
  for (const t of tabs) {
    const btn = document.getElementById('tab-' + t);
    const panel = document.getElementById('panel-' + t);
    const active = t === name;
    if (btn) {
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      btn.tabIndex = active ? 0 : -1;
    }
    if (panel) {
      panel.classList.toggle('active', active);
      if (active) panel.removeAttribute('aria-hidden'); else panel.setAttribute('aria-hidden', 'true');
      if (t === from && !active) _keepPanel(panel, t);
    }
  }
  // Keep both primary and advanced tablists keyboard-reachable even when the active tab lives in the other group.
  if (ADVANCED_TABS.includes(name)) {
    const ov = document.getElementById('tab-overview');
    if (ov) ov.tabIndex = 0;
  } else {
    const advFirst = document.getElementById('tab-terminal');
    if (advFirst) advFirst.tabIndex = 0;
  }
  document.body.dataset.tab = name;
  if (name === 'overview' && overviewStale && lastLive) renderOverview(lastLive);
  if (ADVANCED_TABS.includes(name)) toggleAdvancedTabs(true);
  else if (opts && opts.fromUser) toggleAdvancedTabs(false);
  if (from !== name) window.scrollTo(0, _tabScroll[name] || 0);
  const strip = document.getElementById('tabs-advanced'), tab = document.getElementById('tab-' + name);
  if (strip.contains(tab)) strip.scrollLeft = tab.offsetLeft - (strip.clientWidth - tab.offsetWidth) / 2;
  safeStoreSet('session', 'pc_tab', name);
  if (opts && (opts.fromUser || opts.pushHistory) && !_applyingRoute && location.hash !== '#' + name) {
    // Each tab the user opens gets a history entry: Back returns to the previous one, links can name it.
    try { history.pushState({ pcTab: name }, '', '#' + name); } catch (_e) { /* sandboxed page */ }
  }
  buildJumpLinks(name);
  if (name === 'jobs') { renderPipeBuilder(); updateMapJobCount(); }
  if (name === 'workloads') loadWorkloads();
  if (name === 'network') { loadNetworkCenter(); loadRemotePanel(); }
  if (name === 'apps') { loadDeployedServices(); loadAppUpgrades(); loadReliabilityPanel(); loadRadiosPanel(); }
  if (name === 'deploy') {
    if (appCatalogCache.length && !_catalogLast) renderAppCatalog();  // the cards trimAppCatalog() took off
    loadAppCatalog();
  }
  if (name === 'logs') { drawNewClusterLogs(); loadLogsTab(); }
  if (name === 'ingress') loadIngressRoutes();
  if (name === 'settings') {
    loadLoginStatus();
    renderAppInstallCard();
    loadAppInstallHttpsUrl();
    loadNotifyCard();
    if (getToken()) {
      loadSafetySettings();
      loadThermalControls();
      loadAutoUpdateSection();
    }
  }
  if (name === 'setup') {
    const savedMode = safeStoreGet('local', 'pc_setup_mode', '');
    if (!savedMode && lastLive && Array.isArray(lastLive.summary && lastLive.summary.nodes)) {
      const hasUsb = lastLive.summary.nodes.some(n => Array.isArray(n.tags) && (n.tags.includes('usb-hub') || n.tags.includes('usb-mode:adb') || n.tags.includes('usb-mode:rndis')));
      if (hasUsb) setSetupConnectionMode('usb', { skipSave: true });
    }
    if (getToken()) {
      loadAlertsSection();
      loadHardeningSuiteSection();
      loadWave1OpsSection();
      loadWave2ResilienceSection();
      pollPairingStatus();
      const usbCard = document.getElementById('setup-usb-card');
      if (usbCard && usbCard.style.display !== 'none') loadUsbHub();
    }
  }
}

document.querySelector('nav.tabs').addEventListener('keydown', e => {
  const btns = Array.from(document.querySelectorAll('nav.tabs button[role="tab"]')).filter(b => !b.closest('[hidden]'));
  const idx = btns.indexOf(document.activeElement);
  if (idx === -1) return;
  const destinations = {
    ArrowRight: (idx + 1) % btns.length,
    ArrowLeft: (idx - 1 + btns.length) % btns.length,
    Home: 0,
    End: btns.length - 1,
  };
  if (!Object.prototype.hasOwnProperty.call(destinations, e.key)) return;
  e.preventDefault();
  const next = btns[destinations[e.key]];
  next.focus();
  next.click();
});

function friendlyNodeError(raw) {
  const s = String(raw || '').toLowerCase();
  if (!s || s.includes('refused')) return 'The PhoneCluster worker is not running there, or the phone is off.';
  if (s.includes('timed out') || s.includes('timeout')) return 'It did not answer in time. It may be asleep, off Wi-Fi, or overloaded.';
  if (s.includes('no route') || s.includes('unreachable') || s.includes('name or service') || s.includes('nodename')) return 'It is not on the network right now (check its Wi-Fi or address).';
  if (s.includes('401') || s.includes('403') || s.includes('token')) return 'It refused the Master\'s token. Run pc sync for this phone.';
  if (s.includes('ssl') || s.includes('certificate') || s.includes('tls')) return 'Its TLS certificate does not match the pinned one.';
  return 'The connection failed.';
}

function barHtml(pct, tone) {
  const n = Number(pct);
  return '<div class="bar ' + esc(tone || '') + '"><span style="width:' + Math.max(0, Math.min(100, Number.isFinite(n) ? n : 0)).toFixed(1) + '%"></span></div>';
}

function setBoardView(mode) {
  boardView = mode;
  const bt = document.getElementById('btn-board-tasks');
  const bp = document.getElementById('btn-board-procs');
  if (bt) { bt.className = 'small' + (mode === 'tasks' ? ' primary' : ''); bt.setAttribute('aria-pressed', String(mode === 'tasks')); }
  if (bp) { bp.className = 'small' + (mode === 'procs' ? ' primary' : ''); bp.setAttribute('aria-pressed', String(mode === 'procs')); }
  if (lastLive) renderTasksBoard(lastLive);
}

function renderTasksBoard(live) {
  const wrap = document.getElementById('tasks-board-wrap');
  const phoneCell = id => '<td data-label="Phone"><a href="#phone/' + esc(encodeURIComponent(String(id))) + '" onclick="event.preventDefault(); openPhonePage(' + jsArg(id)
    + ')" title="Open phone page">' + esc(id) + '</a></td>';
  if (boardView === 'procs') {
    const procs = [];
    for (const n of (live.summary.nodes || [])) {
      if (!n.online) continue;
      const rawProcs = (n.health || {}).top_processes;
      const procList = Array.isArray(rawProcs) ? rawProcs : [];
      for (const p of procList) {
        if (p && typeof p === 'object') procs.push({ node_id: n.id, ...p });
      }
    }
    procs.sort((a, b) => (b.cpu_pct - a.cpu_pct) || (b.mem_pct - a.mem_pct));
    patchHtml(wrap, !procs.length ? '<p class="hint">No phone has reported its processes yet.</p>'
      : '<div style="overflow-x:auto;"><table><thead><tr><th>Phone</th><th>Process</th><th>CPU</th><th>Memory</th><th>PID</th></tr></thead><tbody>'
        + procs.slice(0, 18).map(p => '<tr data-key="' + esc(p.node_id + '/' + p.pid) + '">' + phoneCell(p.node_id)
          + '<td class="mono">' + esc(p.name) + '</td><td class="mono">' + esc(p.cpu_pct) + '%</td><td class="mono">' + esc(p.mem_pct) + '%</td>'
          + '<td class="mono">' + esc(p.pid) + '</td></tr>').join('') + '</tbody></table></div>');
    return;
  }

  const focusedJob = wrap.contains(document.activeElement) ? document.activeElement.dataset.jobId : '';
  const rows = [];
  const snapshots = live.jobs || [];
  const unavailable = snapshots.filter(node => node.online === false).map(node => node.node_id);
  const notice = unavailable.length
    ? '<p class="hint">Job status unavailable for ' + esc(unavailable.join(', ')) + '.</p>' : '';
  for (const node of snapshots) {
    for (const j of (node.active || [])) {
      const cmdTxt = j.last_output ? (j.command + '  ⇢ ' + j.last_output) : j.command;
      rows.push({
        node_id: node.node_id, job_id: j.job_id, state: 'RUNNING',
        command: cmdTxt, duration: j.running_sec + 's', active: true
      });
    }
    for (const j of (node.recent || []).slice(0, 6)) {
      const st = j.cancelled ? 'CANCELLED' : (j.timed_out ? 'TIMEOUT' : (j.returncode === 0 ? 'OK' : 'FAIL(' + j.returncode + ')'));
      rows.push({
        node_id: node.node_id, job_id: j.job_id, state: st,
        command: j.command, duration: j.duration_sec + 's', active: false
      });
    }
  }
  patchHtml(wrap, !rows.length ? (notice || '<p class="hint">Nothing is running, and no phone has a recent job.</p>')
    : notice + '<div style="overflow-x:auto;"><table class="jobs-table"><thead><tr><th>Phone</th><th>Command</th><th>Status</th><th>Time</th><th>Job</th><th></th></tr></thead><tbody>'
      + rows.map(r => {
        const tone = r.state === 'OK' ? 'ok' : (r.state === 'RUNNING' ? 'warn' : 'bad');
        const btn = r.active
          ? '<button class="small danger" data-node-id="' + esc(r.node_id) + '" data-job-id="' + esc(r.job_id)
            + '" aria-label="Cancel ' + esc(r.job_id) + ' on ' + esc(r.node_id)
            + '" onclick="cancelJob(' + jsArg(r.node_id) + ',' + jsArg(r.job_id) + ')">Cancel</button>'
          : '';
        return '<tr data-key="' + esc(r.node_id + '/' + r.job_id) + '">' + phoneCell(r.node_id)
          + '<td class="mono cmd">' + esc(r.command) + '</td><td><span class="pill ' + tone + '">' + esc(r.state) + '</span></td>'
          + '<td class="mono">' + esc(r.duration) + '</td><td class="mono job-id">' + esc(r.job_id) + '</td><td class="job-act">' + btn + '</td></tr>';
      }).join('') + '</tbody></table></div>');
  if (focusedJob && !wrap.contains(document.activeElement)) document.getElementById('btn-board-tasks').focus({ preventScroll: true });
}

async function apiFetch(url, opts) {
  const options = opts || {};
  const token = getToken();
  const headers = Object.assign(token ? { 'Authorization': 'Bearer ' + token } : {}, options.headers || {});
  const timeoutMs = Number(options.timeoutMs || 15000);
  if (typeof AbortController !== 'undefined' && timeoutMs > 0) {
    const ctrl = new AbortController();
    const tid = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      return await fetch(url, { headers, signal: ctrl.signal });
    } finally {
      clearTimeout(tid);
    }
  }
  return await fetch(url, { headers });
}

function renderOverview(live) {
  overviewStale = false;
  const d = live.summary;
  const nodesArr = Array.isArray(d.nodes) ? d.nodes : [];
  const hist = live.history || { cluster: [], nodes: {} };
  const safety = d.safety || {};
  const maxTemp = safety.max_temp_c ?? 40;
  const resTemp = safety.resume_temp_c ?? 37;
  const batHigh = safety.battery_high_pct ?? 60;

  // The lit panel
  const cHist = Array.isArray(hist.cluster) ? hist.cluster : [];
  const num = v => (Number.isFinite(Number(v)) ? Number(v) : 0);
  const memTot = Number(d.mem_total_mb || 0);
  const gbFmt = mb => { const g = Math.max(0, mb) / 1024; return g >= 100 ? g.toFixed(0) : g.toFixed(1); };
  setPx('k-cpu', num(d.cluster_cpu_pct).toFixed(1) + '%');
  document.getElementById('k-cores').textContent = (d.total_cores ?? 0) + ' cores';
  setPx('k-ram-pct', num(d.cluster_ram_pct).toFixed(1) + '%');
  document.getElementById('k-ram').textContent = gbFmt(memTot - Number(d.mem_available_mb || 0)) + '/' + gbFmt(memTot) + ' GB';
  setPx('k-net', '↓' + fmtRateShort(d.total_net_rx_kbps));
  document.getElementById('k-net-up').textContent = '↑ ' + fmtKbps(d.total_net_tx_kbps);

  const peakT = d.max_temp_c;
  const hasPeakT = typeof peakT === 'number' && Number.isFinite(peakT);
  setPx('k-temp', hasPeakT ? peakT.toFixed(1) + '°C' : 'N/A');
  let anyNodeHot = false;
  let anyNodeWarm = false;
  for (const nd of nodesArr) {
    if (!nd || !nd.online || !nd.health) continue;
    const nt = nd.health.temp_c;
    if (typeof nt !== 'number' || !Number.isFinite(nt)) continue;
    const npol = nd.effective_thermal_policy || {};
    const nBlk = typeof npol.block_temp_c === 'number' ? npol.block_temp_c : (nd.health.has_battery === false ? 65 : maxTemp);
    const nRes = typeof npol.resume_temp_c === 'number' ? npol.resume_temp_c : (nd.health.has_battery === false ? 60 : resTemp);
    if (nd.overheated || nt >= nBlk) anyNodeHot = true;
    else if (nt >= nRes) anyNodeWarm = true;
  }
  const tp = document.getElementById('k-temp-pill');
  if (!hasPeakT) { tp.textContent = 'No sensor'; tp.className = 'pill neutral'; }
  else if (anyNodeHot) { tp.textContent = '⚠ Too hot'; tp.className = 'pill bad'; }
  else if (anyNodeWarm) { tp.textContent = 'Warm'; tp.className = 'pill warn'; }
  else { tp.textContent = '✓ Cool'; tp.className = 'pill ok'; }
  renderClusterGraphs(cHist, d, maxTemp);
  renderLcdStatus(d, nodesArr);

  const jobsNow = Number(d.total_active_jobs) || 0;
  document.getElementById('k-tasks').textContent = String(jobsNow);
  document.getElementById('k-tasks-sub').textContent = jobsNow === 1 ? 'job running' : 'jobs running';
  document.getElementById('k-nodes').textContent = (d.nodes_ready ?? 0) + ' of ' + (d.nodes_total ?? nodesArr.length);
  document.getElementById('k-nodes-sub').textContent = (d.nodes_online ?? 0) + ' connected';
  document.getElementById('k-ping').textContent = 'reply in ' + (d.avg_latency_ms ?? 0) + ' ms';

  renderPoolStrip(d);
  const ovTr = document.getElementById('overview-transport-pill');
  if (ovTr) {
    const tSum = (d.transport && typeof d.transport === 'object') ? d.transport : null;
    const dpCnt = Number(tSum?.dual_plane_nodes || 0);
    const foCnt = Number(tSum?.failover_nodes || 0);
    const tMode = String(tSum?.mode || 'auto');
    if (dpCnt > 0 || tMode !== 'auto') {
      ovTr.style.display = '';
      ovTr.textContent = foCnt > 0
        ? ('⚠ Transport: ' + foCnt + ' Failover (' + tMode.toUpperCase() + ')')
        : ('⚡ Transport: ' + tMode.toUpperCase() + (dpCnt ? (' · ' + dpCnt + ' Dual-Plane') : ''));
      ovTr.style.borderColor = foCnt > 0 ? 'var(--warn)' : 'var(--accent)';
    } else {
      ovTr.style.display = 'none';
    }
  }
  renderNodesGrid(live);

  const batWarnings = [];
  for (const n of nodesArr) {
    const h = n.health || {};
    if (n.online && h.has_battery !== false && h.battery_pct != null && h.battery_pct >= batHigh && (h.battery_status === 'CHARGING' || h.battery_status === 'FULL')) {
      batWarnings.push({ id: n.id, pct: h.battery_pct });
    }
  }

  const banner = document.getElementById('battery-banner');
  const batKey = batWarnings.map(w => w.id).sort().join(',');
  let batDismissed = '';
  try { batDismissed = sessionStorage.getItem('pc_bat_dismissed') || ''; } catch (_e) { /* private mode */ }
  if (batWarnings.length && batKey !== batDismissed) {
    const who = batWarnings.map(w => w.id + ' ' + w.pct + '%').join(', ');
    patchHtml(document.getElementById('battery-banner-text'), esc((batWarnings.length === 1 ? '1 phone is' : batWarnings.length + ' phones are')
      + ' charging above ' + batHigh + '% (' + who + ').')
      + '<span class="bat-why"> Keeping Li-Po batteries full all the time wears them out; a smart plug or a charge limit helps.</span>');
    banner.dataset.key = batKey;
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }

  renderTasksBoard(live);
}

let liveInFlight = false;
let liveFreshQueued = false;
let liveText = '';  // the last answer: the phones are sampled less often than the page asks
let liveTag = '';  // the Master's name for that answer; sent along, so that it need not send the same one again
let liveTagToken = '';  // the login it was given to

async function refreshLive(opts) {
  const wantFresh = !(opts && opts.fresh === false);
  if (liveInFlight) {
    if (wantFresh) liveFreshQueued = true;
    return;
  }
  if (authRateLimitUntil && Date.now() < authRateLimitUntil) {
    const rem = Math.ceil((authRateLimitUntil - Date.now()) / 1000);
    const lu = document.getElementById('last-updated');
    if (lu) lu.textContent = 'Auth rate-limited — retry in ' + rem + 's.';
    return;
  }
  liveInFlight = true;
  const current = appRequestGuard(true);  // live telemetry also supports read-only sessions
  const token = getToken();
  const tag = !wantFresh && lastLive && liveTagToken === token ? liveTag : '';
  let r;
  const keepTag = () => { liveTag = r.headers.get('ETag') || ''; liveTagToken = token; };  // once its sample is shown
  try {
    const early = !wantFresh && earlyLive && earlyLive.token === token ? earlyLive : null;
    earlyLive = null;
    r = early ? await early.reply : await apiFetch(wantFresh ? '/api/live?fresh=1' : '/api/live',
      { timeoutMs: 15000, headers: tag ? { 'If-None-Match': tag } : {} });
    const waitedSec = early && early.arrivedMs ? (performance.now() - early.arrivedMs) / 1000 : 0;  // here before this script was
    if (!current()) return;
    if (r.status === 401 || r.status === 429) {
      const body = await readJsonSafe(r);
      if (!current()) return;
      handleAuthFailure(r.status, body && body.retry_after_sec);
      const grid = document.getElementById('nodes-grid');
      const lockMsg = r.status === 429
        ? 'Auth rate-limited — wait for the cooldown before retrying.'
        : 'Login required — paste the dashboard token at the top and press Unlock.';
      if (grid) {
        grid.innerHTML = '<div class="card locked-card"><h3>🔒 ' + (r.status === 429 ? 'Please wait' : 'Log in to see your cluster') + '</h3>'
          + '<p class="hint">' + esc(lockMsg) + '</p>'
          + '<p class="hint">No token? On the Master run <code class="mono">pc dashboard-login show</code>.</p></div>';
      }
      const tasks = document.getElementById('tasks-board-wrap');
      if (tasks) tasks.innerHTML = '<p class="hint">' + esc(lockMsg) + '</p>';
      document.body.classList.add('locked');
      overviewStale = false;  // keep the message until new data arrives
      liveText = liveTag = '';
      return;
    }
    if (r.status === 503 && !lastLive) {
      document.getElementById('last-updated').textContent = 'Connecting to cluster (waiting for first health sample)...';
      return;
    }
    const unchanged = r.status === 304 && Boolean(tag) && Boolean(lastLive);
    if (!r.ok && !unchanged) {
      document.getElementById('last-updated').textContent = 'Dashboard error (HTTP ' + r.status + ')';
      if (r.status >= 500) noteLiveResult(false, 'Telemetry unavailable (HTTP ' + r.status + ')');
      return;
    }
    const text = unchanged ? liveText : await r.text().catch(() => '');
    if (!current()) return;
    const sameSample = unchanged || (!wantFresh && Boolean(lastLive) && text === liveText);
    const live = sameSample ? lastLive : parseJsonSafe(text);
    if (!live || typeof live !== 'object' || !live.summary) {
      document.getElementById('last-updated').textContent = 'Invalid telemetry payload from Master.';
      noteLiveResult(false, 'Invalid telemetry from the Master');
      return;
    }
    if (authLockedByServer) {
      authLockedByServer = false;
      scheduleRefresh();
    }
    document.body.classList.remove('locked');
    lastLive = live;
    noteLiveResult(true);
    updateDocTitle();
    if (_phonePageId && !_phoneBusy && !document.getElementById('phone-modal')?.hidden) renderPhonePage();
    if (document.getElementById('panel-overview')?.classList.contains('active')) { loadAttentionPanel(false); loadSetupChecklist(false); }
    const d = live.summary;
    const nodesArr = Array.isArray(d.nodes) ? d.nodes : [];

    document.getElementById('cluster-title').textContent = d.cluster_name || 'PhoneCluster';
    const serverNow = Date.parse(r.headers.get('Date') || '') / 1000;
    const sampledAt = Number(d.timestamp);
    // Both timestamps use the Master's clock. HTTP Date drops fractional seconds.
    // The sample's monotonic age remains valid across clock changes and on a stalled sampler.
    const elapsed = Number(r.headers.get('X-PhoneCluster-Sample-Age') || NaN);
    const wallAge = serverNow - sampledAt;
    const ageAtReceipt = Number.isFinite(elapsed) && elapsed >= 0 ? elapsed + waitedSec
      : (sampledAt > 0 && Number.isFinite(wallAge) && wallAge > -1 ? Math.max(0, wallAge) + waitedSec : null);
    _lastSampleRecvMs = ageAtReceipt == null ? 0 : Date.now() - ageAtReceipt * 1000;
    _sampleMonotonicMs = performance.now() - (ageAtReceipt || 0) * 1000;
    _lastSampleNote = (d.nodes_online ?? 0) + '/' + (d.nodes_total ?? nodesArr.length) + ' phones connected';
    const luEl = document.getElementById('last-updated');
    luEl.textContent = ageAtReceipt == null ? 'Sample age unknown · ' + _lastSampleNote : '';
    renderLastUpdated();
    // The browser's first date formatting is slow (some 100 ms on an old phone), so the numbers go first.
    afterPaint(() => {
      luEl.title = Number.isFinite(sampledAt) && sampledAt > 0 ? 'Sampled ' + new Date(sampledAt * 1000).toLocaleString() : '';
      document.getElementById('lcd-clock').textContent = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    });
    if (sameSample) { keepTag(); return; }

    if (document.getElementById('panel-overview').classList.contains('active')) renderOverview(live);
    else overviewStale = true;

    // Update Terminal Target Dropdown dynamically only when options change and select is not open/focused
    const termSel = document.getElementById('term-target');
    const prevTerm = termSel.value;
    const dynPools = [];
    const seenPools = new Set(['compute', 'services', 'docker']);
    for (const p of (d.pools || [])) {
      if (p.pool && !seenPools.has(p.pool)) {
        seenPools.add(p.pool);
        dynPools.push(p.pool);
      }
    }
    const termSig = JSON.stringify([dynPools, nodesArr.map(n => [n.id, n.role, n.tier || 1, n.pool || 'compute', n.host])]);
    if (termSel.dataset.sig !== termSig && document.activeElement !== termSel) {
      let termOpts = '<option value="auto">⚡ Auto-Route by Workload (Smart Tier)</option>'
        + '<option value="tier:1">Tier 1 · Termux Compute &amp; AI</option>'
        + '<option value="tier:2">Tier 2 · Debian 13 Services</option>'
        + '<option value="tier:3">Tier 3 · Docker &amp; Containers</option>'
        + '<option value="best">Best Coolest Phone (Any Tier)</option>'
        + '<option value="all">ALL READY PHONES (Broadcast)</option>';
      for (const pname of dynPools) {
        termOpts += '<option value="pool:' + esc(pname) + '">Pool: ' + esc(pname) + '</option>';
      }
      termSel.innerHTML = termOpts;
      for (const n of nodesArr) {
        const opt = document.createElement('option');
        opt.value = n.id;
        opt.textContent = n.id + ' (' + n.role + ' · T' + (n.tier || 1) + ':' + (n.pool || 'compute') + ' · ' + n.host + ')';
        termSel.appendChild(opt);
      }
      termSel.dataset.sig = termSig;
      selectTerminalTarget(prevTerm);
    }
    onTermTargetChange();

    // Mirror custom pools & individual phones into Parallel Batch target dropdown
    const mapSel = document.getElementById('map-target');
    if (mapSel && mapSel.dataset.sig !== termSig && document.activeElement !== mapSel) {
      const prevMap = mapSel.value || 'auto';
      let mapOpts = '<option value="auto">⚡ Auto-Route Each Job</option>'
        + '<option value="tier:1">Tier 1 · Termux Compute</option>'
        + '<option value="tier:2">Tier 2 · Debian 13 Services</option>'
        + '<option value="tier:3">Tier 3 · Docker / Containers</option>'
        + '<option value="all">All Ready Phones (Any Tier)</option>';
      for (const pname of dynPools) {
        mapOpts += '<option value="pool:' + esc(pname) + '">Pool: ' + esc(pname) + '</option>';
      }
      mapSel.innerHTML = mapOpts;
      for (const n of nodesArr) {
        const opt = document.createElement('option');
        opt.value = n.id;
        opt.textContent = n.id + ' (' + n.role + ' · T' + (n.tier || 1) + ':' + (n.pool || 'compute') + ')';
        mapSel.appendChild(opt);
      }
      mapSel.dataset.sig = termSig;
      if (Array.from(mapSel.options).some(o => o.value === prevMap)) {
        mapSel.value = prevMap;
      }
    }

    // Keep the Deploy target node & Ingress target node dropdowns synced with fleet
    const appNodeSel = document.getElementById('app-deploy-node');
    const appNodeSig = JSON.stringify(nodesArr.map(n => {
      const hh = n.health || {};
      return [n.id, n.tier || 1, n.pool || 'compute', n.host, hh.arch || hh.machine || '', Math.round(Number(hh.mem_available_mb || 0) / 128), Boolean(n.online)];
    }));
    if (appNodeSel && appNodeSel.dataset.sig !== appNodeSig && document.activeElement !== appNodeSel) {
      const prevA = appNodeSel.value || '';
      appNodeSel.innerHTML = '<option value="">⚡ Auto-Place (Smart RAM/Thermal/Tier)</option>';
      for (const n of nodesArr) {
        const hh = n.health || {};
        const opt = document.createElement('option');
        opt.value = n.id;
        const archRaw = String(hh.arch || hh.machine || '').toLowerCase();
        const archTag = archRaw.includes('x86_64') || archRaw.includes('amd64') ? 'amd64'
          : ((archRaw.includes('aarch64') || archRaw.includes('arm64')) ? 'arm64' : (archRaw || ''));
        const freeMb = Number(hh.mem_available_mb);
        const freeTag = n.online && Number.isFinite(freeMb) && freeMb > 0
          ? (freeMb >= 1024 ? (freeMb / 1024).toFixed(1) + ' GB free' : Math.round(freeMb) + ' MB free')
          : (n.online ? '' : 'offline');
        const meta = ['T' + (n.tier || 1) + ':' + (n.pool || 'compute'), archTag, freeTag].filter(Boolean).join(' · ');
        opt.textContent = n.id + ' (' + meta + ')';
        appNodeSel.appendChild(opt);
      }
      appNodeSel.dataset.sig = appNodeSig;
      if (Array.from(appNodeSel.options).some(o => o.value === prevA)) appNodeSel.value = prevA;
    }
    const logNodesList = document.getElementById('ops-log-nodes-list');
    if (logNodesList && logNodesList.dataset.sig !== termSig) {
      logNodesList.replaceChildren();
      for (const n of nodesArr) {
        const o = document.createElement('option');
        o.value = String(n.id || '');
        logNodesList.appendChild(o);
      }
      logNodesList.dataset.sig = termSig;
    }
    const ingNodeSel = document.getElementById('ing-target-node');
    if (ingNodeSel && ingNodeSel.dataset.sig !== termSig && document.activeElement !== ingNodeSel) {
      const prevI = ingNodeSel.value || '';
      ingNodeSel.innerHTML = '';
      for (const n of nodesArr) {
        const opt = document.createElement('option');
        opt.value = n.id;
        opt.textContent = n.id + ' (' + n.host + ')';
        ingNodeSel.appendChild(opt);
      }
      ingNodeSel.dataset.sig = termSig;
      if (Array.from(ingNodeSel.options).some(o => o.value === prevI)) ingNodeSel.value = prevI;
    }
    liveText = text;
    keepTag();
  } catch (e) {
    if (!current()) return;
    const isAbort = e && e.name === 'AbortError';
    document.getElementById('last-updated').textContent = isAbort
      ? 'Master timed out (retrying on next tick)...'
      : ('Connection error: ' + (e && e.message ? e.message : String(e)));
    noteLiveResult(false);
  } finally {
    liveInFlight = false;
    if (liveFreshQueued) {
      liveFreshQueued = false;
      refreshLive({ fresh: true });
    }
  }
}

function _nodeCpuPct(n) {
  const h = n.health || {};
  const rawCores = Number(h.cpu_cores);
  const cores = (Number.isFinite(rawCores) && rawCores > 0) ? Math.floor(rawCores) : 1;
  const rawCpu = h.cpu_pct != null ? Number(h.cpu_pct) : Math.min(100, ((Number(h.load_1m) || 0) / cores) * 100);
  return Number.isFinite(rawCpu) ? rawCpu : 0;
}

function _nodeRamPct(n) {
  const h = n.health || {};
  const tot = Number(h.mem_total_mb || 0);
  const avail = Number(h.mem_available_mb || 0);
  return tot > 0 ? Math.min(100, (Math.max(0, tot - avail) / tot) * 100) : 0;
}

function _isUsbNode(n) {
  return Array.isArray(n.tags) && (n.tags.includes('usb-hub') || n.tags.includes('usb-mode:adb') || n.tags.includes('usb-mode:rndis'));
}

function copyNodeSsh(nodeId) {
  if (!lastLive) return;
  const n = (lastLive.summary.nodes || []).find(x => x.id === nodeId);
  if (!n) return;
  const tr = (n.transport && typeof n.transport === 'object') ? n.transport : null;
  const host = (tr && tr.control_host) ? tr.control_host : n.host;
  const isUsbCtl = tr && tr.control_plane === 'usb';
  const port = safePort(isUsbCtl && n.usb_ssh_port ? n.usb_ssh_port : n.ssh_port) || 8022;
  const target = n.ssh_user ? (n.ssh_user + '@' + host) : host;
  copyText('ssh -p ' + port + ' ' + target, 'Copied SSH command for ' + nodeId + '!');
}

async function pushSingleNodePolicy(nodeId) {
  await withBusyAction('push-node:' + nodeId, null, '', async () => {
    const data = await authPost('/api/network/push-config', { node_ids: [nodeId] });
    if (data.error) { showToast('Push failed for ' + nodeId + ': ' + data.error, 'bad'); return; }
    showPolicyResult('Pushed live config to ' + nodeId + '.', data);
    refreshLive();
  });
}

const openNodeDetails = new Set();  // phone cards whose Details section stays open across live refreshes

function clearNodeFilters() {
  activePoolFilter = 'all';
  const s = document.getElementById('node-search');
  if (s) s.value = '';
  const st = document.getElementById('node-status-filter');
  if (st) st.value = 'all';
  const so = document.getElementById('node-sort');
  if (so) so.value = 'default';
  onNodeFilterChange();
  if (lastLive) renderPoolStrip(lastLive.summary);
}

// The little phone on each card: lit when ready, amber when too warm, dark when off. Bars are its CPU cores.
function handsetHtml(n, info, plain) {
  const h = n.health || {};
  const board = h.has_battery === false || n.no_battery;
  const on = n.online && !n.health_unhealthy;
  const cls = !on ? ' off' : (n.quarantined ? ' off' : (n.ready_for_jobs ? '' : ' warm'));
  const ms = Number(n.latency_ms) || 0;
  const bars = !on ? 0 : (ms < 25 ? 4 : (ms < 80 ? 3 : (ms < 200 ? 2 : 1)));
  const sig = [3, 5, 7, 9].map((px, i) => '<i class="' + (i < bars ? 'on' : '') + '" style="height:' + px + 'px"></i>').join('');
  const bat = Number(h.battery_pct);
  const batt = on && !board && h.battery_pct != null && Number.isFinite(bat)
    ? '<span class="hs-bat"><span style="width:' + Math.max(0, Math.min(100, bat)) + '%"></span></span>' : '';
  const cores = on && Array.isArray(h.per_core_pct) ? h.per_core_pct.slice(0, 16).map(p => '<span class="core-col"><span style="transform:scaleY('
    + Math.max(6, Math.min(100, Math.round(Number(p) || 0))) / 100 + ')"></span></span>').join('') : '';
  return '<div class="handset' + cls + (board ? ' board' : '') + '" aria-hidden="true"'
    + (plain ? '' : ' onclick="zoomToPhone(' + jsArg(n.id) + ', this)"') + '><div class="screen">'
    + '<div class="hs-top"><span class="hs-sig">' + sig + '</span>' + batt + '</div>'
    + '<div class="hs-num">' + pxSvg(on ? (info.cpuPct >= 99.5 ? '100' : info.cpuPct.toFixed(0) + '%') : (n.health_unhealthy ? '?' : 'OFF')) + '</div>'
    + (on ? '<div class="hs-cap">CPU</div>' : '') + (cores ? '<div class="core-grid">' + cores + '</div>' : '') + '</div></div>';
}

// Opens a phone's page. Where the browser can, the little handset grows into the one on the page.
function zoomToPhone(id, el) {
  if (!el || !document.startViewTransition || prefersReducedMotion()) { openPhonePage(id); return; }
  let portrait = null;
  el.style.viewTransitionName = 'pc-handset';
  const vt = document.startViewTransition(() => {
    el.style.viewTransitionName = '';
    openPhonePage(id);
    portrait = document.querySelector('#phone-body .handset');
    if (portrait) portrait.style.viewTransitionName = 'pc-handset';
  });
  const done = () => { if (portrait) portrait.style.viewTransitionName = ''; };
  vt.ready.catch(() => {});  // skipped, e.g. in a background tab: the page still opens
  vt.finished.then(done, done);
}

// Shelf or cards. Until someone chooses, a narrow screen with more than a few phones starts with the shelf.
function phoneView(count) {
  const saved = safeStoreGet('local', 'pc_phone_view', '');
  if (saved === 'shelf' || saved === 'cards') return saved;
  return window.innerWidth < 700 && count > 3 ? 'shelf' : 'cards';
}

function setPhoneView(view) {
  safeStoreSet('local', 'pc_phone_view', view);
  if (lastLive) renderNodesGrid(lastLive);
}

function shelfPhoneHtml(n) {
  const h = n.health || {};
  const temp = h.temp_c != null && Number.isFinite(Number(h.temp_c)) ? ' · ' + Math.round(Number(h.temp_c)) + '°' : '';
  let state = ['', 'Ready' + temp];
  if (n.quarantined) state = ['bad', 'Quarantined'];
  else if (n.health_unhealthy) state = ['bad', 'No health data'];
  else if (!n.online) state = ['bad', 'Offline'];
  else if (n.cordoned) state = ['warn', 'No new work' + temp];
  else if (!n.ready_for_jobs) state = ['warn', 'Paused' + temp];
  const apps = n.online && Array.isArray(h.managed_services) ? h.managed_services.filter(a => a && a.name).map(a => String(a.name)) : [];
  const total = Math.max(apps.length, n.online ? Number(h.managed_services_count) || 0 : 0);
  const shown = apps.slice(0, total > 4 ? 3 : 4);
  const cpu = n.online ? _nodeCpuPct(n) : 0;
  const label = n.id + ', ' + state[1].replace(' · ', ', ') + (n.online ? ', CPU ' + cpu.toFixed(0) + '%' : '')
    + (apps.length ? ', runs ' + apps.join(', ') : '') + '. Open phone page';
  return '<button type="button" class="shelf-phone" data-action="page" data-node-id="' + esc(n.id) + '" aria-label="' + esc(label) + '" title="' + esc(n.id)
    + '" onclick="zoomToPhone(' + jsArg(n.id) + ', this.querySelector(\'.handset\'))">' + handsetHtml(n, { cpuPct: cpu }, true)
    + '<span class="shelf-tag"><strong>' + esc(n.id) + '</strong><span class="shelf-state ' + state[0] + '">' + esc(state[1]) + '</span>'
    + (total ? '<span class="shelf-apps">' + shown.map(a => appTileHtml(a, 'mini')).join('')
      + (total > shown.length ? '<span>+' + (total - shown.length) + '</span>' : '') + '</span>' : '') + '</span></button>';
}

function _wireNodeDetails() {
  // Which cards have "Details" open survives filtering and sorting, when a card leaves the page and comes back.
  document.getElementById('nodes-grid').addEventListener('toggle', (e) => {
    const card = e.target.matches && e.target.matches('details.node-more') ? e.target.closest('[data-node-id]') : null;
    if (!card) return;
    if (e.target.open) openNodeDetails.add(card.dataset.nodeId); else openNodeDetails.delete(card.dataset.nodeId);
  }, true);
}
_wireNodeDetails();

function _nodeFilters() {
  return {
    searchQ: (document.getElementById('node-search')?.value || '').trim().toLowerCase(),
    statusFilter: document.getElementById('node-status-filter')?.value || 'all',
    sortBy: document.getElementById('node-sort')?.value || 'default',
  };
}

// The phones that pass the pool, search and status filters, in the chosen order.
function _shownNodes(allNodes, { searchQ, statusFilter, sortBy }) {
  let visibleNodes = allNodes.filter(n => {
    if (activePoolFilter !== 'all' && activePoolFilter.startsWith('pool:')) {
      if (('pool:' + (n.pool || 'compute')) !== activePoolFilter) return false;
    }
    if (statusFilter === 'ready' && !(n.online && n.ready_for_jobs && !n.quarantined)) return false;
    if (statusFilter === 'attention' && (n.online && n.ready_for_jobs && !n.quarantined)) return false;
    if (statusFilter === 'usb' && !_isUsbNode(n)) return false;
    if (statusFilter === 'dual_plane' && !(n.transport && n.transport.has_dual_plane)) return false;
    if (searchQ) {
      const h = n.health || {};
      const svcsObj = (h.services && typeof h.services === 'object' && !Array.isArray(h.services)) ? h.services : {};
      const svcNames = Object.entries(svcsObj).filter(([, v]) => v).map(([k]) => k).join(' ');
      const hay = [n.id, n.host, n.usb_host, n.wifi_host, n.role, n.pool, n.notes, h.os_env, (n.tags || []).join(' '), svcNames].join(' ').toLowerCase();
      if (!hay.includes(searchQ)) return false;
    }
    return true;
  });

  if (sortBy === 'cpu') {
    visibleNodes = visibleNodes.slice().sort((a, b) => (b.online ? _nodeCpuPct(b) : -1) - (a.online ? _nodeCpuPct(a) : -1));
  } else if (sortBy === 'temp') {
    visibleNodes = visibleNodes.slice().sort((a, b) => Number(b.health?.temp_c ?? -1) - Number(a.health?.temp_c ?? -1));
  } else if (sortBy === 'ram') {
    visibleNodes = visibleNodes.slice().sort((a, b) => (b.online ? _nodeRamPct(b) : -1) - (a.online ? _nodeRamPct(a) : -1));
  } else if (sortBy === 'name') {
    visibleNodes = visibleNodes.slice().sort((a, b) => String(a.id || '').localeCompare(String(b.id || '')));
  }
  return visibleNodes;
}

function renderNodesGrid(live) {
    const d = live.summary;
    const hist = live.history || { cluster: [], nodes: {} };
    const safety = d.safety || {};
    const maxTemp = safety.max_temp_c ?? 40;
    const resTemp = safety.resume_temp_c ?? 37;
    const batHigh = safety.battery_high_pct ?? 60;

    // One card per phone, respecting the active pool, search, status and sort. Cards are updated in place.
    const grid = document.getElementById('nodes-grid');

    const allNodes = Array.isArray(d.nodes) ? d.nodes : [];
    const filters = _nodeFilters();
    const { searchQ, statusFilter, sortBy } = filters;
    const visibleNodes = _shownNodes(allNodes, filters);

    const fewPhones = allNodes.length <= 4 && !searchQ && statusFilter === 'all' && sortBy === 'default' && activePoolFilter === 'all';
    const filterBar = document.getElementById('fleet-filter-bar');
    if (filterBar) filterBar.hidden = fewPhones;
    const poolStrip = document.getElementById('pool-strip');
    if (poolStrip) poolStrip.hidden = fewPhones;
    const shelf = phoneView(allNodes.length) === 'shelf';
    const viewBox = document.getElementById('phone-view');
    if (viewBox) {
      viewBox.hidden = !allNodes.length;
      viewBox.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String((b.dataset.view === 'shelf') === shelf)));
    }
    grid.classList.toggle('shelf', shelf && visibleNodes.length > 0);
    const cardSet = shelf ? '' : window.innerWidth + ' ' + visibleNodes.map(n => n.id).sort().join(' ');
    grid.classList.toggle('drawn', Boolean(cardSet) && grid.dataset.cards === cardSet);
    grid.dataset.cards = cardSet;
    const cntEl = document.getElementById('node-filter-count');
    if (cntEl) {
      cntEl.textContent = allNodes.length ? ('Showing ' + visibleNodes.length + '/' + allNodes.length) : '';
    }

    if (!allNodes.length) {
      patchHtml(grid, '<div class="card" data-key="empty">' + emptyStateHtml('📱', 'Welcome to PhoneCluster',
        'No phones yet. Run `pc add` on the Master for guided setup, pair over Wi-Fi with a PIN, or connect several through a powered USB hub.',
        '<button class="small primary" onclick="copyText(\'pc add\', \'Copied: pc add\')">📋 Copy pc add</button>'
        + '<button class="small" onclick="selectTab(\'setup\', { pushHistory: true }); setSetupConnectionMode(\'wifi\')">📶 Pair over Wi-Fi</button>'
        + '<button class="small" onclick="openUsbHubSetupTab()">🔌 Set up a USB hub</button>') + '</div>');
      return;
    }

    if (!visibleNodes.length) {
      patchHtml(grid, '<div class="card" data-key="empty">' + emptyStateHtml('🔎', 'No phones match this filter',
        'Try clearing the search box or switching back to All Phones.',
        '<button class="small primary" onclick="clearNodeFilters()">Clear filters</button>') + '</div>');
      return;
    }

    if (shelf) {
      patchHtml(grid, visibleNodes.map(shelfPhoneHtml).join(''));
      return;
    }

    const cards = [];
    for (const n of visibleNodes) {
      const h = n.health || {};
      const nHist = (hist.nodes && hist.nodes[n.id]) ? hist.nodes[n.id] : [];
      const isUsbNode = _isUsbNode(n);
      let badge = '<span class="pill bad">✕ Offline</span>';
      let cardCls = 'node-card offline';
      if (n.health_unhealthy) {
        badge = '<span class="pill bad">' + (n.quarantined ? 'Quarantined · ' : '') + 'Health unavailable</span>';
      } else if (n.quarantined) {
        badge = n.online
          ? '<span class="pill bad">🔒 Quarantined</span>'
          : '<span class="pill bad">🔒 Quarantined · offline</span>';
        cardCls = 'node-card offline';
      } else if (n.online && n.ready_for_jobs) {
        const actNum = Number.isFinite(Number(h.active_jobs)) ? Number(h.active_jobs) : 0;
        const maxNum = Number.isFinite(Number(h.max_concurrency)) && Number(h.max_concurrency) > 0
          ? Number(h.max_concurrency) : (Number(n.max_concurrency) || 2);
        badge = '<span class="pill ok" title="' + esc(actNum) + ' of ' + esc(maxNum) + ' job slots in use">✓ Ready' + (actNum ? ' · ' + esc(actNum) + '/' + esc(maxNum) : '') + '</span>';
        cardCls = 'node-card';
      } else if (n.online) {
        const reasons = (Array.isArray(h.not_ready_reasons) && h.not_ready_reasons.length) ? h.not_ready_reasons : ['PAUSED'];
        badge = '<span class="pill warn">⚠ ' + esc(reasons.join(', ')) + '</span>';
        cardCls = 'node-card hot';
      }

      const wt = (n.worker_tls && typeof n.worker_tls === 'object') ? n.worker_tls : null;
      let bodyHtml = '';
      let moreHtml = '';
      let jobsHtml = '';
      let cpuPct = 0;
      if (!n.online && wt && wt.mode === 'unpinned') {
        bodyHtml = '<p class="hint" style="color:var(--bad);">' + esc(wt.error || 'No pinned TLS certificate: the Master refuses it.') + '</p>'
          + '<p class="hint mono" style="font-size:0.78rem; margin-top:4px;">Pin it: <code>' + esc('pc sync --node-id ' + n.id) + '</code>, then Reload Config from Disk; or click TLS and type the fingerprint from <code>pc tls show</code> on the phone.</p>';
      } else if (n.health_unhealthy) {
        bodyHtml = '<p class="offline-why">Health check failed. Apps may still be running.</p>'
          + (n.error ? '<p class="hint">' + esc(n.error) + '</p>' : '');
      } else if (!n.online) {
        const fixCmd = isUsbNode ? ('pc usb-hub verify && pc sync --node-id ' + n.id) : ('pc sync --node-id ' + n.id);
        bodyHtml = '<p class="offline-why"><strong>Can\'t reach this phone.</strong> ' + esc(friendlyNodeError(n.error)) + '</p>'
          + '<p class="hint" style="font-size:0.8rem; margin-top:4px;">To start its worker again, run on the Master: <code class="mono add-cmd" role="button" tabindex="0" title="Click or press Enter to copy">' + esc(fixCmd) + '</code></p>'
          + (n.error ? '<details class="node-tech-details"><summary>Technical details</summary><pre class="code" style="white-space:pre-wrap;">' + esc(n.error) + '</pre></details>' : '');
      } else {
        const rawCores = Number(h.cpu_cores);
        const cores = (Number.isFinite(rawCores) && rawCores > 0) ? Math.floor(rawCores) : 1;
        cpuPct = _nodeCpuPct(n);

        const memTotNum = Number.isFinite(Number(h.mem_total_mb)) ? Math.max(0, Number(h.mem_total_mb)) : 0;
        const memAvailNum = Number.isFinite(Number(h.mem_available_mb)) ? Math.max(0, Number(h.mem_available_mb)) : 0;
        const ramUsedMb = Math.max(0, memTotNum - memAvailNum);
        const ramUsedPct = memTotNum ? Math.min(100, (ramUsedMb / memTotNum) * 100) : 0;
        const tempNum = Number(h.temp_c);
        const hasTemp = h.temp_c != null && Number.isFinite(tempNum);
        const hasBattery = h.has_battery !== false;
        const effBlock = Number.isFinite(Number(n.effective_thermal?.block_temp_c)) ? Number(n.effective_thermal.block_temp_c) : maxTemp;
        const effRes = Number.isFinite(Number(n.effective_thermal?.resume_temp_c)) ? Number(n.effective_thermal.resume_temp_c) : resTemp;
        const tempTone = !hasTemp ? '' : (tempNum >= effBlock ? 'bad' : (tempNum >= effRes ? 'warn' : 'ok'));
        const bat = h.battery_pct;
        const bDet = (h.battery_details && typeof h.battery_details === 'object') ? h.battery_details : null;
        const bGuard = (hasBattery && n.battery_guard && typeof n.battery_guard === 'object') ? n.battery_guard : null;
        const batTone = !hasBattery
          ? ''
          : ((bGuard && bGuard.risk_level === 'critical')
            ? 'bad'
            : (bat == null ? '' : (bat >= batHigh && (h.battery_status === 'CHARGING' || h.battery_status === 'FULL') ? 'warn' : (bat < 20 ? 'bad' : 'ok'))));
        const charging = h.battery_status === 'CHARGING' || h.battery_status === 'FULL';

        bodyHtml += '<div class="meters">'
          + nodeMiniCharts(n, h, nHist, { cpuPct, cores, ramUsedPct, ramUsedMb, memTotNum, tempNum, hasTemp, effBlock, tempTone })
          + (hasBattery ? meterRow('Battery', barHtml(bat ?? 0, batTone), bat == null ? 'n/a' : bat + '%' + (charging ? ' ⚡' : ''),
              batTone === 'ok' ? '' : batTone, bat == null ? '' : bat + '% · ' + String(h.battery_status || 'unknown').toLowerCase().replace(/_/g, ' ')) : '')
          + nodeDiskBars(h) + '</div>';

        const activeJobs = Array.isArray(h.active_job_list) ? h.active_job_list.filter(j => j && typeof j === 'object') : [];
        jobsHtml = activeJobs.slice(0, 3).map(j => '<div class="job-line" title="' + esc(j.command ?? '') + '"><span class="mono">' + esc(j.command ?? '')
          + '</span><span class="mono">' + esc(j.running_sec) + ' s</span></div>').join('');

        // Top processes + detail chips live in the collapsible "Details" section (see moreHtml)
        const procs = Array.isArray(h.top_processes) ? h.top_processes.filter(p => p && typeof p === 'object') : [];
        if (procs.length) {
          moreHtml += '<div class="mini-procs"><div class="mini-procs-head"><span>Busiest processes</span><span>CPU / memory</span></div>'
            + procs.slice(0, 4).map(p =>
                '<div class="proc-line mono"><span>' + esc(p.name) + ' <small style="color:var(--muted)">#' + esc(p.pid) + '</small></span>'
                + '<span>' + esc(p.cpu_pct) + '% / ' + esc(p.mem_pct) + '%</span></div>'
              ).join('')
            + '</div>';
        }

        const svcsObj = (h.services && typeof h.services === 'object' && !Array.isArray(h.services)) ? h.services : {};
        const svcs = Object.entries(svcsObj).filter(([, v]) => v).map(([k]) => k.split('_')[0]);
        const batChip = (bDet && bDet.voltage_mv)
          ? '<span class="pill neutral mono">Battery ' + esc((Number(bDet.voltage_mv) / 1000).toFixed(2)) + ' V</span>' : '';
        const wearChip = (bDet && bDet.wear_pct != null)
          ? '<span class="pill ' + (Number(bDet.wear_pct) >= 25 ? 'warn' : 'neutral') + ' mono">Wear ' + esc(bDet.wear_pct) + '%</span>' : '';
        const swellChip = (bGuard && bGuard.risk_level && bGuard.risk_level !== 'ok')
          ? '<span class="pill ' + (bGuard.risk_level === 'critical' ? 'bad' : 'warn') + '" title="' + esc((bGuard.findings || []).map(f => f.message || '').join('; ')) + '">🔋 SWELL RISK: ' + esc(String(bGuard.risk_level).toUpperCase()) + '</span>' : '';
        moreHtml += '<div class="chips">'
          + '<span class="pill neutral">' + esc(h.os_env || 'linux') + '</span>'
          + '<span class="pill neutral mono">up ' + esc(fmtUptime(h.uptime_sec)) + '</span>'
          + '<span class="pill neutral mono">' + esc(cores) + ' cores · load ' + esc(h.load_1m ?? 0) + '</span>'
          + '<span class="pill neutral mono">reply in ' + esc(n.latency_ms) + ' ms</span>'
          + batChip
          + wearChip
          + swellChip
          + svcs.map(s => '<span class="pill ok">' + esc(s) + '</span>').join('')
          + '</div>';
      }

      if (wt && wt.warning) {
        moreHtml += '<p class="hint" style="color:var(--warn);">⚠ ' + esc(wt.warning) + '</p>';
      }

      const rolePill = n.role === 'master'
        ? '<span class="pill purple">Master</span>'
        : '';
      const tlsPill = workerTlsPill(wt);
      const usbPill = isUsbNode ? ' <span class="pill accent">🔌 USB</span>' : '';
      const cordonPill = n.cordoned
        ? ' <span class="pill warn" title="' + esc(n.cordon_reason || 'Cordoned for maintenance') + '">🚧 CORDONED</span>' : '';
      const tr = (n.transport && typeof n.transport === 'object') ? n.transport : null;
      let trPill = '';
      if (tr && tr.has_dual_plane) {
        if (tr.state === 'failover_usb_only') {
          trPill = ' <span class="pill warn" title="Wi-Fi dropped — data failed over to USB">⚠ FAILOVER→USB</span>';
        } else if (tr.state === 'failover_wifi_only') {
          trPill = ' <span class="pill warn" title="USB dropped — control failed over to Wi-Fi">⚠ FAILOVER→WIFI</span>';
        } else if (tr.state === 'forced_usb') {
          trPill = ' <span class="pill accent">🔌 USB ONLY</span>';
        } else if (tr.state === 'forced_wifi') {
          trPill = ' <span class="pill accent">📶 WIFI ONLY</span>';
        } else if (tr.state === 'dual_plane') {
          trPill = ' <span class="pill ok" title="Dual-Plane Split active">⚡ CTL:USB · DATA:WIFI</span>';
        }
      }
      let hostDisp = (n.host === '127.0.0.1' && isUsbNode && safePort(n.worker_port))
        ? ('usb:' + n.worker_port + ' (127.0.0.1)')
        : String(n.host || '');
      if (tr && tr.has_dual_plane) {
        hostDisp = 'CTL:' + (tr.control_plane || 'usb').toUpperCase() + ' ' + (tr.control_host || n.host)
          + ' · DATA:' + (tr.data_plane || 'wifi').toUpperCase() + ' ' + (tr.data_host || n.host);
      }
      const noteHtml = n.notes ? '<div class="node-note">' + esc(n.notes) + '</div>' : '';
      const tlsMetaHtml = (wt && wt.fingerprint_short)
        ? '<div class="node-meta mono" title="' + esc('Pinned TLS certificate, SHA-256 ' + (wt.fingerprint_display || '')) + '">🔒 ' + esc(wt.fingerprint_short) + '…</div>'
        : '';
      // Only problems stay in the title; normal states (pinned TLS, same host) move to Details.
      const tlsTitlePill = (wt && (wt.mode === 'tls' || wt.mode === 'local-http')) ? '' : tlsPill;
      if (tlsPill && !tlsTitlePill) moreHtml = '<div class="chips">' + tlsPill + '</div>' + tlsMetaHtml + moreHtml;
      else moreHtml = tlsMetaHtml + moreHtml;

      const actionsHtml = '<div class="node-actions">'
        + '<button class="small" data-action="page" onclick="openPhonePage(' + jsArg(n.id) + ')" title="Everything about this phone on one page">Open</button>'
        + '<button class="small" data-action="terminal" onclick="openNodeTerminal(' + jsArg(n.id) + ')">Terminal</button>'
        + '<button class="small" data-action="edit" onclick="openNodeTierEditor(' + jsArg(n.id) + ')">Tier / Pool</button>'
        + '<button class="small" data-action="ssh" onclick="copyNodeSsh(' + jsArg(n.id) + ')" title="Copy SSH command">Copy SSH</button>'
        + '</div>';
      let moreActions = '<div class="node-actions">'
        + '<button class="small" data-action="push" onclick="pushSingleNodePolicy(' + jsArg(n.id) + ')" title="Push live config to this phone">Sync</button>'
        + '<button class="small" data-action="tls" onclick="openNodeTlsEditor(' + jsArg(n.id) + ')" title="Pinned TLS certificate &amp; plain-HTTP fallback">TLS</button>';
      if (n.role !== 'master') {
        moreActions += n.cordoned
          ? '<button class="small primary" data-action="cordon" onclick="toggleNodeCordon(' + jsArg(n.id) + ', false)">Uncordon</button>'
          : '<button class="small" data-action="cordon" onclick="toggleNodeCordon(' + jsArg(n.id) + ', true)" title="Prevent new jobs &amp; app placements on this node">Cordon</button>';
        moreActions += '<button class="small" data-action="drain" onclick="drainNodeApps(' + jsArg(n.id) + ')" title="Cordon and migrate managed apps to another node">Drain</button>';
        moreActions += n.quarantined
          ? '<button class="small primary" data-action="quarantine" onclick="toggleQuarantine(' + jsArg(n.id) + ', false)">Unblock</button>'
          : '<button class="small" data-action="quarantine" onclick="toggleQuarantine(' + jsArg(n.id) + ', true)">Quarantine</button>';
        moreActions += '<button class="small danger" data-action="remove" onclick="removeNode(' + jsArg(n.id) + ')">Remove</button>';
      }
      moreActions += '</div>';
      // Quarantine and cordon always show as a badge, so their buttons can live under Details.
      const detailsHtml = '<details class="node-more" data-key="more"' + (openNodeDetails.has(String(n.id)) ? ' open' : '') + '>'
        + '<summary>Details &amp; more actions</summary>' + moreHtml + moreActions + '</details>';

      let extraPills = '';
      if (n.online && h.has_battery === false) {
        extraPills += '<span class="pill neutral" data-badge="sbc" title="Battery-less board or Linux host: battery alerts do not apply">No battery</span>';
      }
      const rtEnv = String(h.runtime_env || h.os_env || '').toLowerCase();
      if (n.online && Number(n.tier) === 2 && rtEnv === 'termux' && !h.chroot_installed) {
        extraPills += '<span class="pill warn" data-badge="tier-mismatch" title="' + esc('Rooted Termux is Tier 1 until Debian 13 chroot is installed. Run: pc onboard --upgrade-tier2 ' + n.id)
          + '">⚠ Tier 2 config on Termux runtime</span>';
      }
      cards.push('<article class="' + cardCls + '" data-node-id="' + esc(n.id) + '"><div class="node-main">' + handsetHtml(n, { cpuPct })
        + '<div><div class="node-head"><div><div class="node-title"><button type="button" class="node-name-btn" data-action="title" onclick="openPhonePage(' + jsArg(n.id)
        + ')" title="Open phone page">' + esc(n.id) + '</button></div>'
        + '<div class="node-meta mono">' + esc(hostDisp) + '</div>' + noteHtml + '</div>' + badge + '</div>' + bodyHtml + '</div></div>' + jobsHtml
        + '<div class="chips">' + rolePill + tierPillHtml(n.tier, n.pool) + usbPill + cordonPill + trPill + tlsTitlePill + extraPills + '</div>'
        + actionsHtml + detailsHtml + '</article>');
    }
    patchHtml(grid, cards.join(''));
}

/* ---------------- Interactive Multi-Node Web Terminal ---------------- */
function shortCwd(cwd) {
  if (!cwd) return '~';
  const s = String(cwd);
  if (s === '/') return '/';
  return s.replace(/\/+$/, '').split('/').slice(-1)[0] || '~';
}

function terminalTargetAvailable(target) {
  if (['auto', 'all', 'best', 'tier:1', 'tier:2', 'tier:3'].includes(target)) return true;
  if (!lastLive) return false;
  const summary = lastLive.summary;
  return (summary.nodes || []).some(node => node.id === target)
    || (summary.pools || []).some(pool => 'pool:' + pool.pool === target);
}

function selectTerminalTarget(target) {
  const sel = document.getElementById('term-target');
  if (!Array.from(sel.options).some(option => option.value === target)) {
    const option = new Option(target, target);
    if (!terminalTargetAvailable(target)) option.textContent += ' (unavailable)';
    sel.add(option);
  }
  sel.value = target;
}

function updateTermStatusPill(target) {
  const pill = document.getElementById('term-status-pill');
  if (!pill) return;
  if (target === 'auto' || target === 'best' || target === 'all' || target.startsWith('tier:') || target.startsWith('pool:')) {
    const readyN = lastLive && lastLive.summary ? (lastLive.summary.nodes_ready ?? 0) : 0;
    const totalN = lastLive && lastLive.summary ? (lastLive.summary.nodes_total ?? 0) : 0;
    pill.className = 'pill ' + (readyN ? 'ok' : 'neutral');
    pill.textContent = target === 'all' ? ('Broadcast · ' + readyN + '/' + totalN + ' ready') : ('Smart · ' + readyN + '/' + totalN + ' ready');
    return;
  }
  const n = lastLive && lastLive.summary && (lastLive.summary.nodes || []).find(x => x.id === target);
  if (!n) {
    pill.className = 'pill bad';
    pill.textContent = 'Unavailable';
    return;
  }
  if (n.quarantined) {
    pill.className = 'pill bad';
    pill.textContent = '🔒 Quarantined';
  } else if (!n.online) {
    pill.className = 'pill bad';
    pill.textContent = n.health_unhealthy ? 'Health unavailable' : '✕ Offline';
  } else {
    const h = n.health || {};
    const tStr = (h.temp_c != null && Number.isFinite(Number(h.temp_c))) ? (' · ' + Number(h.temp_c).toFixed(1) + '°C') : '';
    const cStr = h.cpu_cores ? (' · ' + h.cpu_cores + 'c') : '';
    pill.className = 'pill ' + (n.ready_for_jobs ? 'ok' : 'warn');
    pill.textContent = (n.ready_for_jobs ? '✓ Ready' : '⚠ Paused') + tStr + cStr;
  }
}

function onTermTargetChange() {
  const target = document.getElementById('term-target').value;
  const cwd = termCwds[target] || '~';
  const available = terminalTargetAvailable(target);
  document.getElementById('btn-term-run').disabled = Boolean(activeTermJob) || !available;
  document.getElementById('term-cwd-pill').textContent = cwd;
  document.getElementById('term-prompt').textContent = available
    ? target + ':' + shortCwd(cwd) + ' $' : target + ' unavailable — choose a target';
  updateTermStatusPill(target);
}

function onTermScreenClick() {
  const sel = window.getSelection && window.getSelection();
  if (sel && String(sel).trim()) return;
  const inp = document.getElementById('term-input');
  if (inp) inp.focus();
}

function openNodeTerminal(nodeId, prefillCmd) {
  selectTab('terminal');
  selectTerminalTarget(nodeId);
  onTermTargetChange();
  const inp = document.getElementById('term-input');
  if (prefillCmd) inp.value = prefillCmd;
  inp.focus();
}

function runTermPreset(cmd) {
  if (document.getElementById('btn-term-run').disabled) {
    showToast('Choose an available target and wait for the current command to finish.', 'warn');
    return;
  }
  document.getElementById('term-input').value = cmd;
  submitTerminalCommand();
}

let termTranscriptNextId = 1;
function clearTerminal() {
  document.getElementById('term-screen').innerHTML = '';
  termTranscript = [];
}

function copyTermLog() {
  if (!termTranscript.length) {
    showToast('Terminal log is empty.', 'warn');
    return;
  }
  copyText(termTranscript.map(e => (typeof e === 'string' ? e : e.text)).join('\n\n'), 'Copied terminal transcript!');
}

function copyTermEntry(entryId) {
  const hit = termTranscript.find(e => (typeof e === 'object' && e && e.id === entryId));
  const txt = hit ? hit.text : (typeof termTranscript[entryId] === 'string' ? termTranscript[entryId] : null);
  if (txt == null) return;
  copyText(txt, 'Copied command output!');
}

function downloadTermLog() {
  const blob = new Blob([termTranscript.map(e => (typeof e === 'string' ? e : e.text)).join('\n\n')], { type: 'text/plain' });
  const a = document.createElement('a');
  const blobUrl = URL.createObjectURL(blob);
  a.href = blobUrl;
  a.download = 'phonecluster-terminal-' + Date.now() + '.log';
  a.click();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
}

async function submitTerminalCommand() {
  if (activeTermJob) return;
  const inp = document.getElementById('term-input');
  const cmd = inp.value.trim();
  if (!cmd) return;
  if (cmd === 'clear') { inp.value = ''; clearTerminal(); return; }

  const target = document.getElementById('term-target').value;
  if (!terminalTargetAvailable(target)) {
    showToast('Target ' + target + ' is unavailable. Choose another target to run this command.', 'warn');
    return;
  }
  const cwd = termCwds[target] || '';
  termHistory.push(cmd);
  if (termHistory.length > 200) termHistory.shift();
  termHistIdx = -1;
  termDraft = '';
  inp.value = '';

  const screen = document.getElementById('term-screen');
  const entry = document.createElement('div');
  entry.className = 'term-entry';
  const promptText = target + ':' + shortCwd(cwd) + ' $ ' + cmd;
  const startedAt = Date.now();
  entry.innerHTML = '<div class="term-cmd-line">' + esc(promptText) + '<span class="term-meta term-elapsed">running... 0.0s</span></div>';
  screen.appendChild(entry);
  while (screen.children.length > MAX_TERM_DOM_ENTRIES) {
    screen.removeChild(screen.firstElementChild);
  }
  screen.scrollTop = screen.scrollHeight;

  const jobId = 'wterm-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 6);
  activeTermJob = { node_id: target, job_id: jobId };
  document.getElementById('btn-term-run').disabled = true;
  const isDynamicTarget = (target === 'auto' || target === 'all' || target === 'best' || target.startsWith('tier:') || target.startsWith('pool:'));
  document.getElementById('btn-term-cancel').disabled = isDynamicTarget;

  if (termElapsedTimer) clearInterval(termElapsedTimer);
  termElapsedTimer = setInterval(() => {
    const elSp = entry.querySelector('.term-elapsed');
    if (elSp) elSp.textContent = 'running... ' + ((Date.now() - startedAt) / 1000).toFixed(1) + 's';
  }, 250);

  try {
    const data = await authPost('/api/terminal/exec', { command: cmd, target, cwd, job_id: jobId });
    if (data.error) {
      entry.innerHTML = '<div class="term-cmd-line">' + esc(promptText) + '</div><div class="term-err">Error: ' + esc(data.error) + '</div>';
      showToast(data.error, 'bad');
      return;
    }
    const results = Array.isArray(data.results) ? data.results : [];
    let plainOut = '$ ' + promptText + '\n';
    const isMulti = results.length > 1;
    let bodyHtml = '';
    for (const r of results) {
      if (!isDynamicTarget && r.cwd) {
        termCwds[target] = r.cwd;
        onTermTargetChange();
      }
      const tierStr = r.node_tier ? (' · T' + r.node_tier + ':' + (r.node_pool || 'compute')) : '';
      const whyStr = r.routing_reason ? (' — ' + r.routing_reason) : '';
      const meta = '[' + r.node_id + tierStr + ' · ' + (r.ok ? 'OK' : (r.outcome_unknown ? 'Outcome unknown' : 'rc=' + r.returncode)) + ' · ' + r.duration_sec + 's' + whyStr + ']';
      let chunk = '<div class="term-meta" style="margin-left:0;">' + esc(meta) + '</div>';
      plainOut += meta + '\n';
      if (r.stdout) { chunk += '<div>' + esc(r.stdout) + '</div>'; plainOut += r.stdout + '\n'; }
      if (r.stderr) { chunk += '<div class="term-err">' + esc(r.stderr) + '</div>'; plainOut += '[stderr]\n' + r.stderr + '\n'; }
      if (r.error) { chunk += '<div class="term-err">Error: ' + esc(r.error) + '</div>'; plainOut += '[error] ' + r.error + '\n'; }
      if (isMulti) {
        const blkTone = r.ok ? '' : (r.outcome_unknown ? ' warn' : ' bad');
        bodyHtml += '<div class="term-node-block' + blkTone + '">' + chunk + '</div>';
      } else {
        bodyHtml += chunk;
      }
    }
    if (termTranscript.length >= MAX_TERM_TRANSCRIPT_ENTRIES) termTranscript.shift();
    const trId = termTranscriptNextId++;
    termTranscript.push({ id: trId, text: plainOut.trim() });
    entry.innerHTML = '<div class="term-entry-head"><div class="term-cmd-line">' + esc(promptText) + '</div>'
      + '<button type="button" class="term-copy-btn" onclick="event.stopPropagation(); copyTermEntry(' + trId + ')">Copy</button></div>'
      + bodyHtml;
    screen.scrollTop = screen.scrollHeight;
    refreshLive();
  } finally {
    if (termElapsedTimer) { clearInterval(termElapsedTimer); termElapsedTimer = null; }
    activeTermJob = null;
    onTermTargetChange();
    document.getElementById('btn-term-cancel').disabled = true;
  }
}

async function cancelActiveTermJob() {
  if (!activeTermJob) return;
  await cancelJob(activeTermJob.node_id, activeTermJob.job_id);
}

async function cancelJob(nodeId, jobId) {
  await withBusyAction('cancel:' + nodeId + ':' + jobId, null, '', async () => {
    const data = await authPost('/api/jobs/cancel', { node_id: nodeId, job_id: jobId });
    if (data.error) { showToast('Cancel failed: ' + data.error, 'bad'); return; }
    showToast('Cancelled job ' + jobId + ' on ' + nodeId, 'warn');
    refreshLive();
  });
}

/* ---------------- Parallel Batch, Workloads, Setup & Doctor ---------------- */
function applyMapTemplate(name) {
  if (!name) return;
  if (name === 'mixed') {
    document.getElementById('map-mode').value = 'commands';
    document.getElementById('map-target').value = 'auto';
    toggleMapMode();
    document.getElementById('map-commands').value =
      'python3 -c "import os; print(\'compute on\', os.environ.get(\'PHONECLUSTER_NODE_ID\'), \'mqtt=\', os.environ.get(\'PHONECLUSTER_MQTT_HOST\', \'none\'))"\n'
      + 'echo "Parallel compute task on $PHONECLUSTER_NODE_ID (HA=${PHONECLUSTER_HOMEASSISTANT_URL:-none})"\n'
      + 'docker ps --format "{{.Names}}: {{.Status}}" 2>&1 || true';
  } else if (name === 'primes') {
    document.getElementById('map-mode').value = 'script';
    toggleMapMode();
    document.getElementById('map-interp').value = 'python3';
    document.getElementById('map-script').value =
      "import math, os, sys, time\n"
      + "limit = int(sys.argv[1])\n"
      + "t0 = time.monotonic()\n"
      + "s = bytearray(b'\\x01') * (limit + 1)\n"
      + "s[0:2] = b'\\x00\\x00'\n"
      + "for p in range(2, int(math.isqrt(limit)) + 1):\n"
      + "    if s[p]: s[p*p:limit+1:p] = b'\\x00' * ((limit - p*p)//p + 1)\n"
      + "print(f\"node={os.environ.get('PHONECLUSTER_NODE_ID')} limit={limit} primes={sum(s)} time={time.monotonic()-t0:.3f}s\")";
    document.getElementById('map-args').value = "100000\n200000\n300000\n400000\n500000\n600000";
  } else if (name === 'audit') {
    document.getElementById('map-mode').value = 'commands';
    toggleMapMode();
    document.getElementById('map-commands').value =
      'echo "$PHONECLUSTER_NODE_ID: $(uname -m) $(nproc) cores"\n'
      + 'echo "$PHONECLUSTER_NODE_ID: $(uptime)"\n'
      + 'echo "$PHONECLUSTER_NODE_ID: $(df -h ~ | tail -n 1)"';
  } else if (name === 'squares') {
    document.getElementById('map-mode').value = 'script';
    toggleMapMode();
    document.getElementById('map-interp').value = 'python3';
    document.getElementById('map-script').value =
      "import os, sys\nn = int(sys.argv[1])\nprint(f\"node={os.environ.get('PHONECLUSTER_NODE_ID')} square({n})={n*n}\")";
    document.getElementById('map-args').value = "10\n20\n30\n40\n50\n60";
  } else if (name === 'pid_tuning') {
    document.getElementById('map-mode').value = 'script';
    document.getElementById('map-target').value = 'auto';
    toggleMapMode();
    document.getElementById('map-interp').value = 'python3';
    document.getElementById('map-script').value =
      "import json, os, sys\n"
      + "kp, ki, kd = map(float, sys.argv[1:4])\n"
      + "dt, y, v, integ, prev_e, peak, itae = 0.005, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0\n"
      + "for k in range(600):\n"
      + "    t = k * dt\n"
      + "    e = 1.0 - y\n"
      + "    integ += e * dt\n"
      + "    u = max(-24.0, min(24.0, kp*e + ki*integ + kd*(e - prev_e)/dt))\n"
      + "    prev_e = e\n"
      + "    v += (u - 0.8*v) * dt / 0.05\n"
      + "    y += v * dt\n"
      + "    peak = max(peak, y)\n"
      + "    itae += t * abs(e) * dt\n"
      + "print(json.dumps({'node': os.environ.get('PHONECLUSTER_NODE_ID'), 'kp': kp, 'ki': ki, 'kd': kd, 'overshoot_pct': round(max(0.0, (peak-1.0)*100), 2), 'itae': round(itae, 4)}))";
    document.getElementById('map-args').value = "4.0 1.5 0.15\n6.0 2.0 0.25\n8.0 3.0 0.35\n10.0 4.0 0.45";
  } else if (name === 'enclosure_sim') {
    document.getElementById('map-mode').value = 'script';
    document.getElementById('map-target').value = 'auto';
    toggleMapMode();
    document.getElementById('map-interp').value = 'python3';
    document.getElementById('map-script').value =
      "import json, math, os, sys\n"
      + "cfm = float(sys.argv[1]); voc_mg_hr = float(sys.argv[2])\n"
      + "flow_m3_s = max(1e-4, cfm * 0.000471947); vol_m3 = 0.22\n"
      + "steady_voc = (voc_mg_hr / 3600.0) / flow_m3_s\n"
      + "purge_min = (vol_m3 / flow_m3_s) * math.log(max(1.01, steady_voc / 0.5)) / 60.0\n"
      + "print(json.dumps({'node': os.environ.get('PHONECLUSTER_NODE_ID'), 'exhaust_cfm': cfm, 'steady_voc_mg_m3': round(steady_voc, 3), 'purge_to_safe_min': round(purge_min, 2)}))";
    document.getElementById('map-args').value = "10 120\n20 120\n35 120\n50 120";
  } else if (name === 'tmr_reliability') {
    document.getElementById('map-mode').value = 'script';
    document.getElementById('map-target').value = 'auto';
    toggleMapMode();
    document.getElementById('map-interp').value = 'python3';
    document.getElementById('map-script').value =
      "import json, math, os, random, sys\n"
      + "lam, hrs = float(sys.argv[1]), float(sys.argv[2])\n"
      + "rng = random.Random(42); n = 4000; ok_s = ok_tmr = 0\n"
      + "for _ in range(n):\n"
      + "    ts = [rng.expovariate(lam) > hrs for _ in range(3)]\n"
      + "    ok_s += int(ts[0]); ok_tmr += int(sum(ts) >= 2)\n"
      + "print(json.dumps({'node': os.environ.get('PHONECLUSTER_NODE_ID'), 'lambda': lam, 'hours': hrs, 'simplex': round(ok_s/n, 4), 'tmr_2oo3': round(ok_tmr/n, 4)}))";
    document.getElementById('map-args').value = "0.0002 500\n0.0005 500\n0.001 500\n0.002 500";
  } else if (name === 'solar_sweep') {
    document.getElementById('map-mode').value = 'script';
    document.getElementById('map-target').value = 'auto';
    toggleMapMode();
    document.getElementById('map-interp').value = 'python3';
    document.getElementById('map-script').value =
      "import json, math, os, sys\n"
      + "kwp, kwh = float(sys.argv[1]), float(sys.argv[2])\n"
      + "soc = kwh * 0.5; imp = load = 0.0\n"
      + "for h in range(8760):\n"
      + "    pv = kwp * (0.55 + 0.45*math.sin(2*math.pi*(h/24-80)/365)) * max(0.0, math.sin(math.pi*(h%24-6)/12)) * 0.85\n"
      + "    ld = (0.65 + 0.35*math.sin(2*math.pi*(h%24-14)/24)) * 0.5\n"
      + "    load += ld; net = pv - ld\n"
      + "    if net >= 0: soc = min(kwh, soc + net*0.92)\n"
      + "    else: d = min(-net, soc*0.92); soc -= d/0.92; imp += max(0.0, -net - d)\n"
      + "print(json.dumps({'node': os.environ.get('PHONECLUSTER_NODE_ID'), 'kwp': kwp, 'kwh': kwh, 'self_sufficiency_pct': round((1-imp/load)*100, 1)}))";
    document.getElementById('map-args').value = "3.0 5.0\n5.0 10.0\n6.0 15.0\n8.0 20.0";
  }
  showToast('Loaded template: ' + name, 'ok');
  document.getElementById('map-template').value = '';
  updateMapJobCount();
}

function loadFileInto(input, targetId) {
  const file = input.files && input.files[0];
  if (!file) return;
  if (file.size > MAX_UPLOAD_BYTES) {
    showToast('File too large (max 1 MB).', 'bad');
    input.value = '';
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    document.getElementById(targetId).value = String(reader.result || '');
    if (targetId === 'map-script' && file.name.endsWith('.sh')) {
      document.getElementById('map-interp').value = 'bash';
    }
    updateMapJobCount();
    showToast('Loaded ' + file.name, 'ok');
  };
  reader.onerror = () => showToast('Could not read file.', 'bad');
  reader.readAsText(file);
  input.value = '';
}

async function authPost(url, payload) {
  const token = getToken();
  const current = appRequestGuard();
  if (!token) {
    return { error: 'Controls are locked. Paste your auth_token in the top bar and click Unlock.' };
  }
  try {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
      body: JSON.stringify(payload),
    });
    const text = await r.text();
    if (!current()) return { error: 'Session changed. Check the current state before retrying.' };
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch (_e) {
      if (r.status === 401 || r.status === 429) handleAuthFailure(r.status);
      return { error: 'Unexpected server response (HTTP ' + r.status + ')' };
    }
    if (r.status === 401 || r.status === 429) {
      handleAuthFailure(r.status, parsed && parsed.retry_after_sec);
    }
    if (r.status === 409 && parsed && typeof parsed === 'object' && String(parsed.error || '').toLowerCase().includes('changed on disk')) {
      const cb = document.getElementById('config-conflict-banner');
      const ct = document.getElementById('config-conflict-text');
      if (ct) ct.textContent = String(parsed.error);
      if (cb) cb.classList.remove('hidden');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { error: 'Unexpected server response (HTTP ' + r.status + ')' };
    }
    if (!r.ok && !parsed.error) {
      return Object.assign({}, parsed, { error: 'Request failed (HTTP ' + r.status + ')' });
    }
    return parsed;
  } catch (e) {
    return { error: 'Could not reach Master: ' + (e && e.message ? e.message : String(e)) };
  }
}

async function reloadConfigFromDisk() {
  await withBusyAction('config-reload', 'btn-setup-reload-cfg', 'Reloading...', async () => {
    const data = await authPost('/api/config/reload', {});
    if (data.error) { showToast('Reload failed: ' + data.error, 'bad'); return; }
    const cb = document.getElementById('config-conflict-banner');
    if (cb) cb.classList.add('hidden');
    gwFormDirty = false;
    hardFormDirty = false;
    trFormDirty = false;
    auFormDirty = false;
    usbhFormDirty = false;
    alFormDirty = false;
    for (const pillId of ['gw-unsaved-pill', 'hard-unsaved-pill', 'tr-unsaved-pill', 'au-unsaved-pill', 'usbh-unsaved-pill', 'al-unsaved-pill']) {
      const p = document.getElementById(pillId);
      if (p) p.style.display = 'none';
    }
    showToast('Reloaded cluster.json (' + (data.node_count ?? '?') + ' node(s)) from disk!', 'ok');
    refreshAll();
  });
}

function formatJobOutput(result) {
  const sections = [];
  if (result.stdout) sections.push('[stdout]\n' + result.stdout);
  if (result.stderr) sections.push('[stderr]\n' + result.stderr);
  if (result.error) sections.push('[error]\n' + result.error);
  return sections.join('\n') || '(no output)';
}

function updateMapJobCount() {
  const el = document.getElementById('map-job-count');
  const modeEl = document.getElementById('map-mode');
  if (!el || !modeEl) return;
  const srcId = modeEl.value === 'script' ? 'map-args' : 'map-commands';
  const srcEl = document.getElementById(srcId);
  const count = srcEl ? srcEl.value.split('\n').map(s => s.trim()).filter(Boolean).length : 0;
  el.textContent = count + (count === 1 ? ' job' : ' jobs');
}

function setMapOutFilter(mode) {
  mapOutFilter = mode || 'all';
  for (const [id, k] of [['btn-map-f-all', 'all'], ['btn-map-f-fail', 'fail'], ['btn-map-f-ok', 'ok']]) {
    const b = document.getElementById(id);
    if (b) b.className = 'small' + (mapOutFilter === k ? ' primary' : '');
  }
  const out = document.getElementById('map-out');
  if (!out || !lastMapData) return;
  const rows = (lastMapData.results || []).filter(r => {
    if (mapOutFilter === 'fail') return !r.ok;
    if (mapOutFilter === 'ok') return r.ok === true;
    return true;
  });
  let txt = '';
  for (const r of rows) {
    const tierStr = r.node_tier ? (' [T' + r.node_tier + ':' + (r.node_pool || 'compute') + ']') : '';
    txt += '[' + (r.ok ? 'OK' : (r.outcome_unknown ? 'UNKNOWN' : 'FAIL')) + '] ' + r.node_id + tierStr + ' (' + r.duration_sec + 's) ' + r.label + '\n  '
      + formatJobOutput(r).replace(/\n/g, '\n  ') + '\n';
  }
  out.textContent = txt || '(No batch jobs match this filter.)';
}

function toggleMapMode() {
  const mode = document.getElementById('map-mode').value;
  document.getElementById('map-commands-box').style.display = mode === 'commands' ? 'block' : 'none';
  document.getElementById('map-script-box').style.display = mode === 'script' ? 'block' : 'none';
  updateMapJobCount();
}

async function runParallelMap() {
  const mode = document.getElementById('map-mode').value;
  const target = document.getElementById('map-target').value || 'auto';
  const btn = document.getElementById('btn-run-map');
  if (btn.disabled) return;
  const out = document.getElementById('map-out');
  const chips = document.getElementById('map-summary-chips');
  const download = document.getElementById('btn-dl-map');
  const filterBar = document.getElementById('map-filter-bar');
  btn.disabled = true;
  download.disabled = true;
  if (filterBar) filterBar.style.display = 'none';
  lastMapData = null;
  chips.innerHTML = '';
  out.textContent = 'Dispatching parallel batch (target: ' + target + ')...';
  try {
    let payload;
    if (mode === 'commands') {
      const commands = document.getElementById('map-commands').value.split('\n').map(s => s.trim()).filter(Boolean);
      payload = { mode: 'commands', target, commands };
    } else {
      const script_content = document.getElementById('map-script').value;
      const interpreter = document.getElementById('map-interp').value;
      const args_lines = document.getElementById('map-args').value.split('\n').map(s => s.trim()).filter(Boolean);
      payload = { mode: 'script', target, script_content, interpreter, args_lines };
    }
    const data = await authPost('/api/map', payload);
    if (data.error) { out.textContent = 'Error: ' + data.error; showToast(data.error, 'bad'); return; }
    lastMapData = data;
    download.disabled = false;
    const unknown = (data.results || []).filter(result => result.outcome_unknown).length;
    const failed = data.fail_count - unknown;
    chips.innerHTML = '<span class="pill neutral mono">' + esc(data.wall_sec) + 's</span>'
      + '<span class="pill ok">✓ OK: ' + esc(data.ok_count) + '</span>'
      + (failed ? '<span class="pill bad">✕ FAIL: ' + esc(failed) + '</span>' : '')
      + (unknown ? '<span class="pill warn">Unknown: ' + esc(unknown) + '</span>' : '')
      + Object.entries(data.distribution || {}).map(([k, v]) => '<span class="pill neutral">' + esc(k) + ': ' + esc(v) + '</span>').join('');
    let txt = '';
    for (const r of (data.results || [])) {
      const tierStr = r.node_tier ? (' [T' + r.node_tier + ':' + (r.node_pool || 'compute') + ']') : '';
      txt += '[' + (r.ok ? 'OK' : (r.outcome_unknown ? 'UNKNOWN' : 'FAIL')) + '] ' + r.node_id + tierStr + ' (' + r.duration_sec + 's) ' + r.label + '\n  '
        + formatJobOutput(r).replace(/\n/g, '\n  ') + '\n';
    }
    out.textContent = txt || 'Done.';
    if (filterBar && (data.results || []).length > 1) {
      filterBar.style.display = 'flex';
      const bAll = document.getElementById('btn-map-f-all');
      const bFail = document.getElementById('btn-map-f-fail');
      const bOk = document.getElementById('btn-map-f-ok');
      if (bAll) bAll.className = 'small primary';
      if (bFail) bFail.className = 'small';
      if (bOk) bOk.className = 'small';
    }
    showToast('Batch complete: ' + data.ok_count + ' succeeded, ' + failed + ' failed'
      + (unknown ? ', ' + unknown + ' unknown' : ''), data.fail_count ? 'warn' : 'ok');
    refreshLive();
  } finally {
    btn.disabled = false;
  }
}

let pipeSteps = [
  {
    name: 'Compute on Tier 1',
    target: 'tier:1',
    command: 'python3 -c "import os, platform; print(os.environ.get(\'PHONECLUSTER_NODE_ID\'), platform.machine())"',
    continue_on_error: false
  },
  {
    name: 'Relay via Service Mesh',
    target: 'auto',
    command: 'echo "From $PHONECLUSTER_PREV_NODE (T$PHONECLUSTER_PREV_TIER): $PHONECLUSTER_PREV_STDOUT | MQTT=${PHONECLUSTER_MQTT_URL:-not-running}"',
    continue_on_error: false
  }
];
let lastPipeResults = [];
let submittedPipeDefinition = '';

function pipeTargetLabel(t) {
  if (t === 'auto') return '⚡ Auto';
  if (t === 'tier:1') return 'T1 · Compute';
  if (t === 'tier:2') return 'T2 · Services';
  if (t === 'tier:3') return 'T3 · Docker';
  if (t === 'all') return 'All Ready';
  return t || 'auto';
}

function syncPipeJsonFromBuilder() {
  const el = document.getElementById('pipe-json');
  if (el && !document.getElementById('pipe-visual-controls').disabled) {
    el.value = JSON.stringify(pipeSteps, null, 2);
  }
}

function getAvailableMeshVars(stepIdx) {
  const vars = [];
  if (stepIdx > 0) {
    vars.push({ label: '+ Prev Output', val: '$PHONECLUSTER_PREV_STDOUT' });
    vars.push({ label: '+ Prev Node', val: '$PHONECLUSTER_PREV_NODE' });
  }
  if (stepIdx > 1) {
    vars.push({ label: '+ Step 1 Output', val: '$PHONECLUSTER_STEP_1_STDOUT' });
  }
  const seen = new Set();
  const svcs = (lastLive && lastLive.summary && lastLive.summary.services_registry) ? lastLive.summary.services_registry : [];
  const svcToVar = {
    mqtt: { label: '+ MQTT Host', val: '$PHONECLUSTER_MQTT_HOST' },
    homeassistant: { label: '+ Home Assistant URL', val: '$PHONECLUSTER_HOMEASSISTANT_URL' },
    adguard: { label: '+ AdGuard URL', val: '$PHONECLUSTER_ADGUARD_URL' },
    llama_api: { label: '+ Local AI URL', val: '$PHONECLUSTER_LLAMA_API_URL' },
    redis: { label: '+ Redis URL', val: '$PHONECLUSTER_REDIS_URL' },
    postgres: { label: '+ Postgres Host', val: '$PHONECLUSTER_POSTGRES_HOST' }
  };
  for (const s of svcs) {
    if (hasOwn(svcToVar, s.name) && !seen.has(s.name)) {
      seen.add(s.name);
      vars.push(svcToVar[s.name]);
      if (s.name === 'mqtt') {
        vars.push({
          label: '+ MQTT Auth Flags',
          val: '${PHONECLUSTER_MQTT_PASSWORD:+-u "$PHONECLUSTER_MQTT_USERNAME" -P "$PHONECLUSTER_MQTT_PASSWORD"}'
        });
      }
    } else if (s.source === 'config' && !seen.has('cfg:' + s.name)) {
      seen.add('cfg:' + s.name);
      const k = String(s.name).toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_|_$/g, '');
      if (k) vars.push({ label: '+ ' + s.name, val: '$PHONECLUSTER_SVC_' + k });
    }
  }
  if (!seen.has('mqtt')) vars.push({ label: '+ MQTT URL', val: '${PHONECLUSTER_MQTT_URL:-none}' });
  vars.push({ label: '+ Node ID', val: '$PHONECLUSTER_NODE_ID' });
  return vars;
}

function renderPipeFlow() {
  const flow = document.getElementById('pipe-flow');
  if (!flow) return;
  if (!pipeSteps.length) {
    flow.innerHTML = '<span class="hint" style="margin:0;">No steps yet — click "+ Add Step" or choose a Starter Template.</span>';
    return;
  }
  const matchesSubmission = lastPipeResults.length && JSON.stringify(pipeSteps) === submittedPipeDefinition;
  flow.innerHTML = pipeSteps.map((st, idx) => {
    const res = matchesSubmission && lastPipeResults.find(r => r.step_index === idx + 1);
    const cls = res ? (res.outcome_unknown ? '' : (res.ok ? ' ok' : ' bad')) : '';
    const icon = res ? (res.outcome_unknown ? '? ' : (res.ok ? '✓ ' : '✕ ')) : '';
    const targetBadge = res && res.node_id && res.node_id !== 'none'
      ? (res.node_id + (res.node_tier ? ' · T' + res.node_tier : ''))
      : pipeTargetLabel(st.target);
    const arrow = idx < pipeSteps.length - 1 ? '<span class="pipe-flow-arrow" aria-hidden="true">→</span>' : '';
    return '<span class="pipe-flow-node' + cls + '">'
      + '<span>' + icon + (idx + 1) + '. ' + esc(st.name || ('Step ' + (idx + 1))) + '</span>'
      + '<span class="pill neutral">' + esc(targetBadge) + '</span>'
      + '</span>' + arrow;
  }).join('');
}

function renderPipeBuilder() {
  renderPipeFlow();
  syncPipeJsonFromBuilder();
  const list = document.getElementById('pipe-steps-list');
  if (!list) return;
  const nodes = (lastLive && lastLive.summary && lastLive.summary.nodes) ? lastLive.summary.nodes : [];
  const baseTargets = [
    ['auto', '⚡ Auto-Route by Workload (Smart Tier)'],
    ['tier:1', 'Tier 1 · Termux Compute & AI'],
    ['tier:2', 'Tier 2 · Debian 13 Services'],
    ['tier:3', 'Tier 3 · Docker & Containers'],
    ['all', 'ALL READY PHONES (Broadcast)']
  ];
  for (const n of nodes) {
    baseTargets.push([n.id, 'Phone: ' + n.id + ' (T' + (n.tier || 1) + ':' + (n.pool || 'compute') + ')']);
  }

  list.innerHTML = pipeSteps.map((st, idx) => {
    const optsHtml = baseTargets.map(([val, lbl]) =>
      '<option value="' + esc(val) + '"' + (st.target === val ? ' selected' : '') + '>' + esc(lbl) + '</option>'
    ).join('');
    const customOpt = baseTargets.some(([v]) => v === st.target)
      ? ''
      : '<option value="' + esc(st.target) + '" selected>' + esc(st.target) + '</option>';
    const varsHtml = getAvailableMeshVars(idx).map(v =>
      '<button type="button" class="var-chip" onclick="insertPipeVar(' + idx + ',' + jsArg(v.val) + ')">' + esc(v.label) + '</button>'
    ).join('');
    return '<div class="step-card">'
      + '<div class="step-card-head">'
      + '<div class="row" style="margin:0; flex:1; min-width:220px;">'
      + '<span class="step-num">' + (idx + 1) + '</span>'
      + '<input type="text" aria-label="Step ' + (idx + 1) + ' name" value="' + esc(st.name || '') + '" placeholder="Step name..." style="flex:1; min-width:150px;" oninput="updatePipeStep(' + idx + ',\'name\',this.value)" />'
      + '<select aria-label="Step ' + (idx + 1) + ' target" onchange="updatePipeStep(' + idx + ',\'target\',this.value)">' + optsHtml + customOpt + '</select>'
      + '</div>'
      + '<div class="row" style="margin:0;">'
      + '<button type="button" class="small" title="Move up" aria-label="Move step up" onclick="movePipeStep(' + idx + ',-1)"' + (idx === 0 ? ' disabled' : '') + '>↑</button>'
      + '<button type="button" class="small" title="Move down" aria-label="Move step down" onclick="movePipeStep(' + idx + ',1)"' + (idx === pipeSteps.length - 1 ? ' disabled' : '') + '>↓</button>'
      + '<button type="button" class="small" title="Duplicate step" onclick="dupPipeStep(' + idx + ')">Copy</button>'
      + '<button type="button" class="small danger" title="Remove step" aria-label="Remove step" onclick="removePipeStep(' + idx + ')"' + (pipeSteps.length <= 1 ? ' disabled' : '') + '>✕</button>'
      + '</div></div>'
      + '<textarea id="pipe-cmd-' + idx + '" aria-label="Step ' + (idx + 1) + ' command" style="min-height:58px;" placeholder="Enter shell command (Ctrl+Enter to run pipeline)..." oninput="updatePipeStep(' + idx + ',\'command\',this.value)" onkeydown="if((event.ctrlKey||event.metaKey)&&event.key===\'Enter\'){event.preventDefault();if(!event.repeat)runCrossTierPipeline();}">' + esc(st.command || '') + '</textarea>'
      + '<div class="row" style="justify-content:space-between; margin:6px 0 0;">'
      + '<div class="chips" style="margin:0;">' + varsHtml + '</div>'
      + '<label style="font-size:0.8rem; color:var(--muted); display:inline-flex; align-items:center; gap:5px;">'
      + '<input type="checkbox" style="width:auto; padding:0;" ' + (st.continue_on_error ? 'checked ' : '') + 'onchange="updatePipeStep(' + idx + ',\'continue_on_error\',this.checked)" /> Continue if this step fails</label>'
      + '</div></div>';
  }).join('');
}

function updatePipeStep(idx, field, val) {
  if (!pipeSteps[idx]) return;
  pipeSteps[idx][field] = val;
  syncPipeJsonFromBuilder();
  renderPipeFlow();
}

function insertPipeVar(idx, varToken) {
  const ta = document.getElementById('pipe-cmd-' + idx);
  if (!ta || !pipeSteps[idx]) return;
  const start = ta.selectionStart ?? ta.value.length;
  const end = ta.selectionEnd ?? ta.value.length;
  const cur = ta.value;
  ta.value = cur.slice(0, start) + varToken + cur.slice(end);
  pipeSteps[idx].command = ta.value;
  syncPipeJsonFromBuilder();
  renderPipeFlow();
  ta.focus();
  ta.setSelectionRange(start + varToken.length, start + varToken.length);
}

function addPipeStep() {
  const nextIdx = pipeSteps.length + 1;
  const defaultTarget = nextIdx === 2 ? 'tier:2' : (nextIdx === 3 ? 'tier:3' : 'auto');
  pipeSteps.push({
    name: 'Step ' + nextIdx,
    target: defaultTarget,
    command: 'echo "Step ' + nextIdx + ' on $PHONECLUSTER_NODE_ID got: $PHONECLUSTER_PREV_STDOUT"',
    continue_on_error: false
  });
  lastPipeResults = [];
  renderPipeBuilder();
}

function movePipeStep(idx, delta) {
  const targetIdx = idx + delta;
  if (targetIdx < 0 || targetIdx >= pipeSteps.length) return;
  const tmp = pipeSteps[idx];
  pipeSteps[idx] = pipeSteps[targetIdx];
  pipeSteps[targetIdx] = tmp;
  lastPipeResults = [];
  renderPipeBuilder();
}

function dupPipeStep(idx) {
  if (!pipeSteps[idx]) return;
  const copy = Object.assign({}, pipeSteps[idx], { name: (pipeSteps[idx].name || 'Step') + ' (copy)' });
  pipeSteps.splice(idx + 1, 0, copy);
  lastPipeResults = [];
  renderPipeBuilder();
}

function removePipeStep(idx) {
  if (pipeSteps.length <= 1) return;
  pipeSteps.splice(idx, 1);
  lastPipeResults = [];
  renderPipeBuilder();
}

function setPipeJsonEditor(open) {
  const box = document.getElementById('pipe-json-drawer');
  document.getElementById('pipe-visual-controls').disabled = open;
  document.getElementById('pipe-import').disabled = open;
  document.getElementById('pipe-export').disabled = open;
  box.style.display = open ? 'block' : 'none';
  const toggle = document.getElementById('btn-toggle-pipe-json');
  toggle.textContent = open ? 'Discard JSON edits and close' : 'Advanced JSON';
  toggle.setAttribute('aria-expanded', String(open));
  if (open) document.getElementById('pipe-json').focus();
  else toggle.focus();
}

function togglePipeJsonDrawer() {
  const open = !document.getElementById('pipe-visual-controls').disabled;
  if (open) syncPipeJsonFromBuilder();
  setPipeJsonEditor(open);
}

function applyPipeJsonFromDrawer() {
  try {
    const parsed = JSON.parse(document.getElementById('pipe-json').value);
    const arr = Array.isArray(parsed) ? parsed : (parsed && Array.isArray(parsed.steps) ? parsed.steps : null);
    if (!arr || !arr.length || !arr.every(s => s && typeof s === 'object' && !Array.isArray(s))) {
      throw new Error('JSON must be a non-empty array of step objects (or {"steps": [...]}).');
    }
    pipeSteps = arr.map((s, i) => Object.assign({}, s, {
      name: String(s.name || ('Step ' + (i + 1))),
      target: String(s.target || 'auto'),
      command: String(s.command || ''),
      continue_on_error: Boolean(s.continue_on_error)
    }));
    lastPipeResults = [];
    if (document.getElementById('pipe-visual-controls').disabled) setPipeJsonEditor(false);
    renderPipeBuilder();
    showToast('Applied ' + pipeSteps.length + ' step(s) to Visual Builder!', 'ok');
  } catch (e) {
    showToast('Invalid Pipeline JSON: ' + e.message, 'bad');
  }
}

function importPipeJsonFile(input) {
  const file = input.files && input.files[0];
  if (!file) return;
  if (file.size > MAX_UPLOAD_BYTES) {
    showToast('Pipeline file too large (max 1 MB).', 'bad');
    input.value = '';
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    if (document.getElementById('pipe-visual-controls').disabled) {
      showToast('JSON editor opened before import finished. Import the file again after closing it.', 'warn');
      return;
    }
    setPipeJsonEditor(true);
    document.getElementById('pipe-json').value = String(reader.result || '');
    applyPipeJsonFromDrawer();
  };
  reader.onerror = () => showToast('Could not read the pipeline file.', 'bad');
  reader.readAsText(file);
  input.value = '';
}

function downloadPipeJson() {
  const payload = { name: 'PhoneCluster Cross-Tier Pipeline', steps: pipeSteps };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  const blobUrl = URL.createObjectURL(blob);
  a.href = blobUrl;
  a.download = 'phonecluster-pipeline-' + Date.now() + '.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
}

function applyPipeTemplate(name) {
  if (!name) return;
  const templates = {
    tiers: [
      {
        name: 'Compute on Tier 1 (Termux)',
        target: 'tier:1',
        command: 'python3 -c "import os, platform; print(\'result=42 from\', os.environ.get(\'PHONECLUSTER_NODE_ID\'), platform.machine())"',
        continue_on_error: false
      },
      {
        name: 'Relay via Tier 2 (Debian Services)',
        target: 'tier:2',
        command: 'echo "Tier 2 ($PHONECLUSTER_NODE_ID) received: $PHONECLUSTER_PREV_STDOUT | MQTT=${PHONECLUSTER_MQTT_URL:-none}"',
        continue_on_error: false
      },
      {
        name: 'Check Containers on Tier 3 (Docker)',
        target: 'tier:3',
        command: 'echo "Tier 3 ($PHONECLUSTER_NODE_ID) saw Step 1: $PHONECLUSTER_STEP_1_STDOUT" && docker ps --format "{{.Names}}: {{.Status}}" 2>&1 || true',
        continue_on_error: false
      }
    ],
    mqtt: [
      {
        name: 'Generate Metric on Tier 1',
        target: 'tier:1',
        command: 'python3 -c "import json, os; print(json.dumps({\'node\': os.environ.get(\'PHONECLUSTER_NODE_ID\'), \'status\': \'ok\'}))"',
        continue_on_error: false
      },
      {
        name: 'Publish via Tier 2 Authenticated Mosquitto',
        target: 'tier:2',
        command: 'if command -v mosquitto_pub >/dev/null 2>&1 && [ -n "$PHONECLUSTER_MQTT_HOST" ]; then mosquitto_pub -h "$PHONECLUSTER_MQTT_HOST" -p "${PHONECLUSTER_MQTT_PORT:-1883}" ${PHONECLUSTER_MQTT_PASSWORD:+-u "$PHONECLUSTER_MQTT_USERNAME" -P "$PHONECLUSTER_MQTT_PASSWORD"} -t phonecluster/events -m "$PHONECLUSTER_PREV_STDOUT" && echo "Published to $PHONECLUSTER_MQTT_URL"; else echo "Dry-run payload -> $PHONECLUSTER_PREV_STDOUT (deploy mosquitto to publish)"; fi',
        continue_on_error: false
      }
    ],
    printfarm: [
      {
        name: 'Query Print-Lab Air Hub & Fleet Status',
        target: 'auto',
        command: 'python3 -c "import json, os, urllib.request; svcs=json.loads(os.environ.get(\'PHONECLUSTER_SERVICES\',\'{}\')); aq=svcs.get(\'air-quality-ai-guardian\',\'http://127.0.0.1:8182\'); st=json.loads(urllib.request.urlopen(aq+\'/api/status\',timeout=4).read()); print(json.dumps({\'severity\':st.get(\'severity\'),\'target_pct\':st.get(\'target_pct\'),\'safe_to_enter\':st.get(\'safe_to_enter\'),\'dominant\':st.get(\'dominant_pollutant\')}))"',
        continue_on_error: false
      },
      {
        name: 'Publish Print-Lab Audit via Authenticated MQTT',
        target: 'tier:2',
        command: 'if command -v mosquitto_pub >/dev/null 2>&1 && [ -n "$PHONECLUSTER_MQTT_HOST" ]; then mosquitto_pub -h "$PHONECLUSTER_MQTT_HOST" -p "${PHONECLUSTER_MQTT_PORT:-1883}" ${PHONECLUSTER_MQTT_PASSWORD:+-u "$PHONECLUSTER_MQTT_USERNAME" -P "$PHONECLUSTER_MQTT_PASSWORD"} -t phonecluster/printlab/audit -m "$PHONECLUSTER_PREV_STDOUT" && echo "Published audit: $PHONECLUSTER_PREV_STDOUT"; else echo "Print-Lab audit -> $PHONECLUSTER_PREV_STDOUT"; fi',
        continue_on_error: false
      }
    ],
    mechatronics: [
      {
        name: 'Submit 3-Axis Vibration FFT Burst',
        target: 'auto',
        command: 'python3 -c "import json, math, os, urllib.request; svcs=json.loads(os.environ.get(\'PHONECLUSTER_SERVICES\',\'{}\')); u=svcs.get(\'vibration-fft-analyzer\',\'http://127.0.0.1:8184\')+\'/api/ingest\'; fs=512.0; body=json.dumps({\'sample_rate_hz\':fs,\'x\':[math.sin(2*math.pi*46*i/fs) for i in range(256)],\'y\':[math.sin(2*math.pi*53*i/fs) for i in range(256)]}).encode(); req=urllib.request.Request(u,data=body,headers={\'Content-Type\':\'application/json\',\'Authorization\':\'Bearer \'+json.loads(os.environ.get(\'PHONECLUSTER_APP_TOKENS\',\'{}\')).get(\'vibration-fft-analyzer\',\'\')}); res=json.loads(urllib.request.urlopen(req,timeout=5).read()); print(json.dumps(res.get(\'klipper_suggestion\',{})))"',
        continue_on_error: false
      },
      {
        name: 'Broadcast Klipper Shaper Tuning to PLC / MQTT',
        target: 'tier:2',
        command: 'if command -v mosquitto_pub >/dev/null 2>&1 && [ -n "$PHONECLUSTER_MQTT_HOST" ]; then mosquitto_pub -h "$PHONECLUSTER_MQTT_HOST" -p "${PHONECLUSTER_MQTT_PORT:-1883}" ${PHONECLUSTER_MQTT_PASSWORD:+-u "$PHONECLUSTER_MQTT_USERNAME" -P "$PHONECLUSTER_MQTT_PASSWORD"} -t phonecluster/mechatronics/vibration -m "$PHONECLUSTER_PREV_STDOUT" && echo "Sent to PLC MQTT: $PHONECLUSTER_PREV_STDOUT"; else echo "Shaper recommendation -> $PHONECLUSTER_PREV_STDOUT"; fi',
        continue_on_error: false
      }
    ],
    embedded: [
      {
        name: 'Design Butterworth IIR Filter (DSP Workbench)',
        target: 'auto',
        command: 'python3 -c "import json, os, urllib.request; svcs=json.loads(os.environ.get(\'PHONECLUSTER_SERVICES\',\'{}\')); u=svcs.get(\'dsp-signal-workbench\',\'http://127.0.0.1:8188\')+\'/api/design\'; body=json.dumps({\'filter_type\':\'iir\',\'mode\':\'lowpass\',\'sample_rate_hz\':1000,\'cutoff_hz\':120}).encode(); req=urllib.request.Request(u,data=body,headers={\'Content-Type\':\'application/json\'}); d=json.loads(urllib.request.urlopen(req,timeout=5).read()); print(json.dumps({\'b\':d[\'b\'],\'a\':d[\'a\'],\'dc_db\':d[\'response\'][\'mag_db\'][0],\'nyq_db\':d[\'response\'][\'mag_db\'][-1]}))"',
        continue_on_error: false
      },
      {
        name: 'Verify CAN-Bus ECU Signal Decoder',
        target: 'auto',
        command: 'python3 -c "import json, os, urllib.request; svcs=json.loads(os.environ.get(\'PHONECLUSTER_SERVICES\',\'{}\')); base=svcs.get(\'canbus-automotive-lab\',\'http://127.0.0.1:8186\'); h={\'Content-Type\':\'application/json\',\'Authorization\':\'Bearer \'+json.loads(os.environ.get(\'PHONECLUSTER_APP_TOKENS\',\'{}\')).get(\'canbus-automotive-lab\',\'\')}; urllib.request.urlopen(urllib.request.Request(base+\'/api/signals\',data=json.dumps({\'id_hex\':\'123\',\'name\':\'EngineRPM\',\'start_bit\':0,\'bit_len\':16,\'scale\':0.25,\'unit\':\'rpm\'}).encode(),headers=h),timeout=5).read(); r=json.loads(urllib.request.urlopen(urllib.request.Request(base+\'/api/ingest\',data=json.dumps({\'lines\':[\'(1700000000.100) vcan0 123#401F0000\']}).encode(),headers=h),timeout=5).read()); print(json.dumps({\'dsp\':os.environ.get(\'PHONECLUSTER_PREV_STDOUT\'),\'can_decoded\':r.get(\'decoded\')}))"',
        continue_on_error: false
      }
    ],
    security_tls: [
      {
        name: 'Verify Worker TLS Certs & OpenSSL Across Cluster',
        target: 'all',
        command: 'python3 -c "import os, pathlib, shutil; cert=pathlib.Path(os.environ.get(\'PHONECLUSTER_TLS_DIR\', os.path.expanduser(\'~/.phonecluster/tls\')))/\'worker.crt\'; print(os.environ.get(\'PHONECLUSTER_NODE_ID\'), \'openssl=\'+str(bool(shutil.which(\'openssl\'))), \'cert_present=\'+str(cert.is_file()))"',
        continue_on_error: true
      }
    ],
    mesh: [
      {
        name: 'Inspect Live Cross-Tier Mesh',
        target: 'auto',
        command: 'env | grep ^PHONECLUSTER_ | sort',
        continue_on_error: false
      }
    ],
    health: [
      {
        name: 'Check Uptime Across All Phones',
        target: 'all',
        command: 'echo "$PHONECLUSTER_NODE_ID ($(uname -m)): $(uptime)"',
        continue_on_error: false
      }
    ]
  };
  if (hasOwn(templates, name)) {
    pipeSteps = templates[name].map(s => Object.assign({}, s));
    lastPipeResults = [];
    renderPipeBuilder();
    showToast('Loaded workflow template: ' + name, 'ok');
  }
  document.getElementById('pipe-template').value = '';
}

async function runCrossTierPipeline() {
  const btn = document.getElementById('btn-run-pipe');
  if (btn.disabled || document.getElementById('pipe-visual-controls').disabled) return;
  const cardsBox = document.getElementById('pipe-results-cards');
  const out = document.getElementById('pipe-out');
  const chips = document.getElementById('pipe-summary-chips');
  if (!pipeSteps.length) {
    showToast('Add at least one step to the pipeline first.', 'warn');
    return;
  }
  btn.disabled = true;
  document.getElementById('pipe-result-heading').hidden = false;
  submittedPipeDefinition = JSON.stringify(pipeSteps);
  lastPipeResults = [];
  renderPipeFlow();
  const details = document.getElementById('pipe-details');
  details.hidden = true;
  out.textContent = '';
  chips.innerHTML = '';
  cardsBox.innerHTML = '<p class="hint">Running ' + pipeSteps.length + ' cross-tier step(s)...</p>';
  try {
    const data = await authPost('/api/pipeline', { steps: pipeSteps });
    if (data.error) {
      cardsBox.innerHTML = '<div class="pipe-res-card bad"><strong>Error:</strong> ' + esc(data.error) + '</div>';
      showToast(data.error, 'bad');
      return;
    }
    lastPipeResults = data.results || [];
    renderPipeFlow();
    const uncertain = lastPipeResults.some(result => result.outcome_unknown);
    const stateLabel = uncertain ? 'Review unconfirmed outcomes' : (data.ok ? '✓ PIPELINE OK' : '✕ FAILED');
    chips.innerHTML = '<span class="pill ' + (uncertain ? 'warn' : (data.ok ? 'ok' : 'bad')) + '">' + stateLabel + '</span>'
      + '<span class="pill neutral mono">' + esc(data.duration_sec) + 's</span>'
      + '<span class="pill neutral">' + esc(data.steps_completed) + '/' + esc(data.steps_total) + ' steps</span>';

    cardsBox.innerHTML = lastPipeResults.map((r, rIdx) => {
      const tp = r.node_tier ? tierPillHtml(r.node_tier, r.node_pool) : '<span class="pill neutral">none</span>';
      const body = formatJobOutput(r);
      const tone = r.outcome_unknown ? 'warn' : (r.ok ? 'ok' : 'bad');
      const state = r.outcome_unknown ? 'Outcome unknown' : (r.ok ? '✓ OK' : '✕ FAIL');
      return '<div class="pipe-res-card ' + tone + '">'
        + '<div class="row" style="justify-content:space-between; margin-bottom:4px;">'
        + '<div><strong>Step ' + esc(r.step_index) + ': ' + esc(r.name) + '</strong> '
        + '<span class="pill ' + tone + '">' + state + '</span> '
        + '<span class="pill neutral mono">' + esc(r.node_id) + '</span> ' + tp + '</div>'
        + '<div class="row" style="margin:0;"><span class="hint mono" style="margin:0;">' + esc(r.duration_sec) + 's</span>'
        + '<button type="button" class="small" onclick="copyEl(\'pipe-res-pre-' + rIdx + '\')">Copy</button></div></div>'
        + (r.routing_reason ? '<div class="hint" style="margin:0 0 6px;">Route: ' + esc(r.routing_reason) + '</div>' : '')
        + '<pre id="pipe-res-pre-' + rIdx + '" class="code" style="margin:0; max-height:180px;">' + esc(body) + '</pre>'
        + '</div>';
    }).join('');

    out.textContent = JSON.stringify(data, null, 2);
    details.hidden = false;
    showToast('Pipeline finished: ' + data.steps_completed + '/' + data.steps_total + ' steps', data.ok ? 'ok' : 'warn');
    refreshLive();
  } finally {
    btn.disabled = false;
  }
}

function downloadLastMapJson() {
  if (!lastMapData) return;
  const blob = new Blob([JSON.stringify(lastMapData, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  const blobUrl = URL.createObjectURL(blob);
  a.href = blobUrl;
  a.download = 'phonecluster-batch-' + Date.now() + '.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
}

async function loadWorkloads() {
  await withBusyAction('load-workloads', null, '', async () => {
    try {
      const r = await apiFetch('/api/workloads', { timeoutMs: 20000 });
      if (r.status === 401 || r.status === 429) {
        const body = await readJsonSafe(r);
        handleAuthFailure(r.status, body && body.retry_after_sec);
        document.getElementById('wl-distcc').textContent = '# Login required — paste the dashboard token at the top and press Unlock.';
        return;
      }
      if (!r.ok) {
        document.getElementById('wl-distcc').textContent = '# Error loading workloads (HTTP ' + r.status + ')';
        return;
      }
      const d = await readJsonSafe(r);
      if (!d || typeof d !== 'object') {
        document.getElementById('wl-distcc').textContent = '# Invalid workloads payload from Master.';
        return;
      }
      const cidrInput = document.getElementById('distcc-cidr');
      if (cidrInput && d.lan_subnet && cidrInput.dataset.edited !== 'user') {
        cidrInput.value = d.lan_subnet;
        cidrInput.dataset.edited = 'auto';
      }
      document.getElementById('wl-distcc').textContent = d.distcc_hosts
        ? 'export DISTCC_HOSTS="' + d.distcc_hosts + '"'
        : '# No running distccd workers detected (click Start All above).';
      document.getElementById('wl-llama').textContent = d.llama_rpc
        ? '--rpc ' + d.llama_rpc
        : '# No running llama.cpp rpc-server detected on port 50052.';
      document.getElementById('wl-mpi').textContent = d.mpi_hostfile || '# No ready nodes available.';

      let svcHtml = '';
      if (Array.isArray(d.home_assistant_urls) && d.home_assistant_urls.length) {
        svcHtml += '<p><strong>✓ Home Assistant detected:</strong> '
          + d.home_assistant_urls.map(u => {
              const safe = safeHttpUrl(u);
              return safe
                ? '<a href="' + esc(safe) + '" target="_blank" rel="noopener noreferrer" style="color:var(--accent)">' + esc(safe) + '</a>'
                : '<span class="mono">' + esc(u) + '</span>';
            }).join(', ')
          + '</p>';
      } else {
        svcHtml += '<p><strong>Home Assistant:</strong> Not detected on port 8123. Best deployed on Tier 2 (Rooted Debian 13 chroot) or Tier 3 (Docker).</p>';
      }
      const dockerNodes = Array.isArray(d.docker_nodes) ? d.docker_nodes : [];
      svcHtml += '<p><strong>Docker-ready nodes:</strong> ' + (dockerNodes.length ? esc(dockerNodes.join(', ')) : 'None yet (install Snap Docker on Ubuntu Touch or Tier 3 Linux)') + '</p>';
      if (Array.isArray(d.docker_snap_nodes) && d.docker_snap_nodes.length) {
        svcHtml += '<p class="hint" style="margin-top:4px;">Snap Docker detected on <strong>' + esc(d.docker_snap_nodes.join(', ')) + '</strong> — keep bind-mount volumes under <code class="mono">~/phonecluster/docker-data</code> ($HOME).</p>';
      }
      if (Array.isArray(d.docker_socket_issues) && d.docker_socket_issues.length) {
        svcHtml += '<p class="hint" style="color:var(--warn); margin-top:4px;">⚠ Docker socket permission needed on <strong>' + esc(d.docker_socket_issues.join(', ')) + '</strong> — run <code class="mono">bash scripts/06_ubuntu_touch_node_setup.sh</code>.</p>';
      }
      document.getElementById('wl-services').innerHTML = svcHtml;

      // Cross-Tier Live Service Mesh Diagram + Table + .env + .cluster DNS hosts
      const mesh = d.services_info || {};
      const svcs = Array.isArray(mesh.services) ? mesh.services : [];
      const pools = Array.isArray(mesh.pools) ? mesh.pools : [];
      const diagBox = document.getElementById('mesh-tier-diagram');
      if (diagBox) {
        const tiersMeta = [
          { t: 1, title: 'Tier 1 · Termux Compute', desc: 'Parallel scripts, Local LLMs, distcc' },
          { t: 2, title: 'Tier 2 · Debian 13 Services', desc: 'Mosquitto MQTT, AdGuard DNS, glibc apps' },
          { t: 3, title: 'Tier 3 · Docker & Containers', desc: 'Home Assistant, Docker stacks, K3s' }
        ];
        diagBox.innerHTML = tiersMeta.map(tm => {
          const matchedPools = pools.filter(p => Number(p.tier) === tm.t);
          const readyN = matchedPools.reduce((a, p) => a + (Number(p.nodes_ready) || 0), 0);
          const totalN = matchedPools.reduce((a, p) => a + (Number(p.nodes_total) || 0), 0);
          const tierSvcs = svcs.filter(s => Number(s.tier) === tm.t);
          const svcPills = tierSvcs.length
            ? tierSvcs.map(s => '<span class="pill ok">' + esc(s.name) + '</span>').join(' ')
            : '<span class="hint" style="margin:0;">No active services detected</span>';
          return '<div class="mesh-tier-box">'
            + '<div class="row" style="justify-content:space-between; margin-bottom:4px;">'
            + '<strong>' + esc(tm.title) + '</strong>'
            + '<span class="pill ' + (readyN ? 'ok' : 'neutral') + '">' + esc(readyN) + '/' + esc(totalN) + ' ready</span></div>'
            + '<div class="hint" style="margin:0 0 8px;">' + esc(tm.desc) + '</div>'
            + '<div class="chips" style="margin:0;">' + svcPills + '</div></div>';
        }).join('');
      }
      const meshBox = document.getElementById('mesh-services-table');
      if (meshBox) {
        if (!svcs.length) {
          meshBox.innerHTML = '<p class="hint">No cross-tier services detected yet (start Mosquitto, AdGuard Home, Home Assistant, llama.cpp, distcc, or Docker on any tier, or register a Custom Service below).</p>';
        } else {
          meshBox.innerHTML = '<div style="overflow-x:auto;"><table><thead><tr><th>Service</th><th>Phone</th><th>Tier / Pool</th><th>Endpoint</th><th>Status</th><th>Action</th></tr></thead><tbody>'
            + svcs.map((s, idx) => {
                const safeHref = safeHttpUrl(s.url);
                const link = safeHref
                  ? '<a href="' + esc(safeHref) + '" target="_blank" rel="noopener noreferrer" style="color:var(--accent)">' + esc(safeHref) + '</a>'
                  : '<span class="mono">' + esc(s.url) + '</span>';
                const tp = s.tier ? tierPillHtml(s.tier, s.pool) : '<span class="pill neutral">custom</span>';
                let actions = '';
                const portNum = safePort(s.port);
                if (s.host && portNum > 0) {
                  actions += '<button class="small" id="probe-btn-' + idx + '" onclick="probeService(' + idx + ',' + jsArg(s.name) + ',' + jsArg(s.host) + ',' + portNum + ')">Test</button> ';
                }
                if (s.url) {
                  actions += '<button class="small" onclick="copyText(' + jsArg(s.url) + ',\'Copied service endpoint!\')">Copy</button> ';
                }
                if (s.source === 'config') {
                  actions += '<button class="small danger" onclick="removeCustomService(' + jsArg(s.name) + ')">Remove</button>';
                }
                const stCls = s.loopback_only ? 'warn' : (s.ready ? 'ok' : 'warn');
                const stLbl = s.loopback_only ? '⚠ Localhost-Only' : (s.ready ? '✓ Live' : 'Warm/Busy');
                return '<tr><td><strong>' + esc(s.name) + '</strong></td><td class="mono">' + esc(s.node_id) + '</td>'
                  + '<td>' + tp + '</td><td>' + link + '</td>'
                  + '<td><span id="probe-st-' + idx + '" class="pill ' + stCls + '">' + stLbl + '</span></td>'
                  + '<td>' + (actions || '<span class="hint">-</span>') + '</td></tr>';
              }).join('')
            + '</tbody></table></div>';
        }
      }
      const envObj = mesh.env || {};
      const envEl = document.getElementById('mesh-env-code');
      if (envEl) {
        const shQuote = v => "'" + String(v ?? '').replace(/'/g, "'\\''") + "'";
        const lines = Object.entries(envObj).sort((a, b) => a[0].localeCompare(b[0])).map(([k, v]) => 'export ' + k + '=' + shQuote(v));
        envEl.textContent = lines.join('\n') || '# No cluster env variables yet.';
      }
      const hostsEl = document.getElementById('mesh-hosts-code');
      if (hostsEl) {
        hostsEl.textContent = mesh.dns_hosts || '# No hosts generated yet.';
      }
    } catch (e) {
      document.getElementById('wl-distcc').textContent = 'Error loading workloads: ' + (e && e.message ? e.message : String(e));
    }
  });
}

async function probeService(idx, name, host, port) {
  const btn = document.getElementById('probe-btn-' + idx);
  const st = document.getElementById('probe-st-' + idx);
  if (btn && btn.disabled) return;
  if (btn) btn.disabled = true;
  try {
    const data = await authPost('/api/services/probe', { name, host, port });
    if (data.error) { showToast('Probe error: ' + data.error, 'bad'); return; }
    if (data.reachable) {
      if (st) { st.className = 'pill ok'; st.textContent = '✓ ' + data.latency_ms + ' ms'; }
      showToast('✓ ' + name + ' (' + host + ':' + port + ') reachable in ' + data.latency_ms + ' ms!', 'ok');
    } else {
      if (st) { st.className = 'pill bad'; st.textContent = '✕ Unreachable'; }
      showToast('✕ ' + name + ' unreachable: ' + (data.error || 'timeout'), 'bad');
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function addCustomService() {
  await withBusyAction('add-custom-svc', null, '', async () => {
    const name = document.getElementById('custom-svc-name').value.trim();
    const url = document.getElementById('custom-svc-url').value.trim();
    if (!name || !url) { showToast('Enter both a service name and endpoint URL.', 'warn'); return; }
    const data = await authPost('/api/services/custom', { name, url });
    if (data.error) { showToast('Could not save service: ' + data.error, 'bad'); return; }
    document.getElementById('custom-svc-name').value = '';
    document.getElementById('custom-svc-url').value = '';
    showToast('Registered "' + data.name + '" in Cross-Tier Service Mesh!', 'ok');
    loadWorkloads();
    refreshLive();
  });
}

async function removeCustomService(name) {
  if (!confirmAction('Remove custom service "' + name + '" from the Service Mesh?')) return;
  await withBusyAction('rm-custom-svc:' + name, null, '', async () => {
    const data = await authPost('/api/services/custom/remove', { name });
    if (data.error) { showToast('Remove failed: ' + data.error, 'bad'); return; }
    showToast('Removed "' + name + '" from Service Mesh.', 'warn');
    loadWorkloads();
    refreshLive();
  });
}

async function workloadAction(action) {
  if (workloadAction._busy) return;
  const confirmMsgs = {
    'distcc-stop': 'Stop distcc compiler daemons on all ready phones?',
    'llama-rpc-stop': 'Stop all running llama.cpp RPC servers across the cluster?',
    'docker-swarm-init': 'Initialize or join Docker Swarm across Docker-capable phones?',
  };
  if (Object.prototype.hasOwnProperty.call(confirmMsgs, action) && typeof confirm === 'function') {
    if (!confirm(confirmMsgs[action])) return;
  }
  workloadAction._busy = true;
  const cidr = document.getElementById('distcc-cidr').value.trim() || '192.168.1.0/24';
  const out = document.getElementById('wl-action-out');
  const sumEl = document.getElementById('wl-action-summary');
  out.style.display = 'block';
  out.textContent = 'Running ' + action + ' on all ready phones...';
  if (sumEl) { sumEl.style.display = 'none'; sumEl.innerHTML = ''; }
  try {
    const data = await authPost('/api/workloads/action', { action, cidr });
    out.textContent = JSON.stringify(data, null, 2);
    const rows = data.results || data.nodes || data.workers || [];
    const failures = rows.filter(row => row.ok !== true);
    if (sumEl && !data.error) {
      let sumHtml = '<strong>' + esc(action) + '</strong> ';
      if (data.manager_node_id) {
        sumHtml += '<span class="pill ok">Manager: ' + esc(data.manager_node_id) + '</span> ';
      }
      if (rows.length) {
        sumHtml += '<div class="chips" style="margin-top:6px;">' + rows.map(row => {
          const nid = row.node_id || row.id || '?';
          const ok = row.ok === true;
          const detail = row.containers != null
            ? (row.containers + ' container(s)')
            : (row.error ? String(row.error).slice(0, 48) : (ok ? 'OK' : 'FAIL'));
          return '<span class="pill ' + (ok ? 'ok' : 'bad') + '">' + esc(nid) + ': ' + esc(detail) + '</span>';
        }).join('') + '</div>';
      }
      sumEl.innerHTML = sumHtml;
      sumEl.style.display = 'block';
    }
    if (data.error) {
      showToast(data.error, 'bad');
    } else if (failures.length) {
      const message = failures.length === 1 && failures[0].error
        ? failures[0].error : failures.length + ' node actions failed or are unconfirmed.';
      showToast(message, failures.length === rows.length ? 'bad' : 'warn');
    } else if (data.ok === false) {
      showToast('Workload command failed: ' + action, 'bad');
    } else if (!rows.length && !data.manager_node_id) {
      showToast('No matching nodes reported for ' + action, 'warn');
    } else {
      showToast('Workload command finished: ' + action, 'ok');
    }
    setTimeout(loadWorkloads, 800);
  } finally {
    workloadAction._busy = false;
  }
}

let pairPollTimer = null;
let lastPairedKey = null;

function _pairedEntryKey(recents) {
  if (!Array.isArray(recents) || !recents.length) return '';
  const latest = recents[recents.length - 1];
  if (!latest || typeof latest !== 'object') return '';
  return String(latest.id || '') + '|' + String(latest.host || '') + '|' + String(latest.paired_at || recents.length);
}

function _checkNewlyPaired(recents) {
  const key = _pairedEntryKey(recents);
  if (lastPairedKey === null) {
    lastPairedKey = key;
    return;
  }
  if (key && key !== lastPairedKey) {
    const latest = recents[recents.length - 1];
    lastPairedKey = key;
    showToast('✓ Securely paired ' + latest.id + ' (' + latest.host + ') with its own unique token!', 'ok');
    refreshLive();
  }
}

function renderPairingState(st) {
  const box = document.getElementById('pair-active-box');
  const btnClose = document.getElementById('btn-pair-close');
  if (!st || !st.active) {
    box.style.display = 'none';
    btnClose.style.display = 'none';
    if (pairPollTimer) { clearInterval(pairPollTimer); pairPollTimer = null; }
    return;
  }
  box.style.display = 'block';
  btnClose.style.display = 'inline-block';
  document.getElementById('pair-pin').textContent = st.pin;
  document.getElementById('pair-fp').textContent = st.fingerprint;
  document.getElementById('pair-att').textContent = st.attempts_left + '/5';
  document.getElementById('pair-rem').textContent = String(st.remaining_slots);
  document.getElementById('pair-timer').textContent = st.expires_in_sec + 's left';

  if (!pairPollTimer) {
    pairPollTimer = setInterval(() => whenShown(pollPairingStatus), 1500);
  }

  _checkNewlyPaired(st.recent_paired || []);
}

function copyPairPin() {
  const pin = (document.getElementById('pair-pin')?.textContent || '').trim();
  if (!pin || pin.includes('-')) { showToast('No active pairing PIN to copy.', 'warn'); return; }
  copyText(pin.replace(/\s+/g, ''), 'Copied 6-digit pairing PIN!');
}

async function openPairingWindow() {
  await withBusyAction('pair-open', 'btn-pair-open', 'Opening...', async () => {
    const max_devices = Number(document.getElementById('pair-slots').value || 1);
    const data = await authPost('/api/pair/open', { ttl_sec: 120, max_devices });
    if (data.error) { showToast('Could not open pairing: ' + data.error, 'bad'); return; }
    lastPairedKey = _pairedEntryKey(data.recent_paired || []);
    renderPairingState(data);
    showToast('Pairing window open for 2 minutes! Run `pc join` on your new phone.', 'ok');
  });
}

async function closePairingWindow() {
  await withBusyAction('pair-close', 'btn-pair-close', 'Closing...', async () => {
    const data = await authPost('/api/pair/close', {});
    if (data.error) { showToast(data.error, 'bad'); return; }
    renderPairingState(data);
    showToast('Pairing window closed — cluster is silent on Wi-Fi.', 'neutral');
  });
}

async function pollPairingStatus() {
  if (!getToken() || authLockedByServer) {
    if (pairPollTimer) { clearInterval(pairPollTimer); pairPollTimer = null; }
    return;
  }
  try {
    const r = await apiFetch('/api/pair/status', { timeoutMs: 8000 });
    if (r.status === 401 || r.status === 429) {
      const body = await readJsonSafe(r);
      handleAuthFailure(r.status, body && body.retry_after_sec);
      return;
    }
    if (!r.ok) return;
    const st = await readJsonSafe(r);
    if (!st || typeof st !== 'object') return;
    _checkNewlyPaired(st.recent_paired || []);
    renderPairingState(st);
  } catch (_e) {}
}

async function scanLan() {
  const box = document.getElementById('discover-list');
  if (!getToken()) {
    box.innerHTML = '<p class="hint">Log in (top of the page) to scan Wi-Fi for opt-in workers.</p>';
    return;
  }
  await withBusyAction('scan-lan', null, '', async () => {
    box.innerHTML = 'Scanning Wi-Fi (2 seconds)...';
    try {
      const r = await apiFetch('/api/discover', { timeoutMs: 12000 });
      if (r.status === 401 || r.status === 429) {
        const body = await readJsonSafe(r);
        handleAuthFailure(r.status, body && body.retry_after_sec);
        box.innerHTML = '<p class="hint">Login required — paste the dashboard token at the top and press Unlock.</p>';
        return;
      }
      if (!r.ok) {
        box.innerHTML = '<p class="hint">Discovery failed (HTTP ' + r.status + ').</p>';
        return;
      }
      const d = await readJsonSafe(r);
      const found = (d && Array.isArray(d.discovered)) ? d.discovered : [];
      if (!found.length) {
        box.innerHTML = '<p class="hint">No phones answered UDP discovery on port 8766. Make sure workers are running on the same Wi-Fi, or use Manual Add below.</p>';
        return;
      }
      box.innerHTML = found.map(item => {
        const wPort = safePort(item.worker_port) || 8765;
        const sPort = safePort(item.ssh_port) || 8022;
        const btn = item.already_configured
          ? '<span class="pill ok">✓ Already in Cluster</span>'
          : '<button class="small primary" onclick="addDiscoveredNode(' + jsArg(item.host) + ',' + wPort + ',' + sPort + ',' + jsArg(item.ssh_user || '') + ')">+ Add to Cluster</button>';
        return '<div class="check-item" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">'
          + '<div><strong>' + esc(item.host) + '</strong> (' + esc(item.os_env) + ', ' + esc(item.cpu_cores) + ' cores, ' + esc(item.mem_total_mb) + ' MB RAM)</div>'
          + btn + '</div>';
      }).join('');
    } catch (e) {
      box.textContent = 'Discovery failed: ' + (e && e.message ? e.message : String(e));
    }
  });
}

function showAddedNodeNextStep(data) {
  const nodeId = String((data.node && data.node.id) || '');
  const box = document.getElementById('add-node-next');
  if (box) {
    box.style.display = data.next_step ? '' : 'none';
    box.innerHTML = data.next_step
      ? '<span class="pill bad">✕ NOT PINNED</span> <strong>' + esc(nodeId) + '</strong>: ' + esc(data.next_step)
      : '';
  }
  showToast(data.next_step
    ? ('Added ' + nodeId + '. Next: pin its TLS certificate (pc sync --node-id ' + nodeId + ', then Reload Config).')
    : ('Added ' + nodeId + '.'), data.next_step ? 'warn' : 'ok');
}

async function addDiscoveredNode(host, worker_port, ssh_port, ssh_user) {
  await withBusyAction('add-disc:' + host, null, '', async () => {
    const data = await authPost('/api/nodes/add', { host, worker_port, ssh_port, ssh_user });
    if (data.error) { showToast('Could not add node: ' + data.error, 'bad'); return; }
    showAddedNodeNextStep(data);
    scanLan();
    refreshLive();
  });
}

async function addManualNode() {
  await withBusyAction('add-manual-node', null, '', async () => {
    const host = document.getElementById('add-host').value.trim();
    const ssh_user = document.getElementById('add-user').value.trim();
    const ssh_port = safePort(document.getElementById('add-ssh-port').value || 8022);
    const max_concurrency = Number(document.getElementById('add-conc').value || 2);
    const tier = Number(document.getElementById('add-tier').value || 0);
    const pool = document.getElementById('add-pool').value.trim() || 'auto';
    if (!host) { showToast('Enter an IP address first.', 'warn'); return; }
    if (!ssh_port) { showToast('SSH port must be between 1 and 65535.', 'warn'); return; }
    const data = await authPost('/api/nodes/add', { host, ssh_user, ssh_port, max_concurrency, tier, pool });
    if (data.error) { showToast('Could not add phone: ' + data.error, 'bad'); return; }
    document.getElementById('add-host').value = '';
    showAddedNodeNextStep(data);
    refreshLive();
  });
}

async function removeNode(nodeId) {
  if (!confirmAction('Remove ' + nodeId + ' from cluster.json?')) return;
  await withBusyAction('rm-node:' + nodeId, null, '', async () => {
    const data = await authPost('/api/nodes/remove', { id: nodeId });
    if (data.error) { showToast('Remove failed: ' + data.error, 'bad'); return; }
    showToast('Removed ' + nodeId + ' from cluster.', 'warn');
    refreshLive();
  });
}

async function loadSafetySettings() {
  if (!getToken() || authLockedByServer) return;
  try {
    const r = await apiFetch('/api/settings', { timeoutMs: 10000 });
    if (r.status === 401 || r.status === 429) {
      const body = await readJsonSafe(r);
      handleAuthFailure(r.status, body && body.retry_after_sec);
      return;
    }
    if (!r.ok) return;
    const s = await readJsonSafe(r);
    if (!s || typeof s !== 'object') return;
    document.getElementById('set-max-temp').value = s.max_temp_c;
    document.getElementById('set-res-temp').value = s.resume_temp_c;
    const pauseEl = document.getElementById('set-pause-temp');
    if (pauseEl) pauseEl.value = s.pause_running_at_c ?? Math.max(45.0, Number(s.max_temp_c || 40));
    document.getElementById('set-bat-low').value = s.battery_low_pct;
    document.getElementById('set-bat-high').value = s.battery_high_pct;
    document.getElementById('set-webhook').value = s.battery_webhook_url || '';
    updateThermalLipoWarning(Number(s.max_temp_c || 40), Number(s.pause_running_at_c || 45));
  } catch (_e) {}
}

function updateThermalLipoWarning(blockC, pauseC) {
  const banner = document.getElementById('thermal-lipo-warn');
  const txt = document.getElementById('thermal-lipo-warn-text');
  if (!banner || !txt) return;
  if (blockC > 45 || pauseC > 50) {
    txt.textContent = 'Thresholds above 45 °C block or 50 °C auto-pause increase Li-Po battery swelling risk on enclosed phones. Use active fan cooling!';
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }
}

async function saveSafetySettings() {
  await withBusyAction('save-safety', null, '', async () => {
    const rawMaxT = document.getElementById('set-max-temp').value.trim();
    const rawResT = document.getElementById('set-res-temp').value.trim();
    const pauseEl = document.getElementById('set-pause-temp');
    const rawPauseT = pauseEl ? pauseEl.value.trim() : '';
    const rawLowB = document.getElementById('set-bat-low').value.trim();
    const rawHighB = document.getElementById('set-bat-high').value.trim();
    if (!rawMaxT || !rawResT || !rawLowB || !rawHighB) {
      showToast('Please fill in all temperature and battery threshold fields.', 'warn');
      return;
    }
    const maxT = Number(rawMaxT);
    const resT = Number(rawResT);
    const pauseT = rawPauseT ? Number(rawPauseT) : Math.max(45.0, maxT);
    const lowB = Number(rawLowB);
    const highB = Number(rawHighB);
    if (!Number.isFinite(maxT) || !Number.isFinite(resT) || resT > maxT - 1.0) {
      showToast('Resume temperature must be at least 1.0 °C lower than block temperature.', 'warn');
      return;
    }
    if (!Number.isFinite(pauseT) || pauseT < maxT || pauseT > 95) {
      showToast('Auto-pause temperature must be >= block temperature and <= 95 °C.', 'warn');
      return;
    }
    if (!Number.isFinite(lowB) || !Number.isFinite(highB) || lowB >= highB || lowB < 5 || highB > 100) {
      showToast('Battery charge-on % must be lower than cut-charge % (between 5 and 100).', 'warn');
      return;
    }
    const webhookUrl = document.getElementById('set-webhook').value.trim();
    if (webhookUrl && !safeHttpUrl(webhookUrl)) {
      showToast('Webhook URL must be a valid http:// or https:// URL without spaces or credentials.', 'warn');
      return;
    }
    const payload = {
      max_temp_c: maxT,
      resume_temp_c: resT,
      pause_running_at_c: pauseT,
      battery_low_pct: lowB,
      battery_high_pct: highB,
      battery_webhook_url: webhookUrl,
    };
    const data = await authPost('/api/settings', payload);
    if (data.error) { showToast('Save failed: ' + data.error, 'bad'); return; }
    updateThermalLipoWarning(maxT, pauseT);
    showPolicyResult('Controller safety settings saved.', data.pushed);
    loadThermalControls();
    refreshLive();
  });
}

async function loadThermalControls() {
  const tbl = document.getElementById('thermal-nodes-table');
  if (!tbl) return;
  if (!getToken()) {
    tbl.innerHTML = '<p class="hint">Log in (top of the page) to configure per-phone thermal limits.</p>';
    return;
  }
  try {
    const r = await apiFetch('/api/thermal', { timeoutMs: 12000 });
    if (r.status === 401 || r.status === 429) {
      const body = await readJsonSafe(r);
      handleAuthFailure(r.status, body && body.retry_after_sec);
      return;
    }
    if (!r.ok) { tbl.innerHTML = '<p class="hint">Thermal status error (HTTP ' + r.status + ').</p>'; return; }
    const d = await readJsonSafe(r);
    if (!d || typeof d !== 'object') return;
    const cs = d.cluster_safety || {};
    updateThermalLipoWarning(Number(cs.block_temp_c || 40), Number(cs.pause_running_at_c || 45));
    const nodes = Array.isArray(d.nodes) ? d.nodes : [];
    if (!nodes.length) { tbl.innerHTML = '<p class="hint">No phones configured yet.</p>'; return; }
    tbl.innerHTML = '<div style="overflow-x:auto;"><table><thead><tr>'
      + '<th>Phone</th><th>Live Temp</th><th>Block (°C)</th><th>Resume (°C)</th><th>Pause Apps (°C)</th><th>Scope</th><th>Actions</th>'
      + '</tr></thead><tbody>'
      + nodes.map(n => {
          const eff = n.effective_thermal || {};
          const hasOv = Boolean(n.thermal_override && Object.keys(n.thermal_override).length);
          const safeId = esc(n.id);
          const tVal = n.temp_c != null ? (Number(n.temp_c).toFixed(1) + ' °C') : 'N/A';
          return '<tr>'
            + '<td><strong>' + safeId + '</strong></td>'
            + '<td class="mono">' + esc(tVal) + (n.overheated ? ' <span class="pill bad">HOT</span>' : '') + '</td>'
            + '<td><input id="th-blk-' + safeId + '" type="number" step="0.5" style="width:74px" aria-label="Block temp °C for ' + safeId + '" value="' + esc(eff.block_temp_c ?? 40) + '" /></td>'
            + '<td><input id="th-res-' + safeId + '" type="number" step="0.5" style="width:74px" aria-label="Resume temp °C for ' + safeId + '" value="' + esc(eff.resume_temp_c ?? 37) + '" /></td>'
            + '<td><input id="th-pau-' + safeId + '" type="number" step="0.5" style="width:74px" aria-label="Pause apps temp °C for ' + safeId + '" value="' + esc(eff.pause_running_at_c ?? 45) + '" /></td>'
            + '<td><span class="pill ' + (hasOv ? 'accent' : 'neutral') + '">' + (hasOv ? 'Custom' : 'Cluster') + '</span></td>'
            + '<td style="white-space:nowrap;">'
            + '<button class="small primary" onclick="saveNodeThermal(' + jsArg(n.id) + ')">Save &amp; Sync</button>'
            + (hasOv ? ' <button class="small ghost" onclick="clearNodeThermal(' + jsArg(n.id) + ')">Reset</button>' : '')
            + '</td></tr>';
        }).join('')
      + '</tbody></table></div>';
  } catch (e) {
    tbl.innerHTML = '<p class="hint">Thermal status error: ' + esc(e && e.message ? e.message : String(e)) + '</p>';
  }
}

async function saveNodeThermal(nodeId) {
  const rawBlk = (document.getElementById('th-blk-' + nodeId)?.value || '').trim();
  const rawRes = (document.getElementById('th-res-' + nodeId)?.value || '').trim();
  const rawPau = (document.getElementById('th-pau-' + nodeId)?.value || '').trim();
  const blk = Number(rawBlk);
  const res = Number(rawRes);
  const pau = Number(rawPau);
  if (!rawBlk || !rawRes || !rawPau || !Number.isFinite(blk) || !Number.isFinite(res) || !Number.isFinite(pau)) {
    showToast('Enter valid numeric Block, Resume, and Pause temperatures for ' + nodeId + '.', 'warn');
    return;
  }
  await withBusyAction('th-save:' + nodeId, null, '', async () => {
    const data = await authPost('/api/thermal', { node_id: nodeId, block_temp_c: blk, resume_temp_c: res, pause_running_at_c: pau });
    if (data.error) { showToast('Thermal update failed: ' + data.error, 'bad'); return; }
    const pushedOk = Boolean(data.pushed && data.pushed.ok_count > 0);
    const syncMsg = pushedOk ? ' and synced live.' : ' (saved; worker offline/pending sync).';
    showToast('Updated thermal gate on ' + nodeId + (data.warning ? (' — ' + data.warning) : syncMsg), data.warning ? 'warn' : (pushedOk ? 'ok' : 'warn'));
    loadThermalControls();
    refreshLive({ fresh: true });
  });
}

async function clearNodeThermal(nodeId) {
  await withBusyAction('th-clr:' + nodeId, null, '', async () => {
    const data = await authPost('/api/thermal', { node_id: nodeId, clear_override: true });
    if (data.error) { showToast('Reset failed: ' + data.error, 'bad'); return; }
    const pushedOk = Boolean(data.pushed && data.pushed.ok_count > 0);
    showToast('Reset ' + nodeId + ' to cluster thermal defaults' + (pushedOk ? ' and synced live.' : ' (saved; worker offline).'), pushedOk ? 'ok' : 'warn');
    loadThermalControls();
    refreshLive({ fresh: true });
  });
}

async function testSafetyWebhook() {
  await withBusyAction('test-webhook', null, '', async () => {
    const url = document.getElementById('set-webhook').value.trim();
    if (url && !safeHttpUrl(url)) {
      showToast('Enter a valid http:// or https:// webhook URL first.', 'warn');
      return;
    }
    const data = await authPost('/api/settings/test-webhook', { battery_webhook_url: url });
    if (data.error) { showToast('Webhook test failed: ' + data.error, 'bad'); return; }
    showToast('Test webhook delivered (HTTP ' + data.http_status + ')!', 'ok');
  });
}

function setDoctorFilter(mode) {
  doctorFilter = mode || 'all';
  const bAll = document.getElementById('btn-doc-all');
  const bIss = document.getElementById('btn-doc-issues');
  if (bAll) bAll.className = 'small' + (doctorFilter === 'all' ? ' primary' : '');
  if (bIss) bIss.className = 'small' + (doctorFilter === 'issues' ? ' primary' : '');
  renderDoctorList();
}

function renderDoctorList() {
  const box = document.getElementById('doctor-list');
  if (!box) return;
  const icons = { ok: '✓ OK', warn: '⚠ WARN', fail: '✕ FAIL' };
  const cls = { ok: 'ok', warn: 'warn', fail: 'bad' };
  const shown = doctorFilter === 'issues'
    ? lastDoctorChecks.filter(c => c.status !== 'ok')
    : lastDoctorChecks;
  if (!shown.length) {
    box.innerHTML = '<p class="hint">No issues found in this Cluster Doctor run!</p>';
    return;
  }
  box.innerHTML = shown.map(c => {
    const stKey = String(c.status || '');
    const pCls = hasOwn(cls, stKey) ? cls[stKey] : 'neutral';
    const pIcon = hasOwn(icons, stKey) ? icons[stKey] : esc(stKey);
    return '<div class="check-item">'
      + '<span class="pill ' + pCls + '">' + pIcon + '</span> '
      + '<strong>' + esc(c.name) + '</strong>: ' + esc(c.detail)
      + (c.fix_hint ? '<div class="hint">Fix: ' + esc(c.fix_hint) + '</div>' : '')
      + '</div>';
  }).join('');
}

function copyDoctorReport() {
  if (!lastDoctorChecks.length) { showToast('Run Doctor first.', 'warn'); return; }
  const txt = lastDoctorChecks.map(c =>
    '[' + String(c.status || '').toUpperCase() + '] ' + c.name + ': ' + c.detail
    + (c.fix_hint ? ('\n  Fix: ' + c.fix_hint) : '')
  ).join('\n');
  copyText(txt, 'Copied Cluster Doctor report!');
}

async function runDoctorUi() {
  const box = document.getElementById('doctor-list');
  if (!getToken()) {
    box.innerHTML = '<p class="hint">Log in (top of the page) to run Cluster Doctor diagnostics.</p>';
    return;
  }
  await withBusyAction('run-doctor', 'btn-run-doctor', 'Running Doctor...', async () => {
    box.innerHTML = 'Running diagnostics...';
    try {
      const r = await apiFetch('/api/doctor', { timeoutMs: 45000 });
      if (r.status === 401 || r.status === 429) {
        const body = await readJsonSafe(r);
        handleAuthFailure(r.status, body && body.retry_after_sec);
        box.innerHTML = '<p class="hint">Login required — paste the dashboard token at the top and press Unlock.</p>';
        return;
      }
      if (!r.ok) {
        box.innerHTML = '<p class="hint">Doctor failed (HTTP ' + r.status + ').</p>';
        return;
      }
      const d = await readJsonSafe(r);
      const checks = (d && Array.isArray(d.checks)) ? d.checks : [];
      lastDoctorChecks = checks;
      const okN = checks.filter(c => c.status === 'ok').length;
      const warnN = checks.filter(c => c.status === 'warn').length;
      const failN = checks.filter(c => c.status === 'fail').length;
      const chips = document.getElementById('doctor-summary-chips');
      if (chips) {
        chips.innerHTML = '<span class="pill ok">✓ ' + okN + ' OK</span>'
          + (warnN ? '<span class="pill warn">⚠ ' + warnN + ' Warn</span>' : '')
          + (failN ? '<span class="pill bad">✕ ' + failN + ' Fail</span>' : '');
      }
      const bar = document.getElementById('doctor-toolbar');
      if (bar) bar.style.display = checks.length ? 'flex' : 'none';
      doctorFilter = 'all';
      setDoctorFilter('all');
    } catch (e) {
      box.textContent = 'Doctor failed: ' + (e && e.message ? e.message : String(e));
    }
  });
}

let gwPresetsCache = {};
let lastNetAudit = null;
let lastGwStatus = null;
let activeFwTab = 'router';

function highlightActiveProfile() {
  const hd = (lastNetAudit && lastNetAudit.hardening) ? lastNetAudit.hardening : null;
  const gw = lastGwStatus || (lastNetAudit && lastNetAudit.gateway) || null;
  let active = '';
  if (hd && gw) {
    if (gw.enabled && gw.mode === 'block_all' && hd.dashboard_require_auth && hd.enforce_worker_source_ip) {
      active = 'lockdown';
    } else if (gw.enabled && gw.mode === 'allowlist' && gw.block_private_ips) {
      active = 'airgap_workers';
    } else if (!gw.enabled && !hd.dashboard_require_auth) {
      active = 'standard';
    }
  }
  for (const name of ['standard', 'airgap_workers', 'lockdown']) {
    const btn = document.getElementById('btn-prof-' + name);
    if (btn) btn.classList.toggle('active-profile', active === name);
  }
}

function setFwTab(tab) {
  activeFwTab = tab;
  document.getElementById('btn-fw-router').className = 'small' + (tab === 'router' ? ' primary' : '');
  document.getElementById('btn-fw-nft').className = 'small' + (tab === 'nft' ? ' primary' : '');
  document.getElementById('btn-fw-ufw').className = 'small' + (tab === 'ufw' ? ' primary' : '');
  const codeEl = document.getElementById('net-fw-code');
  if (!codeEl || !lastNetAudit) return;
  const fg = lastNetAudit.firewall_guides || {};
  if (tab === 'nft') codeEl.textContent = fg.nftables || '';
  else if (tab === 'ufw') codeEl.textContent = fg.ufw || '';
  else codeEl.textContent = fg.router_checklist || '';
}

async function loadNetworkCenter() {
  await Promise.all([loadGatewayStatus(), loadNetworkAudit()]);
}

async function loadNetworkAudit() {
  const nb = document.getElementById('net-nodes-table');
  const cb = document.getElementById('net-checks-list');
  const hero = document.getElementById('net-hero-chips');
  if (!getToken()) {
    const lockHtml = '<p class="hint">Log in (top of the page) to view cluster network posture, open ports, and hardening guides.</p>';
    if (hero) hero.innerHTML = '<span class="pill warn">🔒 Log in (top of the page) to inspect Network Audit</span>';
    if (nb) nb.innerHTML = lockHtml;
    if (cb) cb.innerHTML = lockHtml;
    return;
  }
  try {
    const r = await apiFetch('/api/network/audit', { timeoutMs: 20000 });
    if (r.status === 401 || r.status === 429) {
      const body = await readJsonSafe(r);
      handleAuthFailure(r.status, body && body.retry_after_sec);
      const msg = '<p class="hint">Login required — paste the dashboard token at the top and press Unlock.</p>';
      if (nb) nb.innerHTML = msg;
      if (cb) cb.innerHTML = msg;
      return;
    }
    if (!r.ok) {
      const msg = '<p class="hint">Network audit failed (HTTP ' + r.status + ').</p>';
      if (nb) nb.innerHTML = msg;
      if (cb) cb.innerHTML = msg;
      return;
    }
    const d = await readJsonSafe(r);
    if (!d || typeof d !== 'object') return;
    lastNetAudit = d;
    const hi = d.host_info || {};
    const scoreTone = d.score >= 80 ? 'ok' : (d.score >= 55 ? 'accent' : 'warn');
    const boardIcon = hi.is_raspberry_pi ? '🥧 ' : (hi.is_termux ? '📱 ' : '🐧 ');
    if (hero) {
      hero.innerHTML =
        '<span class="pill ' + scoreTone + '">Hardening Score: ' + esc(d.score) + '/100 (' + esc(d.grade) + ')</span>'
        + '<span class="pill purple">' + boardIcon + esc(hi.friendly_name || 'Master') + '</span>'
        + '<span class="pill neutral mono">Master IP: ' + esc(hi.master_host || hi.lan_ip || '-') + '</span>'
        + '<span class="pill neutral mono">LAN: ' + esc(hi.lan_subnet || '-') + '</span>'
        + (d.adguard_url
            ? '<span class="pill ok">✓ AdGuard Home Live (' + esc(d.adguard_node) + ')</span>'
            : '<span class="pill neutral">AdGuard Home: Not Detected (No Docker Needed)</span>');
    }

    // Per-phone attack surface & quarantine table
    const nodes = Array.isArray(d.nodes) ? d.nodes : [];
    if (nb) {
      if (!nodes.length) {
        nb.innerHTML = '<p class="hint">No phones configured yet.</p>';
      } else {
        nb.innerHTML = '<div style="overflow-x:auto;"><table><thead><tr><th>Phone</th><th>Tier</th><th>Token Isolation</th><th>Master→Worker</th><th>Master-IP Lock</th><th>Open Ports</th><th>Proxy Traffic</th><th>Action</th></tr></thead><tbody>'
          + nodes.map(n => {
              const tokPill = n.token_isolated ? '<span class="pill ok">✓ Unique</span>' : '<span class="pill warn">⚠ Shared</span>';
              const ipPill = n.role === 'master'
                ? '<span class="pill purple">MASTER</span>'
                : (n.source_ip_allowlist_active ? '<span class="pill ok">✓ Enforced</span>' : '<span class="pill neutral">Open LAN</span>');
              const portCell = !n.online
                ? '<span class="pill bad">Offline</span>'
                : (n.unexpected_ports && n.unexpected_ports.length
                    ? '<span class="pill warn">⚠ ' + esc(n.unexpected_ports.join(', ')) + '</span>'
                    : '<span class="pill ok">✓ Clean (' + (n.exposed_ports || []).length + ')</span>');
              const traf = n.role === 'master'
                ? '<span class="hint">Gateway</span>'
                : '<span class="mono">' + esc(n.proxy_allowed || 0) + ' ok / ' + esc(n.proxy_blocked || 0) + ' blk</span>';
              let act = '<span class="hint">-</span>';
              if (n.role !== 'master') {
                act = n.quarantined
                  ? '<button class="small primary" onclick="toggleQuarantine(' + jsArg(n.id) + ', false)">✓ Unblock</button>'
                  : '<button class="small danger" onclick="toggleQuarantine(' + jsArg(n.id) + ', true)">🔒 Quarantine</button>';
              }
              const nameBadge = n.quarantined
                ? '<strong>' + esc(n.id) + '</strong> <span class="pill bad">QUARANTINED</span>'
                : '<strong>' + esc(n.id) + '</strong>';
              return '<tr><td>' + nameBadge + '<div class="hint mono" style="margin:0;">' + esc(n.host) + '</div></td>'
                + '<td>' + tierPillHtml(n.tier, n.pool) + '</td><td>' + tokPill + '</td><td>' + workerTlsPill({ mode: n.transport }) + '</td><td>' + ipPill + '</td>'
                + '<td>' + portCell + '</td><td>' + traf + '</td><td>' + act + '</td></tr>';
            }).join('')
          + '</tbody></table></div>';
      }
    }

    // AdGuard & Pi hub
    const agBox = document.getElementById('net-adguard-status');
    if (agBox) {
      if (d.adguard_url) {
        const safeAg = safeHttpUrl(d.adguard_url);
        const agLink = safeAg
          ? '<a href="' + esc(safeAg) + '" target="_blank" rel="noopener noreferrer" style="color:var(--accent)">' + esc(safeAg) + '</a>'
          : '<span class="mono">' + esc(d.adguard_url) + '</span>';
        agBox.innerHTML = '<span class="pill ok">✓ Active</span> AdGuard Home reachable on <strong>' + esc(d.adguard_node) + '</strong>: ' + agLink;
      } else if (hi.is_termux) {
        agBox.innerHTML = '<span class="pill warn">Unrooted Termux Master</span> Port 53 requires root — run native AdGuard Home on a <strong>Raspberry Pi Zero 2 W</strong> Master or a <strong>Tier 2 Debian 13</strong> phone (no Docker needed!).';
      } else {
        agBox.innerHTML = '<span class="pill neutral">Not Installed</span> Your controller (' + esc(hi.friendly_name) + ') can run <strong>native AdGuard Home</strong> directly without Docker using the 1-line installer below!';
      }
    }
    const sn = d.adguard_snippets || {};
    document.getElementById('net-ag-install').textContent = sn.native_install_cmd || '';
    document.getElementById('net-ag-rewrites').textContent = sn.rewrites_yaml || '';
    document.getElementById('net-ag-blocks').textContent = sn.worker_block_rules || '';

    // Hardening controls & checklist (do not overwrite unsaved user edits!)
    const hd = d.hardening || {};
    if (!hardFormDirty) {
      document.getElementById('hard-subnet').value = hd.lan_subnet || '';
      document.getElementById('hard-ag-url').value = hd.adguard_url || '';
      document.getElementById('hard-req-auth').checked = Boolean(hd.dashboard_require_auth);
      document.getElementById('hard-src-ip').checked = Boolean(hd.enforce_worker_source_ip);
      const signedEl = document.getElementById('hard-signed-only');
      if (signedEl) signedEl.checked = Boolean(hd.require_signed_requests);
      const reqTlsEl = document.getElementById('hard-require-tls');
      if (reqTlsEl) reqTlsEl.checked = Boolean(hd.require_worker_tls);
    }
    const tlsStatusEl = document.getElementById('hard-tls-status');
    if (tlsStatusEl) {
      const notPinned = nodes.filter(x => x && x.transport !== 'tls').map(x => String(x.id));
      tlsStatusEl.textContent = notPinned.length
        ? ('Pin every phone first, including the Master’s own. Not pinned yet: ' + notPinned.join(', ') + ' (TLS button on each phone card in Health, or pc sync).')
        : (nodes.length ? 'Every phone is pinned, so workers can refuse plain HTTP.' : '');
    }

    if (cb) {
      const cIcons = { ok: '✓ OK', warn: '⚠ WARN', info: 'ℹ TIP' };
      const cCls = { ok: 'ok', warn: 'warn', info: 'neutral' };
      cb.innerHTML = (d.checks || []).map(c => {
        const stKey = String(c.status || '');
        const pCls = hasOwn(cCls, stKey) ? cCls[stKey] : 'neutral';
        const pIcon = hasOwn(cIcons, stKey) ? cIcons[stKey] : esc(stKey);
        return '<div class="check-item"><span class="pill ' + pCls + '">' + pIcon + '</span> '
          + '<strong>' + esc(c.name) + '</strong>: ' + esc(c.detail)
          + (c.fix ? '<div class="hint">' + esc(c.fix) + '</div>' : '')
          + '</div>';
      }).join('');
    }

    setFwTab(activeFwTab);
    highlightActiveProfile();
    loadUsbHub();
    loadTransportStatus();
    loadUsbHardening();
  } catch (e) {
    if (nb) nb.innerHTML = '<p class="hint">Could not load network audit: ' + esc(e && e.message ? e.message : String(e)) + '</p>';
  }
}

let lastUsbWatchdogRunning = false;

function setSetupConnectionMode(mode, opts) {
  const isUsb = mode === 'usb';
  const options = opts || {};
  const wifiCard = document.getElementById('setup-wireless-card');
  const usbCard = document.getElementById('setup-usb-card');
  const btnWifi = document.getElementById('btn-setup-mode-wifi');
  const btnUsb = document.getElementById('btn-setup-mode-usb');
  if (wifiCard) wifiCard.style.display = isUsb ? 'none' : '';
  if (usbCard) usbCard.style.display = isUsb ? '' : 'none';
  if (_currentTab() === 'setup') buildJumpLinks('setup');
  if (btnWifi) {
    btnWifi.classList.toggle('primary', !isUsb);
    btnWifi.setAttribute('aria-pressed', String(!isUsb));
  }
  if (btnUsb) {
    btnUsb.classList.toggle('primary', isUsb);
    btnUsb.setAttribute('aria-pressed', String(isUsb));
  }
  if (!options.skipSave) {
    try { localStorage.setItem('pc_setup_mode', isUsb ? 'usb' : 'wifi'); } catch (_e) {}
  }
  if (isUsb && !options.skipScan) loadUsbHub();
}

function openUsbHubSetupTab() {
  selectTab('setup');
  setSetupConnectionMode('usb');
}

function _renderUsbWatchdogBadge(wd) {
  const running = Boolean(wd && wd.running);
  lastUsbWatchdogRunning = running;
  const badge = document.getElementById('setup-usb-wd-badge');
  const btn = document.getElementById('btn-usb-wd-toggle');
  if (badge) {
    badge.className = 'pill ' + (running ? 'ok' : 'neutral');
    badge.textContent = running ? 'Watchdog: AUTO-HEALING' : 'Watchdog: OFF';
  }
  if (btn) {
    btn.textContent = running ? 'Stop Auto-Heal Watchdog' : 'Enable Auto-Heal Watchdog';
  }
}

async function loadUsbHub(opts) {
  const preserveCmds = Boolean(opts && opts.preserveCommands);
  const box = document.getElementById('usb-hub-status');
  const setupBox = document.getElementById('setup-usb-status');
  const cmdEl = document.getElementById('usb-hub-cmds');
  const setupCmdEl = document.getElementById('setup-usb-cmds');
  if (!box && !setupBox) return;
  if (!getToken()) {
    const msg = 'Log in (top of the page) to scan local USB hub devices.';
    if (box) box.textContent = msg;
    if (setupBox) setupBox.textContent = msg;
    return;
  }
  try {
    const r = await apiFetch('/api/usb-hub', { timeoutMs: 20000 });
    if (r.status === 401 || r.status === 429) {
      const body = await readJsonSafe(r);
      handleAuthFailure(r.status, body && body.retry_after_sec);
      const msg = 'Log in (top of the page) to scan local USB hub devices.';
      if (box) box.textContent = msg;
      if (setupBox) setupBox.textContent = msg;
      return;
    }
    const d = await readJsonSafe(r);
    if (!r.ok || !d || d.error) {
      const msg = 'USB hub scan error: ' + ((d && d.error) || ('HTTP ' + r.status));
      if (box) box.textContent = msg;
      if (setupBox) setupBox.textContent = msg;
      return;
    }
    const topo = d.topology || {};
    const wd = d.watchdog || {};
    _renderUsbWatchdogBadge(wd);
    const adbN = Number(topo.adb_ready_count || 0);
    const netN = Number(topo.usb_net_count || 0);
    const cols = Array.isArray(topo.subnet_collisions) ? topo.subnet_collisions : [];
    let html = '<span class="pill ' + ((adbN || netN) ? 'ok' : 'neutral') + '">'
      + 'ADB Ready: ' + esc(adbN) + ' · USB-Net: ' + esc(netN) + '</span> '
      + '<span class="pill ' + (topo.ipv4_forwarding_enabled ? 'ok' : 'neutral') + '">IPv4 Forward: '
      + (topo.ipv4_forwarding_enabled ? 'ON' : 'OFF') + '</span> '
      + '<span class="pill ' + (wd.running ? 'ok' : 'neutral') + '">Auto-Heal: ' + (wd.running ? 'ON' : 'OFF') + '</span> '
      + '<span class="pill accent">Recommended: ' + esc(topo.recommended_mode || 'adb') + '</span>';
    const adbDevs = Array.isArray(topo.adb_devices) ? topo.adb_devices : [];
    if (adbDevs.length) {
      html += '<div class="hint" style="margin-top:6px;"><strong>ADB Phones:</strong> '
        + adbDevs.map(dev => '<span class="mono">' + esc(dev.serial) + '</span> (' + esc(dev.state) + (dev.model ? ', ' + esc(dev.model) : '') + ')').join(' · ')
        + '</div>';
    }
    const netIfs = Array.isArray(topo.usb_net_interfaces) ? topo.usb_net_interfaces : [];
    if (netIfs.length) {
      html += '<div class="hint" style="margin-top:4px;"><strong>USB-Ethernet Gadgets:</strong> '
        + netIfs.map(it => '<span class="mono">' + esc(it.iface) + '</span> (' + esc(it.driver || 'usb') + ', ' + esc((it.ipv4_cidrs || []).join('/') || 'unassigned') + ')').join(' · ')
        + '</div>';
    }
    if (cols.length) {
      html += '<div class="hint" style="color:var(--warn); margin-top:6px;">⚠ USB Subnet Collision: '
        + cols.map(c => esc(c.subnet) + ' (' + esc((c.interfaces || []).join(', ')) + ')').join('; ')
        + ' — run <code class="mono">sudo bash scripts/07_usb_hub_router.sh setup-rndis</code> to separate into /30 subnets.</div>';
    }
    if (Array.isArray(topo.notes) && topo.notes.length) {
      html += '<div class="hint" style="margin-top:4px;">' + topo.notes.map(n => esc(n)).join('<br/>') + '</div>';
    }
    if (box) box.innerHTML = html;
    if (setupBox) setupBox.innerHTML = html;
    const lines = ['# Detected: ' + adbN + ' ADB phone(s), ' + netN + ' USB-Ethernet interface(s)'];
    if (topo.recommended_mode === 'rndis') {
      lines.push('sudo bash scripts/07_usb_hub_router.sh setup-rndis');
      lines.push('pc usb-hub setup --mode rndis --write-config');
      lines.push('pc usb-hub verify');
    } else {
      lines.push('pc usb-hub setup --mode adb --auto-detect --write-config');
      lines.push('pc usb-hub verify');
      lines.push('# Optional standalone watchdog (Dashboard also runs one automatically):');
      lines.push('pc usb-hub serve');
    }
    const cmdTxt = lines.join('\n');
    if (cmdEl && !preserveCmds) cmdEl.textContent = cmdTxt;
    if (setupCmdEl && !preserveCmds) setupCmdEl.textContent = cmdTxt;
  } catch (e) {
    const msg = 'USB hub scan failed: ' + (e && e.message ? e.message : String(e));
    if (box) box.textContent = msg;
    if (setupBox) setupBox.textContent = msg;
  }
}

async function applyUsbHubSetup(mode) {
  await withBusyAction('usb-setup:' + mode, null, '', async () => {
    const data = await authPost('/api/usb-hub/setup', { mode, auto_detect: true, start_watchdog: true });
    if (data.error) { showToast('USB Hub setup error: ' + data.error, 'bad'); return; }
    const count = (data.updated_nodes || []).length;
    showToast('USB Hub (' + mode.toUpperCase() + ') saved ' + count + ' phone(s): ' + (data.updated_nodes || []).join(', '), 'ok');
    if (data.watchdog) _renderUsbWatchdogBadge(data.watchdog);
    let renderedCustomCmds = false;
    const setupCmdEl = document.getElementById('setup-usb-cmds');
    const netCmdEl = document.getElementById('usb-hub-cmds');
    if (data.commands && Array.isArray(data.commands.host_commands)) {
      const out = [].concat(data.commands.host_commands);
      if (data.commands.phone_commands) {
        for (const [nid, pcmds] of Object.entries(data.commands.phone_commands)) {
          out.push('# Phone ' + nid + ': ' + (pcmds[1] || pcmds[0] || ''));
        }
      }
      const txt = out.join('\n');
      if (setupCmdEl) setupCmdEl.textContent = txt;
      if (netCmdEl) netCmdEl.textContent = txt;
      renderedCustomCmds = true;
    }
    loadUsbHub({ preserveCommands: renderedCustomCmds });
    refreshLive({ fresh: true });
  });
}

async function verifyUsbHubUi() {
  await withBusyAction('usb-verify', null, '', async () => {
    const targets = [document.getElementById('setup-usb-verify-out'), document.getElementById('net-usb-verify-out')].filter(Boolean);
    for (const el of targets) { el.style.display = 'block'; el.textContent = 'Testing Master ↔ Phone & Phone ↔ Phone USB links...'; }
    const data = await authPost('/api/usb-hub/verify', {});
    if (data.error) {
      for (const el of targets) el.textContent = 'Verification error: ' + data.error;
      showToast('USB Hub verify error: ' + data.error, 'bad');
      return;
    }
    let html = '<strong>' + esc(data.summary || 'USB Hub Check') + '</strong>';
    const nodes = Array.isArray(data.nodes) ? data.nodes : [];
    if (nodes.length) {
      html += '<div class="hint" style="margin-top:4px;">' + nodes.map(n =>
        '<span class="pill ' + (n.online ? 'ok' : 'bad') + '">' + esc(n.node_id) + ' (' + esc(n.mode) + ') '
        + (n.online ? esc(n.latency_ms) + 'ms' : 'OFFLINE') + '</span>'
      ).join(' ') + '</div>';
    }
    const links = Array.isArray(data.peer_links) ? data.peer_links : [];
    if (links.length) {
      html += '<div class="hint" style="margin-top:6px;"><strong>Phone ↔ Phone Peer Links:</strong><br/>'
        + links.map(lk =>
          '<span class="mono">' + esc(lk.from) + ' → ' + esc(lk.to) + '</span> (' + esc(lk.mode) + '): '
          + '<strong style="color:' + (lk.ok ? 'var(--ok)' : 'var(--bad)') + '">' + (lk.ok ? 'OK' : 'FAIL') + '</strong>'
          + (lk.latency_ms != null ? ' ' + esc(lk.latency_ms) + 'ms' : '')
          + (lk.error ? ' · ' + esc(lk.error) : '')
        ).join('<br/>') + '</div>';
    }
    const warns = Array.isArray(data.warnings) ? data.warnings : [];
    if (warns.length) {
      html += '<div class="hint" style="color:var(--warn); margin-top:6px;">' + warns.map(w => '⚠ ' + esc(w)).join('<br/>') + '</div>';
    }
    for (const el of targets) { el.style.display = 'block'; el.innerHTML = html; }
    showToast(data.summary || 'USB Hub check complete', data.ok ? 'ok' : 'warn');
  });
}

async function toggleUsbWatchdog() {
  await withBusyAction('usb-watchdog', 'btn-usb-wd-toggle', 'Updating...', async () => {
    const nextState = !lastUsbWatchdogRunning;
    const data = await authPost('/api/usb-hub/watchdog', { enabled: nextState });
    if (data.error) { showToast('Watchdog error: ' + data.error, 'bad'); return; }
    _renderUsbWatchdogBadge(data.watchdog);
    loadUsbHub({ preserveCommands: true });
    showToast(nextState ? 'USB Hub Auto-Heal Watchdog enabled!' : 'USB Hub Auto-Heal Watchdog stopped.', nextState ? 'ok' : 'neutral');
  });
}

function openTransportCard() {
  selectTab('network');
  const card = document.getElementById('transport-card');
  if (card && typeof card.scrollIntoView === 'function') {
    card.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
}

function _planeBadgeHtml(ph) {
  if (!ph || !ph.configured) return '<span class="hint">—</span>';
  const st = String(ph.status || 'unknown');
  const cls = st === 'up' ? 'ok' : (st === 'down' ? 'bad' : 'neutral');
  const lat = (ph.latency_ms != null) ? (' ' + esc(ph.latency_ms) + 'ms') : '';
  const cnt = st === 'down' && Number(ph.consecutive_successes || 0) > 0
    ? (' · rec ' + esc(ph.consecutive_successes))
    : (st !== 'down' && Number(ph.consecutive_failures || 0) > 0 ? (' · fail ' + esc(ph.consecutive_failures)) : '');
  const titleAttr = ph.last_error ? (' title="' + esc(ph.last_error) + '"') : '';
  return '<span class="pill ' + cls + '"' + titleAttr + '>' + esc(st.toUpperCase()) + lat + cnt + '</span>'
    + '<div class="hint mono" style="margin:2px 0 0;">' + esc(ph.host) + ':' + esc(ph.port) + '</div>';
}

function renderTransportPanel(d) {
  if (!d || typeof d !== 'object') return;
  const pill = document.getElementById('tr-status-pill');
  const chips = document.getElementById('tr-stats-chips');
  const ntbl = document.getElementById('tr-nodes-table');
  const etbl = document.getElementById('tr-events-table');
  const mode = String(d.mode || 'auto');
  const foN = Number(d.failover_nodes || 0);
  const dpN = Number(d.dual_plane_nodes || 0);
  if (pill) {
    pill.textContent = foN > 0 ? ('⚠ ' + mode.toUpperCase() + ' · ' + foN + ' FAILOVER') : mode.toUpperCase();
    pill.className = 'pill ' + (foN > 0 ? 'warn' : (dpN > 0 ? 'ok' : 'neutral'));
  }
  if (chips) {
    chips.innerHTML =
      '<span class="pill ' + (dpN > 0 ? 'ok' : 'neutral') + '">Dual-Plane Nodes: ' + esc(dpN) + '</span>'
      + '<span class="pill neutral">Single-Plane: ' + esc(d.single_plane_nodes || 0) + '</span>'
      + '<span class="pill ' + (foN > 0 ? 'warn' : 'ok') + '">Active Failovers: ' + esc(foN) + '</span>'
      + '<span class="pill ' + (Number(d.offline_nodes || 0) > 0 ? 'bad' : 'neutral') + '">Offline: ' + esc(d.offline_nodes || 0) + '</span>'
      + '<span class="pill ' + (d.prober_running ? 'accent' : 'neutral') + '">Prober: ' + (d.prober_running ? ('ON (' + esc(d.probe_interval_sec) + 's)') : 'OFF') + '</span>';
  }
  if (!trFormDirty) {
    const mEl = document.getElementById('tr-mode');
    const ivEl = document.getElementById('tr-probe-interval');
    const ftEl = document.getElementById('tr-failover-th');
    const rtEl = document.getElementById('tr-recovery-th');
    const toEl = document.getElementById('tr-probe-timeout');
    const afEl = document.getElementById('tr-auto-failover');
    const arEl = document.getElementById('tr-auto-recover');
    if (mEl) mEl.value = mode;
    if (ivEl) ivEl.value = d.probe_interval_sec ?? 10;
    if (ftEl) ftEl.value = d.failover_threshold ?? 2;
    if (rtEl) rtEl.value = d.recovery_threshold ?? 2;
    if (toEl) toEl.value = d.probe_timeout_sec ?? 2.0;
    if (afEl) afEl.checked = d.auto_failover !== false;
    if (arEl) arEl.checked = d.auto_recover !== false;
  }
  const nodes = Array.isArray(d.nodes) ? d.nodes : [];
  if (ntbl) {
    if (!nodes.length) {
      ntbl.innerHTML = '<p class="hint">No cluster nodes configured yet.</p>';
    } else {
      ntbl.innerHTML = '<div style="overflow-x:auto;"><table><thead><tr>'
        + '<th>Phone</th><th>State</th><th>Active Control</th><th>Active Data</th><th>USB Plane</th><th>Wi-Fi Plane</th><th>Controls</th>'
        + '</tr></thead><tbody>'
        + nodes.map(n => {
            const st = String(n.state || 'unknown');
            let stCls = 'neutral';
            if (st === 'dual_plane') stCls = 'ok';
            else if (st.startsWith('failover_')) stCls = 'warn';
            else if (st === 'offline') stCls = 'bad';
            else if (st.startsWith('forced_')) stCls = 'accent';
            const stTxt = st.toUpperCase() + (n.manual_override ? (' · PIN:' + String(n.manual_override).toUpperCase()) : '');
            let ctrlHtml = '<button class="small" onclick="probeTransportNow(' + jsArg(n.node_id) + ')">Probe</button>';
            if (n.has_dual_plane) {
              ctrlHtml += ' <button class="small" onclick="setNodeTransportOverride(' + jsArg(n.node_id) + ', \'usb\')" title="Pin control & data to USB">Pin USB</button>'
                + ' <button class="small" onclick="setNodeTransportOverride(' + jsArg(n.node_id) + ', \'wifi\')" title="Pin control & data to Wi-Fi">Pin Wi-Fi</button>'
                + ' <button class="small primary" onclick="setNodeTransportOverride(' + jsArg(n.node_id) + ', \'auto\')" title="Clear pin / restore Dual-Plane">Auto</button>';
            }
            return '<tr>'
              + '<td><strong>' + esc(n.node_id) + '</strong>' + (n.has_dual_plane ? ' <span class="pill accent">2-Plane</span>' : '') + '</td>'
              + '<td><span class="pill ' + stCls + '">' + esc(stTxt) + '</span></td>'
              + '<td class="mono"><strong>' + esc(String(n.control_plane || '').toUpperCase()) + '</strong><div class="hint" style="margin:0;">' + esc(n.control_host) + ':' + esc(n.control_port) + '</div></td>'
              + '<td class="mono"><strong>' + esc(String(n.data_plane || '').toUpperCase()) + '</strong><div class="hint" style="margin:0;">' + esc(n.data_host) + ':' + esc(n.data_port) + '</div></td>'
              + '<td>' + _planeBadgeHtml(n.usb) + '</td>'
              + '<td>' + _planeBadgeHtml(n.wifi) + '</td>'
              + '<td style="white-space:nowrap;">' + ctrlHtml + '</td>'
              + '</tr>';
          }).join('')
        + '</tbody></table></div>';
    }
  }
  const events = Array.isArray(d.events) ? d.events : [];
  if (etbl) {
    if (!events.length) {
      etbl.innerHTML = '<p class="hint">No failover or recovery transitions recorded yet.</p>';
    } else {
      etbl.innerHTML = '<div style="overflow-x:auto; max-height:220px;"><table><thead><tr>'
        + '<th>Time</th><th>Phone</th><th>Event</th><th>Transition</th><th>Reason</th>'
        + '</tr></thead><tbody>'
        + events.slice(0, 20).map(ev => {
            const k = String(ev.kind || '');
            const kCls = k === 'recovery' || k === 'online' ? 'ok' : (k === 'failover' ? 'warn' : (k === 'offline' ? 'bad' : 'accent'));
            const tsTxt = ev.ts ? new Date(Number(ev.ts) * 1000).toLocaleTimeString() : '-';
            return '<tr><td class="mono">' + esc(tsTxt) + '</td>'
              + '<td><strong>' + esc(ev.node_id) + '</strong></td>'
              + '<td><span class="pill ' + kCls + '">' + esc(k.toUpperCase()) + '</span></td>'
              + '<td class="mono">' + esc(ev.from_state) + ' → ' + esc(ev.to_state) + '</td>'
              + '<td>' + esc(ev.reason || '') + '</td></tr>';
          }).join('')
        + '</tbody></table></div>';
    }
  }
}

async function loadTransportStatus() {
  const ntbl = document.getElementById('tr-nodes-table');
  if (!ntbl) return;
  if (!getToken()) {
    ntbl.innerHTML = '<p class="hint">Log in (top of the page) to manage Dual-Plane transport &amp; failover.</p>';
    return;
  }
  try {
    const r = await apiFetch('/api/transport', { timeoutMs: 15000 });
    if (r.status === 401 || r.status === 429) {
      const body = await readJsonSafe(r);
      handleAuthFailure(r.status, body && body.retry_after_sec);
      return;
    }
    const d = await readJsonSafe(r);
    if (!r.ok || !d || d.error) {
      ntbl.innerHTML = '<p class="hint">Could not load transport status: ' + esc((d && d.error) || ('HTTP ' + r.status)) + '</p>';
      return;
    }
    renderTransportPanel(d);
  } catch (e) {
    ntbl.innerHTML = '<p class="hint">Transport status error: ' + esc(e && e.message ? e.message : String(e)) + '</p>';
  }
}

async function saveTransportConfig() {
  await withBusyAction('save-transport', 'btn-save-tr', 'Saving...', async () => {
    const payload = {
      mode: document.getElementById('tr-mode').value,
      probe_interval_sec: Number(document.getElementById('tr-probe-interval').value),
      failover_threshold: Number(document.getElementById('tr-failover-th').value),
      recovery_threshold: Number(document.getElementById('tr-recovery-th').value),
      probe_timeout_sec: Number(document.getElementById('tr-probe-timeout').value),
      auto_failover: document.getElementById('tr-auto-failover').checked,
      auto_recover: document.getElementById('tr-auto-recover').checked,
    };
    const data = await authPost('/api/transport/config', payload);
    if (data.error) { showToast('Transport policy error: ' + data.error, 'bad'); return; }
    trFormDirty = false;
    const up = document.getElementById('tr-unsaved-pill');
    if (up) up.style.display = 'none';
    if (data.transport) renderTransportPanel(data.transport);
    showToast('Saved Dual-Plane transport policy (' + String(payload.mode).toUpperCase() + ').', 'ok');
    refreshLive({ fresh: true });
  });
}

async function probeTransportNow(nodeId) {
  await withBusyAction('probe-transport:' + (nodeId || 'all'), nodeId ? null : 'btn-tr-probe', 'Probing...', async () => {
    const body = nodeId ? { node_id: nodeId } : {};
    const data = await authPost('/api/transport/probe', body);
    if (data.error) { showToast('Transport probe failed: ' + data.error, 'bad'); return; }
    if (data.transport) renderTransportPanel(data.transport);
    const foN = Number(data.transport?.failover_nodes || 0);
    showToast(
      (nodeId ? ('Probed ' + nodeId) : 'Dual-plane probe complete')
      + (foN > 0 ? (' — ' + foN + ' node(s) in failover!') : ' — planes updated.'),
      foN > 0 ? 'warn' : 'ok',
    );
    refreshLive({ fresh: true });
  });
}

async function setNodeTransportOverride(nodeId, plane) {
  await withBusyAction('tr-override:' + nodeId, null, '', async () => {
    const data = await authPost('/api/transport/failover', { node_id: nodeId, plane });
    if (data.error) { showToast('Override failed: ' + data.error, 'bad'); return; }
    if (data.transport) renderTransportPanel(data.transport);
    showToast(plane === 'auto' ? ('Restored auto Dual-Plane on ' + nodeId + '.') : ('Pinned ' + nodeId + ' to ' + plane.toUpperCase() + '.'), 'ok');
    refreshLive({ fresh: true });
  });
}

async function recoverTransportAll() {
  await withBusyAction('tr-recover-all', 'btn-tr-recover', 'Recovering...', async () => {
    const data = await authPost('/api/transport/failover', { action: 'recover' });
    if (data.error) { showToast('Recovery failed: ' + data.error, 'bad'); return; }
    if (data.transport) renderTransportPanel(data.transport);
    showToast('Triggered Dual-Plane recovery probe across cluster.', 'ok');
    refreshLive({ fresh: true });
  });
}

async function applySecurityProfile(profile) {
  if (profile === 'lockdown') {
    if (!confirmAction('Apply Maximum Lockdown? This blocks ALL worker WAN proxy traffic, locks read-only stats behind your token, and enforces Master-IP allowlisting on workers.')) return;
  } else if (profile === 'standard' && lastGwStatus && lastGwStatus.enabled) {
    if (!confirmAction('Switch back to Standard Home LAN? This disables Network Guard filtering and opens Read-Only Dashboard stats on your LAN.')) return;
  }
  await withBusyAction('sec-profile:' + profile, 'btn-prof-' + profile, '', async () => {
    const data = await authPost('/api/network/profile', { profile });
    if (data.error) { showToast('Profile error: ' + data.error, 'bad'); return; }
    gwFormDirty = false;
    hardFormDirty = false;
    const gp = document.getElementById('gw-unsaved-pill');
    const hp = document.getElementById('hard-unsaved-pill');
    if (gp) gp.style.display = 'none';
    if (hp) hp.style.display = 'none';
    showPolicyResult('Applied profile: ' + data.description + '.', data.pushed);
    loadNetworkCenter();
  });
}

async function toggleQuarantine(nodeId, quarantine) {
  if (quarantine && !confirmAction('Quarantine "' + nodeId + '"? It will be disconnected from Network Guard, excluded from jobs, and hidden from the Service Mesh.')) return;
  await withBusyAction('quarantine:' + nodeId, null, '', async () => {
    const data = await authPost('/api/gateway/quarantine', { node_id: nodeId, quarantine });
    if (data.error) { showToast('Quarantine failed: ' + data.error, 'bad'); return; }
    showToast(quarantine ? ('🔒 Quarantined ' + nodeId + ' (proxy, jobs & service mesh isolated!)') : ('✓ Unblocked ' + nodeId), quarantine ? 'warn' : 'ok');
    loadNetworkCenter();
    refreshLive();
  });
}

async function saveHardeningSettings() {
  const payload = {
    dashboard_require_auth: document.getElementById('hard-req-auth').checked,
    enforce_worker_source_ip: document.getElementById('hard-src-ip').checked,
    require_signed_requests: Boolean(document.getElementById('hard-signed-only')?.checked),
    lan_subnet: document.getElementById('hard-subnet').value.trim(),
    adguard_url: document.getElementById('hard-ag-url').value.trim(),
  };
  if (payload.adguard_url && !safeHttpUrl(payload.adguard_url)) {
    showToast('Custom AdGuard URL must be a valid http:// or https:// URL without spaces or credentials.', 'warn');
    return;
  }
  const reqTlsBox = document.getElementById('hard-require-tls');
  if (reqTlsBox) payload.require_worker_tls = reqTlsBox.checked;
  const prevSigned = Boolean(lastNetAudit && lastNetAudit.hardening && lastNetAudit.hardening.require_signed_requests);
  if (payload.require_signed_requests && !prevSigned) {
    if (!confirmAction('Require HMAC-SHA256 signed requests on all workers? Legacy scripts using raw Bearer tokens will be rejected until upgraded.')) return;
  }
  const prevReqTls = Boolean(lastNetAudit && lastNetAudit.hardening && lastNetAudit.hardening.require_worker_tls);
  if (payload.require_worker_tls && !prevReqTls) {
    if (!confirmAction('Make every worker refuse plain HTTP on :8765? Only a Master holding each phone’s pinned certificate can control it afterwards.')) return;
  }
  await withBusyAction('save-hardening', 'btn-save-hardening', 'Saving...', async () => {
    const data = await authPost('/api/network/hardening', payload);
    if (data.error) { showToast('Save failed: ' + data.error, 'bad'); return; }
    hardFormDirty = false;
    const hp = document.getElementById('hard-unsaved-pill');
    if (hp) hp.style.display = 'none';
    showPolicyResult('Controller network settings saved.', data.pushed);
    loadNetworkCenter();
  });
}

async function pushLivePolicyToWorkers() {
  await withBusyAction('push-live-policy', null, '', async () => {
    const data = await authPost('/api/network/push-config', {});
    if (data.error) { showToast('Policy push failed: ' + data.error, 'bad'); return; }
    showPolicyResult('Policy push complete.', data);
    loadNetworkCenter();
    refreshLive();
  });
}

function renderGatewayEventsTable() {
  const tbl = document.getElementById('gw-events-table');
  if (!tbl) return;
  const evs = Array.isArray(lastGwEvents) ? lastGwEvents : [];
  if (!evs.length) {
    const enabled = Boolean(lastGwStatus && lastGwStatus.enabled);
    tbl.innerHTML = enabled
      ? '<p class="hint">No worker proxy traffic logged yet. Any worker job making HTTP/HTTPS requests will appear here live.</p>'
      : '<p class="hint">Network Guard is currently OFF (default). Turn it ON above if you want Master to filter &amp; monitor worker internet traffic.</p>';
    return;
  }
  const q = (document.getElementById('gw-log-search')?.value || '').trim().toLowerCase();
  const actFilter = document.getElementById('gw-log-action')?.value || 'all';
  const filtered = evs.filter(ev => {
    const act = String(ev.action || 'unknown');
    if (actFilter !== 'all' && act !== actFilter) return false;
    if (q) {
      const hay = [ev.node_id, ev.host, ev.port, act, ev.reason].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  if (!filtered.length) {
    tbl.innerHTML = '<p class="hint">No traffic log entries match your filter.</p>';
    return;
  }
  tbl.innerHTML = '<div style="overflow-x:auto;"><table><thead><tr><th>Time</th><th>Phone</th><th>Destination</th><th>Action</th><th>Reason</th><th>Data</th><th>Quick Fix</th></tr></thead><tbody>'
    + filtered.slice(0, 60).map(ev => {
        const tm = new Date((ev.ts || 0) * 1000).toLocaleTimeString();
        const act = String(ev.action || 'unknown');
        const tone = act === 'allow' ? 'ok' : (act === 'auth_denied' ? 'bad' : 'warn');
        const totalB = ((ev.bytes_in || 0) + (ev.bytes_out || 0));
        const dataTxt = totalB > 1024 ? (totalB / 1024).toFixed(1) + ' KB' : totalB + ' B';
        const canAllow = act === 'block' && ev.host && !String(ev.reason || '').includes('SSRF') && !String(ev.reason || '').includes('port');
        const fixBtn = canAllow
          ? '<button class="small" onclick="allowBlockedDomain(' + jsArg(ev.host) + ')">+ Allow</button>'
          : '<span class="hint">-</span>';
        return '<tr><td class="mono">' + esc(tm) + '</td><td><strong>' + esc(ev.node_id) + '</strong></td>'
          + '<td class="mono">' + esc(ev.host) + (ev.port ? ':' + esc(ev.port) : '') + '</td>'
          + '<td><span class="pill ' + tone + '">' + esc(act.toUpperCase()) + '</span></td>'
          + '<td>' + esc(ev.reason) + '</td><td class="mono">' + esc(dataTxt) + '</td><td>' + fixBtn + '</td></tr>';
      }).join('')
    + '</tbody></table></div>';
}

function copyGatewayLog() {
  if (!lastGwEvents.length) { showToast('Traffic audit log is empty.', 'warn'); return; }
  const txt = lastGwEvents.map(ev =>
    new Date((ev.ts || 0) * 1000).toISOString() + ' ' + String(ev.action || 'unknown').toUpperCase()
    + ' ' + (ev.node_id || '?') + ' -> ' + (ev.host || '?') + (ev.port ? ':' + ev.port : '')
    + ' (' + (ev.reason || '') + ')'
  ).join('\n');
  copyText(txt, 'Copied Network Guard traffic log!');
}

async function loadGatewayStatus() {
  const tbl = document.getElementById('gw-events-table');
  if (!getToken()) {
    if (tbl) tbl.innerHTML = '<p class="hint">Log in (top of the page) to view Network Guard status and live traffic logs.</p>';
    return;
  }
  try {
    const r = await apiFetch('/api/gateway/status', { timeoutMs: 12000 });
    if (r.status === 401 || r.status === 429) {
      const body = await readJsonSafe(r);
      handleAuthFailure(r.status, body && body.retry_after_sec);
      if (tbl) tbl.innerHTML = '<p class="hint">Login required — paste the dashboard token at the top and press Unlock.</p>';
      return;
    }
    if (!r.ok) {
      if (tbl) tbl.innerHTML = '<p class="hint">Network Guard status error (HTTP ' + r.status + ').</p>';
      return;
    }
    const d = await readJsonSafe(r);
    if (!d || typeof d !== 'object') return;
    lastGwStatus = d;
    gwPresetsCache = d.presets || {};
    const pill = document.getElementById('gw-status-pill');
    if (d.enabled && d.running) {
      pill.className = 'pill ok';
      pill.textContent = '✓ ON · :' + d.port + ' (' + d.mode + ')';
    } else if (d.enabled) {
      pill.className = 'pill bad';
      pill.textContent = '✕ Error: ' + (d.last_error || 'stopped');
    } else {
      pill.className = 'pill neutral';
      pill.textContent = 'OFF (Direct LAN)';
    }

    if (!gwFormDirty) {
      document.getElementById('gw-enabled').value = d.enabled ? 'true' : 'false';
      document.getElementById('gw-mode').value = d.mode || 'allowlist';
      document.getElementById('gw-port').value = d.port || 8888;
      document.getElementById('gw-rpm').value = d.max_requests_per_min_per_node ?? 120;
      document.getElementById('gw-ssrf').checked = Boolean(d.block_private_ips);
      document.getElementById('gw-inject').checked = Boolean(d.inject_proxy_env);
      document.getElementById('gw-allowed').value = (d.allowed_domains || []).join('\n');
      document.getElementById('gw-blocked').value = (d.blocked_domains || []).join('\n');
    }

    const pBox = document.getElementById('gw-preset-chips');
    if (pBox) {
      pBox.innerHTML = Object.entries(gwPresetsCache).map(([key, p]) =>
        '<button type="button" class="var-chip" onclick="addGatewayPreset(' + jsArg(key) + ')">+ ' + esc(p.label) + '</button>'
      ).join('');
    }

    const st = d.stats || {};
    const kb = ((st.bytes_total || 0) / 1024).toFixed(1);
    document.getElementById('gw-stats-chips').innerHTML =
      '<span class="pill ok">Allowed: ' + esc(st.total_allowed || 0) + '</span>'
      + '<span class="pill ' + ((st.total_blocked || 0) ? 'warn' : 'neutral') + '">Blocked: ' + esc(st.total_blocked || 0) + '</span>'
      + '<span class="pill ' + ((st.auth_failures || 0) ? 'bad' : 'neutral') + '">Auth Denied: ' + esc(st.auth_failures || 0) + '</span>'
      + '<span class="pill neutral mono">Relayed: ' + esc(kb) + ' KB</span>';

    lastGwEvents = Array.isArray(d.events) ? d.events : [];
    renderGatewayEventsTable();
    highlightActiveProfile();
  } catch (e) {
    if (tbl) tbl.innerHTML = '<p class="hint">Could not load Network Guard status: ' + esc(e && e.message ? e.message : String(e)) + '</p>';
  }
}

async function addGatewayPreset(key) {
  if (!hasOwn(gwPresetsCache, key)) return;
  const p = gwPresetsCache[key];
  if (!p) return;
  await withBusyAction('gw-preset:' + key, null, '', async () => {
    if (getToken() && !gwFormDirty) {
      const data = await authPost('/api/gateway/presets', { preset: key, action: 'add' });
      if (data.error) {
        showToast('Could not apply preset "' + p.label + '": ' + data.error, 'bad');
        return;
      }
      if (Array.isArray(data.allowed_domains)) {
        const el = document.getElementById('gw-allowed');
        if (el) el.value = data.allowed_domains.join('\n');
        showToast('Applied 1-click preset "' + p.label + '" to Network Guard allowlist!', 'ok');
        loadGatewayStatus();
        return;
      }
    }
    const el = document.getElementById('gw-allowed');
    const existing = el.value.split('\n').map(s => s.trim().toLowerCase()).filter(Boolean);
    const set = new Set(existing);
    for (const d of (p.domains || [])) set.add(d);
    el.value = Array.from(set).join('\n');
    gwFormDirty = true;
    const gp = document.getElementById('gw-unsaved-pill');
    if (gp) gp.style.display = 'inline-flex';
    showToast('Added ' + p.label + ' domains — click Save & Apply to activate.', 'ok');
  });
}

async function saveGatewaySettings() {
  const payload = {
    enabled: document.getElementById('gw-enabled').value === 'true',
    mode: document.getElementById('gw-mode').value,
    port: Number(document.getElementById('gw-port').value || 8888),
    max_requests_per_min_per_node: Number(document.getElementById('gw-rpm').value || 0),
    block_private_ips: document.getElementById('gw-ssrf').checked,
    inject_proxy_env: document.getElementById('gw-inject').checked,
    allowed_domains: document.getElementById('gw-allowed').value.split('\n').map(s => s.trim()).filter(Boolean),
    blocked_domains: document.getElementById('gw-blocked').value.split('\n').map(s => s.trim()).filter(Boolean),
  };
  if (payload.enabled && payload.mode === 'block_all') {
    if (!confirmAction('Enable Strict Air-Gap (block_all)? All outbound worker internet requests via the proxy will be blocked.')) return;
  }
  await withBusyAction('save-gw', 'btn-save-gw', 'Applying...', async () => {
    const data = await authPost('/api/gateway/settings', payload);
    if (data.error) { showToast('Network Guard error: ' + data.error, 'bad'); return; }
    gwFormDirty = false;
    const gp = document.getElementById('gw-unsaved-pill');
    if (gp) gp.style.display = 'none';
    showToast(payload.enabled ? 'Network Guard ON (port ' + data.port + ', mode: ' + data.mode + ')!' : 'Network Guard turned OFF.', payload.enabled ? 'ok' : 'neutral');
    loadNetworkCenter();
  });
}

async function allowBlockedDomain(domain) {
  await withBusyAction('allow-dom:' + domain, null, '', async () => {
    const data = await authPost('/api/gateway/allow-domain', { domain });
    if (data.error) { showToast('Allow failed: ' + data.error, 'bad'); return; }
    showToast('Added "' + domain + '" to Network Guard allowlist!', 'ok');
    loadGatewayStatus();
  });
}

async function clearGatewayLogs() {
  if (!confirmAction('Clear all recorded Network Guard traffic audit entries?')) return;
  await withBusyAction('clear-gw-logs', null, '', async () => {
    const data = await authPost('/api/gateway/logs/clear', {});
    if (data.error) { showToast('Clear failed: ' + data.error, 'bad'); return; }
    showToast('Cleared Network Guard audit log.', 'neutral');
    loadGatewayStatus();
  });
}

async function checkWanIsolation() {
  await withBusyAction('check-wan-iso', null, '', async () => {
    const box = document.getElementById('gw-isolation-box');
    box.innerHTML = 'Testing whether your router blocks direct WAN on worker phones...';
    const data = await authPost('/api/gateway/check-isolation', {});
    if (data.error) { box.textContent = 'Check failed: ' + data.error; showToast(data.error, 'bad'); return; }
    const rows = data.workers || [];
    if (!rows.length) {
      box.innerHTML = '<p class="hint">No worker phones configured yet.</p>';
      return;
    }
    box.innerHTML = rows.map(w => {
      const cls = w.wan_blocked === true ? 'ok' : (w.wan_blocked === false ? 'warn' : 'neutral');
      const tag = w.wan_blocked === true ? '✓ WAN BLOCKED' : (w.wan_blocked === false ? '⚠ DIRECT WAN OPEN' : 'OFFLINE / UNKNOWN');
      return '<div class="check-item"><span class="pill ' + cls + '">' + tag + '</span> '
        + '<strong>' + esc(w.node_id) + '</strong> (' + esc(w.host) + '): ' + esc(w.detail) + '</div>';
    }).join('');
  });
}

function copyText(txt, okMsg) {
  const s = String(txt ?? '');
  const doneMsg = okMsg || 'Copied to clipboard!';
  const fallbackCopy = () => {
    const prevFocus = document.activeElement;
    try {
      const ta = document.createElement('textarea');
      ta.value = s;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      ta.style.top = '0';
      document.body.appendChild(ta);
      ta.focus({ preventScroll: true });
      ta.select();
      if (typeof ta.setSelectionRange === 'function') ta.setSelectionRange(0, s.length);
      const ok = document.execCommand && document.execCommand('copy');
      document.body.removeChild(ta);
      if (prevFocus && prevFocus.isConnected && typeof prevFocus.focus === 'function') {
        prevFocus.focus({ preventScroll: true });
      }
      if (ok) showToast(doneMsg, 'ok');
      else showToast('Copy blocked by browser — select text manually.', 'warn');
    } catch (_e) {
      if (prevFocus && prevFocus.isConnected && typeof prevFocus.focus === 'function') {
        try { prevFocus.focus({ preventScroll: true }); } catch (_f) { /* ignore */ }
      }
      showToast('Copy failed — select text manually.', 'warn');
    }
  };
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(s).then(() => showToast(doneMsg, 'ok')).catch(fallbackCopy);
  } else {
    fallbackCopy();
  }
}

function copyEl(id) {
  const el = document.getElementById(id);
  if (!el) return;
  copyText(el.textContent || '', 'Copied to clipboard!');
}

let pendingCustomProfileObj = null;
const MAX_PROFILE_UPLOAD_BYTES = 64 * 1024;

function parseEnvOverridesInput(raw) {
  const out = {};
  const parts = String(raw || '').split(',');
  for (const part of parts) {
    const s = part.trim();
    if (!s) continue;
    const eq = s.indexOf('=');
    if (eq <= 0) throw new Error('Invalid env override "' + s + '" (expected KEY=VAL)');
    out[s.slice(0, eq).trim()] = s.slice(eq + 1).trim();
  }
  return out;
}

let appCatalogCache = [];
let _catalogEtag = '';
let activeAppCategory = 'all';
let activeAppCollection = 'all';
let _appDetailReqSeq = 0;
let _appDetailReturnFocus = null;

// App categories (id, label, short, icon, about) come from phonecluster/categories.py.
const APP_CATEGORIES = /*APP_CATEGORIES_JSON*/[];
const _APP_CAT_BASE_LABELS = Object.assign({ all: 'All' }, Object.fromEntries(APP_CATEGORIES.map(c => [c.id, c.short])), { custom: 'Custom' });

const _NON_HTTP_TCP_PORTS = new Set([
  22, 53, 139, 445, 1883, 2049, 2222, 2456, 2457, 3306, 3483, 5432, 6379,
  7777, 7778, 8211, 8883, 11211, 25565, 25575, 27015, 27016, 27017, 34197, 42420,
]);
const _HTTPS_APP_PORTS = new Set([443, 3001, 6901, 8443, 8444, 9443]);

function _portLinkInfo(portObj) {
  const proto = String((portObj && portObj.proto) || 'tcp').toLowerCase();
  const expose = safePort(portObj && (portObj.listen_port || portObj.expose || portObj.internal));
  const internal = safePort(portObj && (portObj.target_port || portObj.internal || portObj.expose));
  const host = (location && location.hostname) ? location.hostname : 'localhost';
  if (!expose) return { clickable: false, proto, port: 0, label: proto.toUpperCase() + ':?', copyVal: '' };
  if (proto !== 'tcp' || _NON_HTTP_TCP_PORTS.has(internal) || _NON_HTTP_TCP_PORTS.has(expose)) {
    return {
      clickable: false, proto, port: expose,
      label: proto.toUpperCase() + ':' + expose,
      copyVal: host + ':' + expose,
    };
  }
  const isHttps = internal === 3001 || _HTTPS_APP_PORTS.has(internal) || _HTTPS_APP_PORTS.has(expose);
  const scheme = isHttps ? 'https:' : (internal === 3000 ? 'http:' : 'http:');
  const tag = isHttps ? 'HTTPS' : 'HTTP';
  return {
    clickable: true, proto, port: expose,
    href: scheme + '//' + host + ':' + expose + '/',
    label: tag + ' :' + expose,
    copyVal: host + ':' + expose,
  };
}

function _profileArches(p) {
  if (p && Array.isArray(p.arches) && p.arches.length) return p.arches.map(x => String(x).toLowerCase());
  const raw = String((p && p.arch) || '').toLowerCase().trim();
  if (raw === 'amd64' || raw === 'x86_64') return ['amd64'];
  if (raw === 'arm64' || raw === 'aarch64') return ['arm64'];
  if (raw === 'any' || raw === 'noarch') return ['any'];
  return ['arm64', 'amd64'];
}

function _isBrowserGuiProfile(p) {
  if (!p) return false;
  if (p.browser_gui) return true;
  const tags = Array.isArray(p.tags) ? p.tags.map(t => String(t).toLowerCase()) : [];
  if (tags.some(t => ['selkies', 'browser-gui', 'webtop', 'desktop', 'office'].includes(t))) return true;
  const ports = Array.isArray(p.ports) ? p.ports : [];
  return ports.some(pt => Number(pt.internal) === 3000) && ports.some(pt => Number(pt.internal) === 3001);
}

function _isGamepadProfile(p) {
  if (!p) return false;
  if (p.gamepad) return true;
  const tags = Array.isArray(p.tags) ? p.tags.map(t => String(t).toLowerCase()) : [];
  return tags.some(t => ['gamepad', 'emulator', 'retro', 'console'].includes(t));
}

function _clusterCapabilities() {
  const nodes = (lastLive && lastLive.summary && Array.isArray(lastLive.summary.nodes)) ? lastLive.summary.nodes : [];
  const online = nodes.filter(n => n && n.online);
  let hasArm64 = false;
  let hasAmd64 = false;
  let maxRamMb = 0;
  for (const n of online) {
    const h = n.health || {};
    const arch = String(h.arch || h.machine || '').toLowerCase();
    if (arch.includes('x86_64') || arch.includes('amd64')) hasAmd64 = true;
    else if (arch.includes('aarch64') || arch.includes('arm64') || arch.includes('armv7') || !arch) hasArm64 = true;
    const tot = Number(h.mem_total_mb || 0);
    if (tot > maxRamMb) maxRamMb = tot;
  }
  return { known: online.length > 0, hasArm64, hasAmd64, maxRamMb };
}

function _profileFitsCluster(p, caps) {
  const arches = _profileArches(p);
  const minRam = Number((p.type === 'stack' ? (p.total_min_ram_mb || p.min_ram_mb) : p.min_ram_mb) || 0);
  if (p && p.requires_amd64) {
    if (!caps.known || !caps.hasAmd64) return false;
  }
  if (!caps.known) return arches.includes('any') || arches.includes('arm64');
  const archOk = arches.includes('any') || (caps.hasArm64 && arches.includes('arm64')) || (caps.hasAmd64 && arches.includes('amd64'));
  if (!archOk) return false;
  if (caps.maxRamMb > 0 && minRam > 0 && p.type !== 'stack' && minRam > caps.maxRamMb) return false;
  return true;
}

function _matchesAppCollection(p, col) {
  if (!col || col === 'all') return true;
  // Collections cut across categories (Emulators, Media and 3D Printing are categories now).
  const tags = Array.isArray(p.tags) ? p.tags.map(t => String(t).toLowerCase()) : [];
  if (col === 'starters') {
    return p.type === 'stack' && (/^(start here|recommended|one phone)/i.test(String(p.description || '')) || tags.includes('starter'));
  }
  if (col === 'browser_gui') {
    return _isBrowserGuiProfile(p) && !_isGamepadProfile(p);
  }
  return true;
}

function setAppCategory(cat) {
  activeAppCategory = String(cat || 'all');
  const box = document.getElementById('apps-category-pills');
  if (box) {
    for (const btn of box.querySelectorAll('button[data-cat]')) {
      const active = btn.dataset.cat === activeAppCategory;
      btn.className = 'small' + (active ? ' primary' : '');
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    }
  }
  renderAppCatalog();
}

function setAppCollection(col) {
  activeAppCollection = String(col || 'all');
  const box = document.getElementById('apps-collection-pills');
  if (box) {
    for (const btn of box.querySelectorAll('button[data-col]')) {
      const active = btn.dataset.col === activeAppCollection;
      btn.className = 'small' + (active ? ' primary' : '');
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    }
  }
  renderAppCatalog();
}

function clearAppCatalogFilters() {
  const s = document.getElementById('apps-catalog-search');
  if (s) s.value = '';
  const k = document.getElementById('apps-kind-filter');
  if (k) k.value = 'all';
  const a = document.getElementById('apps-arch-filter');
  if (a) a.value = 'all';
  const r = document.getElementById('apps-ram-filter');
  if (r) r.value = 'all';
  activeAppCollection = 'all';
  const colBox = document.getElementById('apps-collection-pills');
  if (colBox) {
    for (const btn of colBox.querySelectorAll('button[data-col]')) {
      const act = btn.dataset.col === 'all';
      btn.className = 'small' + (act ? ' primary' : '');
      btn.setAttribute('aria-pressed', act ? 'true' : 'false');
    }
  }
  setAppCategory('all');
}

function onAppCatalogFilterChange() {
  renderAppCatalog();
}

function _mkPill(text, cls) {
  const sp = document.createElement('span');
  sp.className = 'pill ' + (cls || 'neutral');
  sp.textContent = String(text);
  return sp;
}

// A two-letter tile in a colour of its own: easier to scan than many copies of the category's emoji.
function appTile(name) {
  const parts = String(name || '?').split(/[^a-z0-9]+/i).filter(Boolean);
  let hue = 0;
  for (const ch of String(name || '')) hue = (hue * 31 + ch.charCodeAt(0)) % 360;
  return {
    hue, text: parts.length > 1 ? parts[0][0].toUpperCase() + parts[1][0].toUpperCase()
      : String(parts[0] || '?').slice(0, 2).replace(/^./, c => c.toUpperCase()),
  };
}

function appTileHtml(name, cls, inner) {
  const t = appTile(name);
  return '<span class="app-icon' + (cls ? ' ' + cls : '') + '" style="--h:' + t.hue + '" aria-hidden="true">' + esc(t.text) + (inner || '') + '</span>';
}

function appKind(p) {
  if (p.type === 'stack') return 'stack';
  return p.mode === 'toolchain' ? 'toolchain' : 'app';
}

function appCardEl(p, isInstalled) {
  const old = _appCards.get(p);
  if (old && old.installed === isInstalled) return old.card;
  const kind = appKind(p);
  const isCustom = p.source === 'custom';
  const arches = _profileArches(p);
  const isPcOnly = Boolean(p && p.requires_amd64) || (arches.length === 1 && arches[0] === 'amd64');
  const el = (tag, cls, text) => {
    const x = document.createElement(tag);
    if (cls) x.className = cls;
    if (text) x.textContent = text;
    return x;
  };
  const card = el('div', 'app-card');
  card.dataset.app = p.name || '';
  const tile = appTile(p.name);
  const icon = el('span', 'app-icon', tile.text);
  icon.setAttribute('aria-hidden', 'true');
  icon.style.setProperty('--h', String(tile.hue));
  const head = el('div', 'app-card-head');
  head.appendChild(el('strong', '', p.name || ''));
  const get = el('div', 'get');
  const infoBtn = el('button', 'small', kind === 'toolchain' ? 'Install…' : 'Deploy…');
  infoBtn.title = 'Shows what will happen first; nothing is deployed until you confirm';
  infoBtn.setAttribute('aria-label', infoBtn.textContent + ' ' + (p.name || ''));
  get.appendChild(infoBtn);

  const desc = el('p', 'desc');
  desc.textContent = p.description || '';

  const badges = el('div', 'app-badges');
  if (isInstalled) badges.appendChild(_mkPill('✓ Installed', 'ok'));
  if (kind !== 'app') badges.appendChild(_mkPill(kind === 'stack' ? 'Stack' : 'Toolchain', 'accent'));
  if (isCustom) badges.appendChild(_mkPill('Custom', 'ok'));
  const role = _appRole(p);
  if (role) badges.appendChild(_mkPill(role[0], role[1] === 0 ? 'ok' : (role[1] === 1 ? 'accent' : 'neutral')));
  if (isPcOnly) {
    const pcP = _mkPill('PC only (amd64)', 'warn');
    pcP.title = 'Requires an x86_64 / amd64 Linux worker (will not run on ARM64 phones)';
    badges.appendChild(pcP);
  } else if (arches.length === 1 && arches[0] === 'arm64') {
    badges.appendChild(_mkPill('ARM64', 'neutral'));
  }
  if (_isBrowserGuiProfile(p)) badges.appendChild(_mkPill('Browser GUI', 'purple'));
  if (_isGamepadProfile(p)) badges.appendChild(_mkPill('Gamepad', 'ok'));
  if (isCustom) {
    badges.appendChild(el('button', 'small danger', 'Delete Profile'));
  }

  const facts = el('div', 'facts mono');
  const ram = Number(kind === 'stack' ? p.total_min_ram_mb : p.min_ram_mb) || 0;
  const ramStr = ram >= 1024 ? (ram / 1024).toFixed(1).replace('.0', '') + ' GB' : (ram ? ram + ' MB' : '');
  if (kind === 'stack') {
    facts.textContent = [ramStr, Array.isArray(p.services) ? p.services.map(s => s.app).join(' → ') : ''].filter(Boolean).join(' · ');
  } else {
    const tiers = (p.preferred_tiers || []).map(t => 'T' + t).join('/');
    const ports = (Array.isArray(p.ports) ? p.ports : []).map(pt => String(pt.proto || 'tcp').toUpperCase() + ' ' + (pt.expose || pt.internal)).join(', ');
    facts.textContent = [ramStr, tiers, ports].filter(Boolean).join(' · ');
  }
  card.append(icon, head, get, desc, facts, badges);
  _appCards.set(p, { card, installed: isInstalled });
  return card;
}

// The whole card opens the details; its button is the same thing for keyboards and screen readers.
document.getElementById('apps-catalog-grid').addEventListener('click', e => {
  const card = e.target.closest('.app-card');
  if (!card) return;
  if (e.target.closest('button.danger')) deleteCustomProfileUi(card.dataset.app); else openAppDetail(card.dataset.app);
});

const _appCards = new WeakMap();  // catalog entry -> its finished card, so filtering only moves cards around

// Profiles that say what role they play in their description ("START HERE: ...") are ranked within a category.
const APP_ROLE_RANK = [['START HERE', 0], ['RECOMMENDED', 0], ['ONE PHONE', 1], ['ALTERNATIVE', 2], ['ADD-ON', 3], ['STANDALONE', 4]];
function _appRole(p) {
  const up = String(p.description || '').toUpperCase();
  return APP_ROLE_RANK.find(([label]) => up.startsWith(label)) || null;
}

function renderAppCatalog() {
  const grid = document.getElementById('apps-catalog-grid');
  const cntEl = document.getElementById('apps-catalog-count');
  if (!grid) return;
  const q = (document.getElementById('apps-catalog-search')?.value || '').trim().toLowerCase();
  const words = q.split(/\s+/).filter(Boolean);
  const kindFilter = document.getElementById('apps-kind-filter')?.value || 'all';
  const archFilter = document.getElementById('apps-arch-filter')?.value || 'all';
  const ramFilter = document.getElementById('apps-ram-filter')?.value || 'all';
  const caps = _clusterCapabilities();
  const deployedNames = new Set((deployedServicesCache || []).map(s => String(s && s.name || '')));

  const matchesNonCat = p => {
    if (kindFilter !== 'all' && appKind(p) !== kindFilter) return false;
    if (!_matchesAppCollection(p, activeAppCollection)) return false;
    const arches = _profileArches(p);
    const needsAmd64 = Boolean(p && p.requires_amd64) || (arches.length === 1 && arches[0] === 'amd64');
    if (archFilter === 'fits' && !_profileFitsCluster(p, caps)) return false;
    if (archFilter === 'arm64' && (needsAmd64 || !(arches.includes('arm64') || arches.includes('any')))) return false;
    if (archFilter === 'amd64' && !needsAmd64) return false;
    if (ramFilter !== 'all') {
      const minRam = Number(p.min_ram_mb || p.total_min_ram_mb || 0);
      const lim = Number(ramFilter);
      if (lim === 2049) { if (minRam <= 2048) return false; }
      else if (minRam > lim) return false;
    }
    if (words.length) {
      const hay = [
        p.name, p.description, p.category, p.mode, p.hardware_notes,
        arches.join(' '),
        Array.isArray(p.tags) ? p.tags.join(' ') : '',
        Array.isArray(p.services) ? p.services.map(s => s.app).join(' ') : '',
      ].join(' ').toLowerCase();
      if (!words.every(w => hay.includes(w))) return false;
    }
    return true;
  };

  const baseMatches = appCatalogCache.filter(matchesNonCat);
  const catCounts = { all: baseMatches.length, custom: 0 };
  for (const p of baseMatches) {
    if (p.source === 'custom') catCounts.custom = (catCounts.custom || 0) + 1;
    const c = p.category || 'other';
    catCounts[c] = (catCounts[c] || 0) + 1;
  }
  const catBox = document.getElementById('apps-category-pills');
  if (catBox) {
    const catTotals = {};
    for (const p of appCatalogCache) catTotals[p.category || 'other'] = (catTotals[p.category || 'other'] || 0) + 1;
    for (const btn of catBox.querySelectorAll('button[data-cat]')) {
      const c = btn.dataset.cat;
      const base = _APP_CAT_BASE_LABELS[c] || c;
      const n = catCounts[c] || 0;
      btn.textContent = appCatalogCache.length ? (base + ' (' + n + ')') : base;
      // A category with no profiles at all (only "Other" today) stays out of the way.
      btn.hidden = Boolean(appCatalogCache.length) && c !== 'all' && c !== 'custom' && c !== activeAppCategory && !catTotals[c];
    }
  }

  const filtered = baseMatches.filter(p => {
    if (activeAppCategory === 'custom') return p.source === 'custom';
    if (activeAppCategory !== 'all') return (p.category || 'other') === activeAppCategory;
    return true;
  });
  if (words.length) {
    const nameScore = p => {
      const n = String(p.name || '').toLowerCase();
      return words.reduce((acc, w) => acc + (n === w ? -100 : (n.startsWith(w) ? -30 : (n.includes(w) ? -20 : 0))), 0);
    };
    filtered.sort((a, b) => nameScore(a) - nameScore(b) || String(a.name).localeCompare(String(b.name)));
  }
  if (cntEl) cntEl.textContent = filtered.length + ' of ' + appCatalogCache.length;
  if (!filtered.length) {
    grid.replaceChildren(emptyStateEl('🔎', 'No profiles match',
      'Try another word, category, or compatibility filter. In a terminal: pc apps search <words>',
      [['Clear filters', clearAppCatalogFilters, true]]));
    return;
  }
  const grouped = activeAppCategory === 'all' && activeAppCollection === 'all' && !words.length && kindFilter === 'all' && archFilter === 'all' && ramFilter === 'all';
  const roleRank = p => { const role = _appRole(p); return role ? role[1] : 9; };
  const catOf = p => p.source === 'custom' ? 'custom' : (p.category || 'other');
  const perCat = {};
  for (const p of filtered) perCat[catOf(p)] = (perCat[catOf(p)] || 0) + 1;
  const items = [];  // [category heading] or [profile, installed]
  let lastCat = null;
  for (const p of filtered.slice().sort((a, b) => grouped
      ? (catOrder(a) - catOrder(b) || roleRank(a) - roleRank(b) || String(a.name).localeCompare(String(b.name)))
      : (words.length ? 0 : (roleRank(a) - roleRank(b) || String(a.name).localeCompare(String(b.name)))))) {
    const cat = catOf(p);
    if (grouped && cat !== lastCat) {
      lastCat = cat;
      items.push([cat, perCat[cat]]);
    }
    items.push([p, deployedNames.has(String(p.name || ''))]);
  }
  const was = _catalogItems;
  if (_catalogLast && _catalogLast.parentNode === grid && was.length === items.length
      && items.every((it, i) => it[0] === was[i][0] && it[1] === was[i][1])) return;  // it is on the page already
  _catalogItems = items;
  const focused = grid.contains(document.activeElement) ? document.activeElement : null;
  // The first screens at once and the rest right after, so an old phone shows them without a long wait. Someone who
  // has scrolled down gets everything at once: a shorter page would throw them back up.
  const first = window.scrollY > window.innerHeight || (focused && focused.closest('.app-card')) ? items.length : CATALOG_FIRST;
  grid.replaceChildren(..._catalogNodes(items.slice(0, first)));
  _catalogLast = grid.lastChild;
  if (focused && focused.isConnected) focused.focus({ preventScroll: true });
  _addCatalogRest(grid, items, first);
}

const CATALOG_FIRST = 48;
const CATALOG_CHUNK = 80;
let _catalogItems = [];
let _catalogLast = null;  // the last card put on the page

function _catalogNodes(items) {
  return items.map(([p, extra]) => {
    if (typeof p === 'string') {
      const head = document.createElement('div');
      head.className = 'cat-head';
      const count = document.createElement('span');
      count.className = 'hint mono';
      count.textContent = String(extra);
      head.append((APP_CAT_ICONS[p] || '📦') + ' ' + (APP_CAT_LABELS[p] || p), count);
      return head;
    }
    const card = appCardEl(p, extra);
    card.classList.toggle('selected', p.name === activeAppDetail);
    return card;
  });
}

function _addCatalogRest(grid, items, from) {
  if (from >= items.length) return;
  afterPaint(() => {
    if (items !== _catalogItems || _catalogLast?.parentNode !== grid) return;  // another list or a message took its place
    grid.append(..._catalogNodes(items.slice(from, from + CATALOG_CHUNK)));
    _catalogLast = grid.lastChild;
    _addCatalogRest(grid, items, from + CATALOG_CHUNK);
  });
}

// The catalog tab was left a while ago: reopening it starts with the first cards again, not with all of them at once.
function trimAppCatalog() {
  const grid = document.getElementById('apps-catalog-grid');
  if (!_catalogLast || _catalogLast.parentNode !== grid || (_tabScroll.deploy || 0) > window.innerHeight) return;
  while (grid.children.length > CATALOG_FIRST) grid.lastChild.remove();
  _catalogLast = null;
}

let activeAppDetail = '';
let activeAppDetailOptIn = false;

const APP_CAT_ICONS = Object.assign(Object.fromEntries(APP_CATEGORIES.map(c => [c.id, c.icon])), { custom: '⭐' });
const APP_CAT_LABELS = Object.assign(Object.fromEntries(APP_CATEGORIES.map(c => [c.id, c.label])), { custom: 'Your profiles' });
const APP_CAT_ORDER = APP_CATEGORIES.map(c => c.id).concat(['custom']);

function catOrder(p) {
  const c = p.source === 'custom' ? 'custom' : (p.category || 'other');
  const i = APP_CAT_ORDER.indexOf(c);
  return i < 0 ? 99 : i;
}

// Friendly empty state: big icon, a title, one line of help and optional buttons ([label, onclick fn]).
function emptyStateEl(icon, title, text, buttons) {
  const box = document.createElement('div');
  box.className = 'empty-state';
  const ic = document.createElement('div');
  ic.className = 'empty-icon';
  ic.textContent = icon;
  const h = document.createElement('div');
  h.className = 'empty-title';
  h.textContent = title;
  const p = document.createElement('p');
  p.className = 'hint';
  p.textContent = text;
  box.append(ic, h, p);
  if (Array.isArray(buttons) && buttons.length) {
    const row = document.createElement('div');
    row.className = 'row';
    row.style.justifyContent = 'center';
    for (const [label, fn, primary] of buttons) {
      const b = document.createElement('button');
      b.className = 'small' + (primary ? ' primary' : '');
      b.textContent = label;
      b.addEventListener('click', fn);
      row.appendChild(b);
    }
    box.appendChild(row);
  }
  return box;
}

function emptyStateHtml(icon, title, text, buttonHtml) {
  return '<div class="empty-state"><div class="empty-icon">' + esc(icon) + '</div><div class="empty-title">' + esc(title)
    + '</div><p class="hint">' + esc(text) + '</p>' + (buttonHtml ? '<div class="row" style="justify-content:center;">' + buttonHtml + '</div>' : '') + '</div>';
}

function _detailRow(dl, label, value) {
  if (value === null || value === undefined || value === '') return;
  const dt = document.createElement('dt');
  dt.textContent = label;
  const dd = document.createElement('dd');
  if (value instanceof Node) dd.appendChild(value); else dd.textContent = String(value);
  dl.appendChild(dt);
  dl.appendChild(dd);
}

function renderAppDetail(info) {
  const body = document.getElementById('app-detail-body');
  if (!body) return;
  body.className = '';
  body.replaceChildren();
  const p = appCatalogCache.find(x => x.name === info.name) || {};
  if (info.description) {
    const d = document.createElement('p');
    d.style.margin = '0 0 4px';
    d.textContent = info.description;
    body.appendChild(d);
  }
  if (info.hardware_notes) {
    const hw = document.createElement('p');
    hw.className = 'hint';
    hw.style.margin = '0 0 4px';
    hw.textContent = 'Hardware: ' + p.hardware_notes;
    if (!p.hardware_notes) hw.textContent = 'Hardware: ' + info.hardware_notes;
    body.appendChild(hw);
  }
  const dl = document.createElement('dl');
  _detailRow(dl, 'Type', info.kind + ' · ' + info.category_label);
  const needsAmd64 = Boolean(info.requires_amd64 || p.requires_amd64);
  const rawArches = Array.isArray(info.arches) ? info.arches : (Array.isArray(p.arches) ? p.arches : null);
  const arches = _profileArches(info.arches ? info : p);
  const archDesc = (rawArches && rawArches.length === 0 && needsAmd64)
    ? 'Mixed architectures (needs at least one amd64 PC worker)'
    : ((needsAmd64 || (arches.length === 1 && arches[0] === 'amd64'))
      ? 'PC only (amd64 / x86_64 — needs a PC/mini-PC worker, not ARM phones)'
      : (arches.includes('arm64') && arches.includes('amd64')
        ? 'Phones (ARM64) & PC (amd64)'
        : (arches.includes('any') ? 'Any architecture' : arches.map(a => a.toUpperCase()).join(', '))));
  _detailRow(dl, 'Architecture', archDesc);
  if (info.kind === 'stack') {
    const ul = document.createElement('ul');
    ul.className = 'plain-list';
    ul.style.margin = '0';
    for (const m of (info.services || [])) {
      const li = document.createElement('li');
      const ports = (m.ports || []).map(pt => String(pt.proto || 'tcp').toUpperCase() + ' ' + pt.expose).join(', ');
      li.textContent = m.app + (m.error ? (': ' + m.error) : ('  (' + ((m.tiers || []).map(t => 'T' + t).join('/') || '-') + (ports ? ', ' + ports : '') + ')'));
      ul.appendChild(li);
    }
    _detailRow(dl, 'Services', ul);
    if (info.same_node) _detailRow(dl, 'Placement', 'All apps on one device');
    if (info.spread) _detailRow(dl, 'Placement', 'Each app on another phone, as far as there are enough');
  } else {
    _detailRow(dl, 'Runs on', (info.tiers || []).map(t => t.label + (t.preferred ? '' : ' (fallback)') + ': ' + t.detail).join('\n') || 'no tier adapters');
    let needs = (info.min_ram_mb || 0) + ' MB RAM';
    if (info.max_ram_mb) needs += ' (capped at ' + info.max_ram_mb + ' MB)';
    if (info.max_cpus) needs += ', up to ' + info.max_cpus + ' CPU';
    if (info.thermal_pausable) needs += '; pauses when the phone is too hot';
    _detailRow(dl, 'Needs', needs);
    _detailRow(dl, 'Ports', (info.ports || []).map(pt => String(pt.proto || 'tcp').toUpperCase() + ' ' + pt.expose + (pt.allow_from && pt.allow_from.length ? ' (only from ' + pt.allow_from.join(', ') + ')' : '')).join(', ') || 'none');
    if (info.persistent_dir) _detailRow(dl, 'Data folder', '~/phonecluster/docker-data/' + info.persistent_dir + '/');
  }
  const tags = Array.isArray(info.tags) && info.tags.length ? info.tags : (Array.isArray(p.tags) ? p.tags : []);
  if (tags.length) {
    const tagBox = document.createElement('div');
    tagBox.className = 'app-badges';
    tags.slice(0, 10).forEach(t => tagBox.appendChild(_mkPill(t, 'neutral')));
    _detailRow(dl, 'Tags', tagBox);
  }
  const creds = Array.isArray(info.credentials) ? info.credentials : [];
  _detailRow(dl, 'Logins', creds.length
    ? creds.map(c => c.kind === 'username' ? (c.env + '=' + c.value) : (c.env + ' (generated)')).join(', ') + ' — see Logs & logins after deploying'
    : 'none generated');
  let unplaced = 0;
  const placement = Array.isArray(info.placement) ? info.placement : null;
  if (placement) {
    const ul = document.createElement('ul');
    ul.className = 'plain-list place-list';
    ul.style.margin = '0';
    for (const pl of placement) {
      const li = document.createElement('li');
      if (pl.error) {
        unplaced++;
        li.className = 'place-bad';
        li.textContent = '✗ ' + pl.app + ': no phone can run it right now';
        const det = document.createElement('details');
        const sum = document.createElement('summary');
        sum.textContent = 'Why';
        const why = document.createElement('div');
        why.className = 'hint';
        why.style.whiteSpace = 'pre-line';
        why.textContent = String(pl.error).replace(/^No eligible node found for '[^']*':\s*/, '').split('; ').join('\n');
        det.append(sum, why);
        li.appendChild(det);
      } else {
        li.className = 'place-ok';
        li.textContent = '✓ ' + pl.app + ' → ' + pl.node_id + ' (' + pl.adapter + ')';
      }
      ul.appendChild(li);
    }
    _detailRow(dl, 'Would run on', placement.length ? ul : 'no phones checked');
  }
  for (const dd of dl.querySelectorAll('dd')) if (!dd.querySelector('ul') && !dd.querySelector('.app-badges')) dd.style.whiteSpace = 'pre-line';
  body.appendChild(dl);
  if (_isBrowserGuiProfile(info.browser_gui ? info : p) || _isGamepadProfile(info.gamepad ? info : p)) {
    const callout = document.createElement('div');
    callout.className = 'app-callout';
    const isGp = _isGamepadProfile(info.gamepad ? info : p);
    callout.textContent = isGp
      ? '🎮 Browser Emulator (Selkies): Open the HTTP link on your LAN, or the HTTPS link for USB/Bluetooth gamepad & audio support (browsers require HTTPS for the Gamepad API).'
      : '🖥️ Browser Desktop (Selkies): Streams a full desktop app directly in your browser. Use the HTTP link on your LAN, or the HTTPS link for clipboard/audio features.';
    body.appendChild(callout);
  }
  if (unplaced) {
    const warn = document.createElement('div');
    warn.className = 'banner warn place-warn';
    warn.setAttribute('role', 'status');
    warn.textContent = placement.length > 1
      ? ('⚠ ' + unplaced + ' of ' + placement.length + ' services cannot be placed right now. Free up a phone (uncordon it, let it cool down, or bring it online) before deploying.')
      : '⚠ No phone can run this right now. Free up a phone (uncordon it, let it cool down, or bring it online) before deploying.';
    body.appendChild(warn);
  }
  const h = document.createElement('strong');
  h.textContent = 'What deploy will do';
  body.appendChild(h);
  const ol = document.createElement('ol');
  for (const step of (info.steps || [])) {
    const li = document.createElement('li');
    li.textContent = step;
    ol.appendChild(li);
  }
  body.appendChild(ol);
}

async function _fetchAppDetailInfo(name, nodeId) {
  const body = document.getElementById('app-detail-body');
  const btn = document.getElementById('btn-app-detail-deploy');
  const cli = document.getElementById('app-detail-cli');
  if (!body || !name) return;
  const seq = ++_appDetailReqSeq;
  const current = appRequestGuard();
  if (cli) cli.textContent = 'pc apps deploy ' + name + (nodeId ? (' --node ' + nodeId) : '');
  body.className = 'hint';
  body.textContent = 'Checking ports, logins and which phone it would run on...';
  try {
    const r = await apiFetch('/api/apps/info?name=' + encodeURIComponent(name) + (nodeId ? '&node_id=' + encodeURIComponent(nodeId) : ''), { timeoutMs: 15000 });
    if (seq !== _appDetailReqSeq || !current()) return;
    if (r.status === 401 || r.status === 429) {
      const b = await readJsonSafe(r);
      handleAuthFailure(r.status, b && b.retry_after_sec);
      return;
    }
    const d = await readJsonSafe(r);
    if (seq !== _appDetailReqSeq) return;
    if (!r.ok || !d || d.error) throw new Error((d && d.error) || ('HTTP ' + r.status));
    if (d.name !== activeAppDetail) return;
    if (btn) btn.textContent = d.kind === 'stack' ? 'Deploy stack now' : (d.kind === 'toolchain' ? 'Install toolchain now' : 'Deploy now');
    renderAppDetail(d);
  } catch (e) {
    if (seq !== _appDetailReqSeq) return;
    body.className = 'hint';
    body.textContent = 'Could not load details: ' + (e && e.message ? e.message : String(e));
  }
}

function onAppDeployNodeChange() {
  if (!activeAppDetail) return;
  const nodeSel = document.getElementById('app-deploy-node')?.value || '';
  _fetchAppDetailInfo(activeAppDetail, nodeSel);
}

async function openAppDetail(name) {
  const box = document.getElementById('app-detail');
  const title = document.getElementById('app-detail-title');
  const body = document.getElementById('app-detail-body');
  const result = document.getElementById('app-detail-result');
  const btn = document.getElementById('btn-app-detail-deploy');
  if (!box || !body) return;
  const wasClosed = box.hidden;
  const nextName = String(name || '');
  const switched = nextName !== activeAppDetail;
  if (wasClosed) _appDetailReturnFocus = document.activeElement;
  const p = appCatalogCache.find(x => x.name === nextName) || {};
  activeAppDetail = nextName;
  activeAppDetailOptIn = Boolean(p.opt_in);
  if (switched || wasClosed) {
    const nSel = document.getElementById('app-deploy-node');
    if (nSel) nSel.value = '';
    const envInp = document.getElementById('app-deploy-env');
    if (envInp) envInp.value = '';
    const allowInp = document.getElementById('app-deploy-allow-from');
    if (allowInp) allowInp.value = '';
    const expChk = document.getElementById('app-deploy-expose');
    if (expChk) expChk.checked = true;
  }
  if (title) title.textContent = activeAppDetail;
  showRadioDeployHint(activeAppDetail);
  if (btn) btn.textContent = appKind(p) === 'stack' ? 'Deploy stack now' : (appKind(p) === 'toolchain' ? 'Install toolchain now' : 'Deploy now');
  if (result) { result.style.display = 'none'; result.replaceChildren(); }
  box.hidden = false;
  const backdrop = document.getElementById('app-detail-backdrop');
  if (backdrop) backdrop.hidden = false;
  _syncModalBodyLock();
  for (const c of document.querySelectorAll('#apps-catalog-grid .app-card')) c.classList.toggle('selected', c.dataset.app === activeAppDetail);
  box.querySelector('button')?.focus();
  const nodeSel = document.getElementById('app-deploy-node')?.value || '';
  await _fetchAppDetailInfo(activeAppDetail, nodeSel);
}

function closeAppDetail() {
  _appDetailReqSeq++;
  const box = document.getElementById('app-detail');
  if (box) box.hidden = true;
  const backdrop = document.getElementById('app-detail-backdrop');
  if (backdrop) backdrop.hidden = true;
  activeAppDetail = '';
  _syncModalBodyLock();
  for (const c of document.querySelectorAll('#apps-catalog-grid .app-card')) c.classList.remove('selected');
  if (_appDetailReturnFocus && _appDetailReturnFocus.isConnected && typeof _appDetailReturnFocus.focus === 'function') {
    _appDetailReturnFocus.focus();
  }
  _appDetailReturnFocus = null;
}

function deployFromDetail(btnEl) {
  if (!activeAppDetail) return;
  deployCatalogApp(activeAppDetail, activeAppDetailOptIn, btnEl);
}

function showDeployResult(data, name) {
  const box = document.getElementById('app-detail-result');
  if (!box) return;
  const lines = [];
  const hostOf = () => (location && location.hostname) ? location.hostname : '<master>';
  const routes = entry => (Array.isArray(entry.ingress_routes) ? entry.ingress_routes : []).map(rt =>
    'Open: ' + String(rt.proto || 'tcp').toUpperCase() + ' ' + hostOf() + ':' + rt.listen_port + ' → ' + rt.target_node + ':' + rt.target_port);
  if (data.type === 'stack') {
    const svcs = Array.isArray(data.services) ? data.services : [];
    lines.push((data.ok ? 'Deployed' : 'Stopped') + ' stack ' + name + ': ' + svcs.filter(s => s && s.ok).length + '/' + svcs.length + ' services running.');
    for (const s of svcs) {
      if (!s) continue;
      lines.push('• ' + s.name + ' on ' + (s.node_id || '?') + (s.ok ? (s.shared ? ' (was already running)' : '') : (' — FAILED: ' + (s.error || 'error'))));
      for (const r of routes(s)) lines.push('    ' + r);
    }
  } else if (data.ok) {
    lines.push('Deployed ' + name + ' on ' + data.node_id + ' (' + data.adapter + ').');
    lines.push(...routes(data));
  } else {
    lines.push('Deploy failed: ' + (data.error || 'unknown error'));
  }
  const hasLogins = Boolean(data.generated_secrets && data.generated_secrets.length)
    || (Array.isArray(data.services) && data.services.some(s => s && s.generated_secrets && s.generated_secrets.length));
  if (hasLogins) lines.push('Logins: open "Logs & logins" and pick ' + name + ' (or run: pc apps credentials ' + name + ').');
  box.replaceChildren();
  const ok = data.type === 'stack' ? Boolean(data.ok) : Boolean(data.ok);
  box.className = 'check-item deploy-result ' + (ok ? 'ok' : 'bad');
  for (const line of lines) {
    const div = document.createElement('div');
    div.textContent = line;
    box.appendChild(div);
  }
  box.style.display = 'block';
  // Clickable links for the ports the Master now publishes (most catalog apps are web apps)
  const allRoutes = [].concat(Array.isArray(data.ingress_routes) ? data.ingress_routes : [],
    ...(Array.isArray(data.services) ? data.services.map(s => (s && Array.isArray(s.ingress_routes)) ? s.ingress_routes : []) : []));
  const pubRoutes = allRoutes.filter(rt => rt && safePort(rt.listen_port));
  if (ok && pubRoutes.length) {
    const links = document.createElement('div');
    links.className = 'row';
    links.style.margin = '8px 0 0';
    for (const rt of pubRoutes.slice(0, 6)) {
      const li = _portLinkInfo(rt);
      if (li.clickable) {
        const a = document.createElement('a');
        a.className = 'open-link';
        a.href = li.href;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.textContent = 'Open ' + li.label + ' ↗';
        links.appendChild(a);
      } else if (li.copyVal) {
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'copy-chip mono';
        chip.textContent = 'Copy ' + li.label + ' (' + li.copyVal + ')';
        chip.title = 'Click to copy connection address';
        chip.addEventListener('click', () => copyText(li.copyVal, 'Copied ' + li.copyVal));
        links.appendChild(chip);
      }
    }
    box.appendChild(links);
  }
  if (hasLogins && ok) showDeployLogins(name, box);
}

async function showDeployLogins(name, box, opts) {
  if (!getToken()) return;
  const current = appRequestGuard();
  const wrap = document.createElement('div');
  wrap.className = 'login-box';
  wrap.textContent = 'Loading the generated logins...';
  box.appendChild(wrap);
  try {
    const d = await authPost('/api/apps/credentials', { name });
    if (!current() || !wrap.isConnected) return;
    wrap.replaceChildren();
    const apps = (d && Array.isArray(d.apps)) ? d.apps : [];
    if (!apps.length) { wrap.textContent = String((d && (d.error || d.note)) || 'No generated logins.'); return; }
    if (!opts || opts.title !== false) {
      const title = document.createElement('strong');
      title.textContent = '🔑 Your logins (also under Logs & logins)';
      wrap.appendChild(title);
    }
    for (const a of apps) {
      for (const [k, v] of Object.entries(a.credentials || {})) {
        const row = document.createElement('div');
        row.className = 'login-row';
        const key = document.createElement('span');
        key.className = 'mono hint';
        key.textContent = (apps.length > 1 ? a.name + ' · ' : '') + k;
        const val = document.createElement('code');
        val.className = 'mono';
        val.textContent = String(v);
        const copy = document.createElement('button');
        copy.className = 'small ghost';
        copy.textContent = 'Copy';
        copy.addEventListener('click', () => copyText(String(v), 'Copied ' + k + '.'));
        row.append(key, val, copy);
        wrap.appendChild(row);
      }
    }
  } catch (e) {
    wrap.textContent = 'Could not load the logins: ' + (e && e.message ? e.message : String(e));
  }
}

async function loadAppCatalog() {
  const grid = document.getElementById('apps-catalog-grid');
  if (!grid) return;
  if (!getToken()) {
    grid.replaceChildren();
    const hint = document.createElement('p');
    hint.className = 'hint';
    hint.textContent = 'Log in (top of the page) to browse and deploy apps. In a terminal: pc apps';
    grid.appendChild(hint);
    return;
  }
  const current = appRequestGuard();
  try {
    const r = await apiFetch('/api/apps/catalog', { timeoutMs: 12000 });
    const text = await r.text().catch(() => '');
    if (!current()) return;
    const etag = r.headers.get('ETag') || '';
    if (r.ok && etag && etag === _catalogEtag && appCatalogCache.length) {
      renderAppCatalog();  // the same profiles; only what is installed may have changed
      return;
    }
    const d = parseJsonSafe(text);
    if (r.status === 401 || r.status === 429) {
      handleAuthFailure(r.status, d && d.retry_after_sec);
      return;
    }
    if (!r.ok || !d) {
      throw new Error((d && d.error) || ('HTTP ' + r.status));
    }
    appCatalogCache = Array.isArray(d.profiles) ? d.profiles : [];
    _catalogEtag = etag;
    renderAppCatalog();
  } catch (e) {
    if (!current()) return;
    grid.replaceChildren();
    const errDiv = document.createElement('div');
    errDiv.className = 'card';
    const errP = document.createElement('p');
    errP.className = 'hint';
    errP.textContent = 'Catalog error: ' + (e && e.message ? e.message : String(e));
    errDiv.appendChild(errP);
    grid.appendChild(errDiv);
  }
}

async function deployCatalogApp(name, isOptIn, btnEl) {
  if (isOptIn && !confirmAction('"' + name + '" runs continuous CPU compute (thermal auto-pause enabled). Deploy now?')) return;
  let envObj = {};
  try {
    envObj = parseEnvOverridesInput(document.getElementById('app-deploy-env')?.value || '');
  } catch (e) {
    showToast(e.message, 'warn');
    return;
  }
  const nodeId = document.getElementById('app-deploy-node')?.value || '';
  const expose = Boolean(document.getElementById('app-deploy-expose')?.checked);
  const rawAllow = (document.getElementById('app-deploy-allow-from')?.value || '').trim();
  const allowFrom = rawAllow ? rawAllow.split(',').map(s => s.trim()).filter(Boolean) : undefined;
  const origLabel = btnEl ? btnEl.textContent : '';
  await withBusyAction('deploy-app:' + name, null, '', async () => {
    if (btnEl) { btnEl.disabled = true; btnEl.textContent = 'Deploying...'; }
    try {
      showToast('Deploying "' + name + '"...', 'neutral');
      const payload = { name, node_id: nodeId, env: envObj, expose };
      if (allowFrom && allowFrom.length) payload.allow_from = allowFrom;
      const data = await authPost('/api/apps/deploy', payload);
      if (activeAppDetail === name && data && typeof data === 'object') showDeployResult(data, name);
      if (data.error || !data.ok) {
        let detail = data.error || '';
        if (!detail && Array.isArray(data.services)) {
          const failedStep = data.services.find(s => s && !s.ok);
          if (failedStep) detail = (failedStep.name ? (failedStep.name + ': ') : '') + (failedStep.error || 'step failed');
        }
        showToast('Deploy failed: ' + (detail || 'see details'), 'bad');
        return;
      }
      const where = data.type === 'stack'
        ? ((data.services || []).length + ' stack services')
        : (data.node_id + ' via ' + data.adapter);
      const warns = [];
      if (Array.isArray(data.warnings)) warns.push(...data.warnings);
      if (Array.isArray(data.services)) {
        for (const s of data.services) {
          if (s && Array.isArray(s.warnings)) warns.push(...s.warnings);
        }
      }
      const hasLogins = Boolean(data.generated_secrets && data.generated_secrets.length)
        || (Array.isArray(data.services) && data.services.some(s => s && s.generated_secrets && s.generated_secrets.length));
      const loginHint = hasLogins ? ' Generated logins: see Logs & logins.' : '';
      if (warns.length) {
        showToast('Deployed "' + name + '" on ' + where + ' (warning: ' + warns[0] + ')' + loginHint, 'warn');
      } else {
        showToast('Deployed "' + name + '" on ' + where + '!' + loginHint, 'ok');
      }
      loadDeployedServices();
      loadIngressRoutes();
      refreshLive({ fresh: true });
    } finally {
      if (btnEl) { btnEl.disabled = false; btnEl.textContent = origLabel; }
    }
  });
}

function _relAge(ts, now) {
  if (!ts) return 'never';
  const s = Math.max(0, Number(now) - Number(ts));
  if (s < 90) return Math.round(s) + 's ago';
  if (s < 5400) return Math.round(s / 60) + ' min ago';
  if (s < 172800) return Math.round(s / 3600) + ' h ago';
  return Math.round(s / 86400) + ' days ago';
}

function _relSize(n) {
  n = Number(n || 0);
  if (!n) return '-';
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : String(n)) + ' ' + u[i];
}

const _REL_TONE = { ok: 'ok', unverified: 'warn', pending: 'neutral', retrying: 'warn', stale: 'bad', failing: 'bad', off: 'neutral' };
const _REL_MODE = { auto: 'moves automatically', manual: 'alert + restore offer', auto_restore: 'auto-restores from backup', pinned: 'pinned, stays down' };

function renderReliabilityPanel(data) {
  _relData = data;
  const b = (data && data.backups) || {};
  const f = (data && data.failover) || {};
  const now = Number(b.now || f.now || Date.now() / 1000);
  const jobs = {};
  (Array.isArray(data && data.jobs) ? data.jobs : []).forEach(j => { if (j && j.app) jobs[j.app] = j; });
  const chips = document.getElementById('reliability-chips');
  if (chips) {
    chips.replaceChildren();
    chips.appendChild(_usbhPill(b.enabled ? 'ok' : 'neutral', 'Scheduled backups: ' + (b.enabled ? 'on' : 'off')));
    chips.appendChild(_usbhPill(f.enabled ? 'ok' : 'neutral', 'Automatic failover: ' + (f.enabled ? 'on' : 'off')));
    Object.entries(f.nodes || {}).forEach(([nid, info]) => {
      const st = String((info && info.state) || 'unknown');
      const tone = st === 'online' ? 'ok' : (st === 'down' ? 'bad' : (st === 'unknown' ? 'neutral' : 'warn'));
      let label = nid + ': ' + ({ online: 'online', suspect: 'missing polls', down: 'DOWN', unhealthy: 'health unavailable', recovering: 'back, settling', unknown: 'not seen yet' }[st] || st);
      if (st === 'suspect' && info.failover_in_sec !== undefined) label += ' (acts in ' + info.failover_in_sec + 's)';
      chips.appendChild(_usbhPill(tone, label));
    });
    [b.policy_error, f.policy_error].filter(Boolean).forEach(err => chips.appendChild(_usbhPill('bad', 'Settings problem: ' + err)));
  }
  const wrap = document.getElementById('reliability-backups');
  if (wrap) {
    wrap.replaceChildren();
    const rows = Array.isArray(b.apps) ? b.apps : [];
    if (!rows.length) {
      wrap.textContent = 'No deployed apps yet.';
    } else {
      const box = _usbhEl('div');
      box.style.overflowX = 'auto';
      const table = _usbhEl('table', 'svc-table rel-table');
      const thead = _usbhEl('thead');
      const hr = _usbhEl('tr');
      const heads = ['App', 'Phone', 'Backup state', 'Last backup', 'Size', 'Verified copy', 'If its phone dies', ''];
      heads.forEach(h => hr.appendChild(_usbhEl('th', '', h)));
      thead.appendChild(hr);
      table.appendChild(thead);
      const tb = _usbhEl('tbody');
      const modes = f.app_modes || {};
      rows.forEach(r => {
        const tr = _usbhEl('tr');
        tr.appendChild(_usbhEl('td', 'mono', r.app));
        const nodeTd = _usbhEl('td');
        if (r.node_id) {
          const nb = _usbhEl('button', 'linklike mono', r.node_id);
          nb.type = 'button';
          nb.onclick = () => openPhonePage(r.node_id);
          nodeTd.appendChild(nb);
        } else {
          nodeTd.textContent = '-';
        }
        tr.appendChild(nodeTd);
        const stTd = _usbhEl('td');
        // An explicit null means that an older verification no longer qualifies for restore.
        const verified = 'usable_verified_at' in r ? r.usable_verified_at : r.last_verified_ok_at;
        let health = r.health;
        if (health === 'ok' && (r.last_error || r.last_verify_ok === false)) health = 'failing';
        if (health === 'ok' && !verified) health = 'unverified';
        stTd.appendChild(_usbhPill(_REL_TONE[health] || 'neutral', String(health || '').toUpperCase()));
        if (r.last_error) stTd.appendChild(_usbhEl('div', 'hint', String(r.last_error)));
        if (r.last_verify_ok === false && r.last_verify_error) {
          stTd.appendChild(_usbhEl('div', 'hint', 'Check failed: ' + r.last_verify_error));
        }
        tr.appendChild(stTd);
        tr.appendChild(_usbhEl('td', '', _relAge(r.last_success_at, now)));
        tr.appendChild(_usbhEl('td', '', _relSize(r.last_size_bytes)));
        const verTd = _usbhEl('td', '', verified ? _relAge(verified, now) : 'None');
        const ct = r.last_container_test || null;
        if (r.container_test && ct && ct.result) {
          verTd.appendChild(document.createTextNode(' '));
          const ctPill = _usbhPill(ct.result === 'passed' ? 'ok' : (ct.result === 'failed' ? 'bad' : 'neutral'),
            ct.result === 'passed' ? 'container ok' : (ct.result === 'failed' ? 'container failed' : 'container skipped'));
          ctPill.title = String(ct.detail || '');
          verTd.appendChild(ctPill);
        }
        tr.appendChild(verTd);
        const needsFence = Array.isArray(f.needs_fencing) && f.needs_fencing.includes(r.app);
        const modeTd = _usbhEl('td', '', needsFence ? 'alert + restore offer' : (_REL_MODE[modes[r.app]] || '-'));
        if (needsFence) modeTd.title = 'Automatic restore needs "fencing": "operator" in this app\'s failover settings';
        tr.appendChild(modeTd);
        const act = _usbhEl('td', 'svc-actions');
        const job = jobs[r.app];
        if (job && job.state === 'running') {
          act.appendChild(_usbhPill('warn', ({ backup: 'Backing up…', verify: 'Checking…', restore: 'Restoring…', upgrade: 'Upgrading…', rollback: 'Going back…' }[job.kind] || 'Working…')));
        } else {
          if (r.deployed && r.health !== 'off') {
            const bBtn = _usbhEl('button', 'small', 'Back up now');
            bBtn.title = 'Back up ' + r.app + ' from ' + (r.node_id || 'its phone') + ' now';
            bBtn.addEventListener('click', () => startReliabilityAction('/api/backup/run', { app: r.app }, 'Backup of ' + r.app + ' started'));
            act.appendChild(bBtn);
          }
          if (r.archives) {
            const vBtn = _usbhEl('button', 'small', 'Check');
            vBtn.title = 'Test-restore the newest backup of ' + r.app + ' into a throwaway folder';
            vBtn.addEventListener('click', () => startReliabilityAction('/api/backup/verify', { app: r.app }, 'Checking the newest backup of ' + r.app));
            act.appendChild(vBtn);
          }
          if (job && job.state === 'failed') {
            const fail = _usbhPill('bad', 'Last ' + job.kind + ' failed');
            fail.title = job.error || '';
            act.appendChild(fail);
          }
        }
        if (r.archives || r.health !== 'off') {
          const sBtn = _usbhEl('button', 'small', 'See backups');
          sBtn.title = 'Which backups of ' + r.app + ' exist and which can be restored';
          sBtn.dataset.relKey = 'copies:' + r.app;
          sBtn.addEventListener('click', () => openBackupDialog('copies', r.app));
          act.appendChild(sBtn);
        }
        tr.appendChild(act);
        Array.from(tr.children).forEach((td, i) => { if (i && heads[i]) td.dataset.label = heads[i]; });
        tb.appendChild(tr);
      });
      table.appendChild(tb);
      box.appendChild(table);
      wrap.appendChild(box);
    }
  }
  const waiting = document.getElementById('reliability-waiting');
  if (waiting) {
    waiting.replaceChildren();
    (f.pending || []).forEach(p => {
      const line = _usbhEl('p', 'hint');
      if (p.uncertain_target) {
        line.appendChild(_usbhPill('bad', 'CHECK BOTH COPIES'));
        line.appendChild(document.createTextNode(' ' + p.app + ' on ' + p.from_node + ' and ' +
          p.uncertain_target + '. The destination is unconfirmed. Automatic retries are paused. '));
        const cBtn = _usbhEl('button', 'small', 'Check both copies…');
        cBtn.dataset.relKey = 'incident:' + p.app;
        cBtn.addEventListener('click', () => openBackupDialog('incident', p.app));
        line.appendChild(cBtn);
        waiting.appendChild(line);
        return;
      }
      line.appendChild(_usbhPill('bad', 'WAITING'));
      const cmd = p.backup_snapshot_id
        ? ' Restore on another phone: pc failover restore ' + p.app + ' --to ' + (p.suggested_node || '<node>') + ' (backup ' + _relAge(p.backup_created_at, now) + '; newer changes are lost)'
        : ' No verified backup; it returns with ' + p.from_node + '.';
      line.appendChild(document.createTextNode(' ' + p.app + ' is down with ' + p.from_node + '.' + cmd));
      const job = jobs[p.app];
      if (job && job.state === 'running') {
        line.appendChild(document.createTextNode(' '));
        line.appendChild(_usbhPill('warn', 'Restoring…'));
      } else if (p.backup_snapshot_id || p.stateless) {
        const target = p.suggested_node || '';
        const rBtn = _usbhEl('button', 'small', target ? 'Restore on ' + target + '…' : 'Restore elsewhere…');
        rBtn.style.marginLeft = '6px';
        if (!(data && data.can_restore)) {
          rBtn.disabled = true;
          rBtn.title = 'Restoring from the dashboard needs dashboard login: pc dashboard-login on';
        }
        rBtn.addEventListener('click', () => restoreFromDashboard(p, target, now));
        line.appendChild(rBtn);
      }
      waiting.appendChild(line);
    });
    (f.stale_copies || []).forEach(c => {
      const line = _usbhEl('p', 'hint');
      line.appendChild(_usbhPill('warn', 'OLD COPY'));
      line.appendChild(document.createTextNode(' ' + c.app + ' on ' + c.node_id + (c.stopped ? ' was stopped; remove it once checked.' : ' will be stopped when that phone returns.')));
      waiting.appendChild(line);
    });
  }
  const evWrap = document.getElementById('reliability-events');
  if (evWrap) {
    evWrap.replaceChildren();
    const evs = Array.isArray(f.events) ? f.events.slice(0, 8) : [];
    if (evs.length) {
      evWrap.appendChild(_usbhEl('h3', '', 'Recent failover events'));
      const ul = _usbhEl('ul', 'hint');
      evs.forEach(ev => {
        const when = new Date(Number(ev.at) * 1000).toLocaleString();
        ul.appendChild(_usbhEl('li', '', when + ' - ' + ev.message));
      });
      evWrap.appendChild(ul);
    }
  }
  renderOffsiteLine();
  if (_relDialog && _relDialog.kind === 'copies') {
    const busy = _copiesBusy(_relDialog.app);
    if (_relDialog.wasBusy && !busy) loadCopies(); else renderCopies();
    _relDialog.wasBusy = Boolean(busy);
  }
}

let _relData = null;         // the last answer of /api/reliability
let _relDialog = null;       // the open dialog: the backups of one app, or its interrupted move
let _relReturnFocus = null;
let _relReturnKey = '';
const _LOGIN_NEEDED = 'This needs dashboard login. Turn it on with: pc dashboard-login on';

function _offsite() {
  const o = _relData && _relData.offsite;
  return o && o.configured ? o : null;
}

function renderOffsiteLine() {
  const wrap = document.getElementById('reliability-offsite');
  if (!wrap) return;
  const now = Number((_relData && _relData.backups && _relData.backups.now) || Date.now() / 1000);
  const o = _offsite();
  const frag = document.createDocumentFragment();
  const line = _usbhEl('div', 'row');
  line.style.margin = '0';
  const btn = (label, fn, key) => {
    const b = _usbhEl('button', 'small', label);
    b.dataset.key = key;
    b.onclick = fn;
    line.appendChild(b);
    return b;
  };
  if (!o) {
    line.appendChild(_usbhPill('neutral', 'No offsite copies'));
    line.appendChild(_usbhEl('span', 'hint', 'All backups are on the Master. A copy in another place also survives fire, theft and a broken Master. Set it up on the Master with pc backup offsite config'));
    btn('Copy command', () => copyText('pc backup offsite config', 'Copied: pc backup offsite config'), 'off-cmd');
    frag.appendChild(line);
    patchInto(wrap, frag);
    return;
  }
  const stale = Object.entries(o.apps || {}).filter(([, a]) => a && a.stale).map(([name]) => name);
  const problems = [
    o.policy_error && 'Settings problem: ' + o.policy_error,
    o.last_error && 'Last copy failed: ' + o.last_error,
    stale.length && 'Offsite copy too old: ' + stale.join(', '),
    o.key_saved === false && 'Keep a copy of the backup key somewhere else too. Without it nobody can open the offsite copies if the Master is lost.',
  ].filter(Boolean);
  const target = o.target || {};
  line.appendChild(_usbhPill(problems.length ? 'warn' : (o.enabled === false ? 'neutral' : 'ok'),
    o.enabled === false ? 'Offsite copies: off' : 'Offsite copies'));
  line.appendChild(_usbhEl('span', '', (target.label || target.type || 'Offsite') + ', last copy ' + _relAge(o.last_push_at, now)));
  if (o.running) {
    line.appendChild(_usbhPill('warn', 'Copying…'));
  } else {
    const all = btn('Copy all offsite now', () => startReliabilityAction('/api/backup/offsite/push', {}, 'Copying all backups offsite'), 'off-all');
    const test = btn('Test', () => testOffsite(), 'off-test');
    test.title = 'Check that the Master can write to, read from and clean up at the offsite place';
    if (!_relData.can_restore) {
      all.disabled = test.disabled = true;
      line.appendChild(_usbhEl('span', 'hint', _LOGIN_NEEDED));
    }
  }
  frag.appendChild(line);
  problems.forEach(text => frag.appendChild(_usbhEl('p', 'hint', text)));
  patchInto(wrap, frag);
}

async function testOffsite() {
  const current = appRequestGuard();
  const show = nodes => document.getElementById('offsite-test-result')?.replaceChildren(...nodes);
  await withBusyAction('offsite-test', null, '', async () => {
    show([_usbhEl('p', '', 'Testing. This can take half a minute…')]);
    const res = await authPost('/api/backup/offsite/test', {});
    if (!current()) return;
    const head = _usbhEl('p');
    head.appendChild(_usbhPill(res.ok && !res.error ? 'ok' : 'bad', res.ok && !res.error ? 'Test passed' : 'Test failed'));
    if (res.error) head.appendChild(document.createTextNode(' ' + res.error));
    const steps = _usbhEl('ul');
    (Array.isArray(res.steps) ? res.steps : []).forEach(st => {
      const text = typeof st === 'object' && st
        ? [st.name || st.step || st.label, st.detail || st.error || (st.ok === false ? 'failed' : (st.ok ? 'ok' : ''))].filter(Boolean).join(': ')
        : String(st);
      steps.appendChild(_usbhEl('li', '', text));
    });
    show(steps.childNodes.length ? [head, steps] : [head]);
  });
}

function openBackupDialog(kind, app) {
  const modal = document.getElementById('backup-modal');
  if (!modal || !getToken()) return;
  _relReturnFocus = document.activeElement;
  _relReturnKey = (_relReturnFocus && _relReturnFocus.dataset && _relReturnFocus.dataset.relKey) || kind + ':' + app;
  _relDialog = { kind, app: String(app), busy: false, error: '' };
  document.getElementById('backup-title').textContent = kind === 'incident' ? 'Check both copies of ' + app : 'Backups of ' + app;
  modal.hidden = false;
  _syncModalBodyLock();
  modal.querySelector('.modal-card').scrollTop = 0;
  document.getElementById('backup-close').focus();
  if (kind === 'incident') inspectIncident(); else loadCopies();
}

function closeBackupDialog() {
  const modal = document.getElementById('backup-modal');
  if (!modal || !_relDialog) return;
  _relDialog = null;
  modal.hidden = true;
  document.getElementById('backup-title').textContent = 'Backups';
  document.getElementById('backup-body').replaceChildren();
  _syncModalBodyLock();
  // The table may have been drawn again behind the dialog, or the button is on a tab that is not shown now.
  const back = _relReturnFocus && _relReturnFocus.isConnected && _relReturnFocus.offsetParent ? _relReturnFocus
    : Array.from(document.querySelectorAll('#reliability-card [data-rel-key]')).find(el => el.dataset.relKey === _relReturnKey);
  _relReturnFocus = null;
  if (back && back.focus) back.focus({ preventScroll: true });
}

/* The backups of one app */
const _COPY_STATE = {
  ready: ['ok', 'Checked, can be restored', ''],
  unchecked: ['warn', 'Not checked yet', ''],
  failed: ['bad', 'Check failed', 'It cannot be restored.'],
  earlier: ['neutral', 'From an earlier installation', 'The app was installed again since, or this copy is from an older PhoneCluster. Failover does not use it.'],
  unusable: ['bad', 'Cannot be restored', 'It is not certain that this copy is complete.'],
  missing: ['bad', 'File missing or damaged', 'The file on the Master is gone or has a different size.'],
};

function _copiesBusy(app) {
  const job = ((_relData && _relData.jobs) || []).find(j => j && j.app === app);
  if (job && job.state === 'running') return { backup: 'Backing up…', verify: 'Checking…', restore: 'Restoring…', upgrade: 'Upgrading…', rollback: 'Going back…' }[job.kind] || 'Working…';
  const o = _offsite();
  return o && o.running ? 'Copying offsite…' : '';
}

async function loadCopies() {
  const dlg = _relDialog;
  if (!dlg || dlg.kind !== 'copies') return;
  const current = appRequestGuard();
  const seq = dlg.seq = (dlg.seq || 0) + 1;
  renderCopies();
  let data = null;
  let error = '';
  try {
    const r = await apiFetch('/api/backup/snapshots?app=' + encodeURIComponent(dlg.app), { timeoutMs: 12000 });
    const d = await readJsonSafe(r);
    if (!current() || _relDialog !== dlg || seq !== dlg.seq) return;
    if (r.status === 401 || r.status === 429) { handleAuthFailure(r.status, d && d.retry_after_sec); return; }
    if (r.ok && d && Array.isArray(d.snapshots)) data = d;
    else error = (d && d.error) || 'Could not load the backups (HTTP ' + r.status + ')';
  } catch (_e) {
    if (!current() || _relDialog !== dlg || seq !== dlg.seq) return;
    error = 'The Master did not answer.';
  }
  dlg.data = data;
  dlg.error = error;
  renderCopies();
}

function renderCopies() {
  const dlg = _relDialog;
  const body = document.getElementById('backup-body');
  if (!dlg || dlg.kind !== 'copies' || !body) return;
  const app = dlg.app;
  const d = dlg.data;
  const frag = document.createDocumentFragment();
  const button = (parent, label, key, fn) => {
    const b = _usbhEl('button', 'small', label);
    b.dataset.key = key;
    b.onclick = fn;
    parent.appendChild(b);
    return b;
  };
  if (dlg.error) {
    const p = _usbhEl('p');
    p.appendChild(_usbhPill('bad', 'Cannot show the backups'));
    p.appendChild(document.createTextNode(' ' + dlg.error));
    frag.appendChild(p);
    button(frag, 'Try again', 'retry', () => { dlg.error = ''; loadCopies(); });
  } else if (!d) {
    frag.appendChild(_usbhEl('p', 'hint', 'Loading…'));
  } else {
    const o = _offsite();
    const now = Number(d.now);
    const newest = d.snapshots[0];
    let intro = d.deployed ? app + ' runs on ' + d.node_id + '. ' : app + ' is not installed now. ';
    if (newest && Number(d.last_success_at) > Number(newest.created_at)) {
      intro += 'Last backup run ' + _relAge(d.last_success_at, now) + ': nothing had changed since the newest copy.';
    } else if (newest) {
      intro += 'Newest copy ' + _relAge(newest.created_at, now) + '.';
    }
    frag.appendChild(_usbhEl('p', 'hint', intro));
    const acts = _usbhEl('div', 'row');
    acts.dataset.key = 'acts';
    const busy = _copiesBusy(app);
    const start = (url, msg) => { dlg.wasBusy = true; startReliabilityAction(url, { app }, msg); };
    if (busy) {
      acts.appendChild(_usbhPill('warn', busy));
    } else {
      if (d.deployed) button(acts, 'Back up now', 'backup', () => start('/api/backup/run', 'Backup of ' + app + ' started'));
      if (newest && d.deployed) button(acts, 'Check newest', 'check', () => start('/api/backup/verify', 'Checking the newest backup of ' + app))
        .title = 'Test-restore the newest backup into a throwaway folder';
      if (newest && o) {
        button(acts, 'Copy offsite', 'offsite', () => start('/api/backup/offsite/push', 'Copying the backups of ' + app + ' offsite'))
          .disabled = !_relData.can_restore;
        if (!_relData.can_restore) acts.appendChild(_usbhEl('span', 'hint', 'Copy offsite: ' + _LOGIN_NEEDED));
      }
    }
    frag.appendChild(acts);
    const job = ((_relData && _relData.jobs) || []).find(j => j && j.app === app);
    if (job && job.state === 'failed') {
      frag.appendChild(_usbhEl('p', 'hint', 'Last ' + ({ verify: 'check', restore: 'restore', upgrade: 'upgrade', rollback: 'return to the previous version' }[job.kind] || 'backup') + ' failed: ' + (job.error || 'unknown reason')));
    }
    const off = o && o.apps && o.apps[app];
    if (off && off.stale) frag.appendChild(_usbhEl('p', 'hint', 'The offsite copy is too old: ' + _relAge(off.last_synced_at, now) + '.'));
    if (!newest) {
      frag.appendChild(_usbhEl('p', '', 'There are no backups of ' + app + ' yet.'));
    } else {
      const list = _usbhEl('ul', 'copy-list');
      d.snapshots.forEach((c, i) => {
        const [tone, label, why] = _COPY_STATE[c.state] || ['neutral', String(c.state), ''];
        const when = new Date(Number(c.created_at) * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
        const li = _usbhEl('li');
        li.dataset.key = 'copy-' + i + c.snapshot_id;
        const head = _usbhEl('div', 'row');
        head.style.justifyContent = 'space-between';
        head.appendChild(_usbhEl('strong', '', when));
        head.appendChild(_usbhPill(tone, label));
        li.appendChild(head);
        const facts = [_relAge(c.created_at, now), _relSize(c.size_bytes), 'from ' + c.node_id, c.encrypted ? 'encrypted' : 'not encrypted'];
        if (c.offsite_synced_at) facts.push('copied offsite ' + _relAge(c.offsite_synced_at, now));
        else if (o) facts.push('not offsite yet');
        li.appendChild(_usbhEl('div', 'hint', facts.join(' · ')));
        const notes = [c.check_error && c.check_error.replace(/\.$/, '') + '.', why];
        if (!i && d.deployed) {  // what to do is worth saying once, for the copy that counts
          if (c.state === 'unchecked') notes.push('Press “Check newest” to test it.');
          else if (c.state !== 'ready') notes.push('Make a new backup.');
        }
        if (notes.some(Boolean)) li.appendChild(_usbhEl('div', 'hint', notes.filter(Boolean).join(' ')));
        const id = _usbhEl('button', 'linklike', 'Copy ID');
        id.style.fontSize = '0.82rem';
        id.setAttribute('aria-label', 'Copy the ID of the backup from ' + when);
        id.title = 'For pc failover restore ' + app + ' --snapshot <ID>';
        id.onclick = () => copyText(c.snapshot_id, 'Copied the backup ID');
        li.appendChild(id);
        list.appendChild(li);
      });
      frag.appendChild(list);
    }
  }
  patchInto(body, frag);
  const modal = document.getElementById('backup-modal');
  if (_activeTopModal() === modal && !modal.contains(document.activeElement)) document.getElementById('backup-close').focus({ preventScroll: true });
}

/* An interrupted move: look first (nothing changes), then confirm exactly what was shown */
async function inspectIncident() {
  const dlg = _relDialog;
  if (!dlg || dlg.kind !== 'incident' || dlg.busy) return;
  const current = appRequestGuard();
  Object.assign(dlg, { busy: true, step: 1, result: null });
  renderIncident();
  await loadReliabilityPanel();
  if (!current() || _relDialog !== dlg) return;
  dlg.incident = (((_relData || {}).failover || {}).pending || []).find(p => p && p.app === dlg.app && p.uncertain_target) || null;
  dlg.error = '';
  if (_relData && !dlg.incident) {
    dlg.gone = true;
  } else if (_relData && !_relData.can_restore) {
    dlg.error = _LOGIN_NEEDED;
  } else {
    const res = await authPost('/api/failover/reconcile', { app: dlg.app, confirm: false });
    if (!current() || _relDialog !== dlg) return;
    if (res.error || !res.operation_id) dlg.error = res.error || 'Unexpected answer from the Master.';
    else dlg.result = res;
  }
  dlg.busy = false;
  renderIncident();
}

async function confirmIncident(shown) {
  const dlg = _relDialog;
  if (!dlg || dlg.busy || dlg.result !== shown) return;
  const current = appRequestGuard();
  dlg.busy = true;
  document.querySelectorAll('#backup-body button, #backup-body input').forEach(el => { el.disabled = true; });
  const res = await authPost('/api/failover/reconcile', { app: shown.app, confirm: true, expected_operation_id: shown.operation_id });
  if (!current()) return;
  if (res.cleared) {
    if (_relDialog === dlg) closeBackupDialog();
    showToast('Done. ' + shown.app + ' belongs on ' + shown.owner + '. Nothing was changed on the phones.', 'ok');
    loadReliabilityPanel();
    loadAttentionPanel(true);
    return;
  }
  const error = res.error || 'Unexpected answer from the Master.';
  if (_relDialog !== dlg) { showToast('Not confirmed: ' + error, 'bad'); return; }
  Object.assign(dlg, { busy: false, step: 1, result: null, error });
  renderIncident(true);
}

function renderIncident(moveFocus) {
  const dlg = _relDialog;
  const body = document.getElementById('backup-body');
  if (!dlg || dlg.kind !== 'incident' || !body) return;
  const app = dlg.app;
  const hadFocus = body.contains(document.activeElement);
  body.replaceChildren();
  const add = (tag, cls, text) => body.appendChild(_usbhEl(tag, cls, text));
  const res = dlg.result;
  // What the inspection reports counts; the panel only fills in while it runs or when it refuses.
  const from = res ? res.from_node : (dlg.incident || {}).from_node;
  const target = res ? res.target : (dlg.incident || {}).uncertain_target;
  const heading = add('h3', '', dlg.step === 2 ? 'Step 2 of 2: confirm' : 'Step 1 of 2: look at both phones');
  heading.tabIndex = -1;
  const acts = _usbhEl('div', 'row');
  acts.style.marginTop = '14px';
  const button = (label, cls, fn) => {
    const b = _usbhEl('button', cls, label);
    b.onclick = fn;
    acts.appendChild(b);
    return b;
  };
  if (dlg.gone) {
    heading.textContent = 'Nothing to check';
    add('p', '', 'The interrupted move of ' + app + ' has been dealt with already.');
    button('Close', '', () => closeBackupDialog());
  } else if (dlg.step === 2 && res) {
    add('p', '', 'The Master cannot see everything, so it relies on you. Tick each line only if you checked it yourself.');
    const boxes = [
      'The copy of ' + app + ' on ' + res.owner + ' is the right one, and no other copy is running. I looked at ' + from + ' and ' + target + '.',
      'Nothing is still being copied to or started on ' + from + ' or ' + target + '.',
      'Links and other apps that use ' + app + ' lead to ' + res.owner + '.',
    ].map(text => {
      const label = add('label', 'attest');
      const box = _usbhEl('input');
      box.type = 'checkbox';
      label.appendChild(box);
      label.appendChild(_usbhEl('span', '', text));
      return box;
    });
    add('p', 'hint', 'This only clears the warning. It does not start, stop or delete anything on a phone. Automatic failover may move ' + app + ' again afterwards.');
    button('Back', '', () => { dlg.step = 1; renderIncident(true); });
    const ok = button('Confirm: ' + app + ' belongs on ' + res.owner, 'primary', () => {
      if (boxes.every(b => b.checked)) confirmIncident(res);
    });
    ok.disabled = true;
    boxes.forEach(b => { b.onchange = () => { ok.disabled = !boxes.every(x => x.checked); }; });
  } else {
    if (from && target) {
      const since = dlg.incident && (!res || dlg.incident.operation_id === res.operation_id) && dlg.incident.since;
      const now = Number(((_relData || {}).failover || {}).now || Date.now() / 1000);
      add('p', '', 'Moving ' + app + ' from ' + from + ' to ' + target + ' was interrupted' + (since ? ' ' + _relAge(since, now) : '')
        + '. The Master does not know whether ' + target + ' started it. Two running copies could each save different data, so ' + app + ' is not moved again until you have looked.');
      const list = add('ul', 'copy-list');
      [[from, app + ' was here before the move.'], [target, app + ' was being started here.']].forEach(([nid, text]) => {
        const li = _usbhEl('li');
        const row = _usbhEl('div', 'row');
        row.style.justifyContent = 'space-between';
        const left = _usbhEl('span');
        left.appendChild(_usbhEl('strong', '', nid));
        const st = ((((_relData || {}).failover || {}).nodes || {})[nid] || {}).state;
        if (st && st !== 'unknown') {
          left.appendChild(document.createTextNode(' '));
          left.appendChild(_usbhPill(st === 'online' ? 'ok' : 'warn', st === 'online' ? 'answers' : 'not reliably reachable'));
        }
        row.appendChild(left);
        const open = _usbhEl('button', 'small', 'Open ' + nid);
        open.onclick = () => openPhonePage(nid);
        row.appendChild(open);
        li.appendChild(row);
        li.appendChild(_usbhEl('div', 'hint', text));
        list.appendChild(li);
      });
    }
    add('h3', '', 'What the Master found');
    const found = add('p');
    found.setAttribute('role', 'status');
    if (dlg.busy) {
      found.textContent = 'Asking the phones…';
    } else if (res) {
      found.appendChild(_usbhPill('ok', res.owner === target ? 'One copy' : 'No copy on ' + target));
      found.appendChild(document.createTextNode(res.owner === target
        ? ' ' + app + ' runs once, on ' + target + ', and the Master has it recorded there. ' + from + ' has no copy registered.'
        : ' The Master has ' + app + ' recorded on ' + from + ', and ' + target + ' has no copy registered. ' + from + ' itself was not asked, so check that one yourself.'));
    } else {
      found.appendChild(_usbhPill('bad', 'Not settled'));
      found.appendChild(document.createTextNode(' ' + (dlg.error || '')));
      add('p', 'hint', 'Nothing was changed. Sort this out first, then check again. The same check in a terminal: pc failover reconcile ' + app);
    }
    button('Check again', '', () => inspectIncident()).disabled = dlg.busy;
    if (res) button('I looked at both, continue', 'primary', () => { dlg.step = 2; renderIncident(true); });
  }
  body.appendChild(acts);
  if (moveFocus || hadFocus) {
    heading.focus({ preventScroll: true });
    if (moveFocus) document.querySelector('#backup-modal .modal-card').scrollTop = 0;
  }
}

let _relPollTimer = null;

async function startReliabilityAction(url, payload, startedMsg) {
  const current = appRequestGuard();
  const res = await authPost(url, payload);
  if (!current()) return;
  if (res && res.error) { showToast(res.error, 'bad'); return; }
  showToast(startedMsg, 'ok');
  loadReliabilityPanel();
}

async function restoreFromDashboard(p, target, now) {
  const when = p.backup_created_at ? new Date(Number(p.backup_created_at) * 1000).toLocaleString() : '';
  const msg = p.backup_snapshot_id
    ? 'Restore ' + p.app + ' on ' + (target || 'the best other phone') + ' from the backup taken ' + when + ' (' + _relAge(p.backup_created_at, now) + ').\n\n'
      + 'Anything ' + p.app + ' saved after that backup will NOT be in the restored copy. The old copy on ' + p.from_node
      + ' is kept and stopped when that phone returns.\n\nType the app name to confirm:'
    : 'Redeploy ' + p.app + ' on ' + (target || 'the best other phone') + '? It keeps no data.\n\nType the app name to confirm:';
  const typed = (typeof prompt === 'function') ? prompt(msg, '') : null;
  if (typed === null) return;
  if (String(typed).trim() !== p.app) { showToast('Not restored: the name did not match.', 'warn'); return; }
  await startReliabilityAction('/api/failover/restore', {
    app: p.app, to_node: target || undefined, confirm: p.app, expected_source: p.from_node,
    expected_snapshot: p.backup_snapshot_id || '', expected_generation: p.generation || undefined
  },
    'Restoring ' + p.app + (target ? ' on ' + target : '') + '…');
}

let _radioPollTimer = null;
let _radioView = null;
let _remotePollTimer = null;
let _attentionLoadedAt = 0;
let _setupLoadedAt = 0;

function _setupHidden() {
  try { return localStorage.getItem('pc_setup_hidden') === '1'; } catch (_e) { return false; }
}
function hideSetupChecklist() {
  try { localStorage.setItem('pc_setup_hidden', '1'); } catch (_e) { /* private mode */ }
  const card = document.getElementById('setup-card');
  if (card) card.style.display = 'none';
  showToast('Hidden. Bring it back from Settings → Appearance.', 'ok');
}
function showSetupChecklist() {
  try { localStorage.removeItem('pc_setup_hidden'); } catch (_e) { /* private mode */ }
  selectTab('overview', { fromUser: true });
  loadSetupChecklist(true);
}
function _phoneAppInstalled() {
  if (typeof _isStandaloneApp === 'function' && _isStandaloneApp()) {
    try { localStorage.setItem('pc_app_installed', '1'); } catch (_e) { /* private mode */ }
    return true;
  }
  try { return localStorage.getItem('pc_app_installed') === '1'; } catch (_e) { return false; }
}

function renderSetupChecklist(steps) {
  const card = document.getElementById('setup-card');
  const list = document.getElementById('setup-steps');
  const rest = document.getElementById('setup-rest');
  if (!card || !list || !rest) return;
  steps = steps.map(st => st.id === 'phone-app' ? Object.assign({}, st, { done: _phoneAppInstalled() }) : st);
  const done = steps.filter(st => st.done).length;
  if (done === steps.length || _setupHidden()) { card.style.display = 'none'; return; }
  card.style.display = '';
  document.getElementById('setup-title').textContent = 'Get set up (' + done + ' of ' + steps.length + ' done)';
  document.getElementById('setup-progress-bar').style.width = Math.round(100 * done / steps.length) + '%';
  // One thing at a time: the next step in full, the others one tap away.
  const next = steps.find(st => !st.done);
  const stepEl = st => {
    const li = _usbhEl('li', 'step' + (st.done ? ' done' : ''));
    li.dataset.key = 'step-' + st.id;
    const isNext = st === next;
    const mark = _usbhEl('span', 'step-mark', st.done ? '✓' : '');
    mark.setAttribute('aria-hidden', 'true');
    li.appendChild(mark);
    const text = _usbhEl('div');
    text.appendChild(_usbhEl('strong', '', st.title));
    text.appendChild(_usbhEl('span', 'sr-only', st.done ? ' (done)' : ' (to do)'));
    if (!st.done) {
      text.appendChild(_usbhEl('div', 'hint', st.detail || ''));
      const acts = _usbhEl('div', 'row');
      const tone = isNext ? ' primary' : '';
      if (st.action && st.action.startsWith('open-phone:')) {
        const pid = st.action.slice('open-phone:'.length);
        const b = _usbhEl('button', 'small' + tone, st.action_label || 'Open phone');
        b.onclick = () => openPhonePage(pid);
        acts.appendChild(b);
      } else if (st.action === 'notify-phone') {
        const b = _usbhEl('button', 'small' + tone, st.action_label || 'Set up');
        b.onclick = () => openNotifyCard();
        acts.appendChild(b);
      } else if (st.action === 'backups-on') {
        const b = _usbhEl('button', 'small' + tone, st.action_label || 'Turn on');
        b.onclick = () => withBusyAction('backups-on', null, '', async () => {
          const res = await authPost('/api/setup/backups-on', {});
          if (!res || res.error) { showToast((res && res.error) || 'Could not turn on backups', 'bad'); return; }
          showToast('Backups are on: apps with data are backed up nightly', 'ok');
          await loadSetupChecklist(true);
        });
        acts.appendChild(b);
      }
      if (st.id === 'phone-app') {
        const b = _usbhEl('button', 'small' + tone, _deferredInstall ? 'Install the app' : 'How to install');
        b.onclick = () => installDashboardApp();
        acts.appendChild(b);
      } else if (st.tab && st.tab !== 'overview' && st.action !== 'notify-phone' && !String(st.action || '').startsWith('open-phone:')) {
        const go = _usbhEl('button', 'small' + (isNext && !st.action ? ' primary' : ' ghost'), 'Go to ' + _tabLabel(st.tab));
        go.onclick = () => selectTab(st.tab, { fromUser: true });
        acts.appendChild(go);
      }
      if (st.command) {
        const c = _usbhEl('button', 'small ghost', 'Copy command');
        c.title = st.command;
        c.onclick = () => copyText(st.command, 'Copied: ' + st.command);
        acts.appendChild(c);
      }
      if (acts.childNodes.length) text.appendChild(acts);
    }
    li.appendChild(text);
    return li;
  };
  const fill = (el, some) => {
    const frag = document.createDocumentFragment();
    some.forEach(st => frag.appendChild(stepEl(st)));
    patchInto(el, frag);
  };
  fill(list, [next]);
  fill(rest, steps.filter(st => st !== next));
  document.getElementById('setup-more-label').textContent = 'Show the other ' + (steps.length - 1) + ' steps';
}

function _tabLabel(tab) {
  const btn = document.getElementById('tab-' + tab);
  const t = btn ? (btn.textContent || '').trim() : '';
  return t || (tab.charAt(0).toUpperCase() + tab.slice(1));
}

async function loadSetupChecklist(force) {
  if (!getToken() || _setupHidden()) return;
  if (!force && Date.now() - _setupLoadedAt < 60000) return;
  const current = appRequestGuard();
  _setupLoadedAt = Date.now();
  try {
    const r = await apiFetch('/api/setup-checklist', { timeoutMs: 10000 });
    const d = await readJsonSafe(r);
    if (current() && r.ok && d && Array.isArray(d.steps)) renderSetupChecklist(d.steps);
  } catch (_e) { /* keep the last state */ }
}
let _attentionBusy = null;

function renderAttentionPanel(items) {
  const card = document.getElementById('attention-card');
  const list = document.getElementById('attention-list');
  const title = document.getElementById('attention-title');
  if (!card || !list || !title) return;
  const bad = items.filter(i => i.severity === 'bad').length;
  const problems = items.filter(i => i.severity !== 'info').length;
  card.style.display = '';
  card.classList.toggle('calm', !items.length);
  setAppBadgeCount(items.filter(i => i.severity === 'bad').length);
  _attentionCount = problems;
  updateDocTitle();
  title.textContent = !problems ? 'All good' : (bad ? 'Needs attention (' : 'Worth a look (') + problems + ')';
  const next = document.createDocumentFragment();
  if (!items.length) next.appendChild(_usbhEl('div', 'hint', 'Nothing needs your attention: phones, backups, radios and remote access all look fine.'));
  items.forEach(it => {
    const row = _usbhEl('div', 'att-item ' + (it.severity === 'bad' ? 'bad' : (it.severity === 'info' ? 'info' : 'warn')));
    row.dataset.key = String(it.id || it.title);
    const text = _usbhEl('div', 'att-text');
    text.appendChild(_usbhEl('strong', '', it.title));
    if (it.detail) text.appendChild(_usbhEl('div', 'hint', it.detail));
    row.appendChild(text);
    const acts = _usbhEl('div', 'row');
    if (it.command) {
      const cmd = _usbhEl('button', 'small', 'Copy fix');
      cmd.title = it.command;
      cmd.onclick = () => copyText(it.command, 'Copied: ' + it.command);
      acts.appendChild(cmd);
    }
    const nodeMatch = /^(?:node-offline|node-hot|battery):(.+)$/.exec(it.id || '');
    if (nodeMatch) {
      const pg = _usbhEl('button', 'small ghost', 'Open phone');
      pg.onclick = () => openPhonePage(nodeMatch[1]);
      acts.appendChild(pg);
    }
    const copiesMatch = /^check-copies:(.+)$/.exec(it.action || '');
    if (copiesMatch) {
      const chk = _usbhEl('button', 'small primary', 'Check both copies');
      chk.onclick = () => { selectTab('apps', { fromUser: true }); openBackupDialog('incident', copiesMatch[1]); };
      acts.appendChild(chk);
    } else if (it.tab && it.tab !== 'overview') {
      const go = _usbhEl('button', 'small ghost', 'Open ' + _tabLabel(it.tab));
      go.onclick = () => selectTab(it.tab, { fromUser: true });
      acts.appendChild(go);
    }
    if (acts.childNodes.length) row.appendChild(acts);
    next.appendChild(row);
  });
  patchInto(list, next);
}

async function loadAttentionPanel(force) {
  if (!getToken() || _attentionBusy) return;
  if (!force && Date.now() - _attentionLoadedAt < 30000) return;
  const current = appRequestGuard();
  _attentionBusy = current;
  try {
    const r = await apiFetch('/api/attention', { timeoutMs: 10000 });
    const d = await readJsonSafe(r);
    if (current() && r.ok && d && Array.isArray(d.items)) {
      _attentionLoadedAt = Date.now();
      renderAttentionPanel(d.items);
    }
  } catch (_e) {
    /* keep the last list */
  } finally {
    // An unlock may have started a new request before this one finished.
    if (_attentionBusy === current) _attentionBusy = null;
  }
}

function _remoteSeen(d, now) {
  if (d.online) return 'Online' + (d.endpoint ? ' from ' + d.endpoint : '');
  if (d.last_handshake) return 'Last seen ' + _radioAge(d.last_handshake, now) + ' ago';
  return 'Never connected';
}

function renderRemotePanel(v) {
  const now = Date.now() / 1000;
  const chips = document.getElementById('remote-chips');
  const body = document.getElementById('remote-body');
  if (!chips || !body) return;
  chips.replaceChildren();
  body.replaceChildren();
  const wg = v.wireguard, ts = v.tailscale, svc = v.service || {};
  const copyPill = (tone, text, cmd) => {
    const pill = _usbhPill(tone, text);
    pill.style.whiteSpace = 'normal';
    pill.title = 'Click or press Enter to copy: ' + cmd;
    return _makeCopyable(pill, cmd, 'Command copied');
  };
  if (!v.login_required) chips.appendChild(copyPill('bad', 'Dashboard login is off: turn it on before using remote access', 'pc dashboard-login on'));
  if (!wg && !ts) {
    body.appendChild(_usbhEl('div', 'hint', 'Not set up. Pick one, on the Master:'));
    [['Tailscale (easiest, works behind any router):', 'pc remote setup tailscale'],
     ['WireGuard (no account; forward one UDP port on your router):', 'pc remote setup wireguard --endpoint <your public address>']]
      .forEach(([label, cmd]) => {
        const line = _usbhEl('div', 'row');
        line.style.cssText = 'margin:4px 0; gap:8px; align-items:center; flex-wrap:wrap;';
        line.appendChild(_usbhEl('span', '', label));
        const c = _usbhEl('code', 'mono', cmd);
        c.style.overflowWrap = 'anywhere';
        c.title = 'Click or press Enter to copy';
        _makeCopyable(c, cmd, 'Command copied');
        line.appendChild(c);
        body.appendChild(line);
      });
    return;
  }
  if (ts) {
    if (!ts.installed) chips.appendChild(_usbhPill('bad', 'Tailscale is not installed on the Master'));
    else if (!ts.running) chips.appendChild(copyPill('warn', 'Tailscale is not logged in: sudo tailscale up', 'sudo tailscale up'));
    else {
      chips.appendChild(_usbhPill('ok', 'Tailscale: ' + (ts.dns_name || (ts.ips || []).join(', '))));
      (ts.serve || []).forEach(srv => {
        const pill = _usbhPill('ok', 'Tailnet URL: ' + srv.url);
        pill.title = 'Click or press Enter to copy';
        _makeCopyable(pill, srv.url, 'Copied ' + srv.url);
        chips.appendChild(pill);
      });
      if (!(ts.serve || []).length) chips.appendChild(copyPill('warn', 'Dashboard not published in the tailnet yet', 'pc remote setup tailscale --apply'));
    }
    (ts.funnel || []).forEach(hp => chips.appendChild(copyPill('bad', 'Funnel is ON for ' + hp + ': that is public on the internet. Turn it off', 'sudo tailscale funnel reset')));
  }
  if (!wg) return;
  if (!svc.running) chips.appendChild(copyPill('warn', 'WireGuard sync service not running: run once on the Master', 'pc remote setup wireguard --apply'));
  else if (!svc.interface_up) chips.appendChild(_usbhPill('bad', 'Tunnel ' + wg.interface + ' is down (journalctl -u wg-quick@' + wg.interface + ')'));
  else chips.appendChild(_usbhPill('ok', 'WireGuard on UDP ' + wg.listen_port));
  chips.appendChild(_usbhPill('neutral', 'Devices dial ' + wg.endpoint));
  if (wg.endpoint_private) chips.appendChild(_usbhPill('warn', wg.endpoint + ' only works at home: use your public address or a dynamic-DNS name'));
  const url = _usbhEl('div', 'hint', 'On the VPN, open the dashboard at ');
  url.appendChild(_usbhEl('code', 'mono', wg.dashboard_url));
  body.appendChild(url);
  const devices = Array.isArray(v.devices) ? v.devices : [];
  if (!devices.length) body.appendChild(_usbhEl('div', 'hint', 'No devices yet. Add your phone or laptop below.'));
  devices.forEach(d => {
    const row = _usbhEl('div', 'row');
    row.style.cssText = 'justify-content:space-between; margin:6px 0; gap:8px; flex-wrap:wrap; border:1px solid var(--border); border-radius:10px; padding:8px 10px;';
    const left = _usbhEl('div');
    left.appendChild(_usbhEl('strong', 'mono', d.name));
    left.appendChild(document.createTextNode(' '));
    left.appendChild(_usbhPill(d.online ? 'ok' : 'neutral', _remoteSeen(d, now)));
    const facts = [d.ip];
    if (d.rx_bytes || d.tx_bytes) facts.push(_relSize(d.rx_bytes || 0) + ' in, ' + _relSize(d.tx_bytes || 0) + ' out');
    const f = _usbhEl('div', 'hint mono', facts.join(' · '));
    f.style.overflowWrap = 'anywhere';
    left.appendChild(f);
    row.appendChild(left);
    if (v.can_change) {
      const rm = _usbhEl('button', 'small danger', 'Revoke');
      rm.onclick = async () => {
        if (!confirm('Revoke ' + d.name + '? It loses access within a few seconds; add it again to make a new key.')) return;
        const res = await authPost('/api/remote-access/remove', { name: d.name });
        if (res && res.error) { showToast(res.error, 'bad'); return; }
        showToast('Revoked ' + d.name, 'ok');
        loadRemotePanel();
      };
      row.appendChild(rm);
    }
    body.appendChild(row);
  });
  if (v.can_change) {
    const add = _usbhEl('button', 'small primary', 'Add a device');
    add.onclick = addRemoteDevice;
    body.appendChild(add);
  } else {
    body.appendChild(_usbhEl('div', 'hint', 'To add or revoke devices here, turn on dashboard login (pc dashboard-login on), or use pc remote add on the Master.'));
  }
}

async function addRemoteDevice() {
  const name = (prompt('Name for the device (e.g. phone, laptop):', 'phone') || '').trim().toLowerCase();
  if (!name) return;
  const res = await authPost('/api/remote-access/add', { name });
  if (!res || res.error) { showToast((res && res.error) || 'Could not add the device', 'bad'); return; }
  const box = document.getElementById('remote-new-device');
  box.replaceChildren();
  box.appendChild(_usbhEl('strong', '', 'Set up ' + res.device.name + ' (' + res.device.ip + ')'));
  box.appendChild(_usbhEl('div', 'hint', 'Phone: in the WireGuard app tap + then Scan from QR code. Laptop: download the file and import it. This is shown once: the private key is not kept on the Master.'));
  const img = document.createElement('img');
  img.alt = 'WireGuard config QR code for ' + res.device.name;
  img.src = 'data:image/svg+xml;base64,' + btoa(res.qr_svg);
  img.style.cssText = 'width:min(320px,100%); height:auto; display:block; margin:10px 0; background:#fff; border-radius:8px; image-rendering:pixelated;';
  box.appendChild(img);
  const acts = _usbhEl('div', 'row');
  acts.style.cssText = 'gap:8px; margin:0; flex-wrap:wrap;';
  const dl = _usbhEl('button', 'small', 'Download ' + res.device.name + '.conf');
  dl.onclick = () => {
    const blob = new Blob([res.config], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'phonecluster-' + res.device.name + '.conf';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
  const done = _usbhEl('button', 'small ghost', 'Done (hide the key)');
  done.onclick = () => { box.replaceChildren(); box.style.display = 'none'; };
  acts.appendChild(dl);
  acts.appendChild(done);
  box.appendChild(acts);
  box.style.display = '';
  loadRemotePanel();
}

async function loadRemotePanel() {
  if (!getToken()) return;
  try {
    const r = await apiFetch('/api/remote-access', { timeoutMs: 10000 });
    const d = await readJsonSafe(r);
    if (!r.ok || !d) {
      const body = document.getElementById('remote-body');
      if (body) body.textContent = 'Could not load remote access: ' + ((d && d.error) || ('HTTP ' + r.status));
      return;
    }
    renderRemotePanel(d);
    clearTimeout(_remotePollTimer);
    if ((d.devices || []).length && document.getElementById('panel-network')?.classList.contains('active')) {
      _remotePollTimer = setTimeout(() => whenShown(loadRemotePanel), 20000);
    }
  } catch (_e) {
    /* keep existing state */
  }
}

function _radioShortDevice(dev) {
  const s = String(dev || '');
  return s.startsWith('/dev/serial/by-id/') ? s.slice(18) : s;
}

function _radioAge(ts, now) {
  if (!ts) return '';
  const s = Math.max(0, Math.round(now - Number(ts)));
  if (s < 90) return s + ' s';
  if (s < 5400) return Math.round(s / 60) + ' min';
  if (s < 172800) return Math.round(s / 3600) + ' h';
  return Math.round(s / 86400) + ' days';
}

function renderRadiosPanel(v) {
  _radioView = v;
  const now = Date.now() / 1000;
  const svc = v.service || {};
  const bridges = Array.isArray(v.bridges) ? v.bridges : [];
  const host = (v.master_hosts && v.master_hosts[0]) || '<master-ip>';
  const chips = document.getElementById('radios-chips');
  if (chips) {
    chips.replaceChildren();
    chips.appendChild(_usbhPill(svc.running ? 'ok' : (bridges.length ? 'bad' : 'neutral'),
      'Bridge service: ' + (svc.running ? 'running' : 'not running')));
    if (!svc.running && bridges.length) {
      const pill = _usbhPill('warn', 'Start it once on the Master: pc serial-bridge service --apply');
      pill.title = 'Click or press Enter to copy';
      _makeCopyable(pill, 'pc serial-bridge service --apply', 'Command copied');
      chips.appendChild(pill);
    }
    if ((v.master_hosts || []).length) chips.appendChild(_usbhPill('neutral', 'Phones reach the Master at ' + v.master_hosts.join(', ')));
    if (v.error) chips.appendChild(_usbhPill('bad', 'Settings problem: ' + v.error));
  }
  const wrap = document.getElementById('radios-bridges');
  if (wrap) {
    wrap.replaceChildren();
    if (!bridges.length) {
      wrap.textContent = 'No radios shared yet. Plug a Zigbee, Z-Wave or LoRa stick into the Master and share it below.';
    }
    bridges.forEach(b => {
      const st = b.status || {};
      const row = _usbhEl('div');
      row.style.cssText = 'border:1px solid var(--border); border-radius:10px; padding:10px; margin:6px 0;';
      const head = _usbhEl('div', 'row');
      head.style.cssText = 'justify-content:space-between; margin:0; gap:8px; flex-wrap:wrap;';
      const title = _usbhEl('div');
      title.appendChild(_usbhEl('strong', 'mono', b.name));
      title.appendChild(document.createTextNode(' '));
      let tone = 'ok', label = 'Ready, no app connected';
      // While the bridge runs, it knows best whether its stick is there; otherwise check /dev now.
      const plugged = svc.running && st.state ? Boolean(st.plugged) : Boolean(b.plugged_now);
      if (!plugged) { tone = 'bad'; label = 'Stick unplugged'; }
      else if (!svc.running) { tone = 'neutral'; label = 'Not shared (service not running)'; }
      else if (st.state === 'cannot open') { tone = 'bad'; label = 'Cannot open the stick: ' + (st.error || ''); }
      else if (st.client) { tone = 'ok'; label = 'In use by ' + st.client + (st.client_since ? ' for ' + _radioAge(st.client_since, now) : ''); }
      title.appendChild(_usbhPill(tone, label));
      head.appendChild(title);
      const acts = _usbhEl('div', 'row');
      acts.style.margin = '0';
      const urlHa = 'socket://' + host + ':' + b.port;
      const urlZ2m = 'tcp://' + host + ':' + b.port;
      const haBtn = _usbhEl('button', 'small', 'Copy for Home Assistant');
      haBtn.title = urlHa + ' (ZHA: enter the radio path manually)';
      haBtn.onclick = () => copyText(urlHa, 'Copied ' + urlHa);
      const zBtn = _usbhEl('button', 'small', 'Copy for Zigbee2MQTT');
      zBtn.title = urlZ2m + ' (ZIGBEE2MQTT_CONFIG_SERIAL_PORT)';
      zBtn.onclick = () => copyText(urlZ2m, 'Copied ' + urlZ2m);
      acts.appendChild(haBtn);
      acts.appendChild(zBtn);
      if (v.can_change) {
        const rm = _usbhEl('button', 'small danger', 'Stop sharing');
        rm.onclick = async () => {
          if (!confirm('Stop sharing ' + b.name + '? Apps using it lose the radio until it is shared again.')) return;
          const res = await authPost('/api/serial-bridges/remove', { name: b.name });
          if (res && res.error) { showToast(res.error, 'bad'); return; }
          showToast('Stopped sharing ' + b.name, 'ok');
          setTimeout(loadRadiosPanel, 2500);
        };
        acts.appendChild(rm);
      }
      head.appendChild(acts);
      row.appendChild(head);
      const facts = [_radioShortDevice(b.device), 'port ' + b.port, b.baud + ' baud' + (b.rtscts ? ', RTS/CTS' : '')];
      if (st.tty) facts.push('now ' + st.tty);
      if (st.client || st.bytes_to_serial) facts.push(_relSize(st.bytes_to_serial || 0) + ' to the radio, ' + _relSize(st.bytes_to_client || 0) + ' back');
      if (st.last_disconnect && !st.client) facts.push('last app left ' + _radioAge(st.last_disconnect_at, now) + ' ago: ' + st.last_disconnect);
      const factLine = _usbhEl('div', 'hint mono', facts.join(' · '));
      factLine.style.overflowWrap = 'anywhere';
      row.appendChild(factLine);
      if (st.last_refused) {
        const warn = _usbhPill('warn', 'Refused ' + st.last_refused + ' ' + _radioAge(st.last_refused_at, now) + ' ago (not a cluster node)');
        warn.title = 'Allow it with: pc serial-bridge add ' + b.name + ' ' + b.device + ' --port ' + b.port + ' --allow ' + st.last_refused;
        warn.style.whiteSpace = 'normal';
        row.appendChild(warn);
      }
      wrap.appendChild(row);
    });
  }
  const ad = document.getElementById('radios-adapters');
  if (ad) {
    ad.replaceChildren();
    const free = (v.adapters || []).filter(a => !a.bridged);
    if (free.length) {
      ad.appendChild(_usbhEl('div', 'hint', 'Sticks plugged into the Master but not shared:'));
      free.forEach(a => {
        const line = _usbhEl('div', 'row');
        line.style.cssText = 'margin:4px 0; gap:8px; align-items:center;';
        line.appendChild(_usbhEl('span', 'mono', a.tty + '  ' + _radioShortDevice(a.by_id || '')));
        if (v.can_change) {
          const share = _usbhEl('button', 'small primary', 'Share');
          share.onclick = () => shareRadio(a);
          line.appendChild(share);
        }
        ad.appendChild(line);
      });
    } else if (!bridges.length) {
      ad.appendChild(_usbhEl('div', 'hint', 'No USB serial sticks found on the Master.'));
    }
    if (!v.can_change) {
      ad.appendChild(_usbhEl('div', 'hint', 'To share or stop sharing radios here, turn on dashboard login (pc dashboard-login on), or use pc serial-bridge add on the Master.'));
    }
  }
}

async function shareRadio(adapter) {
  const used = new Set(((_radioView && _radioView.bridges) || []).map(b => Number(b.port)));
  let port = 6638;
  while (used.has(port)) port += 1;
  const name = (prompt('Name for this radio (lowercase, e.g. zigbee, zwave, lora):', used.size ? 'radio' + (used.size + 1) : 'zigbee') || '').trim();
  if (!name) return;
  const baudTxt = (prompt('Baud rate (Zigbee and most Z-Wave sticks: 115200; many LoRa modules: 9600):', '115200') || '').trim();
  if (!baudTxt) return;
  const res = await authPost('/api/serial-bridges/add', { name, device: adapter.by_id || adapter.tty, port, baud: Number(baudTxt) });
  if (res && res.error) { showToast(res.error, 'bad'); return; }
  showToast('Sharing ' + name + ' on port ' + port + '. The bridge service picks it up in a few seconds.', 'ok');
  setTimeout(loadRadiosPanel, 2500);
}

// On the deploy form of a Zigbee app, offer a radio shared from the Master's USB hub.
const _RADIO_APPS = { zigbee2mqtt: 'env', homeassistant: 'zha' };
async function showRadioDeployHint(name) {
  const box = document.getElementById('app-deploy-radio');
  if (!box) return;
  box.style.display = 'none';
  box.replaceChildren();
  const kind = _RADIO_APPS[String(name || '')];
  if (!kind || !getToken()) return;
  let v = _radioView;
  if (!v) {
    try {
      const r = await apiFetch('/api/serial-bridges', { timeoutMs: 8000 });
      v = r.ok ? await readJsonSafe(r) : null;
      if (v) _radioView = v;
    } catch (_e) { v = null; }
  }
  const bridges = (v && v.bridges) || [];
  if (activeAppDetail !== name) return;
  box.appendChild(_usbhEl('label', '', 'Zigbee stick on the Master'));
  if (!bridges.length) {
    box.appendChild(_usbhEl('div', 'hint', 'Share a stick plugged into the Master first (Apps → USB radios on the Master, or pc serial-bridge add).'));
    box.style.display = '';
    return;
  }
  const host = (v.master_hosts && v.master_hosts[0]) || '<master-ip>';
  bridges.forEach(b => {
    const line = _usbhEl('div', 'row');
    line.style.cssText = 'margin:2px 0; gap:6px; align-items:center;';
    if (kind === 'env') {
      const use = _usbhEl('button', 'small', 'Use ' + b.name + ' (tcp://' + host + ':' + b.port + ')');
      use.onclick = () => {
        const inp = document.getElementById('app-deploy-env');
        const kept = (inp.value || '').split(',').map(s => s.trim()).filter(s => s && !s.startsWith('ZIGBEE2MQTT_CONFIG_SERIAL_PORT='));
        kept.push('ZIGBEE2MQTT_CONFIG_SERIAL_PORT=tcp://' + host + ':' + b.port);
        inp.value = kept.join(', ');
        showToast('Set the serial port. Also set ZIGBEE2MQTT_CONFIG_SERIAL_ADAPTER (ember or zstack) for your stick.', 'ok');
      };
      line.appendChild(use);
    } else {
      const url = 'socket://' + host + ':' + b.port;
      const copy = _usbhEl('button', 'small', 'Copy ' + url);
      copy.onclick = () => copyText(url, 'Copied ' + url);
      line.appendChild(copy);
      line.appendChild(_usbhEl('span', 'hint', 'After deploying: Settings → Devices → Add Zigbee (ZHA) → enter the radio path manually'));
    }
    box.appendChild(line);
  });
  box.style.display = '';
}

async function loadRadiosPanel() {
  if (!getToken()) return;
  try {
    const r = await apiFetch('/api/serial-bridges', { timeoutMs: 8000 });
    const d = await readJsonSafe(r);
    if (!r.ok || !d) {
      const wrap = document.getElementById('radios-bridges');
      if (wrap) wrap.textContent = 'Could not load the shared radios: ' + ((d && d.error) || ('HTTP ' + r.status));
      return;
    }
    renderRadiosPanel(d);
    clearTimeout(_radioPollTimer);
    if ((d.bridges || []).length && document.getElementById('panel-apps')?.classList.contains('active')) {
      _radioPollTimer = setTimeout(() => whenShown(loadRadiosPanel), 15000);
    }
  } catch (_e) {
    /* keep existing state */
  }
}

async function loadReliabilityPanel() {
  if (!getToken()) return;
  const current = appRequestGuard();
  try {
    const r = await apiFetch('/api/reliability', { timeoutMs: 10000 });
    const d = await readJsonSafe(r);
    if (!current()) return;
    if (!r.ok || !d) {
      const wrap = document.getElementById('reliability-backups');
      if (wrap) wrap.textContent = 'Could not load backup status: ' + ((d && d.error) || ('HTTP ' + r.status));
      return;
    }
    renderReliabilityPanel(d);
    // While something started here is still running, refresh until it finishes.
    clearTimeout(_relPollTimer);
    const busy = (Array.isArray(d.jobs) && d.jobs.some(j => j && j.state === 'running')) || Boolean(d.offsite && d.offsite.running);
    if (busy && document.getElementById('panel-apps')?.classList.contains('active')) {
      _relPollTimer = setTimeout(() => whenShown(loadReliabilityPanel), 3000);
    }
  } catch (_e) {
    /* keep existing state */
  }
}

function clearDeployedFilters() {
  const s = document.getElementById('apps-deployed-search');
  if (s) s.value = '';
  const n = document.getElementById('apps-deployed-node-filter');
  if (n) n.value = 'all';
  const st = document.getElementById('apps-deployed-status-filter');
  if (st) st.value = 'all';
  renderDeployedServices();
}

// The app's own web page, or null when it has none (databases, brokers...).
function appWebHref(s) {
  const ports = Array.isArray(s.ports) ? s.ports : [];
  // Streamed desktops answer on 3000 but only work over HTTPS on 3001.
  const desktop = ports.some(p => safePort(p.internal) === 3000) && ports.find(p => safePort(p.internal) === 3001);
  const link = (desktop ? [desktop] : ports).map(_portLinkInfo).find(li => li.clickable);
  return link ? link.href : null;
}

function renderAppsHome(svcs) {
  const box = document.getElementById('apps-home');
  if (!box) return;
  box.hidden = !svcs.length;
  const copies = {};
  svcs.forEach(s => { copies[s.name] = (copies[s.name] || 0) + 1; });
  const items = svcs.map(s => {
    const st = String(s.status || 'stopped');
    const up = st === 'running' || st === 'starting' || st === 'restarting';
    return { s, st, up, href: up ? appWebHref(s) : null };
  }).sort((a, b) => (b.href ? 1 : 0) - (a.href ? 1 : 0) || String(a.s.name).localeCompare(String(b.s.name)) || String(a.s.node_id).localeCompare(String(b.s.node_id)));
  patchHtml(document.getElementById('apps-home-grid'), items.map(({ s, st, up, href }) => {
    const mark = st === 'failed' ? '<span class="mark">!</span>' : (st === 'thermal_paused' ? '<span class="mark warn">°</span>' : '');
    const stTxt = st === 'thermal_paused' ? 'cooling' : st.replace(/_/g, ' ');
    const tip = s.name + ' on ' + s.node_id + ' (' + stTxt + '). ' + (href ? 'Opens in a new tab' : 'Show it in the list');
    const body = appTileHtml(s.name, '', mark) + '<span class="lbl">' + esc(s.name)
      + (copies[s.name] > 1 ? '<span class="sub">' + esc(s.node_id) + '</span>' : (up ? '' : '<span class="sub">' + esc(stTxt) + '</span>')) + '</span>';
    const attrs = ' class="home-app' + (up || mark ? '' : ' stopped') + '" data-key="home:' + esc(s.name + '@' + s.node_id) + '" title="' + esc(tip) + '" aria-label="' + esc(tip) + '"';
    return href ? '<a' + attrs + ' href="' + esc(href) + '" target="_blank" rel="noopener noreferrer">' + body + '</a>'
      : '<button type="button"' + attrs + ' onclick="showAppRow(' + jsArg(s.name + '@' + s.node_id) + ')">' + body + '</button>';
  }).join(''));
}

function showAppRow(key) {
  clearDeployedFilters();
  const row = Array.from(document.querySelectorAll('#apps-deployed-table tr[data-key]')).find(tr => tr.dataset.key === key);
  if (!row) return;
  smoothScrollIntoView(row, 'center');
  row.classList.add('search-flash');
  setTimeout(() => row.classList.remove('search-flash'), 1600);
  row.querySelector('.svc-actions button')?.focus({ preventScroll: true });
}

function renderDeployedServices() {
  const tbl = document.getElementById('apps-deployed-table');
  const sumEl = document.getElementById('apps-deployed-summary');
  const fbar = document.getElementById('apps-deployed-filter-bar');
  if (!tbl) return;
  const svcs = Array.isArray(deployedServicesCache) ? deployedServicesCache : [];
  renderAppsHome(svcs.filter(s => s && s.name));
  if (!svcs.length) {
    if (sumEl) { sumEl.replaceChildren(); sumEl.hidden = true; }
    if (fbar) fbar.hidden = true;
    patchHtml(tbl, emptyStateHtml('📦', 'Nothing deployed yet',
      'Pick an app or a ready-made stack from the catalog. It is placed on the best phone automatically.',
      '<button class="small primary" onclick="selectTab(\'deploy\', { fromUser: true })">Browse apps</button>'));
    return;
  }
  const runningN = svcs.filter(s => s && (s.status === 'running' || s.status === 'starting' || s.status === 'restarting')).length;
  const pausedN = svcs.filter(s => s && s.status === 'thermal_paused').length;
  const stoppedN = svcs.length - runningN - pausedN;
  if (sumEl) {
    sumEl.replaceChildren();
    sumEl.appendChild(_mkPill(svcs.length + ' total', 'neutral'));
    if (runningN) sumEl.appendChild(_mkPill(runningN + ' running', 'ok'));
    if (pausedN) sumEl.appendChild(_mkPill(pausedN + ' thermal paused', 'warn'));
    if (stoppedN) sumEl.appendChild(_mkPill(stoppedN + ' stopped/failed', 'bad'));
    sumEl.hidden = false;
  }
  const nodeSel = document.getElementById('apps-deployed-node-filter');
  const uniqNodes = Array.from(new Set(svcs.map(s => String(s && s.node_id || '')).filter(Boolean))).sort();
  if (nodeSel && nodeSel.dataset.sig !== JSON.stringify(uniqNodes)) {
    const prev = nodeSel.value || 'all';
    nodeSel.dataset.sig = JSON.stringify(uniqNodes);
    nodeSel.replaceChildren();
    const allOpt = document.createElement('option');
    allOpt.value = 'all';
    allOpt.textContent = 'All phones (' + uniqNodes.length + ')';
    nodeSel.appendChild(allOpt);
    uniqNodes.forEach(nid => {
      const o = document.createElement('option');
      o.value = nid;
      o.textContent = nid;
      nodeSel.appendChild(o);
    });
    if (prev === 'all' || uniqNodes.includes(prev)) nodeSel.value = prev;
  }
  if (fbar) fbar.hidden = false;

  const q = (document.getElementById('apps-deployed-search')?.value || '').trim().toLowerCase();
  const nodeF = document.getElementById('apps-deployed-node-filter')?.value || 'all';
  const statF = document.getElementById('apps-deployed-status-filter')?.value || 'all';
  const filtered = svcs.filter(s => {
    if (!s) return false;
    const st = String(s.status || 'stopped');
    if (nodeF !== 'all' && String(s.node_id || '') !== nodeF) return false;
    if (statF === 'running' && !(st === 'running' || st === 'starting' || st === 'restarting')) return false;
    if (statF === 'thermal_paused' && st !== 'thermal_paused') return false;
    if (statF === 'stopped' && (st === 'running' || st === 'starting' || st === 'restarting' || st === 'thermal_paused')) return false;
    if (q) {
      const pTxt = (s.ports || []).map(p => String(p.expose || p.internal || '')).join(' ');
      const hay = [s.name, s.node_id, st, s.adapter, pTxt].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  if (!filtered.length) {
    patchHtml(tbl, emptyStateHtml('🔎', 'No deployed apps match this filter',
      'Try clearing the search box or switching status/phone filters.',
      '<button class="small primary" onclick="clearDeployedFilters()">Clear filters</button>'));
    return;
  }
  patchHtml(tbl, '<div style="overflow-x:auto;"><table class="svc-table"><thead><tr>'
    + '<th>App</th><th>Phone</th><th>Status</th><th>Ports</th><th>Actions</th>'
    + '</tr></thead><tbody>'
    + filtered.map(s => {
        const st = String(s.status || 'stopped');
        const stCls = st === 'running' ? 'ok' : (st === 'thermal_paused' || st === 'restarting' ? 'warn' : (st === 'failed' ? 'bad' : 'neutral'));
        const portsHtml = (s.ports || []).map(p => {
          const li = _portLinkInfo(p);
          if (li.clickable) {
            return '<a class="open-link" href="' + esc(li.href) + '" target="_blank" rel="noopener noreferrer" title="Open in a new tab">' + esc(li.label) + ' ↗</a>';
          }
          if (li.copyVal) {
            return '<button type="button" class="copy-chip mono" onclick="copyText(' + jsArg(li.copyVal) + ',' + jsArg('Copied ' + li.copyVal) + ')" title="Click to copy ' + esc(li.copyVal) + '">' + esc(li.label) + '</button>';
          }
          return esc(li.label);
        }).join(' ') || '-';
        const sub = [String(s.adapter || ''), 'up ' + fmtUptime(s.uptime_sec), (s.restarts ?? 0) + ' restarts'].filter(Boolean).join(' · ');
        const running = st === 'running' || st === 'restarting' || st === 'starting';
        return '<tr data-key="' + esc(s.name + '@' + s.node_id) + '">'
          + '<td><strong>' + esc(s.name) + '</strong>' + (s.thermal_pausable ? ' <span class="pill warn" title="Pauses while the phone is too hot">TH</span>' : '')
          + '<div class="svc-sub mono">' + esc(sub) + '</div></td>'
          + '<td class="mono" data-label="Phone"><button type="button" class="linklike mono" onclick="openPhonePage(' + jsArg(s.node_id) + ')">' + esc(s.node_id) + '</button></td>'
          + '<td data-label="Status"><span class="pill ' + stCls + '">' + esc(st.replace(/_/g, ' ')) + '</span></td>'
          + '<td class="mono" data-label="Ports">' + portsHtml + '</td>'
          + '<td class="svc-actions" style="white-space:nowrap;">'
          + '<button class="small" onclick="viewAppLogs(' + jsArg(s.name) + ',' + jsArg(s.node_id) + ')">Logs</button> '
          + '<button class="small" onclick="serviceActionUi(' + jsArg(s.name) + ',' + jsArg(s.node_id) + ',\'restart\')">Restart</button> '
          + (running
            ? '<button class="small" onclick="serviceActionUi(' + jsArg(s.name) + ',' + jsArg(s.node_id) + ',\'stop\')">Stop</button> '
            : '<button class="small" onclick="serviceActionUi(' + jsArg(s.name) + ',' + jsArg(s.node_id) + ',\'start\')">Start</button> ')
          + '<details class="svc-more"><summary>More</summary>'
          + '<button class="small" onclick="openAppFromRunning(' + jsArg(s.name) + ')" title="Show profile details &amp; ports">Info</button> '
          + '<button class="small" title="Show generated logins (MQTT, Redis, passwords)" onclick="viewAppCredentials(' + jsArg(s.name) + ')">Login</button> '
          + '<button class="small danger" onclick="serviceActionUi(' + jsArg(s.name) + ',' + jsArg(s.node_id) + ',\'remove\')">Remove</button>'
          + '</details>'
          + '</td></tr>';
      }).join('')
    + '</tbody></table></div>');
  markAppUpgrades();
}

/* ---------------- App versions: upgrade and go back ---------------- */
let _upgrades = { apps: {}, jobs: {} };
let _upgPollTimer = null;
let _upgDialog = null;  // { app, plan, step: '' | 'upgrade' | 'rollback', error }
let _upgReturnFocus = null;

function clearAppUpgrades() {
  clearTimeout(_upgPollTimer); _upgPollTimer = null;
  _upgrades = { apps: {}, jobs: {} };
  _upgReturnFocus = null;
  closeUpgradeDialog();
}

function _upgJob(app) {
  const j = _upgrades.jobs[app];
  return j && (j.kind === 'upgrade' || j.kind === 'rollback') ? j : null;
}

async function loadAppUpgrades() {
  if (!getToken()) return;
  const current = appRequestGuard();
  clearTimeout(_upgPollTimer);
  let d = null;
  try {
    const r = await apiFetch('/api/apps/upgrades', { timeoutMs: 15000 });
    d = r.ok ? await readJsonSafe(r) : null;
  } catch (_e) { /* keep what is shown */ }
  if (!current()) return;
  const wasBusy = Object.keys(_upgrades.jobs).filter(a => _upgJob(a)?.state === 'running');
  if (d && Array.isArray(d.apps)) {
    _upgrades = { apps: {}, jobs: {} };
    d.apps.forEach(a => { _upgrades.apps[a.app] = a; });
    (d.jobs || []).forEach(j => { _upgrades.jobs[j.app] = j; });
    markAppUpgrades();
    renderUpgradeDialog();
    if (wasBusy.some(a => _upgJob(a)?.state !== 'running')) {
      loadDeployedServices();
      loadReliabilityPanel();
      if (_upgDialog && wasBusy.includes(_upgDialog.app)) loadUpgradePlan();
    }
  }
  // Only while something is under way, and only while somebody can see it.
  const busy = d ? Object.keys(_upgrades.jobs).some(a => _upgJob(a)?.state === 'running') : wasBusy.length > 0;
  if (busy && (_upgDialog || document.getElementById('panel-apps')?.classList.contains('active'))) {
    clearTimeout(_upgPollTimer);
    _upgPollTimer = setTimeout(() => whenShown(loadAppUpgrades), 3000);
  }
}

// These sit next to what renderDeployedServices() draws and survive its refreshes (_keep).
function _upgSlot(parent, cls, build) {
  let slot = Array.from(parent.children).find(c => c.classList.contains(cls));
  if (!build) { slot?.remove(); return; }
  if (!slot) {
    slot = _usbhEl('span', cls);
    slot._keep = true;
    parent.appendChild(slot);
  }
  const next = document.createDocumentFragment();
  build(next);
  patchInto(slot, next);
}

function markAppUpgrades() {
  document.querySelectorAll('#apps-deployed-table tr[data-key]').forEach(tr => {
    const key = tr.dataset.key;
    const cut = key.lastIndexOf('@');
    const app = key.slice(0, cut);
    const row = _upgrades.apps[app];
    const mine = row && row.applicable && row.node_id === key.slice(cut + 1);
    const job = _upgJob(app);
    const busy = (job && job.state === 'running') || (row && row.upgrade_running);
    const label = !mine ? '' : (busy ? 'Upgrading…' : (row.interrupted ? 'Upgrade interrupted' : (row.update_available ? 'Update available' : '')));
    const button = (cls, text) => to => {
      const b = _usbhEl('button', cls, text);
      b.type = 'button';
      b.setAttribute('aria-label', text + ': ' + app);
      b.onclick = () => openUpgradeDialog(app);
      to.appendChild(b);
    };
    const cell = tr.cells[0];
    const more = tr.querySelector('.svc-more');
    if (cell) _upgSlot(cell, 'upg-mark', label ? button('pill copyable ' + (row.interrupted && !busy ? 'warn' : 'accent'), label) : null);
    if (more) _upgSlot(more, 'upg-more', mine ? button('small', 'Version') : null);
  });
}

function closeUpgradeDialog() {
  const modal = document.getElementById('upgrade-modal');
  _upgDialog = null;
  document.getElementById('upgrade-body')?.replaceChildren();
  const title = document.getElementById('upgrade-title');
  if (title) title.textContent = 'Version';
  if (!modal || modal.hidden) return;
  modal.hidden = true;
  _syncModalBodyLock();
  if (_upgReturnFocus && _upgReturnFocus.isConnected) _upgReturnFocus.focus();
  _upgReturnFocus = null;
}

function openUpgradeDialog(app) {
  const modal = document.getElementById('upgrade-modal');
  if (!modal || !getToken() || !_upgrades.apps[app]) return;
  if (modal.hidden) _upgReturnFocus = document.activeElement;
  _upgDialog = { app, plan: null, step: '', error: '', loading: false };
  modal.hidden = false;
  _syncModalBodyLock();
  renderUpgradeDialog();
  document.getElementById('upgrade-close')?.focus();
  loadUpgradePlan();
}

// The server checks the phone and says what it would do, or why not now.
async function loadUpgradePlan() {
  const dlg = _upgDialog;
  const row = dlg && _upgrades.apps[dlg.app];
  if (!row || !(row.update_available || row.downgrade || row.interrupted) || _upgJob(dlg.app)?.state === 'running') return;
  dlg.loading = true;
  renderUpgradeDialog();
  const res = await authPost('/api/apps/upgrade', { app: dlg.app, dry_run: true });
  if (_upgDialog !== dlg) return;
  dlg.loading = false;
  if (res.error) dlg.error = res.error; else dlg.plan = res;
  renderUpgradeDialog();
}

async function startAppUpgrade(kind) {
  const dlg = _upgDialog;
  if (!dlg) return;
  const payload = { app: dlg.app };
  if (kind === 'upgrade' && dlg.step === 'upgrade') payload.allow_major = true;
  await withBusyAction('app-' + kind + ':' + dlg.app, null, '', async () => {
    const res = await authPost('/api/apps/' + kind, payload);
    if (_upgDialog !== dlg) return;
    if (res.error) { dlg.error = res.error; dlg.step = ''; renderUpgradeDialog(); return; }
    dlg.step = '';
    dlg.error = '';
    dlg.plan = null;
    _upgrades.jobs[dlg.app] = { app: dlg.app, kind, state: 'running', phase: 'Starting' };
    renderUpgradeDialog();
    markAppUpgrades();
    document.getElementById('upgrade-close')?.focus();
    loadAppUpgrades();
  });
}

function renderUpgradeDialog() {
  const dlg = _upgDialog;
  const body = document.getElementById('upgrade-body');
  const row = dlg && _upgrades.apps[dlg.app];
  if (!row || !body) return;
  const out = document.createDocumentFragment();
  const say = (cls, text) => { const p = _usbhEl('p', cls, text); p.style.overflowWrap = 'anywhere'; out.appendChild(p); return p; };
  const warn = text => { const p = say('hint', ''); p.appendChild(_usbhPill('warn', 'Note')); p.appendChild(document.createTextNode(' ' + text)); };
  const buttons = _usbhEl('div', 'row');
  const button = (key, cls, text, fn) => {
    const b = _usbhEl('button', cls, text);
    b.type = 'button';
    b.dataset.key = key;
    b.onclick = fn;
    buttons.appendChild(b);
  };
  const setStep = step => { dlg.step = step; renderUpgradeDialog(); document.querySelector('#upgrade-body button')?.focus(); };
  const job = _upgJob(dlg.app);
  const busy = Boolean((job && job.state === 'running') || row.upgrade_running);
  document.getElementById('upgrade-title').textContent = 'Version of ' + dlg.app;

  const facts = say('', '');
  facts.appendChild(document.createTextNode('Runs '));
  facts.appendChild(_usbhEl('strong', 'mono', row.running_version || 'an unknown version'));
  facts.appendChild(document.createTextNode(' on ' + row.node_id));
  if (row.target_version && row.up_to_date !== true) {
    facts.appendChild(document.createTextNode('. The catalog has '));
    facts.appendChild(_usbhEl('strong', 'mono', row.target_version));
  }
  facts.appendChild(document.createTextNode('.'));

  if (busy) {
    say('', ((job && job.phase) || 'An upgrade is under way') + '…');
    say('hint', 'This can take several minutes on an old phone. You can close this window, the result stays here.');
  } else if (dlg.step === 'upgrade') {
    const plan = dlg.plan || {};
    say('', plan.reason || row.reason);
    say('', 'Read the release notes of ' + dlg.app + ' first. ' + (plan.backup
      ? 'A checked backup is made before the upgrade, but putting it back is work you do by hand.'
      : 'If it does not start, the old version is started again.'));
    button('back', 'small', 'Not now', () => setStep(''));
    button('go-major', 'small danger', 'Upgrade anyway', () => startAppUpgrade('upgrade'));
  } else if (dlg.step === 'rollback') {
    const back = row.rollback || {};
    say('', 'Stop ' + (row.running_version || 'the current version') + ' and start ' + back.version + ' with the settings it had before the upgrade?');
    (back.warnings || []).forEach(warn);
    button('back', 'small', 'Not now', () => setStep(''));
    button('go-back', 'small danger', 'Go back to ' + back.version, () => startAppUpgrade('rollback'));
  } else {
    if (job && job.message) {
      const p = say('', '');
      p.appendChild(_usbhPill(job.state === 'done' ? 'ok' : 'bad', job.state === 'done' ? 'Done' : 'Failed'));
      p.appendChild(document.createTextNode(' ' + job.message));
      (job.warnings || []).forEach(warn);
    } else if (row.last && row.last.message) {
      say('hint', 'Last time (' + new Date(Number(row.last.at) * 1000).toLocaleString() + '): ' + row.last.message);
    }
    if (row.interrupted) say('', 'An earlier upgrade was interrupted. Finish it, or go back to ' + ((row.rollback || {}).version || 'the previous version') + '.');
    else say(row.update_available ? '' : 'hint', row.reason);
    if (row.history_error) warn(row.history_error);
    if (dlg.loading) say('hint', 'Checking ' + row.node_id + '…');
    if (dlg.error) { const p = say('', ''); p.appendChild(_usbhPill('bad', 'Not now')); p.appendChild(document.createTextNode(' ' + dlg.error)); }
    const plan = dlg.plan;
    if (plan) {
      const list = _usbhEl('ol');
      list.style.cssText = 'margin:0 0 10px; padding-left:22px;';
      (plan.steps || []).forEach(t => { const li = _usbhEl('li', '', t); li.style.margin = '4px 0'; list.appendChild(li); });
      out.appendChild(list);
      if (!plan.interrupted) say('hint', plan.backup ? 'A backup is made and checked first.' : 'This app keeps no data, so no backup is made.');
      (plan.warnings || []).forEach(warn);
      const label = plan.interrupted ? 'Finish the upgrade' : (plan.downgrade ? 'Change to ' : 'Upgrade to ') + (plan.target_version || '');
      button('go', 'small primary', label, () => plan.needs_confirmation ? setStep('upgrade') : startAppUpgrade('upgrade'));
    }
    if (row.rollback && row.rollback.version) button('to-back', 'small', 'Go back to ' + row.rollback.version, () => setStep('rollback'));
  }
  if (buttons.childNodes.length) out.appendChild(buttons);
  patchInto(body, out);
}

function openAppFromRunning(name) {
  selectTab('deploy', { fromUser: true });
  setTimeout(() => openAppDetail(String(name)), 60);
}

async function loadDeployedServices() {
  const tbl = document.getElementById('apps-deployed-table');
  if (!tbl || !getToken()) return;
  const current = appRequestGuard();
  try {
    const r = await apiFetch('/api/apps/deployed', { timeoutMs: 12000 });
    const d = await readJsonSafe(r);
    if (!current()) return;
    if (r.status === 401 || r.status === 429) {
      handleAuthFailure(r.status, d && d.retry_after_sec);
      return;
    }
    if (!r.ok || !d) {
      tbl.innerHTML = '<p class="hint">Services error: ' + esc((d && d.error) || ('HTTP ' + r.status)) + '</p>';
      return;
    }
    const svcs = Array.isArray(d.services) ? d.services : [];
    deployedServicesCache = svcs;
    populateLogsPicker();
    const logAppsList = document.getElementById('ops-log-apps-list');
    if (logAppsList) {
      logAppsList.replaceChildren();
      Array.from(new Set(svcs.map(s => String(s && s.name || '')).filter(Boolean))).sort().forEach(nm => {
        const o = document.createElement('option');
        o.value = nm;
        logAppsList.appendChild(o);
      });
    }
    renderDeployedServices();
    if (appCatalogCache.length && document.getElementById('panel-deploy').classList.contains('active')) renderAppCatalog();
  } catch (e) {
    if (!current()) return;
    tbl.innerHTML = '<p class="hint">Services error: ' + esc(e && e.message ? e.message : String(e)) + '</p>';
  }
}

async function serviceActionUi(name, nodeId, action) {
  if (action === 'remove' && !confirmAction('Remove service "' + name + '" from ' + nodeId + ' (persistent data is preserved unless purged via CLI)?')) return;
  await withBusyAction('svc-act:' + name + ':' + action, null, '', async () => {
    const data = await authPost('/api/apps/action', { name, node_id: nodeId, action });
    if (data.error || !data.ok) { showToast('Action failed: ' + (data.error || 'unknown error'), 'bad'); return; }
    showToast('Service "' + name + '" ' + action + ' complete.', 'ok');
    if (_phonePageId === String(nodeId)) loadPhoneApps();
    else loadDeployedServices();
    if (action === 'remove') loadIngressRoutes();
  });
}

let appLogRequest = 0;
let _currentAppLog = { name: '', nodeId: '', raw: '' };

function toggleLogWrap(boxId, btn) {
  const box = document.getElementById(boxId);
  if (!box) return;
  const nowNoWrap = box.classList.toggle('nowrap');
  if (btn) btn.setAttribute('aria-pressed', nowNoWrap ? 'false' : 'true');
}

function renderAppLogView() {
  const viewer = document.getElementById('app-logs-viewer');
  if (!viewer) return;
  const raw = String(_currentAppLog.raw || '');
  if (!raw) { viewer.textContent = ''; return; }
  const q = (document.getElementById('app-logs-search')?.value || '').trim().toLowerCase();
  if (!q) {
    viewer.textContent = raw;
  } else {
    const matched = raw.split('\n').filter(line => line.toLowerCase().includes(q));
    viewer.textContent = matched.length ? matched.join('\n') : '(no lines match "' + q + '")';
  }
  viewer.scrollTop = viewer.scrollHeight;
}

function refreshCurrentAppLogs() {
  if (_currentAppLog.name && _currentAppLog.nodeId) viewAppLogs(_currentAppLog.name, _currentAppLog.nodeId);
}

function downloadAppLogs() {
  const txt = document.getElementById('app-logs-viewer')?.textContent || _currentAppLog.raw || '';
  if (!txt) { showToast('No app logs to download.', 'warn'); return; }
  const blob = new Blob([txt], { type: 'text/plain' });
  const a = document.createElement('a');
  const url = URL.createObjectURL(blob);
  a.href = url;
  a.download = 'phonecluster-' + (_currentAppLog.name || 'app') + '-' + Date.now() + '.log';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function viewAppLogs(name, nodeId) {
  if (!getToken()) return;
  const sessionCurrent = appRequestGuard();
  const seq = ++appLogRequest;
  const current = () => seq === appLogRequest && sessionCurrent();
  const box = document.getElementById('app-logs-box');
  const title = document.getElementById('app-logs-title');
  const viewer = document.getElementById('app-logs-viewer');
  if (!box || !viewer) return;
  showLogsPanelFor(name, nodeId);
  const tail = Number(document.getElementById('logs-tail')?.value || 200) || 200;
  _currentAppLog = { name: String(name), nodeId: String(nodeId), raw: '' };
  title.textContent = 'Logs: ' + name + ' (' + nodeId + ')';
  document.getElementById('app-logins-list')?.replaceChildren();
  const rBtn = document.getElementById('btn-app-logs-refresh');
  if (rBtn) rBtn.hidden = false;
  const dlBtn = document.getElementById('btn-app-logs-dl');
  if (dlBtn) dlBtn.hidden = false;
  viewer.textContent = 'Loading logs...';
  box.style.display = 'block';
  try {
    const r = await apiFetch('/api/apps/logs?name=' + encodeURIComponent(name) + '&node_id=' + encodeURIComponent(nodeId) + '&tail=' + encodeURIComponent(tail), { timeoutMs: 12000 });
    const d = await readJsonSafe(r);
    if (!current()) return;
    if (r.status === 401 || r.status === 429) {
      handleAuthFailure(r.status, d && d.retry_after_sec);
      return;
    }
    if (!r.ok || !d || !d.ok) {
      viewer.textContent = 'Error loading logs: ' + ((d && d.error) || ('HTTP ' + r.status));
      return;
    }
    _currentAppLog.raw = d.logs || '(no log output yet)';
    viewer.textContent = d.logs || '(no log output yet)';
    if ((document.getElementById('app-logs-search')?.value || '').trim()) {
      renderAppLogView();
    } else {
      viewer.scrollTop = viewer.scrollHeight;
    }
  } catch (e) {
    if (!current()) return;
    viewer.textContent = 'Error loading logs: ' + (e && e.message ? e.message : String(e));
  }
}

async function viewAppCredentials(name) {
  if (!getToken()) return;
  appLogRequest++;
  _currentAppLog = { name: '', nodeId: '', raw: '' };
  const box = document.getElementById('app-logs-box');
  const title = document.getElementById('app-logs-title');
  const viewer = document.getElementById('app-logs-viewer');
  if (!box || !viewer) return;
  showLogsPanelFor(name, null);
  title.textContent = 'Logins: ' + name;
  viewer.textContent = '';
  const rBtn = document.getElementById('btn-app-logs-refresh');
  if (rBtn) rBtn.hidden = true;
  const dlBtn = document.getElementById('btn-app-logs-dl');
  if (dlBtn) dlBtn.hidden = true;
  box.style.display = 'block';
  const list = document.getElementById('app-logins-list');
  if (!list) return;
  list.replaceChildren();
  await showDeployLogins(name, list, { title: false });
}

function closeAppLogs() {
  appLogRequest++;
  _currentAppLog = { name: '', nodeId: '', raw: '' };
  const title = document.getElementById('app-logs-title');
  const viewer = document.getElementById('app-logs-viewer');
  if (title) title.textContent = 'Pick an app above';
  if (viewer) viewer.textContent = '';
  const srch = document.getElementById('app-logs-search');
  if (srch) srch.value = '';
  const rBtn = document.getElementById('btn-app-logs-refresh');
  if (rBtn) rBtn.hidden = true;
  const dlBtn = document.getElementById('btn-app-logs-dl');
  if (dlBtn) dlBtn.hidden = true;
  document.getElementById('app-logins-list')?.replaceChildren();
}

let deployedServicesCache = [];

function populateLogsPicker() {
  const sel = document.getElementById('logs-service');
  if (!sel) return;
  const prev = sel.value;
  sel.replaceChildren();
  const first = document.createElement('option');
  first.value = '';
  first.textContent = deployedServicesCache.length ? 'Choose an app...' : (getToken() ? 'Nothing deployed yet' : 'Log in to list apps');
  sel.appendChild(first);
  deployedServicesCache.forEach((s, idx) => {
    const opt = document.createElement('option');
    opt.value = String(idx);
    opt.textContent = String(s.name || '?') + ' on ' + String(s.node_id || '?') + ' (' + String(s.status || 'unknown') + ')';
    sel.appendChild(opt);
  });
  if (prev && Number(prev) < deployedServicesCache.length) sel.value = prev;
}

function showLogsPanelFor(name, nodeId) {
  if (!document.getElementById('panel-logs')?.classList.contains('active')) selectTab('logs');
  const idx = deployedServicesCache.findIndex(s => s && s.name === name && (nodeId === null || s.node_id === nodeId));
  const sel = document.getElementById('logs-service');
  if (sel && idx >= 0) sel.value = String(idx);
}

function selectedLogsService() {
  const raw = document.getElementById('logs-service')?.value || '';
  const svc = raw === '' ? null : deployedServicesCache[Number(raw)];
  if (!svc) showToast('Pick a deployed app first.', 'warn');
  return svc || null;
}

function showSelectedAppLogs() {
  const svc = selectedLogsService();
  if (svc) viewAppLogs(String(svc.name), String(svc.node_id));
}

function showSelectedAppLogins() {
  const svc = selectedLogsService();
  if (svc) viewAppCredentials(String(svc.name));
}

async function loadLogsTab() {
  if (!getToken()) {
    deployedServicesCache = [];
    populateLogsPicker();
    return;
  }
  await loadDeployedServices();
}

let _importMode = 'json';

function setImportMode(mode) {
  _importMode = mode === 'compose' ? 'compose' : 'json';
  const isCompose = _importMode === 'compose';
  const bC = document.getElementById('btn-import-mode-compose');
  const bJ = document.getElementById('btn-import-mode-json');
  if (bC) { bC.className = 'small' + (isCompose ? ' primary' : ''); bC.setAttribute('aria-pressed', isCompose ? 'true' : 'false'); }
  if (bJ) { bJ.className = 'small' + (!isCompose ? ' primary' : ''); bJ.setAttribute('aria-pressed', !isCompose ? 'true' : 'false'); }
  const opts = document.getElementById('compose-import-opts');
  if (opts) opts.style.display = isCompose ? '' : 'none';
  const convBtn = document.getElementById('btn-convert-compose');
  if (convBtn) convBtn.style.display = isCompose ? '' : 'none';
  const revBtn = document.getElementById('btn-review-import');
  if (revBtn) revBtn.style.display = isCompose ? 'none' : '';
  const ta = document.getElementById('app-import-json');
  if (ta) {
    ta.placeholder = isCompose
      ? 'services:\n  myapp:\n    image: nginx:1.27-alpine\n    ports:\n      - "8088:80"\n    volumes:\n      - ./data:/usr/share/nginx/html'
      : '{"name": "my-service", "type": "app", "description": "Custom HTTP service", "preferred_tiers": [3, 2, 1], "min_ram_mb": 256, "ports": [{"internal": 8000, "expose": 8000, "proto": "tcp"}], "adapters": {"tier1_termux": {"start_cmd": "python3 -m http.server 8000"}}}';
  }
}

function openImportCard(mode) {
  const card = document.getElementById('app-import-card');
  if (!card) return;
  card.open = true;
  setImportMode(mode || 'compose');
  smoothScrollIntoView(card, 'start');
  setTimeout(() => document.getElementById('app-import-json')?.focus(), 80);
}

async function convertComposeInput() {
  const rawTxt = (document.getElementById('app-import-json')?.value || '').trim();
  const box = document.getElementById('app-import-review-box');
  if (!rawTxt) { showToast('Paste or load a docker-compose.yml first.', 'warn'); return; }
  if (new Blob([rawTxt]).size > MAX_PROFILE_UPLOAD_BYTES) {
    showToast('Compose file exceeds 64 KB limit.', 'bad');
    return;
  }
  await withBusyAction('convert-compose', 'btn-convert-compose', 'Converting...', async () => {
    const payload = {
      compose: rawTxt,
      service: (document.getElementById('compose-service-name')?.value || '').trim(),
      name: (document.getElementById('compose-app-name')?.value || '').trim(),
      category: (document.getElementById('compose-category')?.value || 'other').trim(),
    };
    const data = await authPost('/api/apps/import-compose', payload);
    if (!data || !data.ok || !data.profile) {
      if (box) {
        box.style.display = 'block';
        box.replaceChildren();
        box.appendChild(_mkPill('ERROR', 'bad'));
        const msg = document.createElement('div');
        msg.style.marginTop = '4px';
        msg.style.whiteSpace = 'pre-line';
        msg.textContent = String((data && data.error) || 'Could not convert compose file.');
        box.appendChild(msg);
        if (data && Array.isArray(data.services) && data.services.length) {
          const hint = document.createElement('div');
          hint.className = 'hint';
          hint.textContent = 'Services in this file: ' + data.services.join(', ') + ' — enter one in "Service name" above and convert again.';
          box.appendChild(hint);
        }
      }
      showToast((data && data.error) || 'Compose conversion failed.', 'bad');
      return;
    }
    const ta = document.getElementById('app-import-json');
    if (ta) ta.value = JSON.stringify(data.profile, null, 2);
    setImportMode('json');
    const noteCount = (Array.isArray(data.warnings) ? data.warnings.length : 0) + (Array.isArray(data.notes) ? data.notes.length : 0);
    showToast('Converted "' + data.service + '" → hardened profile "' + data.name + '"' + (noteCount ? (' (' + noteCount + ' note(s))') : '') + ' — running Security Review…', 'ok');
    await reviewCustomProfile();
  });
}

function onCustomProfileJsonInput() {
  pendingCustomProfileObj = null;
  const btn2 = document.getElementById('btn-confirm-import');
  if (btn2) btn2.disabled = true;
}

function loadCustomProfileFile(input) {
  const file = input && input.files && input.files[0];
  if (!file) return;
  if (file.size > MAX_PROFILE_UPLOAD_BYTES) {
    showToast('Profile file exceeds 64 KB safety limit.', 'bad');
    input.value = '';
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    const content = String(reader.result || '');
    const ta = document.getElementById('app-import-json');
    if (ta) ta.value = content;
    pendingCustomProfileObj = null;
    const btn2 = document.getElementById('btn-confirm-import');
    if (btn2) btn2.disabled = true;
    const lower = String(file.name || '').toLowerCase();
    if (lower.endsWith('.yml') || lower.endsWith('.yaml') || /^\s*services\s*:/m.test(content)) {
      setImportMode('compose');
      showToast('Loaded "' + file.name + '" — click Convert Compose → Profile JSON.', 'ok');
    } else {
      setImportMode('json');
      showToast('Loaded "' + file.name + '" — click Step 1: Security Review.', 'ok');
    }
  };
  reader.readAsText(file);
  input.value = '';
}

async function reviewCustomProfile() {
  const rawTxt = (document.getElementById('app-import-json')?.value || '').trim();
  const box = document.getElementById('app-import-review-box');
  const btn2 = document.getElementById('btn-confirm-import');
  if (btn2) btn2.disabled = true;
  pendingCustomProfileObj = null;
  if (!rawTxt) { showToast('Paste or load a JSON profile first.', 'warn'); return; }
  if (new Blob([rawTxt]).size > MAX_PROFILE_UPLOAD_BYTES) {
    showToast('Profile JSON exceeds 64 KB limit.', 'bad');
    return;
  }
  let parsed;
  try {
    parsed = JSON.parse(rawTxt);
  } catch (e) {
    showToast('Invalid JSON syntax: ' + e.message, 'bad');
    return;
  }
  await withBusyAction('review-import', 'btn-review-import', 'Reviewing...', async () => {
    const overwrite = Boolean(document.getElementById('app-import-overwrite')?.checked);
    const data = await authPost('/api/apps/import', { profile: parsed, dry_run: true, overwrite });
    if (!box) return;
    box.style.display = 'block';
    if (!data || !data.valid) {
      const errs = (data && Array.isArray(data.errors) && data.errors.length) ? data.errors : [(data && data.error) || 'Validation failed'];
      box.innerHTML = '<span class="pill bad">BLOCKED</span> <strong>Security Validation Failed:</strong><ul>'
        + errs.map(er => '<li>' + esc(er) + '</li>').join('') + '</ul>';
      return;
    }
    pendingCustomProfileObj = parsed;
    if (btn2) btn2.disabled = false;
    const risk = String(data.risk_level || 'low');
    const rCls = risk === 'low' ? 'ok' : 'warn';
    const warns = Array.isArray(data.warnings) ? data.warnings : [];
    const cmds = (data.summary && Array.isArray(data.summary.commands)) ? data.summary.commands : [];
    box.innerHTML = '<div><span class="pill ' + rCls + '">RISK: ' + esc(risk.toUpperCase()) + '</span> '
      + '<strong>' + esc(data.name) + '</strong> — Ready for Step 2 confirmation</div>'
      + (warns.length ? '<ul style="margin:6px 0;">' + warns.map(w => '<li>' + esc(w) + '</li>').join('') + '</ul>' : '<p class="hint">No security warnings.</p>')
      + (cmds.length ? '<pre class="code" style="margin-top:6px;">' + esc(cmds.join('\n')) + '</pre>' : '');
    showToast('Security review passed — inspect warnings and click Step 2 to save.', 'ok');
  });
}

async function confirmImportProfile() {
  if (!pendingCustomProfileObj) { showToast('Run Step 1: Security Review first.', 'warn'); return; }
  await withBusyAction('confirm-import', 'btn-confirm-import', 'Saving...', async () => {
    const overwrite = Boolean(document.getElementById('app-import-overwrite')?.checked);
    const data = await authPost('/api/apps/import', { profile: pendingCustomProfileObj, dry_run: false, overwrite });
    if (!data || !data.saved) {
      const msg = (data && data.errors && data.errors[0]) || (data && data.error) || 'Save failed';
      showToast('Import failed: ' + msg, 'bad');
      return;
    }
    pendingCustomProfileObj = null;
    const btn2 = document.getElementById('btn-confirm-import');
    if (btn2) btn2.disabled = true;
    const box = document.getElementById('app-import-review-box');
    if (box) { box.innerHTML = ''; box.style.display = 'none'; }
    showToast('Saved custom profile "' + data.name + '" to apps/custom/!', 'ok');
    loadAppCatalog();
  });
}

async function deleteCustomProfileUi(name) {
  if (!confirmAction('Delete custom profile "' + name + '" from apps/custom/?')) return;
  await withBusyAction('del-prof:' + name, null, '', async () => {
    const data = await authPost('/api/apps/profile/delete', { name });
    if (data.error || !data.deleted) { showToast('Delete failed: ' + (data.error || 'not found'), 'bad'); return; }
    showToast('Deleted custom profile "' + name + '".', 'warn');
    loadAppCatalog();
  });
}

async function loadIngressRoutes() {
  const tbl = document.getElementById('ingress-routes-table');
  if (!tbl || !getToken()) return;
  try {
    const r = await apiFetch('/api/ingress', { timeoutMs: 10000 });
    if (r.status === 401 || r.status === 429) {
      const body = await readJsonSafe(r);
      handleAuthFailure(r.status, body && body.retry_after_sec);
      return;
    }
    const d = await readJsonSafe(r);
    if (!r.ok || !d) {
      tbl.innerHTML = '<p class="hint">Ingress error: ' + esc((d && d.error) || ('HTTP ' + r.status)) + '</p>';
      return;
    }
    const routes = Array.isArray(d.routes) ? d.routes : [];
    if (!routes.length) {
      tbl.innerHTML = '<p class="hint">No dynamic Ingress routes active yet. Expose an app port above.</p>';
      return;
    }
    const masterHost = window.location.hostname || '127.0.0.1';
    tbl.innerHTML = '<div style="overflow-x:auto;"><table><thead><tr>'
      + '<th>Proto</th><th>Master Endpoint</th><th>Cluster Target</th><th>Active</th><th>Traffic</th><th>Status</th><th>Action</th>'
      + '</tr></thead><tbody>'
      + routes.map(rt => {
          const ep = masterHost + ':' + rt.listen_port;
          const actN = rt.proto === 'udp' ? (rt.active_sessions || 0) : (rt.active_connections || 0);
          const kb = (((rt.bytes_in || 0) + (rt.bytes_out || 0)) / 1024).toFixed(1);
          const stPill = rt.running ? '<span class="pill ok">LIVE</span>' : '<span class="pill bad">' + esc(rt.last_error || 'STOPPED') + '</span>';
          return '<tr>'
            + '<td class="mono"><strong>' + esc(String(rt.proto || 'tcp').toUpperCase()) + '</strong></td>'
            + '<td class="mono">' + esc(ep) + ' <button class="small ghost" onclick="copyText(' + jsArg(ep) + ', \'Copied Master endpoint!\')">Copy</button></td>'
            + '<td class="mono">' + esc(rt.target_node) + ' (' + esc(rt.target_host || '?') + ':' + esc(rt.target_port) + ')</td>'
            + '<td class="mono">' + esc(actN) + '</td>'
            + '<td class="mono">' + esc(kb) + ' KB</td>'
            + '<td>' + stPill + '</td>'
            + '<td><button class="small danger" onclick="unexposeIngressPort(' + Number(rt.listen_port) + ',' + jsArg(rt.proto) + ')">Unexpose</button></td>'
            + '</tr>';
        }).join('')
      + '</tbody></table></div>';
  } catch (e) {
    tbl.innerHTML = '<p class="hint">Ingress error: ' + esc(e && e.message ? e.message : String(e)) + '</p>';
  }
}

async function exposeIngressPort() {
  const listen_port = Number(document.getElementById('ing-listen-port')?.value);
  const proto = document.getElementById('ing-proto')?.value || 'tcp';
  const target_node = document.getElementById('ing-target-node')?.value || '';
  const target_port = Number(document.getElementById('ing-target-port')?.value);
  const max_n = Number(document.getElementById('ing-max-conn')?.value || 128);
  const app_name = (document.getElementById('ing-app-name')?.value || '').trim();
  const maxLimit = proto === 'udp' ? 2048 : 1024;
  if (!safePort(listen_port) || !safePort(target_port) || !target_node || !Number.isInteger(max_n) || max_n < 1 || max_n > maxLimit) {
    showToast('Enter valid Master port (1–65535), target node, node port, and limit (1–' + maxLimit + ').', 'warn');
    return;
  }
  await withBusyAction('expose-ing', 'btn-expose-ingress', 'Exposing...', async () => {
    const data = await authPost('/api/ingress/expose', {
      listen_port, proto, target_node, target_port, app_name,
      max_connections: proto === 'tcp' ? max_n : 128,
      max_sessions: proto === 'udp' ? max_n : 256,
    });
    if (data.error) { showToast('Expose failed: ' + data.error, 'bad'); return; }
    showToast('Exposed ' + proto.toUpperCase() + ' :' + listen_port + ' → ' + target_node + ':' + target_port + '!', 'ok');
    loadIngressRoutes();
  });
}

async function unexposeIngressPort(listenPort, proto) {
  await withBusyAction('unexpose-ing:' + proto + ':' + listenPort, null, '', async () => {
    const data = await authPost('/api/ingress/unexpose', { listen_port: listenPort, proto });
    if (data.error) { showToast('Unexpose failed: ' + data.error, 'bad'); return; }
    showToast('Removed ingress route ' + String(proto).toUpperCase() + ':' + listenPort + '.', 'neutral');
    loadIngressRoutes();
  });
}

/* ---------------- Zero-Trust Auto-Update & Profile Backup Vault ---------------- */

function openAutoUpdateVaultTab() {
  selectTab('settings');
  const card = document.getElementById('autoupdate-card');
  if (card && typeof card.scrollIntoView === 'function') {
    card.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
}

function onAuBackupTargetChange() {
  const mode = document.getElementById('au-backup-target')?.value || 'both';
  const mWrap = document.getElementById('au-master-dir-wrap');
  const wWrap = document.getElementById('au-worker-dir-wrap');
  const sWrap = document.getElementById('au-storage-node-wrap');
  if (mWrap) mWrap.style.display = '';
  if (wWrap) wWrap.style.display = (mode === 'master') ? 'none' : '';
  if (sWrap) sWrap.style.display = (mode === 'storage_node') ? '' : 'none';
}

function _populateAuWorkerSelects(workers, cfg) {
  const list = Array.isArray(workers) ? workers : [];
  const canarySel = document.getElementById('au-canary-node');
  const storageSel = document.getElementById('au-storage-node');
  const probeSel = document.getElementById('au-probe-node');
  if (canarySel) {
    const cur = (cfg && cfg.canary_node) ? cfg.canary_node : canarySel.value;
    canarySel.innerHTML = '<option value="">Auto (First Online Pinned Worker)</option>'
      + list.map(w => '<option value="' + esc(w.id) + '">' + esc(w.id) + ' (T' + esc(w.tier || 0) + (w.tls_pinned ? ' · TLS' : ' · unpinned') + ')</option>').join('');
    canarySel.value = cur || '';
  }
  if (storageSel) {
    const curS = (cfg && cfg.backup_storage_node) ? cfg.backup_storage_node : storageSel.value;
    storageSel.innerHTML = '<option value="">Select storage worker...</option>'
      + list.map(w => '<option value="' + esc(w.id) + '">' + esc(w.id) + ' (T' + esc(w.tier || 0) + ')</option>').join('');
    storageSel.value = curS || '';
  }
  if (probeSel) {
    const curP = probeSel.value;
    probeSel.innerHTML = '<option value="">Master Host (Local)</option>'
      + list.map(w => '<option value="' + esc(w.id) + '">Worker: ' + esc(w.id) + '</option>').join('');
    if (curP && list.some(w => w.id === curP)) probeSel.value = curP;
  }
}

async function loadAutoUpdateSection() {
  if (!getToken()) return;
  const tbl = document.getElementById('au-snapshots-table');
  try {
    const r = await apiFetch('/api/autoupdate/status', { timeoutMs: 10000 });
    if (r.status === 401 || r.status === 429) {
      const b = await readJsonSafe(r);
      handleAuthFailure(r.status, b && b.retry_after_sec);
      return;
    }
    const data = await readJsonSafe(r);
    if (!r.ok || !data || data.error) {
      if (tbl) tbl.innerHTML = '<p class="hint">Auto-Update status error: ' + esc((data && data.error) || ('HTTP ' + r.status)) + '</p>';
      return;
    }
    auAuthLockout = !Boolean(data.dashboard_require_auth);
    const lockBanner = document.getElementById('au-auth-lockout-banner');
    if (lockBanner) lockBanner.classList.toggle('hidden', !auAuthLockout);

    const cfg = data.config || {};
    const st = data.state || {};
    const pill = document.getElementById('au-mode-pill');
    if (pill) {
      pill.textContent = cfg.enabled ? ('ENABLED · ' + String(cfg.schedule || 'daily').toUpperCase()) : 'DISABLED (OPT-IN)';
      pill.className = 'pill ' + (cfg.enabled ? 'ok' : 'neutral');
    }

    const chips = document.getElementById('au-status-chips');
    if (chips) {
      const lr = st.last_run || null;
      chips.innerHTML = '<span class="pill neutral mono">Current: ' + esc(st.current_version || 'v0.1.0') + '</span>'
        + '<span class="pill accent mono">Anti-Downgrade Floor: ' + esc(st.min_allowed_version || 'v0.1.0') + '</span>'
        + '<span class="pill ' + (cfg.require_signed_tags ? 'ok' : 'warn') + '">' + (cfg.require_signed_tags ? '✓ Signed Tags Enforced' : '⚠ Unsigned Allowed') + '</span>'
        + '<span class="pill neutral">Save Target: ' + esc(String(cfg.backup_target || 'both').toUpperCase()) + '</span>'
        + (cfg.encrypt_backups ? '<span class="pill ok">🔐 Vault Encrypted (AES-256+HMAC)</span>' : '')
        + '<span class="pill neutral">Snapshots: ' + esc(data.snapshots_count || 0) + '</span>'
        + (lr ? '<span class="pill ' + (lr.ok ? 'ok' : 'bad') + '">Last Run: ' + esc(lr.status || '?') + '</span>' : '');
    }

    _populateAuWorkerSelects(data.workers || [], cfg);

    if (!auFormDirty) {
      const setV = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
      const setC = (id, v) => { const el = document.getElementById(id); if (el) el.checked = Boolean(v); };
      setV('au-enabled', cfg.enabled ? 'true' : 'false');
      setV('au-schedule', cfg.schedule || 'daily');
      setV('au-window', cfg.maintenance_window || '');
      setV('au-signers-file', cfg.allowed_signers_file || '');
      setV('au-health-timeout', String(cfg.health_timeout_sec ?? 45));
      setC('au-signed-tags', cfg.require_signed_tags !== false);
      setC('au-defer-jobs', cfg.defer_if_active_jobs !== false);
      setC('au-verify-profiles', cfg.verify_profiles_after_update !== false);
      setC('au-rollback-fail', cfg.rollback_on_health_failure !== false);
      setV('au-backup-target', cfg.backup_target || 'both');
      setV('au-master-dir', cfg.master_backup_dir || '~/.phonecluster/backups');
      setV('au-worker-dir', cfg.worker_backup_dir || '~/.phonecluster/backups');
      setV('au-keep-backups', String(cfg.keep_backups ?? 7));
      setV('au-min-disk-mb', String(cfg.min_free_disk_mb ?? 256));
      setV('au-max-app-mb', String(cfg.max_app_backup_mb ?? 256));
      setC('au-backup-appdata', cfg.backup_app_data !== false);
      onAuBackupTargetChange();
    }

    // Render alerts & blocked refs
    const alertsBox = document.getElementById('au-alerts-box');
    if (alertsBox) {
      const blocked = Array.isArray(st.blocked_refs) ? st.blocked_refs : [];
      const alerts = Array.isArray(st.alerts) ? st.alerts.slice(-5).reverse() : [];
      let html = '';
      if (blocked.length) {
        html += '<div class="check-item" style="border-color:var(--warn); margin-bottom:6px;"><strong>Blocked Release Tags (skipped after rollback):</strong> '
          + blocked.map(ref => '<span class="pill bad mono">' + esc(ref) + '</span> <button class="small ghost" onclick="unblockAuRef(' + jsArg(ref) + ')">Unblock</button>').join(' ')
          + '</div>';
      }
      if (alerts.length) {
        html += '<div class="check-item" style="border-color:var(--bad);"><strong>Recent Auto-Update Security &amp; Rollback Alerts:</strong><ul style="margin:6px 0 0 18px;">'
          + alerts.map(a => '<li><span class="pill bad">' + esc(a.kind) + '</span> ' + esc(a.message) + '</li>').join('')
          + '</ul></div>';
      }
      alertsBox.innerHTML = html;
    }

    await loadAutoUpdateBackups();
  } catch (e) {
    if (tbl) tbl.innerHTML = '<p class="hint">Auto-Update error: ' + esc(e && e.message ? e.message : String(e)) + '</p>';
  }
}

async function loadAutoUpdateBackups() {
  const tbl = document.getElementById('au-snapshots-table');
  if (!tbl || !getToken()) return;
  try {
    const r = await apiFetch('/api/autoupdate/backups', { timeoutMs: 10000 });
    const d = await readJsonSafe(r);
    if (!r.ok || !d) {
      tbl.innerHTML = '<p class="hint">Snapshots error: ' + esc((d && d.error) || ('HTTP ' + r.status)) + '</p>';
      return;
    }
    const snaps = Array.isArray(d.snapshots) ? d.snapshots : [];
    if (!snaps.length) {
      tbl.innerHTML = '<p class="hint">No Profile Vault snapshots recorded yet. Click "Create Profile Snapshot Now" or run a canary update.</p>';
      return;
    }
    tbl.innerHTML = '<div style="overflow-x:auto;"><table><thead><tr>'
      + '<th>Snapshot ID</th><th>Save Target</th><th>Refs</th><th>Running Profiles</th><th>Stored Copies</th><th>Action</th>'
      + '</tr></thead><tbody>'
      + snaps.map(s => {
          const profs = Array.isArray(s.running_profiles) && s.running_profiles.length ? s.running_profiles.join(', ') : '-';
          const locs = Array.isArray(s.locations) ? s.locations : [];
          const locsShort = locs.map(l => '<div class="mono" style="font-size:0.78rem;">' + esc(l) + '</div>').join('');
          return '<tr>'
            + '<td class="mono"><strong>' + esc(s.snapshot_id) + '</strong></td>'
            + '<td><span class="pill accent">' + esc(s.backup_target || 'both') + '</span></td>'
            + '<td class="mono">' + esc((s.from_ref || '-') + ' → ' + (s.to_ref || '-')) + '</td>'
            + '<td class="mono">' + esc(profs) + '</td>'
            + '<td>' + (locsShort || '<span class="hint">-</span>') + '</td>'
            + '<td><button class="small" onclick="restoreAuSnapshot(' + jsArg(s.snapshot_id) + ')">Restore</button></td>'
            + '</tr>';
        }).join('')
      + '</tbody></table></div>';
  } catch (e) {
    tbl.innerHTML = '<p class="hint">Snapshots error: ' + esc(e && e.message ? e.message : String(e)) + '</p>';
  }
}

async function probeAuBackupPath(role) {
  const box = document.getElementById('au-probe-feedback');
  const rawPath = role === 'worker'
    ? (document.getElementById('au-worker-dir')?.value || '').trim()
    : (document.getElementById('au-master-dir')?.value || '').trim();
  const nodeId = role === 'worker' ? (document.getElementById('au-probe-node')?.value || '').trim() : '';
  const btnId = role === 'worker' ? 'btn-au-probe-worker' : 'btn-au-probe-master';
  await withBusyAction('au-probe:' + role, btnId, 'Probing...', async () => {
    const data = await authPost('/api/autoupdate/probe-path', {
      path: rawPath,
      role: (role === 'worker' && nodeId) ? 'worker' : 'master',
      node_id: nodeId,
    });
    if (!box) return;
    box.style.display = 'block';
    if (data && data.valid) {
      box.style.borderColor = 'var(--ok)';
      box.innerHTML = '<span class="pill ok">✓ VALID PATH</span> <code class="mono">' + esc(data.resolved_path || rawPath) + '</code>'
        + ' · Free: <strong class="mono">' + esc(data.free_mb) + ' MB</strong> / ' + esc(data.total_mb) + ' MB'
        + ' · Writable: <strong>' + (data.writable ? 'YES' : 'NO') + '</strong>'
        + (data.warning ? '<div class="hint" style="margin-top:4px; color:var(--warn);">⚠ ' + esc(data.warning) + '</div>' : '');
      showToast('Backup path validated (' + data.free_mb + ' MB free).', 'ok');
    } else {
      box.style.borderColor = 'var(--bad)';
      box.innerHTML = '<span class="pill bad">✕ BLOCKED / INVALID</span> <span>' + esc((data && data.error) || 'Path rejected by safety validator') + '</span>';
      showToast('Path validation failed: ' + ((data && data.error) || 'invalid path'), 'bad');
    }
  });
}

async function saveAutoUpdateConfig() {
  await withBusyAction('au-save', 'btn-au-save', 'Saving...', async () => {
    const payload = {
      enabled: document.getElementById('au-enabled')?.value === 'true',
      schedule: document.getElementById('au-schedule')?.value || 'daily',
      maintenance_window: (document.getElementById('au-window')?.value || '').trim(),
      canary_node: document.getElementById('au-canary-node')?.value || '',
      allowed_signers_file: (document.getElementById('au-signers-file')?.value || '').trim(),
      health_timeout_sec: Number(document.getElementById('au-health-timeout')?.value || 45),
      require_signed_tags: Boolean(document.getElementById('au-signed-tags')?.checked),
      defer_if_active_jobs: Boolean(document.getElementById('au-defer-jobs')?.checked),
      verify_profiles_after_update: Boolean(document.getElementById('au-verify-profiles')?.checked),
      rollback_on_health_failure: Boolean(document.getElementById('au-rollback-fail')?.checked),
      backup_target: document.getElementById('au-backup-target')?.value || 'both',
      master_backup_dir: (document.getElementById('au-master-dir')?.value || '').trim(),
      worker_backup_dir: (document.getElementById('au-worker-dir')?.value || '').trim(),
      backup_storage_node: document.getElementById('au-storage-node')?.value || '',
      keep_backups: Number(document.getElementById('au-keep-backups')?.value || 7),
      min_free_disk_mb: Number(document.getElementById('au-min-disk-mb')?.value || 256),
      max_app_backup_mb: Number(document.getElementById('au-max-app-mb')?.value || 256),
      backup_app_data: Boolean(document.getElementById('au-backup-appdata')?.checked),
    };
    const data = await authPost('/api/autoupdate/config', payload);
    if (data.error) { showToast('Save failed: ' + data.error, 'bad'); return; }
    auFormDirty = false;
    const p = document.getElementById('au-unsaved-pill');
    if (p) p.style.display = 'none';
    showToast('Saved Zero-Trust Auto-Update & Profile Vault settings!', 'ok');
    loadAutoUpdateSection();
  });
}

async function createProfileSnapshotNow() {
  await withBusyAction('au-snapshot', 'btn-au-snapshot', 'Snapshotting...', async () => {
    const data = await authPost('/api/autoupdate/backup', {});
    if (data.error) { showToast('Snapshot failed: ' + data.error, 'bad'); return; }
    showToast('Created Profile Vault snapshot ' + (data.snapshot_id || '') + '!', 'ok');
    loadAutoUpdateSection();
  });
}

async function runAutoUpdateUi(dryRun) {
  if (!dryRun && !confirmAction('Run Zero-Trust Canary Auto-Update now? A pre-update Profile Vault snapshot will be taken first.')) return;
  const btnId = dryRun ? 'btn-au-dryrun' : 'btn-au-run';
  await withBusyAction('au-run:' + (dryRun ? 'dry' : 'live'), btnId, dryRun ? 'Checking...' : 'Updating...', async () => {
    const data = await authPost('/api/autoupdate/run', { trigger: 'manual', dry_run: Boolean(dryRun) });
    const outBox = document.getElementById('au-run-output');
    if (outBox) {
      outBox.style.display = 'block';
      outBox.style.borderColor = (data && data.ok) ? 'var(--ok)' : 'var(--bad)';
      outBox.innerHTML = '<span class="pill ' + ((data && data.ok) ? 'ok' : 'bad') + '">' + esc((data && data.status) || 'ERROR') + '</span> '
        + '<span>' + esc((data && (data.message || data.error)) || 'Done') + '</span>';
    }
    if (data.error || !data.ok) {
      showToast('Update: ' + ((data && (data.message || data.error)) || 'failed'), 'bad');
    } else {
      showToast(data.message || ('Status: ' + data.status), 'ok');
    }
    loadAutoUpdateSection();
  });
}

async function rollbackAutoUpdateUi() {
  if (!confirmAction('Roll back Master and online Workers to the previous version?')) return;
  await withBusyAction('au-rollback', 'btn-au-rollback', 'Rolling back...', async () => {
    const data = await authPost('/api/autoupdate/rollback', {});
    if (data.error || !data.ok) { showToast('Rollback failed: ' + (data.error || data.message || 'unknown'), 'bad'); return; }
    showToast('Rolled back to ' + (data.to_ref || 'previous version') + '!', 'warn');
    loadAutoUpdateSection();
  });
}

async function restoreAuSnapshot(snapshotId) {
  if (!confirmAction('Restore Master configs and Worker running profiles from snapshot "' + snapshotId + '"?')) return;
  await withBusyAction('au-restore:' + snapshotId, null, '', async () => {
    const data = await authPost('/api/autoupdate/restore', { snapshot_id: snapshotId, source: 'auto' });
    if (data.error || !data.ok) { showToast('Restore failed: ' + (data.error || 'partial failure'), 'bad'); return; }
    showToast('Restored profile snapshot ' + snapshotId + '!', 'ok');
    loadAutoUpdateSection();
  });
}

async function unblockAuRef(ref) {
  await withBusyAction('au-unblock:' + ref, null, '', async () => {
    const data = await authPost('/api/autoupdate/unblock', { ref });
    if (data.error) { showToast('Unblock failed: ' + data.error, 'bad'); return; }
    showToast('Unblocked release tag ' + ref + '.', 'ok');
    loadAutoUpdateSection();
  });
}

/* ---------------- Network section: USB Hardening, Link Health & Watchdog (STRICT ZERO-innerHTML) ---------------- */

function _usbhEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function _usbhPill(tone, label) {
  return _usbhEl('span', 'pill ' + (tone || 'neutral'), label);
}

function renderUsbHardeningPanel(data) {
  const audit = (data && data.audit) ? data.audit : {};
  const wd = (data && data.watchdog) ? data.watchdog : {};
  const wdCfg = (wd && wd.config) ? wd.config : {};

  const lockBanner = document.getElementById('usbh-lockout-banner');
  if (lockBanner) lockBanner.classList.toggle('hidden', Boolean(data && data.dashboard_require_auth));

  const pill = document.getElementById('usbh-wd-pill');
  if (pill) {
    pill.textContent = wdCfg.enabled ? (wd.running ? 'WATCHDOG: LIVE' : 'WATCHDOG: ENABLED') : 'WATCHDOG: OFF';
    pill.className = 'pill ' + (wdCfg.enabled ? 'ok' : 'neutral');
  }

  const chips = document.getElementById('usbh-status-chips');
  if (chips) {
    chips.replaceChildren();
    const iso = audit.isolation || {};
    const ug = audit.usbguard || {};
    const udev = audit.udev || {};
    const sock = audit.socket_helper || {};
    chips.appendChild(_usbhPill(
      iso.active && iso.ipv6_blocked ? 'ok' : 'warn',
      iso.active ? ('IPv4/IPv6 Isolation: ' + String(iso.backend || 'nft').toUpperCase() + (iso.ipv6_blocked ? ' (IPv6 Drop)' : '')) : 'IPv4/IPv6 Isolation: OFF'
    ));
    chips.appendChild(_usbhPill(
      ug.active && ug.precedence_ok ? 'ok' : 'warn',
      ug.active ? ('USBGuard: ACTIVE (' + String(ug.rule_count || 0) + ' rules)') : 'USBGuard: OFF'
    ));
    chips.appendChild(_usbhPill(
      udev.present && udev.ok ? 'ok' : 'warn',
      udev.present && udev.ok ? ('75-udev Pinning: OK (' + String((udev.pinned_serials || []).length) + ')') : '75-udev Pinning: MISSING'
    ));
    chips.appendChild(_usbhPill(
      sock.available ? 'ok' : 'neutral',
      sock.available ? 'Socket Helper: READY (SO_PEERCRED)' : 'Socket Helper: NOT INSTALLED'
    ));
    if (wd.update_lock_active) {
      chips.appendChild(_usbhPill('warn', 'Update Lock: ACTIVE (Watchdog Deferred)'));
    }
    if (audit.airgapped_l3_without_ntp) {
      chips.appendChild(_usbhPill('warn', 'Air-Gapped USB: Enable --allow-ntp for TLS/HMAC'));
    }
  }

  if (!usbhFormDirty) {
    const setV = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
    const setC = (id, v) => { const el = document.getElementById(id); if (el) el.checked = Boolean(v); };
    setV('usbh-wd-enabled', wdCfg.enabled ? 'true' : 'false');
    setV('usbh-wd-threshold', String(wdCfg.usb_fail_threshold ?? 4));
    setV('usbh-wd-cooldown', String(wdCfg.cooldown_sec ?? 300));
    setV('usbh-wd-max-hr', String(wdCfg.max_resets_per_hour ?? 3));
    setV('usbh-wd-poll', String(wdCfg.poll_interval_sec ?? 15));
    setC('usbh-wd-wifi-rec', wdCfg.dual_plane_wifi_reconcile !== false);
    setC('usbh-wd-uhubctl', Boolean(wdCfg.allow_uhubctl));
  }

  // Per-node USB link health table (zero innerHTML)
  const nodesWrap = document.getElementById('usbh-nodes-table');
  if (nodesWrap) {
    nodesWrap.replaceChildren();
    const rows = Array.isArray(audit.nodes) ? audit.nodes : [];
    if (!rows.length) {
      nodesWrap.appendChild(_usbhEl('p', 'hint', 'No USB hub phones configured in cluster.json yet.'));
    } else {
      const scroller = _usbhEl('div');
      scroller.style.overflowX = 'auto';
      const tbl = _usbhEl('table');
      const thead = _usbhEl('thead');
      const htr = _usbhEl('tr');
      for (const h of ['Node', 'Mode', 'Serial / VID', 'Pinned Iface', 'Driver', 'Speed / Power', 'RX/TX Errors & Drops']) {
        htr.appendChild(_usbhEl('th', '', h));
      }
      thead.appendChild(htr);
      tbl.appendChild(thead);

      const tbody = _usbhEl('tbody');
      for (const r of rows) {
        const tr = _usbhEl('tr');
        const tdNode = _usbhEl('td', 'mono');
        tdNode.appendChild(_usbhEl('strong', '', r.node_id || '?'));
        tr.appendChild(tdNode);

        const tdMode = _usbhEl('td');
        tdMode.appendChild(_usbhPill(r.mode === 'rndis' ? 'accent' : 'purple', r.mode === 'rndis' ? 'L3 /30' : 'ADB MESH'));
        tr.appendChild(tdMode);

        const serTxt = (r.serial || 'unassigned') + (r.id_vendor ? (' (' + r.id_vendor + ')') : '');
        tr.appendChild(_usbhEl('td', 'mono', serTxt));

        const tdIf = _usbhEl('td', 'mono');
        tdIf.appendChild(_usbhEl('span', '', r.iface || '-'));
        if (r.pinned && r.mode === 'rndis') {
          tdIf.appendChild(document.createTextNode(' '));
          tdIf.appendChild(_usbhPill('ok', 'PINNED'));
        }
        tr.appendChild(tdIf);

        const tdDrv = _usbhEl('td');
        const drvTone = r.driver_tier === 'preferred' ? 'ok' : (r.driver === 'offline' ? 'bad' : 'neutral');
        tdDrv.appendChild(_usbhPill(drvTone, r.driver || 'unknown'));
        tr.appendChild(tdDrv);

        const spd = r.speed_mbps ? (r.speed_mbps + ' Mbps') : 'n/a';
        const pwr = r.power_control || 'unknown';
        tr.appendChild(_usbhEl('td', 'mono', spd + ' · power=' + pwr));

        const tdErr = _usbhEl('td', 'mono');
        const errTxt = 'err ' + String(r.rx_errors || 0) + '/' + String(r.tx_errors || 0) + ' · drop ' + String(r.rx_dropped || 0) + '/' + String(r.tx_dropped || 0);
        tdErr.appendChild(_usbhPill(r.error_spike ? 'warn' : 'ok', errTxt));
        tr.appendChild(tdErr);

        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      scroller.appendChild(tbl);
      nodesWrap.appendChild(scroller);
    }
  }

  // Watchdog events table (zero innerHTML)
  const evWrap = document.getElementById('usbh-events-table');
  if (evWrap) {
    evWrap.replaceChildren();
    const events = Array.isArray(wd.events) ? wd.events : [];
    if (!events.length) {
      evWrap.appendChild(_usbhEl('p', 'hint', 'No USB freeze watchdog events recorded yet.'));
    } else {
      const scroller = _usbhEl('div');
      scroller.style.overflowX = 'auto';
      const tbl = _usbhEl('table');
      const thead = _usbhEl('thead');
      const htr = _usbhEl('tr');
      for (const h of ['Time', 'Node', 'Action', 'Stage', 'Detail']) {
        htr.appendChild(_usbhEl('th', '', h));
      }
      thead.appendChild(htr);
      tbl.appendChild(thead);

      const tbody = _usbhEl('tbody');
      for (const ev of events.slice(0, 20)) {
        const tr = _usbhEl('tr');
        const dt = ev.ts ? new Date(Number(ev.ts) * 1000).toLocaleTimeString() : '-';
        tr.appendChild(_usbhEl('td', 'mono', dt));
        tr.appendChild(_usbhEl('td', 'mono', ev.node_id || '-'));
        const tdAct = _usbhEl('td');
        const actStr = String(ev.action || 'event');
        const actTone = actStr.includes('absent') || actStr.includes('deferred') ? 'neutral' : (ev.ok ? 'ok' : 'bad');
        tdAct.appendChild(_usbhPill(actTone, actStr));
        tr.appendChild(tdAct);
        tr.appendChild(_usbhEl('td', 'mono', ev.stage != null ? ('S' + String(ev.stage)) : '-'));
        tr.appendChild(_usbhEl('td', '', ev.detail || ''));
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      scroller.appendChild(tbl);
      evWrap.appendChild(scroller);
    }
  }
}

async function loadUsbHardening() {
  if (!getToken()) return;
  const wrap = document.getElementById('usbh-nodes-table');
  try {
    const r = await apiFetch('/api/usb-hardening/status', { timeoutMs: 10000 });
    if (r.status === 401 || r.status === 429) {
      const b = await readJsonSafe(r);
      handleAuthFailure(r.status, b && b.retry_after_sec);
      return;
    }
    const data = await readJsonSafe(r);
    if (!r.ok || !data || data.error) {
      if (wrap) {
        wrap.replaceChildren(_usbhEl('p', 'hint', 'USB hardening status error: ' + String((data && data.error) || ('HTTP ' + r.status))));
      }
      return;
    }
    renderUsbHardeningPanel(data);
  } catch (e) {
    if (wrap) {
      wrap.replaceChildren(_usbhEl('p', 'hint', 'USB hardening error: ' + String(e && e.message ? e.message : e)));
    }
  }
}

async function previewUsbHardeningArtifact(kind) {
  const wrap = document.getElementById('usbh-preview-wrap');
  const title = document.getElementById('usbh-preview-title');
  const code = document.getElementById('usbh-preview-code');
  if (!wrap || !code) return;
  try {
    const r = await apiFetch('/api/usb-hardening/preview?kind=' + encodeURIComponent(kind), { timeoutMs: 10000 });
    const data = await readJsonSafe(r);
    if (!r.ok || !data || data.error) {
      showToast('Preview failed: ' + ((data && data.error) || ('HTTP ' + r.status)), 'bad');
      return;
    }
    const labels = {
      udev: '75-phonecluster-usb.rules + phonecluster-usb@.service Preview',
      nft: 'table inet phonecluster_usb (IPv4 + IPv6 Isolation) Preview',
      usbguard: '/etc/usbguard/rules.conf (BadUSB Protected) Preview',
      helper: 'phonecluster-usb-recover.socket + .service (SO_PEERCRED) Preview'
    };
    if (title) title.textContent = labels[kind] || 'Generated Policy Preview';
    code.textContent = String(data.text || '');
    wrap.style.display = 'block';
  } catch (e) {
    showToast('Preview error: ' + (e && e.message ? e.message : String(e)), 'bad');
  }
}

function closeUsbHardeningPreview() {
  const wrap = document.getElementById('usbh-preview-wrap');
  const code = document.getElementById('usbh-preview-code');
  if (wrap) wrap.style.display = 'none';
  if (code) code.textContent = '';
}

async function saveUsbWatchdogConfig() {
  await withBusyAction('usbh-save', 'btn-usbh-save', 'Saving...', async () => {
    const payload = {
      enabled: document.getElementById('usbh-wd-enabled')?.value === 'true',
      usb_fail_threshold: Number(document.getElementById('usbh-wd-threshold')?.value || 4),
      cooldown_sec: Number(document.getElementById('usbh-wd-cooldown')?.value || 300),
      max_resets_per_hour: Number(document.getElementById('usbh-wd-max-hr')?.value || 3),
      poll_interval_sec: Number(document.getElementById('usbh-wd-poll')?.value || 15),
      dual_plane_wifi_reconcile: Boolean(document.getElementById('usbh-wd-wifi-rec')?.checked),
      allow_uhubctl: Boolean(document.getElementById('usbh-wd-uhubctl')?.checked),
    };
    const data = await authPost('/api/usb-hardening/watchdog/config', payload);
    if (data.error) { showToast('Save failed: ' + data.error, 'bad'); return; }
    usbhFormDirty = false;
    const p = document.getElementById('usbh-unsaved-pill');
    if (p) p.style.display = 'none';
    showToast('Saved USB Freeze Watchdog policy!', 'ok');
    loadUsbHardening();
  });
}

async function runUsbWatchdogNow() {
  await withBusyAction('usbh-run', 'btn-usbh-run-wd', 'Checking...', async () => {
    const data = await authPost('/api/usb-hardening/watchdog/run', {});
    if (data.error) { showToast('Watchdog check failed: ' + data.error, 'bad'); return; }
    showToast('USB freeze watchdog check completed (' + String((data.events || []).length) + ' node(s)).', 'ok');
    loadUsbHardening();
  });
}

/* ---------------- 24/7 Operations Pack: Alerts, Node Cordon/Drain & Stack Sync (Safe DOM-Only) ---------------- */

function renderAlertsPanel(data) {
  const cfg = (data && data.config) ? data.config : {};
  const dm = (data && data.deadman) ? data.deadman : {};
  const lockBanner = document.getElementById('ops-alerts-lockout-banner');
  if (lockBanner) lockBanner.classList.toggle('hidden', Boolean(data && data.dashboard_require_auth));

  const pill = document.getElementById('ops-alerts-pill');
  if (pill) {
    pill.textContent = cfg.enabled ? ('ALERTS: ON (' + String(cfg.min_severity || 'warning').toUpperCase() + ')') : 'ALERTS: OFF';
    pill.className = 'pill ' + (cfg.enabled ? 'ok' : 'neutral');
  }

  const chips = document.getElementById('ops-alerts-chips');
  if (chips) {
    chips.replaceChildren();
    chips.appendChild(_usbhPill(cfg.ntfy_url ? 'ok' : 'neutral', cfg.ntfy_url ? 'ntfy: CONFIGURED' : 'ntfy: off'));
    chips.appendChild(_usbhPill(cfg.telegram_bot_token_set && cfg.telegram_chat_id ? 'ok' : 'neutral', cfg.telegram_bot_token_set ? 'Telegram: CONFIGURED' : 'Telegram: off'));
    chips.appendChild(_usbhPill(cfg.discord_webhook_set ? 'ok' : 'neutral', cfg.discord_webhook_set ? 'Discord: CONFIGURED' : 'Discord: off'));
    chips.appendChild(_usbhPill(cfg.webhook_url ? 'ok' : 'neutral', cfg.webhook_url ? ('Webhook' + (cfg.webhook_hmac_secret_set ? ' (HMAC)' : '')) : 'Webhook: off'));
    const dmTone = dm.configured ? (dm.last_ping_ts ? (dm.last_ping_ok ? 'ok' : 'warn') : 'accent') : 'neutral';
    const dmLabel = dm.configured
      ? ('Dead-Man: ' + (dm.last_ping_ts ? (dm.last_ping_ok ? 'OK' : 'ERR') : 'ACTIVE'))
      : 'Dead-Man: off';
    chips.appendChild(_usbhPill(dmTone, dmLabel));
  }

  if (!alFormDirty) {
    const setV = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
    const setPh = (id, ph) => { const el = document.getElementById(id); if (el) el.placeholder = ph; };
    setV('al-enabled', cfg.enabled ? 'true' : 'false');
    setV('al-severity', cfg.min_severity || 'warning');
    setV('al-cooldown', String(cfg.cooldown_sec ?? 300));
    const ntfyVal = String(cfg.ntfy_url || '');
    if (ntfyVal.includes('***')) {
      setV('al-ntfy-url', '');
      setPh('al-ntfy-url', ntfyVal + ' (leave blank to keep)');
    } else {
      setV('al-ntfy-url', ntfyVal);
      setPh('al-ntfy-url', 'http://<node>:8094/<topic>');
    }
    setV('al-ntfy-token', '');
    setPh('al-ntfy-token', cfg.ntfy_token_set ? 'Configured (leave blank to keep)' : 'Optional Bearer token');
    setV('al-tg-token', '');
    setPh('al-tg-token', cfg.telegram_bot_token_set ? 'Configured (leave blank to keep)' : 'Telegram Bot Token');
    setV('al-tg-chat', cfg.telegram_chat_id || '');
    setV('al-discord-url', '');
    setPh('al-discord-url', cfg.discord_webhook_set ? 'Configured (redacted — leave blank to keep)' : 'https://discord.com/api/webhooks/...');
    setV('al-webhook-url', '');
    setPh('al-webhook-url', cfg.webhook_configured ? ((cfg.webhook_url || 'Configured') + ' (leave blank to keep)') : 'https://hooks.example.com/alerts');
    setV('al-webhook-secret', '');
    setPh('al-webhook-secret', cfg.webhook_hmac_secret_set ? 'Configured (leave blank to keep)' : 'Optional HMAC-SHA256 secret');
    setV('al-deadman-url', '');
    setPh('al-deadman-url', cfg.deadman_ping_url_set ? 'Configured (redacted — leave blank to keep)' : 'https://hc-ping.com/...');
    setV('al-deadman-interval', String(cfg.deadman_interval_sec ?? 300));
  }

  const histWrap = document.getElementById('al-history-table');
  if (histWrap) {
    histWrap.replaceChildren();
    const rows = Array.isArray(data && data.history) ? data.history : [];
    if (!rows.length) {
      histWrap.appendChild(_usbhEl('p', 'hint', 'No alert deliveries recorded yet.'));
    } else {
      const scroller = _usbhEl('div');
      scroller.style.overflowX = 'auto';
      const tbl = _usbhEl('table');
      const thead = _usbhEl('thead');
      const htr = _usbhEl('tr');
      for (const col of ['Time', 'Severity', 'Node', 'Title', 'Message', 'Status']) {
        htr.appendChild(_usbhEl('th', '', col));
      }
      thead.appendChild(htr);
      tbl.appendChild(thead);

      const tbody = _usbhEl('tbody');
      for (const item of rows.slice(0, 20)) {
        const tr = _usbhEl('tr');
        const dt = item.ts ? new Date(Number(item.ts) * 1000).toLocaleTimeString() : '-';
        tr.appendChild(_usbhEl('td', 'mono', dt));
        const sev = String(item.severity || 'info').toLowerCase();
        const sevTone = sev === 'critical' ? 'bad' : (sev === 'warning' ? 'warn' : 'accent');
        const tdSev = _usbhEl('td');
        tdSev.appendChild(_usbhPill(sevTone, sev.toUpperCase()));
        tr.appendChild(tdSev);
        tr.appendChild(_usbhEl('td', 'mono', item.node_id || '-'));
        tr.appendChild(_usbhEl('td', '', item.title || '-'));
        tr.appendChild(_usbhEl('td', '', item.message || ''));
        const tdSt = _usbhEl('td');
        const chObj = (item.channels && typeof item.channels === 'object') ? item.channels : {};
        const chKeys = Object.keys(chObj);
        const stTone = chKeys.length ? (item.delivered ? 'ok' : 'bad') : 'neutral';
        const stLbl = chKeys.length ? (item.delivered ? ('OK (' + chKeys.join(',') + ')') : ('FAIL (' + chKeys.join(',') + ')')) : 'LOCAL';
        tdSt.appendChild(_usbhPill(stTone, stLbl));
        tr.appendChild(tdSt);
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      scroller.appendChild(tbl);
      histWrap.appendChild(scroller);
    }
  }
}

async function loadAlertsSection() {
  if (!getToken()) return;
  const wrap = document.getElementById('al-history-table');
  try {
    const r = await apiFetch('/api/alerts', { timeoutMs: 10000 });
    if (r.status === 401 || r.status === 429) {
      const b = await readJsonSafe(r);
      handleAuthFailure(r.status, b && b.retry_after_sec);
      return;
    }
    const data = await readJsonSafe(r);
    if (!r.ok || !data || data.error) {
      if (wrap) {
        wrap.replaceChildren(_usbhEl('p', 'hint', 'Alerts error: ' + String((data && data.error) || ('HTTP ' + r.status))));
      }
      return;
    }
    renderAlertsPanel(data);
  } catch (e) {
    if (wrap) {
      wrap.replaceChildren(_usbhEl('p', 'hint', 'Alerts error: ' + String(e && e.message ? e.message : e)));
    }
  }
}

async function saveAlertsConfig() {
  await withBusyAction('al-save', 'btn-al-save', 'Saving...', async () => {
    const payload = {
      enabled: document.getElementById('al-enabled')?.value === 'true',
      min_severity: document.getElementById('al-severity')?.value || 'warning',
      cooldown_sec: Number(document.getElementById('al-cooldown')?.value || 300),
      telegram_chat_id: (document.getElementById('al-tg-chat')?.value || '').trim(),
      deadman_interval_sec: Number(document.getElementById('al-deadman-interval')?.value || 300),
    };
    const secretFields = [
      ['al-ntfy-url', 'ntfy_url'],
      ['al-ntfy-token', 'ntfy_token'],
      ['al-tg-token', 'telegram_bot_token'],
      ['al-discord-url', 'discord_webhook_url'],
      ['al-webhook-url', 'webhook_url'],
      ['al-webhook-secret', 'webhook_hmac_secret'],
      ['al-deadman-url', 'deadman_ping_url'],
    ];
    for (const pair of secretFields) {
      const val = (document.getElementById(pair[0])?.value || '').trim();
      if (val) payload[pair[1]] = val;
    }
    const data = await authPost('/api/alerts/config', payload);
    if (data.error) { showToast('Save alerts failed: ' + data.error, 'bad'); return; }
    alFormDirty = false;
    const p = document.getElementById('al-unsaved-pill');
    if (p) p.style.display = 'none';
    showToast('Saved 24/7 Push Alerts configuration!', 'ok');
    loadAlertsSection();
  });
}

async function sendTestAlertUi() {
  await withBusyAction('al-test', 'btn-al-test', 'Sending...', async () => {
    const data = await authPost('/api/alerts/test', {});
    if (data.error) { showToast('Test alert failed: ' + data.error, 'bad'); return; }
    const rec = data.record || {};
    const hasCh = rec.channels && Object.keys(rec.channels).length > 0;
    showToast(hasCh ? (rec.delivered ? 'Test alert delivered!' : 'Test alert failed — inspect history table.') : 'Test alert recorded locally (no channels configured yet).', (!hasCh || rec.delivered) ? 'ok' : 'warn');
    loadAlertsSection();
  });
}

async function toggleNodeCordon(nodeId, cordoned) {
  const actLabel = cordoned ? 'Cordon' : 'Uncordon';
  if (cordoned && !confirmAction('Cordon ' + nodeId + '? New jobs and app deployments will skip this phone until uncordoned.')) return;
  await withBusyAction('cordon:' + nodeId, null, '', async () => {
    const data = await authPost('/api/nodes/cordon', {
      node_id: nodeId,
      cordoned: Boolean(cordoned),
      reason: cordoned ? 'Manual maintenance cordon from Web UI' : '',
    });
    if (data.error) { showToast(actLabel + ' failed: ' + data.error, 'bad'); return; }
    showToast(actLabel + 'ed ' + nodeId + '.', cordoned ? 'warn' : 'ok');
    refreshLive({ fresh: true });
  });
}

async function drainNodeApps(nodeId) {
  if (!confirmAction('Drain ' + nodeId + '? This will cordon the phone and migrate its managed apps to other compatible phones.')) return;
  await withBusyAction('drain:' + nodeId, null, '', async () => {
    const data = await authPost('/api/nodes/drain', { node_id: nodeId });
    if (data.error) { showToast('Drain failed: ' + data.error, 'bad'); return; }
    const moved = Array.isArray(data.migrated) ? data.migrated.length : 0;
    const unmig = Array.isArray(data.unmigratable) ? data.unmigratable.length : 0;
    showToast('Drained ' + nodeId + ': ' + moved + ' migrated, ' + unmig + ' kept in place.', unmig ? 'warn' : 'ok');
    refreshLive({ fresh: true });
  });
}

async function exportClusterStackUi() {
  await withBusyAction('stack-export', 'btn-stack-export', 'Exporting...', async () => {
    const r = await apiFetch('/api/stack/export', { timeoutMs: 10000 });
    const data = await readJsonSafe(r);
    if (!r.ok || !data || data.error) {
      showToast('Stack export failed: ' + ((data && data.error) || ('HTTP ' + r.status)), 'bad');
      return;
    }
    lastExportedStack = data;
    const pre = document.getElementById('ops-stack-preview');
    if (pre) {
      pre.textContent = JSON.stringify(data, null, 2);
      pre.style.display = 'block';
    }
    showToast('Exported secret-free cluster-stack.json (' + String((data.apps || []).length) + ' app(s)).', 'ok');
  });
}

async function planClusterStackUi() {
  await withBusyAction('stack-plan', 'btn-stack-plan', 'Planning...', async () => {
    const r = await apiFetch('/api/stack/plan', { timeoutMs: 10000 });
    const data = await readJsonSafe(r);
    if (!r.ok || !data || data.error) {
      showToast('Stack plan failed: ' + ((data && data.error) || ('HTTP ' + r.status)), 'bad');
      return;
    }
    const lines = [];
    const c = data.counts || {};
    lines.push('Plan: +' + String(c.deploy || 0) + ' deploy · ~' + String(c.update || 0) + ' update · =' + String(c.in_sync || 0) + ' in-sync · !' + String(c.missing_node || 0) + ' missing');
    for (const a of (data.apps || [])) {
      lines.push('  ' + String(a.symbol || '=') + ' app/' + String(a.app || '?') + ': ' + String(a.detail || ''));
    }
    for (const rt of (data.ingress_routes || [])) {
      lines.push('  ' + String(rt.symbol || '=') + ' ingress: ' + String(rt.detail || ''));
    }
    const pre = document.getElementById('ops-stack-preview');
    if (pre) {
      pre.textContent = lines.join('\n');
      pre.style.display = 'block';
    }
    showToast(data.in_sync ? 'Cluster stack is 100% in sync.' : 'Stack drift detected — see plan diff.', data.in_sync ? 'ok' : 'warn');
  });
}

function downloadClusterStackUi() {
  if (!lastExportedStack) {
    exportClusterStackUi().then(() => {
      if (lastExportedStack) downloadClusterStackUi();
    });
    return;
  }
  const blob = new Blob([JSON.stringify(lastExportedStack, null, 2) + '\n'], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'cluster-stack.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderHardeningSuitePanel(tlsData, storageData) {
  const lockBanner = document.getElementById('ops-hardening-lockout-banner');
  const reqAuth = Boolean((tlsData && tlsData.dashboard_require_auth) || (storageData && storageData.dashboard_require_auth));
  if (lockBanner) lockBanner.classList.toggle('hidden', reqAuth);

  const ca = (tlsData && tlsData.ca) ? tlsData.ca : {};
  const caPill = document.getElementById('ops-ca-pill');
  if (caPill) {
    caPill.textContent = ca.initialized ? 'LOCAL CA: READY' : 'LOCAL CA: NOT INITIALIZED';
    caPill.className = 'pill ' + (ca.initialized ? 'ok' : 'neutral');
  }

  const chips = document.getElementById('ops-hardening-chips');
  if (chips) {
    chips.replaceChildren();
    const st = (storageData && storageData.storage) ? storageData.storage : {};
    const rt = st.runtime_dir || {};
    const fs = st.state_dir_fs || {};
    const dig = (storageData && storageData.digests) ? storageData.digests : {};
    chips.appendChild(_usbhPill(ca.initialized ? 'ok' : 'neutral', ca.initialized ? ('CA FP: ' + String(ca.ca_fingerprint_sha256 || '').slice(0, 12)) : 'CA: uninitialized'));
    chips.appendChild(_usbhPill(rt.on_tmpfs ? 'ok' : 'warn', rt.on_tmpfs ? ('Runtime: tmpfs (' + String(rt.fstype || 'tmpfs') + ')') : ('Runtime: disk (' + String(rt.fstype || 'unknown') + ')')));
    if (fs.free_mb !== undefined) {
      chips.appendChild(_usbhPill(st.free_space_ok === false ? 'bad' : 'ok', 'Free: ' + String(fs.free_mb) + ' MB'));
    }
    const latestCnt = Number(dig.mutable_latest || 0) + Number(dig.untagged || 0);
    chips.appendChild(_usbhPill(latestCnt > 0 ? 'warn' : 'ok', 'Images: ' + String(dig.total_images || 0) + (latestCnt > 0 ? (' (' + latestCnt + ' mutable)') : ' (all pinned)')));
  }
}

async function loadHardeningSuiteSection() {
  if (!getToken()) return;
  try {
    const [rTls, rSt] = await Promise.all([
      apiFetch('/api/ingress/tls', { timeoutMs: 10000 }),
      apiFetch('/api/storage/audit', { timeoutMs: 10000 }),
    ]);
    const tlsData = rTls.ok ? await readJsonSafe(rTls) : null;
    const storageData = rSt.ok ? await readJsonSafe(rSt) : null;
    if (tlsData || storageData) renderHardeningSuitePanel(tlsData || {}, storageData || {});
  } catch (_e) {
    /* keep existing display on transient poll failure */
  }
}

async function initLocalCaUi(forceRegen) {
  await withBusyAction('ca-init', 'btn-ca-init', 'Generating...', async () => {
    const rawSans = (document.getElementById('ops-ca-sans')?.value || '').trim();
    const extraSans = rawSans ? rawSans.split(',').map(s => s.trim()).filter(Boolean) : [];
    const data = await authPost('/api/ingress/tls/init', { extra_sans: extraSans, force: Boolean(forceRegen) });
    if (data.error) { showToast('CA init failed: ' + data.error, 'bad'); return; }
    const pre = document.getElementById('ops-hardening-preview');
    if (pre) {
      const lines = [
        'CA Dir      : ' + String(data.ca_dir || ''),
        'CA Cert     : ' + String(data.ca_cert_path || ''),
        'CA SHA-256  : ' + String(data.ca_fingerprint_display || data.ca_fingerprint_sha256 || ''),
        'SANs        : ' + (Array.isArray(data.sans) ? data.sans.join(', ') : ''),
      ];
      pre.textContent = lines.join('\n');
      pre.style.display = 'block';
    }
    showToast('Local Cluster CA ready!', 'ok');
    loadHardeningSuiteSection();
  });
}

async function exportCaddyfileUi() {
  await withBusyAction('ca-caddy', 'btn-ca-caddy', 'Exporting...', async () => {
    const r = await apiFetch('/api/ingress/caddyfile', { timeoutMs: 10000 });
    const data = await readJsonSafe(r);
    if (!r.ok || !data || data.error) {
      showToast('Caddyfile export failed: ' + String((data && data.error) || ('HTTP ' + r.status)), 'bad');
      return;
    }
    const pre = document.getElementById('ops-hardening-preview');
    if (pre) {
      pre.textContent = String(data.caddyfile || '');
      pre.style.display = 'block';
    }
    showToast('Generated Caddyfile preview.', 'ok');
  });
}

async function rotateWorkerTlsUi(dryRun) {
  const btnId = dryRun ? 'btn-tls-rot-dry' : 'btn-tls-rot-run';
  await withBusyAction('tls-rot-' + String(dryRun), btnId, dryRun ? 'Planning...' : 'Rotating...', async () => {
    const nodeId = (document.getElementById('ops-tls-rot-node')?.value || '').trim();
    const payload = {
      dry_run: Boolean(dryRun),
      rotate_all: !nodeId,
    };
    if (nodeId) payload.node_id = nodeId;
    const data = await authPost('/api/tls/rotate', payload);
    if (data.error) { showToast('TLS rotation failed: ' + data.error, 'bad'); return; }
    const pre = document.getElementById('ops-hardening-preview');
    if (pre) {
      pre.textContent = JSON.stringify(data, null, 2);
      pre.style.display = 'block';
    }
    showToast(dryRun ? 'TLS rotation dry-run complete.' : (data.ok ? 'Worker TLS rotation succeeded!' : 'Worker TLS rotation reported warnings.'), data.ok ? 'ok' : 'warn');
    refreshLive({ fresh: true });
  });
}

let _wave1LogAbort = null;
let _wave1PhoneNativeState = null;

const _UPS_FIELDS = {'ups-grace': 'grace_sec', 'ups-start': 'shed_start_pct', 'ups-floor': 'shed_floor_pct', 'ups-resume': 'resume_min_pct'};

function renderUpsCard(ups, locked) {
  const pill = document.getElementById('ups-state-pill');
  if (!pill) return;
  const cfg = ups.config || {};
  const cut = ups.enabled && (ups.state === 'blackout' || ups.state === 'critical_floor');
  pill.textContent = !ups.enabled ? 'Off' : cut ? (ups.state === 'critical_floor' ? 'Batteries nearly empty' : 'Running on battery') : 'Power is on';
  pill.className = 'pill ' + (cut ? 'bad' : ups.enabled ? 'ok' : 'neutral');
  document.getElementById('btn-ups-toggle').textContent = ups.enabled ? 'Turn off' : 'Turn on';

  const phones = document.getElementById('ups-phones');
  phones.replaceChildren(...(ups.monitored_nodes || []).map(n => {
    const on = n.status === 'DISCHARGING';
    const pct = Math.max(0, Math.min(100, Number(n.battery_pct) || 0));
    const row = _usbhEl('div', 'ups-phone' + (on ? ' on-battery' : '') + (on && pct <= (cfg.shed_floor_pct || 15) ? ' low' : ''));
    row.appendChild(_usbhEl('span', 'mono', n.node_id));
    const bar = _usbhEl('span', 'ups-bar');
    bar.setAttribute('aria-hidden', 'true');
    const fill = _usbhEl('i');
    fill.style.width = pct + '%';
    bar.appendChild(fill);
    row.appendChild(bar);
    const left = n.minutes_left != null ? ', about ' + (n.minutes_left >= 90 ? Math.round(n.minutes_left / 60) + ' h' : n.minutes_left + ' min') + ' left' : '';
    row.appendChild(_usbhEl('span', 'hint', pct + '%' + (on ? ' on battery' + left : ' plugged in')));
    return row;
  }));

  const names = list => (list || []).map(a => a.name + (a.node_id ? ' (' + a.node_id + ')' : '')).join(', ');
  const waiting = [...(ups.shed_apps || []), ...(ups.ready_to_resume || [])];
  const paused = document.getElementById('ups-paused');
  paused.hidden = !waiting.length;
  paused.textContent = waiting.length ? 'Paused: ' + names(waiting) : '';
  document.getElementById('btn-ups-resume').hidden = !waiting.length;

  const settings = document.getElementById('ups-settings');
  if (settings && !settings.contains(document.activeElement)) {
    for (const [id, key] of Object.entries(_UPS_FIELDS)) document.getElementById(id).value = cfg[key] ?? '';
    document.getElementById('ups-keep').value = (cfg.critical_apps || []).join(', ');
    document.getElementById('ups-nut').value = cfg.nut_ups || '';
    document.getElementById('ups-auto').checked = cfg.auto_resume_on_recovery !== false;
  }
  const hist = document.getElementById('ups-history');
  const outages = (ups.outages || []).slice(0, 5).map(o => {
    const min = Math.max(1, Math.round((o.ended_at - o.started_at) / 60));
    return _usbhEl('div', '', new Date(o.started_at * 1000).toLocaleString() + ': ' + (min >= 90 ? (min / 60).toFixed(1) + ' h' : min + ' min')
      + (o.min_battery_pct != null ? ', lowest battery ' + o.min_battery_pct + '%' : ''));
  });
  hist.replaceChildren(...(outages.length ? [_usbhEl('strong', '', 'Past power cuts'), ...outages] : []));
}

async function saveUpsSettingsUi() {
  const body = {
    critical_apps: document.getElementById('ups-keep').value.split(',').map(s => s.trim()).filter(Boolean),
    nut_ups: document.getElementById('ups-nut').value.trim(),
    auto_resume_on_recovery: document.getElementById('ups-auto').checked,
  };
  for (const [id, key] of Object.entries(_UPS_FIELDS)) {
    const v = document.getElementById(id).value;
    if (v !== '') body[key] = Number(v);
  }
  const data = await authPost('/api/ups/config', body);
  if (data.error) { showToast('Not saved: ' + data.error, 'bad'); return; }
  showToast('Power-cut settings saved.', 'ok');
  document.activeElement?.blur();
  loadWave1OpsSection();
}

async function resumeAfterPowerCutUi() {
  const btn = document.getElementById('btn-ups-resume');
  btn.disabled = true;
  try {
    const data = await authPost('/api/ups/resume', {});
    const bad = (data.results || []).filter(r => !r.ok);
    if (data.error || bad.length) showToast('Did not start: ' + (data.error || bad.map(r => r.name + ' (' + r.error + ')').join(', ')), 'bad');
    else showToast('Paused apps are running again.', 'ok');
  } finally {
    btn.disabled = false;
    loadWave1OpsSection();
  }
}

function renderWave1OpsPanel(powerData, pnData) {
  _wave1PhoneNativeState = pnData || {};
  const locked = !(pnData && pnData.dashboard_require_auth);
  const banner = document.getElementById('ops-wave1-lockout-banner');
  if (banner) banner.classList.toggle('hidden', !locked);
  ['btn-ups-toggle', 'btn-ups-resume', 'btn-ups-save', 'btn-charge-loop-toggle', 'btn-wan-failover-toggle'].forEach(id => {
    const b = document.getElementById(id);
    if (b) b.disabled = locked;
  });

  const pPill = document.getElementById('ops-power-pill');
  const totW = (powerData && powerData.total_watts != null) ? Number(powerData.total_watts) : null;
  if (pPill) {
    pPill.textContent = (totW != null && Number.isFinite(totW)) ? ('Power: ' + totW.toFixed(1) + ' W') : 'Power: N/A';
    pPill.className = 'pill ' + (totW != null ? 'ok' : 'neutral');
  }

  const ups = (pnData && pnData.ups_guard) ? pnData.ups_guard : {};
  const cl = (pnData && pnData.charge_loop) ? pnData.charge_loop : {};
  const wf = (pnData && pnData.wan_failover) ? pnData.wan_failover : {};
  renderUpsCard(ups, locked);

  const chips = document.getElementById('ops-wave1-chips');
  if (chips) {
    chips.replaceChildren();
    if (powerData && powerData.wh_per_day != null) {
      chips.appendChild(_usbhPill('ok', 'Energy: ' + Number(powerData.wh_per_day).toFixed(0) + ' Wh/d'));
    }
    const moCost = (powerData && (powerData.estimated_monthly_cost != null ? powerData.estimated_monthly_cost : powerData.est_monthly_cost));
    if (moCost != null) {
      chips.appendChild(_usbhPill('neutral', 'Est/mo: ' + Number(moCost).toFixed(2)));
    }
    chips.appendChild(_usbhPill(cl.enabled ? 'ok' : 'neutral', 'Charge-Loop: ' + (cl.enabled ? 'ON' : 'off')));
    chips.appendChild(_usbhPill(wf.enabled ? (wf.state === 'cellular_failover' ? 'warn' : 'ok') : 'neutral', 'WAN Failover: ' + (wf.enabled ? String(wf.state || 'primary') : 'off')));
  }
}

async function loadWave1OpsSection() {
  if (!getToken()) return;
  try {
    const [rPow, rPn] = await Promise.all([
      apiFetch('/api/power', { timeoutMs: 10000 }),
      apiFetch('/api/phone-native/status', { timeoutMs: 10000 }),
    ]);
    const powData = rPow.ok ? await readJsonSafe(rPow) : null;
    const pnData = rPn.ok ? await readJsonSafe(rPn) : null;
    if (powData || pnData) renderWave1OpsPanel(powData || {}, pnData || {});
  } catch (_e) {
    /* keep existing state on transient poll error */
  }
}

let _clusterLogEntries = [];
let _clusterLogPaused = false;
let _clusterLogQueue = [];
let _clusterLogFrame = 0;  // set while a drawing of new lines is due
let _clusterLogBehind = false;  // lines came in that the page does not show yet

// One formatter for all lines: making a new one takes longer than drawing the line. It is tied to a time zone.
let _logClock = null;
let _logClockZone = null;
function _logTimeOfDay(date) {
  if (Number.isNaN(date.getTime())) return String(date);
  const zone = new Date().getTimezoneOffset();
  if (!_logClock || _logClockZone !== zone) {
    _logClock = new Intl.DateTimeFormat([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
    _logClockZone = zone;
  }
  return _logClock.format(date);
}

function _fmtLogTime(e) {
  const rawTs = e && (e.timestamp || e.ts);
  if (!rawTs) return '';
  if (typeof rawTs === 'number' && Number.isFinite(rawTs)) {
    const ms = rawTs > 1e12 ? rawTs : rawTs * 1000;
    return _logTimeOfDay(new Date(ms));
  }
  const parsed = Date.parse(String(rawTs));
  if (Number.isFinite(parsed)) {
    return _logTimeOfDay(new Date(parsed));
  }
  return String(rawTs).slice(11, 19) || String(rawTs);
}

function _normLogEntry(e) {
  const obj = (e && typeof e === 'object') ? e : {};
  const msg = obj.message != null ? String(obj.message) : String(obj.line || '');
  const lvl = String(obj.level || 'info').toLowerCase();
  const node = String(obj.node_id || '?');
  const app = String(obj.app || '?');
  const time = _fmtLogTime(obj);
  const plain = (time ? ('[' + time + '] ') : '') + '[' + lvl.toUpperCase() + '] [' + node + '/' + app + '] ' + msg;
  return { time, lvl, node, app, msg, plain };
}

function _updateClusterLogStatus(label, tone) {
  const pill = document.getElementById('ops-log-status');
  if (!pill) return;
  pill.textContent = label;
  pill.className = 'pill ' + (tone || 'neutral');
}

function _filteredClusterLogs() {
  const q = (document.getElementById('ops-log-search')?.value || '').trim().toLowerCase();
  if (!q) return _clusterLogEntries;
  return _clusterLogEntries.filter(it => it.plain.toLowerCase().includes(q));
}

// The line on the page for one log entry. It is made once and stays with its entry.
function _clusterLogLine(it) {
  if (it.el) return it.el;
  const cls = it.lvl === 'error' || it.lvl === 'critical' ? 'error' : (it.lvl === 'warn' || it.lvl === 'warning' ? 'warn' : (it.lvl === 'debug' ? 'debug' : ''));
  const lineEl = _usbhEl('span', 'log-line' + (cls ? (' ' + cls) : ''));
  if (it.time) lineEl.appendChild(_usbhEl('span', 'log-ts', '[' + it.time + '] '));
  lineEl.appendChild(_usbhEl('span', '', '[' + it.lvl.toUpperCase() + '] '));
  lineEl.appendChild(_usbhEl('span', 'log-src', '[' + it.node + '/' + it.app + '] '));
  lineEl.appendChild(document.createTextNode(it.msg + '\n'));
  it.el = lineEl;
  return lineEl;
}

function renderClusterLogLines(forceScroll) {
  const box = document.getElementById('ops-live-logs-box');
  if (!box) return;
  _clusterLogBehind = false;
  const nearBottom = forceScroll || (box.scrollHeight - box.scrollTop - box.clientHeight < 48);
  const shown = _filteredClusterLogs();
  if (!shown.length) {
    box.textContent = _clusterLogEntries.length
      ? 'No log lines match your search filter.'
      : (_wave1LogAbort ? 'Connected — waiting for new cluster log events…' : 'No matching log entries found.');
    return;
  }
  // A stream drops old lines at the top and adds new ones at the bottom: everything between stays as it is.
  while (box.firstChild && box.firstChild !== shown[0].el) box.firstChild.remove();
  let same = 0;
  let cur = box.firstChild;
  while (cur && same < shown.length && cur === shown[same].el) { cur = cur.nextSibling; same++; }
  while (cur) { const next = cur.nextSibling; cur.remove(); cur = next; }
  box.append(...shown.slice(same).map(_clusterLogLine));
  if (nearBottom && !_clusterLogPaused) box.scrollTop = box.scrollHeight;
}

// A busy cluster sends many lines at once: they are drawn together, and only while someone can see them.
function clusterLogArrived() {
  _clusterLogBehind = true;
  if (!_clusterLogFrame) _clusterLogFrame = requestAnimationFrame(() => { _clusterLogFrame = 0; drawNewClusterLogs(); });
}

function drawNewClusterLogs() {
  if (!_clusterLogBehind || !document.getElementById('panel-logs').classList.contains('active')) return;
  if (_clusterLogPaused) _updateClusterLogStatus('Paused (+' + _clusterLogQueue.length + ' queued)', 'warn');
  else if (_wave1LogAbort) _updateClusterLogStatus('Streaming · ' + _clusterLogEntries.length + ' lines', 'ok');
  renderClusterLogLines(false);
}

function toggleClusterLogPause() {
  _clusterLogPaused = !_clusterLogPaused;
  const btn = document.getElementById('btn-ops-log-pause');
  if (btn) {
    btn.textContent = _clusterLogPaused ? 'Resume' : 'Pause';
    btn.setAttribute('aria-pressed', _clusterLogPaused ? 'true' : 'false');
  }
  if (!_clusterLogPaused && _clusterLogQueue.length) {
    for (const qItem of _clusterLogQueue) {
      _clusterLogEntries.push(qItem);
      while (_clusterLogEntries.length > 500) _clusterLogEntries.shift();
    }
    _clusterLogQueue = [];
    renderClusterLogLines(true);
  }
  if (_wave1LogAbort) {
    _updateClusterLogStatus(
      _clusterLogPaused ? ('Paused (+' + _clusterLogQueue.length + ' queued)') : ('Streaming · ' + _clusterLogEntries.length + ' lines'),
      _clusterLogPaused ? 'warn' : 'ok'
    );
  }
}

function copyClusterLogs() {
  const shown = _filteredClusterLogs();
  if (!shown.length) { showToast('No cluster logs to copy.', 'warn'); return; }
  copyText(shown.map(it => it.plain).join('\n'), 'Copied ' + shown.length + ' log line(s)!');
}

function downloadClusterLogs() {
  const shown = _filteredClusterLogs();
  if (!shown.length) { showToast('No cluster logs to download.', 'warn'); return; }
  const blob = new Blob([shown.map(it => it.plain).join('\n') + '\n'], { type: 'text/plain' });
  const a = document.createElement('a');
  const url = URL.createObjectURL(blob);
  a.href = url;
  a.download = 'phonecluster-logs-' + Date.now() + '.log';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function clearClusterLogs() {
  _clusterLogEntries = [];
  _clusterLogQueue = [];
  renderClusterLogLines(false);
  _updateClusterLogStatus(_wave1LogAbort ? 'Streaming · 0 lines' : 'Cleared', _wave1LogAbort ? 'ok' : 'neutral');
}

function _buildWave1LogQuery() {
  const params = new URLSearchParams();
  const node = (document.getElementById('ops-log-node')?.value || '').trim();
  const app = (document.getElementById('ops-log-app')?.value || '').trim();
  const lvl = (document.getElementById('ops-log-level')?.value || '').trim();
  if (node) params.set('node_id', node);
  if (app) params.set('stack', app);
  if (lvl) params.set('level', lvl);
  return params.toString();
}

async function loadRecentClusterLogs() {
  if (!getToken()) { showToast('Unlock dashboard first.', 'warn'); return; }
  const current = appRequestGuard();
  const q = _buildWave1LogQuery();
  _updateClusterLogStatus('Fetching…', 'neutral');
  try {
    const r = await apiFetch('/api/logs/recent' + (q ? ('?' + q) : ''), { timeoutMs: 12000 });
    const data = await readJsonSafe(r);
    if (!current()) return;
    if (r.status === 401 || r.status === 429) {
      handleAuthFailure(r.status, data && data.retry_after_sec);
      return;
    }
    if (!r.ok || !data || data.error) {
      _updateClusterLogStatus('Error', 'bad');
      showToast('Log fetch failed: ' + String((data && data.error) || ('HTTP ' + r.status)), 'bad');
      return;
    }
    const entries = Array.isArray(data.entries) ? data.entries : [];
    _clusterLogEntries = entries.slice(-500).map(_normLogEntry);
    _clusterLogQueue = [];
    _updateClusterLogStatus('Loaded · ' + _clusterLogEntries.length + ' lines', 'neutral');
    renderClusterLogLines(true);
  } catch (err) {
    if (!current()) return;
    _updateClusterLogStatus('Error', 'bad');
    showToast('Log fetch failed: ' + (err && err.message ? err.message : String(err)), 'bad');
  }
}

async function toggleClusterLogStream() {
  const btn = document.getElementById('btn-logs-stream');
  const pauseBtn = document.getElementById('btn-ops-log-pause');
  const box = document.getElementById('ops-live-logs-box');
  if (_wave1LogAbort) {
    _wave1LogAbort.abort();
    _wave1LogAbort = null;
    _clusterLogPaused = false;
    _clusterLogQueue = [];
    if (btn) btn.textContent = 'Start Live Stream';
    if (pauseBtn) { pauseBtn.hidden = true; pauseBtn.textContent = 'Pause'; pauseBtn.setAttribute('aria-pressed', 'false'); }
    _updateClusterLogStatus('Stopped · ' + _clusterLogEntries.length + ' lines', 'neutral');
    return;
  }
  const tok = getToken();
  if (!tok) { showToast('Unlock dashboard first.', 'warn'); return; }
  const ctrl = new AbortController();
  _wave1LogAbort = ctrl;
  _clusterLogEntries = [];
  _clusterLogPaused = false;
  _clusterLogQueue = [];
  if (btn) btn.textContent = 'Stop Live Stream';
  if (pauseBtn) { pauseBtn.hidden = false; pauseBtn.textContent = 'Pause'; pauseBtn.setAttribute('aria-pressed', 'false'); }
  _updateClusterLogStatus('Connecting…', 'warn');
  if (box) box.textContent = 'Connecting to merged cluster log stream…';
  const q = _buildWave1LogQuery();
  try {
    const resp = await fetch('/api/logs/stream' + (q ? ('?' + q) : ''), {
      headers: { 'Authorization': 'Bearer ' + tok, 'Accept': 'text/event-stream' },
      signal: ctrl.signal,
    });
    if (ctrl.signal.aborted) return;
    if (resp.status === 401 || resp.status === 429) {
      const b = await readJsonSafe(resp);
      handleAuthFailure(resp.status, b && b.retry_after_sec);
      return;
    }
    if (!resp.ok || !resp.body) {
      showToast('Log stream refused: HTTP ' + resp.status, 'bad');
      _updateClusterLogStatus('Refused (HTTP ' + resp.status + ')', 'bad');
      return;
    }
    _updateClusterLogStatus('Streaming · 0 lines', 'ok');
    renderClusterLogLines(false);
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done || ctrl.signal.aborted) break;  // what was on its way when you locked or stopped stays out
      buf += dec.decode(value, { stream: true });
      const parts = buf.split('\n');
      buf = parts.pop() || '';
      for (const rawLine of parts) {
        if (!rawLine.startsWith('data: ')) continue;
        try {
          const item = JSON.parse(rawLine.slice(6));
          const norm = _normLogEntry(item);
          if (_clusterLogPaused) {
            _clusterLogQueue.push(norm);
            while (_clusterLogQueue.length > 500) _clusterLogQueue.shift();
          } else {
            _clusterLogEntries.push(norm);
            while (_clusterLogEntries.length > 500) _clusterLogEntries.shift();
          }
          clusterLogArrived();
        } catch (_parseErr) { /* ignore keepalive */ }
      }
    }
    if (!ctrl.signal.aborted) _updateClusterLogStatus('Disconnected', 'warn');
  } catch (_err) {
    if (!ctrl.signal.aborted) _updateClusterLogStatus('Disconnected', 'warn');
  } finally {
    if (_wave1LogAbort === ctrl) _wave1LogAbort = null;
    _clusterLogPaused = false;
    if (btn) btn.textContent = 'Start Live Stream';
    if (pauseBtn) { pauseBtn.hidden = true; pauseBtn.textContent = 'Pause'; pauseBtn.setAttribute('aria-pressed', 'false'); }
  }
}

async function toggleUpsGuardUi() {
  const cur = Boolean(_wave1PhoneNativeState && _wave1PhoneNativeState.ups_guard && _wave1PhoneNativeState.ups_guard.enabled);
  const data = await authPost('/api/ups/config', { enabled: !cur });
  if (data.error) { showToast('Not changed: ' + data.error, 'bad'); return; }
  showToast('Power-cut protection is ' + (!cur ? 'on' : 'off') + '.', 'ok');
  loadWave1OpsSection();
}

async function toggleChargeLoopUi() {
  const cur = Boolean(_wave1PhoneNativeState && _wave1PhoneNativeState.charge_loop && _wave1PhoneNativeState.charge_loop.enabled);
  const data = await authPost('/api/charge-loop/config', { enabled: !cur });
  if (data.error) { showToast('Charge-Loop config failed: ' + data.error, 'bad'); return; }
  showToast('Charge-Loop ' + (!cur ? 'enabled' : 'disabled') + '.', 'ok');
  loadWave1OpsSection();
}

async function toggleWanFailoverUi() {
  const cur = Boolean(_wave1PhoneNativeState && _wave1PhoneNativeState.wan_failover && _wave1PhoneNativeState.wan_failover.enabled);
  const data = await authPost('/api/wan-failover/config', { enabled: !cur });
  if (data.error) { showToast('WAN Failover config failed: ' + data.error, 'bad'); return; }
  showToast('WAN Failover ' + (!cur ? 'enabled' : 'disabled') + '.', 'ok');
  loadWave1OpsSection();
}

function renderWave2ResiliencePanel(secData, cronData, stbyData, hostData) {
  const locked = !(hostData && hostData.dashboard_require_auth);
  const banner = document.getElementById('ops-wave2-lockout-banner');
  if (banner) banner.classList.toggle('hidden', !locked);
  const regBtn = document.getElementById('btn-w2-host-reg');
  if (regBtn) regBtn.disabled = locked;

  const routes = (hostData && Array.isArray(hostData.routes)) ? hostData.routes : [];
  const hPort = (hostData && hostData.hostname_https_port) ? Number(hostData.hostname_https_port) : 9443;
  const hPill = document.getElementById('ops-w2-https-pill');
  if (hPill) {
    hPill.textContent = 'HTTPS :' + String(hPort) + ' (' + String(routes.length) + ' host' + (routes.length === 1 ? '' : 's') + ')';
    hPill.className = 'pill ' + (routes.length > 0 ? 'ok' : 'neutral');
  }

  const chips = document.getElementById('ops-wave2-chips');
  if (chips) {
    chips.replaceChildren();
    const secCount = (secData && Array.isArray(secData.secrets)) ? secData.secrets.length : 0;
    const cronJobs = (cronData && Array.isArray(cronData.jobs)) ? cronData.jobs : [];
    const stbyOn = Boolean(stbyData && stbyData.enabled);
    chips.appendChild(_usbhPill(secCount > 0 ? 'ok' : 'neutral', 'Secrets Vault: ' + String(secCount) + ' keys (metadata only)'));
    chips.appendChild(_usbhPill((cronData && cronData.enabled) ? 'ok' : 'neutral', 'Cluster Cron: ' + String(cronJobs.length) + ' job(s)'));
    chips.appendChild(_usbhPill(stbyOn ? 'ok' : 'neutral', 'Standby Master: ' + (stbyOn ? String(stbyData.standby_host || 'configured') : 'off')));
    chips.appendChild(_usbhPill('neutral', 'Domain: .' + String((hostData && hostData.cluster_domain) || 'home.arpa')));
    routes.slice(0, 6).forEach(rt => {
      const lbl = String(rt.hostname || '') + (rt.require_cluster_login ? ' [SSO]' : '');
      chips.appendChild(_usbhPill('ok', lbl));
    });
  }
}

async function loadWave2ResilienceSection() {
  if (!getToken()) return;
  try {
    const [rSec, rCron, rStby, rHost] = await Promise.all([
      apiFetch('/api/secrets', { timeoutMs: 10000 }),
      apiFetch('/api/cron', { timeoutMs: 10000 }),
      apiFetch('/api/standby', { timeoutMs: 10000 }),
      apiFetch('/api/ingress/hostnames', { timeoutMs: 10000 }),
    ]);
    const secData = rSec.ok ? await readJsonSafe(rSec) : null;
    const cronData = rCron.ok ? await readJsonSafe(rCron) : null;
    const stbyData = rStby.ok ? await readJsonSafe(rStby) : null;
    const hostData = rHost.ok ? await readJsonSafe(rHost) : null;
    if (secData || cronData || stbyData || hostData) {
      renderWave2ResiliencePanel(secData || {}, cronData || {}, stbyData || {}, hostData || {});
    }
  } catch (_e) {
    /* keep existing state */
  }
}

async function registerHostnameRouteUi() {
  const hostname = (document.getElementById('ops-w2-hostname')?.value || '').trim();
  const appName = (document.getElementById('ops-w2-app')?.value || '').trim();
  const targetHost = (document.getElementById('ops-w2-target-host')?.value || '').trim();
  const targetPort = Number(document.getElementById('ops-w2-target-port')?.value || 0);
  const reqLogin = Boolean(document.getElementById('ops-w2-req-login')?.checked);
  if (!hostname || !appName || !targetHost || !targetPort) {
    showToast('Fill hostname, app name, target IP, and target port.', 'warn');
    return;
  }
  const data = await authPost('/api/ingress/hostname/register', {
    hostname, app_name: appName, target_host: targetHost, target_port: targetPort, require_cluster_login: reqLogin,
  });
  if (data.error) { showToast('Hostname route failed: ' + data.error, 'bad'); return; }
  showToast('Registered https://' + String(data.hostname || hostname), data.warning ? 'warn' : 'ok');
  const pre = document.getElementById('ops-wave2-preview');
  if (pre) {
    pre.textContent = JSON.stringify(data, null, 2);
    pre.style.display = 'block';
  }
  loadWave2ResilienceSection();
}

async function previewDnsRewritesUi() {
  if (!getToken()) { showToast('Unlock dashboard first.', 'warn'); return; }
  const r = await apiFetch('/api/ingress/dns-rewrites', { timeoutMs: 10000 });
  const data = await readJsonSafe(r);
  if (!r.ok || !data || data.error) {
    showToast('DNS preview failed: ' + String((data && data.error) || ('HTTP ' + r.status)), 'bad');
    return;
  }
  const pre = document.getElementById('ops-wave2-preview');
  if (pre) {
    pre.textContent = JSON.stringify(data.adguard_rewrites || [], null, 2) + '\n\n' + String(data.portless_docs || '');
    pre.style.display = 'block';
  }
}

if (window.isSecureContext && 'serviceWorker' in navigator) {
  navigator.serviceWorker.register('/pwa/sw.js', { scope: '/' }).catch(() => {});
}

// ---- Search (Ctrl+K) ----
let _searchItems = [];
let _searchSel = 0;
let _searchReturnFocus = null;

function _panelTabOf(el) {
  const panel = el && el.closest ? el.closest('section.panel') : null;
  return panel && panel.id && panel.id.startsWith('panel-') ? panel.id.slice(6) : '';
}

function _flashElement(el) {
  if (!el) return;
  for (let d = el.parentElement; d; d = d.parentElement) if (d.tagName === 'DETAILS') d.open = true;
  smoothScrollIntoView(el, 'start');
  el.classList.add('search-flash');
  setTimeout(() => el.classList.remove('search-flash'), 1600);
}

function _buildSearchIndex() {
  const items = [];
  document.querySelectorAll('[role="tab"][id^="tab-"]').forEach(btn => {
    const tab = btn.id.slice(4);
    const label = (btn.textContent || '').trim();
    if (label) items.push({ kind: 'Tab', label, hint: 'Open the ' + label + ' tab', go: () => selectTab(tab, ADVANCED_TABS.includes(tab) ? { pushHistory: true } : { fromUser: true }) });
  });
  const seen = new Set();
  document.querySelectorAll('section.panel .card').forEach(card => {
    const h = card.querySelector('h2');
    const label = h ? (h.textContent || '').replace(/\s+/g, ' ').trim() : '';
    const tab = _panelTabOf(card);
    if (!label || !tab || seen.has(tab + '|' + label)) return;
    seen.add(tab + '|' + label);
    const hintEl = card.querySelector('p.hint');
    const tabLabel = _tabLabel(tab);
    items.push({
      kind: 'Section', label, hint: tabLabel + (hintEl ? ' · ' + (hintEl.textContent || '').trim().slice(0, 110) : ''),
      words: hintEl ? (hintEl.textContent || '') : '',
      go: () => { selectTab(tab, ADVANCED_TABS.includes(tab) ? { pushHistory: true } : { fromUser: true }); setTimeout(() => _flashElement(card), 60); },
    });
  });
  const nodes = (lastLive && lastLive.summary && Array.isArray(lastLive.summary.nodes)) ? lastLive.summary.nodes : [];
  nodes.forEach(n => {
    items.push({
      kind: 'Phone', label: String(n.id),
      hint: (n.online ? 'online' : (n.health_unhealthy ? 'health unavailable' : 'offline')) + ' · ' + (n.host || '') + (n.role === 'master' ? ' · Master' : '') + (n.notes ? ' · ' + n.notes : ''),
      words: [(n.tags || []).join(' '), n.pool || '', (n.health && n.health.os_env) || ''].join(' '),
      go: () => openPhonePage(String(n.id)),
    });
  });
  (deployedServicesCache || []).forEach(sv => {
    items.push({
      kind: 'App', label: String(sv.name), hint: String(sv.status || 'stopped').replace(/_/g, ' ') + ' on ' + (sv.node_id || '?'),
      go: () => { selectTab('apps', { fromUser: true }); setTimeout(() => _flashElement(document.getElementById('apps-deployed-table')), 60); },
    });
  });
  const deployed = new Set((deployedServicesCache || []).map(sv => String(sv.name)));
  (appCatalogCache || []).forEach(p => {
    if (!p || !p.name || deployed.has(String(p.name))) return;
    items.push({
      kind: 'Install', label: String(p.name), hint: String(p.description || p.category || 'App from the catalog').slice(0, 120),
      words: [p.category || '', (p.tags || []).join(' '), _profileArches(p).join(' ')].join(' '),
      go: () => { selectTab('deploy', { fromUser: true }); setTimeout(() => openAppDetail(String(p.name)), 60); },
    });
  });
  const quickActions = [
    { label: 'Refresh cluster now', hint: 'Fetch fresh telemetry and update the current tab', words: 'reload sync live', go: () => refreshAll() },
    { label: 'Switch color theme', hint: 'Cycle between Night (dark), Daylight (light), and High Contrast', words: 'dark light contrast appearance', go: () => {
      const sel = document.getElementById('theme-select');
      if (!sel) return;
      const order = ['dark', 'light', 'contrast'];
      sel.value = order[(order.indexOf(sel.value) + 1) % order.length];
      sel.dispatchEvent(new Event('change'));
    } },
    { label: 'Change the screen backlight', hint: 'Lime, amber, ice or paper', words: 'lcd color colour appearance theme amber blue', go: () => { selectTab('settings', { fromUser: true }); setTimeout(() => _flashElement(document.getElementById('appearance-card')), 60); } },
    { label: 'Run Health Check (Doctor)', hint: 'Inspect SSH, Termux:API, thermal, TLS and battery safety', words: 'doctor check diagnose', go: () => { selectTab('overview', { fromUser: true }); setTimeout(() => { _flashElement(document.getElementById('doctor-card')); runDoctorUi(); }, 60); } },
    { label: 'Import Docker Compose', hint: 'Convert a docker-compose.yml into a hardened PhoneCluster profile', words: 'yaml compose custom profile', go: () => { selectTab('deploy', { fromUser: true }); setTimeout(() => openImportCard('compose'), 60); } },
    { label: 'Start Live Cluster Log Stream', hint: 'Open Logs & logins and stream real-time cluster logs', words: 'logs tail stream sse', go: () => { selectTab('logs', { fromUser: true }); setTimeout(() => { _flashElement(document.getElementById('cluster-logs-card')); if (!_wave1LogAbort) toggleClusterLogStream(); }, 60); } },
    { label: 'Keyboard shortcuts', hint: 'Show all dashboard hotkeys (?)', words: 'keys help hotkeys', go: () => toggleShortcutsModal(true) },
  ];
  if (getToken()) {
    quickActions.push({ label: 'Lock dashboard', hint: 'Clear token and switch to read-only mode', words: 'logout sign out lock', go: () => clearToken() });
  }
  quickActions.forEach(a => items.push(Object.assign({ kind: 'Action' }, a)));
  return items;
}

function _scoreSearch(item, words) {
  const label = item.label.toLowerCase();
  const hay = (label + ' ' + (item.hint || '') + ' ' + (item.words || '')).toLowerCase();
  let score = 0;
  for (const w of words) {
    if (label === w) score += 100;
    else if (label.startsWith(w)) score += 60;
    else if (new RegExp('(^|[^a-z0-9])' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).test(label)) score += 40;
    else if (label.includes(w)) score += 25;
    else if (hay.includes(w)) score += 8;
    else return 0;
  }
  const kindBoost = { Phone: 6, App: 5, Action: 4, Section: 3, Tab: 2, Install: 0 };
  return score + (kindBoost[item.kind] || 0);
}

function renderSearchResults() {
  const input = document.getElementById('search-input');
  const list = document.getElementById('search-results');
  if (!input || !list) return;
  const words = (input.value || '').trim().toLowerCase().split(/\s+/).filter(Boolean);
  const all = _buildSearchIndex();
  let shown;
  if (!words.length) {
    shown = all.filter(i => i.kind === 'Phone' || i.kind === 'App' || i.kind === 'Tab' || i.kind === 'Action').slice(0, 20);
  } else {
    shown = all.map(i => [i, _scoreSearch(i, words)]).filter(x => x[1] > 0).sort((a, b) => b[1] - a[1]).slice(0, 30).map(x => x[0]);
  }
  _searchItems = shown;
  _searchSel = shown.length ? Math.min(_searchSel, shown.length - 1) : 0;
  list.replaceChildren();
  if (!shown.length) {
    input.removeAttribute('aria-activedescendant');
    const li = document.createElement('li');
    li.setAttribute('role', 'option');
    li.setAttribute('aria-disabled', 'true');
    li.appendChild(_usbhEl('span', 'search-hint', 'Nothing matches. Try an app name, a phone name or a word like backup, login, compose, or radio.'));
    list.appendChild(li);
    return;
  }
  shown.forEach((it, idx) => {
    const li = document.createElement('li');
    li.id = 'search-opt-' + idx;
    li.setAttribute('role', 'option');
    li.setAttribute('aria-selected', idx === _searchSel ? 'true' : 'false');
    li.appendChild(_usbhEl('span', 'search-kind', it.kind));
    const txt = _usbhEl('span');
    txt.appendChild(_usbhEl('div', 'search-label', it.label));
    if (it.hint) txt.appendChild(_usbhEl('div', 'search-hint', it.hint));
    li.appendChild(txt);
    li.onmousemove = () => { if (_searchSel !== idx) { _searchSel = idx; _markSearchSel(); } };
    li.onclick = () => chooseSearchResult(idx);
    list.appendChild(li);
  });
  input.setAttribute('aria-activedescendant', 'search-opt-' + _searchSel);
}

function _markSearchSel() {
  const list = document.getElementById('search-results');
  const input = document.getElementById('search-input');
  if (!list || !_searchItems.length) {
    if (input) input.removeAttribute('aria-activedescendant');
    return;
  }
  [...list.children].forEach((li, idx) => li.setAttribute('aria-selected', idx === _searchSel ? 'true' : 'false'));
  const cur = document.getElementById('search-opt-' + _searchSel);
  if (cur) cur.scrollIntoView({ block: 'nearest' });
  if (input) input.setAttribute('aria-activedescendant', 'search-opt-' + _searchSel);
}

function chooseSearchResult(idx) {
  const it = _searchItems[idx];
  if (!it) return;
  closeSearch(false);
  if (_phonePageId) closePhonePage();
  closeBackupDialog();
  const detail = document.getElementById('app-detail');
  if (detail && !detail.hidden) closeAppDetail();
  try { it.go(); } catch (_e) { /* the target went away */ }
}

function openSearch() {
  const modal = document.getElementById('search-modal');
  const input = document.getElementById('search-input');
  if (!modal || !input) return;
  _searchReturnFocus = document.activeElement;
  modal.hidden = false;
  input.setAttribute('aria-expanded', 'true');
  _syncModalBodyLock();
  input.value = '';
  _searchSel = 0;
  renderSearchResults();
  input.focus();
  const current = appRequestGuard();
  if (getToken() && !(appCatalogCache || []).length) {
    apiFetch('/api/apps/catalog', { timeoutMs: 12000 }).then(r => readJsonSafe(r)).then(d => {
      if (!current()) return;
      const list = d && (Array.isArray(d.profiles) ? d.profiles : (Array.isArray(d.apps) ? d.apps : null));
      if (list && !(appCatalogCache || []).length) { appCatalogCache = list; if (!modal.hidden) renderSearchResults(); }
    }).catch(() => {});
  }
  if (getToken() && !(deployedServicesCache || []).length) {
    apiFetch('/api/apps/deployed', { timeoutMs: 12000 }).then(r => readJsonSafe(r)).then(d => {
      if (!current()) return;
      if (d && Array.isArray(d.services)) { deployedServicesCache = d.services; if (!modal.hidden) renderSearchResults(); }
    }).catch(() => {});
  }
}

function closeSearch(restoreFocus) {
  const modal = document.getElementById('search-modal');
  const input = document.getElementById('search-input');
  if (modal) modal.hidden = true;
  if (input) input.setAttribute('aria-expanded', 'false');
  _syncModalBodyLock();
  if (restoreFocus !== false && _searchReturnFocus && _searchReturnFocus.isConnected && _searchReturnFocus.focus) _searchReturnFocus.focus();
}

(function wireSearch() {
  const input = document.getElementById('search-input');
  if (!input) return;
  input.addEventListener('input', () => { _searchSel = 0; renderSearchResults(); });
  input.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (!_searchItems.length) return;
      _searchSel = Math.min(_searchItems.length - 1, _searchSel + 1);
      _markSearchSel();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!_searchItems.length) return;
      _searchSel = Math.max(0, _searchSel - 1);
      _markSearchSel();
    } else if (e.key === 'Enter') { e.preventDefault(); chooseSearchResult(_searchSel); }
    else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closeSearch(); }
  });
})();

// ---- Phone page ----
let _phonePageId = '';
let _phoneReturnFocus = null;
let _phoneApps = null;
let _phoneAppsError = false;
let _phoneAppsRequest = 0;
let _phoneDetails = null;  // Master-side recovery and connection details (no worker is asked)
let _phoneDetailsError = false;
let _phoneBusy = false;  // a change is being saved: don't rebuild the page under the user's hands

function openPhonePage(nodeId, opts) {
  const modal = document.getElementById('phone-modal');
  if (!modal) return;
  const step = Boolean(opts && opts.step);  // moving from one phone's page to the next
  _phonePageId = String(nodeId || '');
  if (!step) _phoneReturnFocus = document.activeElement;
  modal.hidden = false;
  _syncModalBodyLock();
  if (!_applyingRoute && location.hash !== '#phone/' + encodeURIComponent(_phonePageId)) {
    // Back (or the phone's back button) closes the page again instead of leaving the dashboard.
    try { history[step ? 'replaceState' : 'pushState']({ pcTab: _currentTab(), pcPhone: _phonePageId }, '', '#phone/' + encodeURIComponent(_phonePageId)); } catch (_e) { /* sandboxed page */ }
  }
  loadPhoneApps();
  modal.querySelector('.modal-card').scrollTop = 0;
  if (!step) document.getElementById('phone-close')?.focus();
}

// The order on screen (filtered and sorted); every phone when this one is not among them.
function _phoneOrder() {
  const all = (lastLive && lastLive.summary && lastLive.summary.nodes) || [];
  const shown = _shownNodes(all, _nodeFilters()).map(n => String(n.id));
  return shown.includes(_phonePageId) ? shown : all.map(n => String(n.id));
}

function stepPhone(dir) {
  const ids = _phoneOrder();
  if (ids.length < 2 || _phoneBusy) return;  // wait for a change that is still being saved
  openPhonePage(ids[(ids.indexOf(_phonePageId) + dir + ids.length) % ids.length], { step: true });
}

document.addEventListener('keydown', e => {
  if ((e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') || e.ctrlKey || e.metaKey || e.altKey || e.shiftKey) return;
  if (_activeTopModal()?.id !== 'phone-modal' || (e.target.closest && e.target.closest('input, select, textarea'))) return;
  e.preventDefault();
  stepPhone(e.key === 'ArrowLeft' ? -1 : 1);
});

async function loadPhoneApps() {
  // Keep the search and logs inventory fleet-wide. A late reply may even be for
  // a previous visit to the same phone, so the node id alone is insufficient.
  const seq = ++_phoneAppsRequest;
  const nodeId = _phonePageId;
  const token = getToken();
  const current = () => seq === _phoneAppsRequest && token === getToken() && nodeId === _phonePageId;
  _phoneApps = null;
  _phoneAppsError = false;
  _phoneDetails = null;
  _phoneDetailsError = false;
  if (!_phoneBusy) renderPhonePage();
  if (!token || !nodeId) return;
  const details = (async () => {
    try {
      const r = await apiFetch('/api/phone/details?node_id=' + encodeURIComponent(nodeId), { timeoutMs: 12000 });
      const d = await readJsonSafe(r);
      if (!current()) return;
      if (r.status === 401 || r.status === 429) handleAuthFailure(r.status, d && d.retry_after_sec);
      if (!current()) return;
      if (r.ok && d && d.node_id === nodeId) _phoneDetails = d;
      else _phoneDetailsError = true;
    } catch (_e) {
      if (!current()) return;
      _phoneDetailsError = true;
    }
    if (!_phoneBusy) renderPhonePage();
  })();
  try {
    const r = await apiFetch('/api/apps/deployed?node_id=' + encodeURIComponent(nodeId), { timeoutMs: 12000 });
    const d = await readJsonSafe(r);
    if (!current()) return;
    if (r.status === 401 || r.status === 429) handleAuthFailure(r.status, d && d.retry_after_sec);
    if (!current()) return;
    if (r.ok && d && Array.isArray(d.services)) {
      _phoneApps = d.services.filter(sv => sv && String(sv.node_id) === nodeId);
    } else {
      _phoneAppsError = true;
    }
  } catch (_e) {
    if (!current()) return;
    _phoneAppsError = true;
  }
  if (!_phoneBusy) renderPhonePage();
  await details;
}

function closePhonePage(opts) {
  const modal = document.getElementById('phone-modal');
  const prevId = _phonePageId;
  if (modal) modal.hidden = true;
  if (!(opts && opts.fromHistory) && location.hash.startsWith('#phone/')) {
    try { history.replaceState({ pcTab: _currentTab() }, '', '#' + _currentTab()); } catch (_e) { /* sandboxed page */ }
  }
  _phoneAppsRequest++;
  _phoneApps = null;
  _phoneDetails = null;
  _phoneDetailsError = false;
  document.getElementById('phone-body')?.replaceChildren();
  _phonePageId = '';
  _syncModalBodyLock();
  if (_phoneReturnFocus && _phoneReturnFocus.isConnected && _phoneReturnFocus.focus) {
    _phoneReturnFocus.focus();
  } else if (prevId) {
    const cards = document.querySelectorAll('#nodes-grid [data-node-id]');
    const card = Array.from(cards).find(el => el.dataset.nodeId === prevId);
    const fallbackBtn = card ? (card.matches('button') ? card : card.querySelector('button[data-action="page"]')) : null;
    if (fallbackBtn) fallbackBtn.focus({ preventScroll: true });
  }
  _phoneReturnFocus = null;
}

function _phoneStat(label, value, sub, tone) {
  const box = _usbhEl('div', 'phone-stat');
  box.appendChild(_usbhEl('div', 'hint', label));
  const v = _usbhEl('div', 'v mono', value);
  if (tone) v.style.color = 'var(--' + tone + ')';
  box.appendChild(v);
  if (sub) box.appendChild(_usbhEl('div', 'hint', sub));
  return box;
}

function _phoneChart(title, values, color, max, unit, pts) {
  const wrap = _usbhEl('div', 'phone-chart');
  const nums = values.filter(v => v !== null && v !== undefined && Number.isFinite(Number(v))).map(Number);
  const last = nums.length ? nums[nums.length - 1] : null;
  const head = _usbhEl('div', 'row');
  head.style.cssText = 'justify-content:space-between; margin:0 0 4px 0;';
  head.appendChild(_usbhEl('strong', '', title));
  head.appendChild(_usbhEl('span', 'hint mono', nums.length
    ? 'now ' + Math.round(last) + unit + ' · min ' + Math.round(Math.min(...nums)) + unit + ' · max ' + Math.round(Math.max(...nums)) + unit
    : 'no data yet'));
  wrap.appendChild(head);
  const chart = _usbhEl('div', 'spark-wrap chart-box');
  chart.style.height = '64px';
  chart.setAttribute('role', 'img');
  chart.setAttribute('aria-label', title + ' history');
  const shown = values.slice(-CHART_POINTS), shownPts = pts.slice(-CHART_POINTS);
  chart._plot = {
    cols: CHART_POINTS, off: CHART_POINTS - shown.length, n: shown.length,
    text: i => (shown[i] == null ? 'no data' : Math.round(Number(shown[i]) * 10) / 10 + unit) + ' · ' + _sampleAge(shownPts, i),
  };
  const svgText = chartSvg([{ values: values.map(v => (v === null || v === undefined ? null : Number(v))), color }], { max, height: 64 });
  const svgDoc = new DOMParser().parseFromString(svgText.replace('<svg ', '<svg xmlns="http://www.w3.org/2000/svg" '), 'image/svg+xml');
  if (svgDoc.documentElement && svgDoc.documentElement.nodeName.toLowerCase() === 'svg') chart.appendChild(document.importNode(svgDoc.documentElement, true));
  wrap.appendChild(chart);
  return wrap;
}

function _phonePowerSection(n) {
  const h = n.health || {};
  const wrap = _usbhEl('div');
  wrap.appendChild(_usbhEl('h3', '', 'Battery and power'));
  const bg = n.battery_guard || {};
  if (!n.no_battery) {
    const facts = [];
    if (h.battery_health) facts.push('health ' + String(h.battery_health).toLowerCase());
    if (h.battery_status) facts.push(String(h.battery_status).toLowerCase().replace(/_/g, ' '));
    if (h.battery_voltage_mv || h.voltage_mv) facts.push((h.battery_voltage_mv || h.voltage_mv) + ' mV');
    if (facts.length) wrap.appendChild(_usbhEl('div', 'hint', 'Battery: ' + facts.join(' · ')));
    if (bg.risk_level === 'warning' || bg.risk_level === 'critical') {
      (bg.findings || []).forEach(f => {
        const pill = _usbhPill(f.severity === 'critical' ? 'bad' : 'warn', f.message || f.code || 'Battery risk');
        pill.style.whiteSpace = 'normal';
        wrap.appendChild(pill);
      });
    } else if (n.online) {
      wrap.appendChild(_usbhEl('div', 'hint', 'No swell-risk signs. Keep it between 45 and 60% (pc charge-loop) if it stays on a charger.'));
    }
  } else {
    wrap.appendChild(_usbhEl('div', 'hint', 'Runs without a battery. Battery checks and charge limiting skip this phone, and its power is never switched off by the cluster.'));
  }
  const row = _usbhEl('label');
  row.style.cssText = 'display:flex; flex-wrap:nowrap; gap:10px; align-items:flex-start; margin:10px 0 0 0; cursor:pointer;';
  const box = document.createElement('input');
  box.type = 'checkbox';
  box.dataset.phoneFocus = 'battery';
  box.checked = Boolean(n.no_battery);
  box.style.cssText = 'margin-top:3px; width:18px; height:18px; flex:0 0 auto;';
  const txt = _usbhEl('span');
  txt.style.cssText = 'flex:1 1 auto; min-width:0;';
  txt.appendChild(_usbhEl('strong', '', 'Runs without a battery'));
  txt.appendChild(_usbhEl('div', 'hint', 'The battery is removed and the phone is powered by a regulator or dummy battery.'));
  row.appendChild(box);
  row.appendChild(txt);
  box.onchange = async (ev) => {
    const box = ev.currentTarget;  // the page keeps its first checkbox when it refreshes
    const want = box.checked;
    const msg = want
      ? 'Mark ' + n.id + ' as running without a battery? Battery alerts and charge limiting stop for it, and the cluster will never switch its power off.'
      : 'Mark ' + n.id + ' as having a battery again? Swell-risk checks and charge limiting apply again.';
    _phoneBusy = true;
    let res = null;
    try {
      if (!confirm(msg)) { box.checked = !want; return; }
      box.disabled = true;
      res = await authPost('/api/nodes/no-battery', { node_id: n.id, no_battery: want });
      box.disabled = false;
    } finally {
      _phoneBusy = false;
    }
    if (!res || res.error) { box.checked = !want; showToast((res && res.error) || 'Could not save', 'bad'); return; }
    n.no_battery = want;
    const pushed = res.pushed || {};
    showToast(want ? n.id + ' runs without a battery' + (pushed.ok ? '' : ' (the phone learns it when it is back online)')
                   : n.id + ' has a battery again', 'ok');
    refreshLive({ fresh: true });
    if (typeof loadSetupChecklist === 'function') loadSetupChecklist(true);
  };
  wrap.appendChild(row);
  return wrap;
}

function renderPhonePage() {
  const title = document.getElementById('phone-title');
  const page = document.getElementById('phone-body');
  if (!title || !page || !_phonePageId) return;
  const summary = (lastLive && lastLive.summary) || {};
  const n = (summary.nodes || []).find(x => String(x.id) === _phonePageId);
  // Match by action (including app name), never by position in a changing list.
  const focusKey = title.textContent === _phonePageId && document.activeElement && page.contains(document.activeElement)
    ? (document.activeElement.dataset.phoneFocus || null) : null;
  const samePhone = title.textContent === _phonePageId;
  const body = document.createDocumentFragment();
  const finish = () => {
    if (samePhone) patchInto(page, body); else page.replaceChildren(body);
    if (!focusKey || page.contains(document.activeElement)) return;
    const target = Array.from(page.querySelectorAll('[data-phone-focus]')).find(el => el.dataset.phoneFocus === focusKey);
    (target || document.getElementById('phone-close'))?.focus({ preventScroll: true });
  };
  if (!samePhone) title.textContent = _phonePageId;
  const many = _phoneOrder().length > 1;
  ['phone-prev', 'phone-next'].forEach(id => { const b = document.getElementById(id); if (b) b.hidden = !many; });
  if (!n) {
    body.appendChild(_usbhEl('p', 'hint', !lastLive
      ? 'Loading phone details…'
      : 'This phone is not in the cluster any more, or the dashboard has not heard about it yet.'));
    finish();
    return;
  }
  const h = n.health || {};
  const hist = ((lastLive.history || {}).nodes || {})[n.id] || [];
  const portrait = _usbhEl('div', 'phone-portrait');
  patchHtml(portrait, handsetHtml(n, { cpuPct: n.online ? _nodeCpuPct(n) : 0 }, true));
  body.appendChild(portrait);
  const chips = _usbhEl('div', 'row');
  chips.style.cssText = 'gap:6px; flex-wrap:wrap; margin:4px 0 8px 0;';
  let state = ['bad', 'Offline'];
  if (n.quarantined) state = ['bad', 'Quarantined'];
  else if (n.health_unhealthy) state = ['bad', 'Health unavailable'];
  else if (n.online && n.ready_for_jobs) state = ['ok', 'Ready'];
  else if (n.online) state = ['warn', (Array.isArray(h.not_ready_reasons) && h.not_ready_reasons.length) ? h.not_ready_reasons.join(', ') : 'Paused'];
  chips.appendChild(_usbhPill(state[0], state[1]));
  if (n.cordoned) chips.appendChild(_usbhPill('warn', 'No new work' + (n.cordon_reason ? ': ' + n.cordon_reason : '')));
  chips.appendChild(_usbhPill('neutral', (n.role === 'master' ? 'Master' : 'Worker') + ' · tier ' + (n.tier ?? '?') + ' · ' + (n.pool || 'compute')));
  const wt = (n.worker_tls && typeof n.worker_tls === 'object') ? n.worker_tls : null;
  if (wt) {
    const mode = String(wt.mode || 'unpinned');
    const tlsInfo = mode === 'tls'
      ? ['ok', '🔒 TLS' + (wt.fingerprint_short ? (' · ' + wt.fingerprint_short + '…') : '')]
      : (mode === 'legacy-http' ? ['warn', '⚠ Plain HTTP']
        : (mode === 'local-http' ? ['neutral', '⌂ Same host'] : ['bad', '✕ TLS not pinned']));
    const tlsPill = _usbhPill(tlsInfo[0], tlsInfo[1]);
    if (wt.fingerprint_display) tlsPill.title = 'SHA-256 ' + wt.fingerprint_display;
    chips.appendChild(tlsPill);
  }
  const addHostChip = (prefix, addr) => {
    if (!addr) return;
    const hostPill = _usbhPill('neutral', (prefix ? (prefix + ' ') : '') + String(addr));
    hostPill.classList.add('copyable');
    hostPill.dataset.phoneFocus = 'address:' + (prefix || 'host');
    hostPill.title = 'Click or press Enter to copy ' + addr;
    _makeCopyable(hostPill, String(addr), 'Copied: ' + addr);
    chips.appendChild(hostPill);
  };
  if (n.usb_host && n.wifi_host && n.usb_host !== n.wifi_host) {
    addHostChip('USB:', n.usb_host);
    addHostChip('Wi-Fi:', n.wifi_host);
  } else if (n.host) {
    addHostChip('', n.host);
  }
  if (h.os_env) chips.appendChild(_usbhPill('neutral', String(h.os_env)));
  body.appendChild(chips);
  if (n.notes) body.appendChild(_usbhEl('p', 'hint', n.notes));

  if (n.health_unhealthy) {
    body.appendChild(_usbhEl('p', '', 'Health check failed. Apps may still be running.'));
    if (n.error) body.appendChild(_usbhEl('p', 'hint', String(n.error)));
  } else if (!n.online) {
    const why = _usbhEl('p', '', '');
    why.appendChild(_usbhEl('strong', '', "Can't reach this phone. "));
    why.appendChild(document.createTextNode(friendlyNodeError(n.error)));
    body.appendChild(why);
    const fix = _isUsbNode(n) ? ('pc usb-hub verify && pc sync --node-id ' + n.id) : ('pc sync --node-id ' + n.id);
    const p = _usbhEl('p', 'hint', 'To start its worker again, run on the Master: ');
    const c = _usbhEl('code', 'mono', fix);
    c.title = 'Click or press Enter to copy';
    _makeCopyable(c, fix, 'Copied: ' + fix);
    p.appendChild(c);
    body.appendChild(p);
  } else {
    const stats = _usbhEl('div', 'phone-stats');
    const cpu = _nodeCpuPct(n);
    stats.appendChild(_phoneStat('CPU', cpu.toFixed(0) + '%', (h.cpu_cores || '?') + ' cores · load ' + (h.load_1m ?? 0), cpu >= 85 ? 'bad' : (cpu >= 60 ? 'warn' : '')));
    const ram = _nodeRamPct(n);
    const memTot = Number(h.mem_total_mb) || 0;
    stats.appendChild(_phoneStat('Memory', ram.toFixed(0) + '%', memTot ? (Math.round((memTot - (Number(h.mem_available_mb) || 0)) / 102.4) / 10) + ' / ' + (Math.round(memTot / 102.4) / 10) + ' GB' : '', ram >= 90 ? 'bad' : (ram >= 75 ? 'warn' : '')));
    const t = Number(h.temp_c);
    const block = Number(n.effective_thermal?.block_temp_c) || 45;
    const resume = Number(n.effective_thermal?.resume_temp_c) || 40;
    stats.appendChild(_phoneStat('Temperature', Number.isFinite(t) && h.temp_c != null ? t.toFixed(1) + '°C' : '–',
      'pauses work at ' + block + '°C', !Number.isFinite(t) ? '' : (t >= block ? 'bad' : (t >= resume ? 'warn' : 'ok'))));
    if (n.no_battery || h.no_battery) {
      stats.appendChild(_phoneStat('Power', 'Direct', 'no battery: nothing to swell', 'ok'));
    } else if (h.has_battery !== false && h.battery_pct != null) {
      const b = Number(h.battery_pct);
      stats.appendChild(_phoneStat('Battery', b + '%', h.charging ? 'charging' : (h.battery_status || ''), b <= 15 ? 'bad' : ''));
    }
    const jobsMax = Number(h.max_concurrency) || Number(n.max_concurrency) || 2;
    stats.appendChild(_phoneStat('Jobs', String(h.active_jobs ?? 0) + ' / ' + jobsMax, n.latency_ms != null ? 'reply in ' + Math.round(n.latency_ms) + ' ms' : ''));
    if (h.uptime_sec) stats.appendChild(_phoneStat('Up for', fmtUptime(h.uptime_sec), ''));
    body.appendChild(stats);
  }

  const hasHistory = hist.filter(p => p.online).length > 1;
  if (hasHistory) {
    const span = hist.length > 1 ? Math.round(((hist[hist.length - 1].ts || 0) - (hist[0].ts || 0)) / 60) : 0;
    body.appendChild(_usbhEl('h3', '', 'History' + (span > 0 ? ' (last ' + span + ' min)' : '')));
    body.appendChild(_phoneChart('CPU', hist.map(p => p.online ? p.cpu_pct : null), '--c-cpu', 100, '%', hist));
    body.appendChild(_phoneChart('Temperature', hist.map(p => p.temp_c), '--c-temp', Math.max(55, ...hist.map(p => Number(p.temp_c) || 0)), '°C', hist));
    if (!n.no_battery && hist.some(p => p.battery_pct != null)) body.appendChild(_phoneChart('Battery', hist.map(p => p.battery_pct), '--ok', 100, '%', hist));
  }

  if (n.role !== 'master' || n.no_battery || (n.health || {}).has_battery !== false) body.appendChild(_phonePowerSection(n));

  body.appendChild(_usbhEl('h3', '', 'Apps on this phone'));
  if (!getToken()) {
    body.appendChild(_usbhEl('p', 'hint', 'Unlock the dashboard to see apps on this phone.'));
  } else if (_phoneAppsError) {
    body.appendChild(_usbhEl('p', 'hint', 'Could not load apps for this phone.'));
    const retry = _usbhEl('button', 'small', 'Retry');
    retry.dataset.phoneFocus = 'apps-retry';
    retry.onclick = loadPhoneApps;
    body.appendChild(retry);
  } else if (!_phoneApps || !_phoneApps.length) {
    body.appendChild(_usbhEl('p', 'hint', _phoneApps ? 'No apps on this phone.' : 'Loading…'));
  } else {
    _phoneApps.forEach(sv => {
      const row = _usbhEl('div', 'row');
      row.style.cssText = 'justify-content:space-between; gap:8px; flex-wrap:wrap; margin:4px 0; padding:9px 0; border-bottom:1px solid var(--border);';
      const left = _usbhEl('div');
      left.appendChild(_usbhEl('strong', '', String(sv.name)));
      left.appendChild(document.createTextNode(' '));
      const st = String(sv.status || 'stopped');
      const isRun = st === 'running' || st === 'starting' || st === 'restarting';
      left.appendChild(_usbhPill(st === 'running' ? 'ok' : (st === 'failed' ? 'bad' : 'neutral'), st.replace(/_/g, ' ')));
      const backupPill = _phoneBackupPill(_phoneRecoveryFor(sv.name));
      if (backupPill) { left.appendChild(document.createTextNode(' ')); left.appendChild(backupPill); }
      row.appendChild(left);
      const acts = _usbhEl('div', 'row');
      acts.style.cssText = 'margin:0; gap:6px;';
      const logs = _usbhEl('button', 'small', 'Logs');
      logs.dataset.phoneFocus = 'app-logs:' + sv.name;
      logs.onclick = () => { closePhonePage(); viewAppLogs(sv.name, sv.node_id); };
      const rs = _usbhEl('button', 'small', 'Restart');
      rs.dataset.phoneFocus = 'app-rs:' + sv.name;
      rs.onclick = () => serviceActionUi(sv.name, sv.node_id, 'restart');
      const tog = _usbhEl('button', 'small', isRun ? 'Stop' : 'Start');
      tog.dataset.phoneFocus = 'app-tog:' + sv.name;
      tog.onclick = () => serviceActionUi(sv.name, sv.node_id, isRun ? 'stop' : 'start');
      acts.appendChild(logs); acts.appendChild(rs); acts.appendChild(tog);
      row.appendChild(acts);
      body.appendChild(row);
    });
  }

  if (getToken()) {
    if (_phoneDetails) {
      const stamp = Number(_phoneDetails.now);
      const when = stamp > 0 ? new Date(stamp * 1000).toLocaleString() : 'unknown';
      body.appendChild(_usbhEl('p', 'hint', 'Backup and connection details as of ' + when));
      body.appendChild(_phoneRecoverySection(_phoneDetails));
      const conn = _phoneConnectionSection(_phoneDetails);
      if (conn) body.appendChild(conn);
    } else if (_phoneDetailsError) {
      body.appendChild(_usbhEl('h3', '', 'If this phone fails'));
      body.appendChild(_usbhEl('p', 'hint', 'Could not load backup and connection details.'));
      const again = _usbhEl('button', 'small', 'Retry');
      again.dataset.phoneFocus = 'details-retry';
      again.onclick = loadPhoneApps;
      body.appendChild(again);
    }
  }

  const actions = _usbhEl('div', 'row');
  actions.style.cssText = 'gap:6px; flex-wrap:wrap; margin:14px 0 0 0;';
  const btn = (label, cls, fn, tip, focusId) => {
    const b = _usbhEl('button', 'small' + (cls ? ' ' + cls : ''), label);
    if (tip) b.title = tip;
    b.dataset.phoneFocus = focusId || label;
    b.onclick = fn;
    actions.appendChild(b);
  };
  btn('Terminal', 'primary', () => { closePhonePage(); openNodeTerminal(n.id); }, 'Run commands on this phone', 'act-term');
  if (getToken()) btn('Refresh details', '', () => { loadPhoneApps(); refreshLive({ fresh: true }); }, 'Reload telemetry, apps, backups and connection details', 'act-refresh');
  else btn('Refresh phone', '', () => refreshLive({ fresh: true }), 'Reload telemetry for this phone', 'act-refresh');
  if (n.role !== 'master') {
    if (n.quarantined) btn('Unblock', 'primary', () => toggleQuarantine(n.id, false), 'Lift quarantine so this phone can rejoin the cluster', 'act-unblock');
    if (n.cordoned) btn('Allow new work', '', () => toggleNodeCordon(n.id, false), 'Jobs and apps may be placed here again', 'act-allow-work');
    else btn('Pause new work', '', () => toggleNodeCordon(n.id, true), 'Nothing new is placed here; running apps keep running', 'act-pause-work');
    btn('Move apps away', '', () => drainNodeApps(n.id), 'Pause new work and move its apps to other phones (e.g. before a repair)', 'act-drain');
  }
  btn('TLS', '', () => {
    closePhonePage();
    selectTab('overview', { fromUser: true });
    openNodeTlsEditor(n.id);
    smoothScrollIntoView(document.getElementById('node-tls-editor'), 'start');
  }, 'Pinned TLS certificate & plain-HTTP fallback', 'act-tls');
  btn('Sync settings', '', () => pushSingleNodePolicy(n.id), 'Push the current cluster settings to this phone', 'act-sync');
  btn('Copy SSH', '', () => copyNodeSsh(n.id), 'Copy SSH command for this phone', 'act-ssh');
  btn('Tier / pool', 'ghost', () => {
    closePhonePage();
    selectTab('overview', { fromUser: true });
    openNodeTierEditor(n.id);
    smoothScrollIntoView(document.getElementById('node-tier-editor'), 'start');
  }, 'Edit tier, pool, concurrency, or dual-plane hosts', 'act-tier');
  body.appendChild(actions);
  finish();
}

function _phoneRecoveryFor(app) {
  const apps = (_phoneDetails && _phoneDetails.recovery && _phoneDetails.recovery.apps) || [];
  return apps.find(a => a && a.app === app) || null;
}

function _phoneBackupPill(rec) {
  if (!rec || !rec.backup) return null;
  const b = rec.backup;
  const now = Number(_phoneDetails && _phoneDetails.now) || Date.now() / 1000;
  const failed = b.last_attempt_failed || b.last_error || b.last_verify_ok === false;
  if (b.usable) return _usbhPill(b.note || failed ? 'warn' : 'ok', 'backup ' + _relAge(b.usable.created_at, now));
  if (!b.enabled) return rec.keeps_data ? _usbhPill('neutral', 'no backups') : null;
  return _usbhPill(failed ? 'bad' : 'neutral', failed ? 'backup failing' : 'backup pending');
}

function _phoneRecoverySection(d) {
  const now = Number(d.now) || Date.now() / 1000;
  const rec = d.recovery || {};
  const wrap = _usbhEl('div', 'phone-recovery');
  wrap.appendChild(_usbhEl('h3', '', 'If this phone fails'));
  if (rec.policy_error) wrap.appendChild(_usbhEl('p', 'hint', 'Failover settings problem: ' + rec.policy_error));
  const apps = Array.isArray(rec.apps) ? rec.apps : [];
  if (!apps.length) {
    wrap.appendChild(_usbhEl('p', 'hint', 'No managed apps are recorded on this phone.'));
    return wrap;
  }
  apps.forEach(a => {
    const box = _usbhEl('div', 'phone-recovery-app');
    box.style.cssText = 'margin:4px 0; padding:6px 8px; border:1px solid var(--border); border-radius:8px;';
    const head = _usbhEl('div', 'row');
    head.style.cssText = 'gap:6px; flex-wrap:wrap; margin:0 0 2px 0;';
    head.appendChild(_usbhEl('strong', '', String(a.app)));
    const ready = a.automatic === 'ready';
    head.appendChild(_usbhPill(ready ? 'ok' : (a.automatic === 'off' ? 'neutral' : 'warn'),
      ready ? 'comes back automatically' : (a.automatic === 'off' ? 'failover off' : 'needs you')));
    if (a.held) head.appendChild(_usbhPill('warn', 'move held: many phones offline'));
    box.appendChild(head);
    box.appendChild(_usbhEl('div', 'hint', String(a.why || '')));
    const b = a.backup || {};
    const lines = [];
    if (b.usable) {
      lines.push('Backup a restore would use: ' + _relAge(b.usable.created_at, now)
        + (b.usable.from_this_phone ? '' : ' (taken on ' + b.usable.source_node + ')'));
    } else if (b.enabled) {
      lines.push('Backup a restore would use: none yet');
    } else if (a.keeps_data) {
      lines.push('Scheduled backups are off for this app');
    }
    if (b.enabled) lines.push('Last successful backup: ' + _relAge(b.last_success_at, now));
    if (b.last_attempt_failed || b.last_error) {
      const when = b.last_attempt_at ? ' ' + _relAge(b.last_attempt_at, now) : '';
      lines.push('Last attempt failed' + when + ': ' + (b.last_error || 'unknown error'));
    }
    if (b.last_verify_at) {
      lines.push('Last check: ' + _relAge(b.last_verify_at, now)
        + (b.last_verify_ok === false ? ' (failed: ' + (b.last_verify_error || 'unknown error') + ')' : (b.last_verify_ok ? ' (passed)' : '')));
    }
    lines.forEach(t => box.appendChild(_usbhEl('div', 'hint', t)));
    if (b.note) {
      const note = _usbhEl('div', 'hint', b.note);
      note.style.color = 'var(--warn)';
      box.appendChild(note);
    }
    if (a.waiting) {
      box.appendChild(_usbhEl('div', 'hint', 'Awaiting recovery since ' + _relAge(a.waiting.since, now)
        + (a.waiting.note ? '. ' + a.waiting.note : '')));
      if (a.waiting.command) {
        const cmd = _usbhEl('code', 'mono', a.waiting.command);
        cmd.style.cursor = 'pointer';
        cmd.title = 'Click to copy';
        cmd.onclick = () => copyText(a.waiting.command, 'Copied: ' + a.waiting.command);
        box.appendChild(cmd);
      }
    }
    wrap.appendChild(box);
  });
  return wrap;
}

function _phoneConnectionSection(d) {
  const c = d.connection || {};
  const timeline = Array.isArray(c.timeline) ? c.timeline : [];
  if (!c.available || (!c.has_dual_plane && !timeline.length)) return null;
  const now = Number(d.now) || Date.now() / 1000;
  const P = { usb: 'USB', wifi: 'Wi-Fi' };
  const wrap = _usbhEl('div', 'phone-connection');
  wrap.appendChild(_usbhEl('h3', '', 'Connection'));
  let text;
  let tone = 'ok';
  if (c.state === 'offline') { text = 'Unreachable on every link'; tone = 'bad'; }
  else if (c.fallback) { text = 'Using ' + (P[c.control_plane] || c.control_plane) + ' only since ' + _relAge(c.fallback.since, now); tone = 'warn'; }
  else if (c.has_dual_plane) text = 'Control over ' + (P[c.control_plane] || c.control_plane) + ', data over ' + (P[c.data_plane] || c.data_plane);
  else text = 'One link: ' + (P[c.control_plane] || c.control_plane);
  if (c.manual_override) text += ' (chosen by hand)';
  const chips = _usbhEl('div', 'row');
  chips.style.cssText = 'gap:6px; flex-wrap:wrap; margin:0 0 4px 0;';
  chips.appendChild(_usbhPill(tone, text));
  wrap.appendChild(chips);
  if (c.fallback && c.fallback.cause) wrap.appendChild(_usbhEl('div', 'hint', 'Why: ' + c.fallback.cause));
  const probe = name => {
    const p = c[name];
    if (!p || !p.configured) return '';
    return P[name] + (p.status === 'down' ? ' down' : '') + ', last good ' + _relAge(p.last_ok_ts, now)
      + (p.latency_ms != null && p.status !== 'down' ? ' (' + Math.round(p.latency_ms) + ' ms)' : '');
  };
  const probes = [probe('usb'), probe('wifi')].filter(Boolean);
  if (probes.length) wrap.appendChild(_usbhEl('div', 'hint', 'Last good probe: ' + probes.join(' · ')));
  if (c.last_recovery) {
    const r = c.last_recovery;
    wrap.appendChild(_usbhEl('div', 'hint', 'Last recovery: ' + _relAge(r.at, now)
      + (r.after_sec != null ? ', after ' + fmtUptime(r.after_sec) + ' on the fallback' : '')
      + (r.cause ? ' (' + r.cause + ')' : '')));
  }
  if (timeline.length) {
    const list = _usbhEl('ul', 'phone-timeline');
    list.style.cssText = 'margin:6px 0 0 0; padding-left:18px;';
    timeline.forEach(e => {
      const li = _usbhEl('li', 'hint');
      const when = e.ts ? new Date(e.ts * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '';
      li.appendChild(_usbhEl('span', 'mono', when + ' '));
      const label = _usbhEl('span', '', String(e.text || ''));
      if (e.tone === 'bad') label.style.color = 'var(--bad)';
      else if (e.tone === 'warn') label.style.color = 'var(--warn)';
      else if (e.tone === 'ok') label.style.color = 'var(--ok)';
      li.appendChild(label);
      if (e.detail) {
        li.title = String(e.detail);
        li.appendChild(_usbhEl('span', 'hint', ' — ' + String(e.detail)));
      }
      list.appendChild(li);
    });
    wrap.appendChild(list);
  }
  return wrap;
}

function openNotifyCard() {
  selectTab('settings', { fromUser: true });
  setTimeout(() => _flashElement(document.getElementById('notify-card')), 60);
}
document.addEventListener('click', (e) => {
  const c = e.target && e.target.closest ? e.target.closest('code.add-cmd') : null;
  if (c) copyText(c.textContent || '', 'Copied: ' + (c.textContent || ''));
});
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const c = e.target && e.target.closest ? e.target.closest('code.add-cmd') : null;
  if (!c) return;
  e.preventDefault();
  copyText(c.textContent || '', 'Copied: ' + (c.textContent || ''));
});

// ---- Notify my phone (ntfy) ----
let _notifyView = null;

function renderNotifyCard(v) {
  _notifyView = v;
  const pill = document.getElementById('notify-pill');
  const body = document.getElementById('notify-body');
  if (!pill || !body) return;
  body.replaceChildren();
  const para = (text, cls) => { const el = _usbhEl('div', cls || '', text); el.style.margin = '6px 0'; body.appendChild(el); return el; };
  const acts = _usbhEl('div', 'row');
  acts.style.cssText = 'margin:10px 0 0 0; gap:6px; flex-wrap:wrap;';
  if (!v.configured) {
    pill.textContent = 'Off'; pill.className = 'pill neutral';
    para('1. Install the free ntfy app on your phone (Play Store, F-Droid or App Store).');
    para('2. Tap the button below. The Master makes a private topic for your cluster and shows a QR code to scan.');
    if (v.alerts_enabled && (v.other_channels || []).length) para('Alerts already go to ' + v.other_channels.join(', ') + '; those keep working.');
    const go = _usbhEl('button', 'small primary', 'Set up notifications');
    go.onclick = () => setupNotifyPhone(false);
    acts.appendChild(go);
    if (!v.can_change) {
      go.disabled = true;
      para('Turning this on needs dashboard login (pc dashboard-login on), or run pc alerts phone on the Master.');
    }
    body.appendChild(acts);
    return;
  }
  pill.textContent = 'On'; pill.className = 'pill ok';
  para('Alerts go to this private ntfy topic. Scan it with your phone\'s camera, then subscribe in the ntfy app:');
  if (v.qr_svg) {
    const img = document.createElement('img');
    img.alt = 'QR code of the ntfy topic address';
    img.src = 'data:image/svg+xml;base64,' + btoa(v.qr_svg);
    img.style.cssText = 'width:min(220px,100%); height:auto; display:block; margin:8px 0; background:#fff; border-radius:8px; image-rendering:pixelated;';
    body.appendChild(img);
  }
  const link = document.createElement('a');
  link.href = v.topic_url; link.textContent = v.topic_url; link.rel = 'noopener'; link.target = '_blank';
  link.className = 'mono';
  link.style.overflowWrap = 'anywhere';
  const lp = para('');
  lp.appendChild(link);
  para('Keep it private: anyone with this address can read your cluster\'s alerts. Alerts at "' + (v.min_severity || 'warning') + '" level and above are sent.', 'hint');
  const test = _usbhEl('button', 'small primary', 'Send a test');
  test.onclick = async () => {
    test.disabled = true;
    const res = await authPost('/api/notify-phone/test', {});
    test.disabled = false;
    if (!res || res.error || !res.ok) { showToast('Not delivered: ' + ((res && (res.error || res.detail)) || 'unknown error'), 'bad'); return; }
    showToast('Sent. It should be on your phone within seconds.', 'ok');
  };
  const copy = _usbhEl('button', 'small', 'Copy address');
  copy.onclick = () => copyText(v.topic_url, 'Copied the topic address');
  const fresh = _usbhEl('button', 'small ghost', 'New private topic');
  fresh.title = 'Use if the address leaked. Phones must subscribe again.';
  fresh.onclick = () => {
    if (!confirm('Make a new private topic? Phones subscribed to the old one stop getting alerts until they subscribe again.')) return;
    setupNotifyPhone(true);
  };
  if (v.can_change) { acts.appendChild(test); acts.appendChild(copy); acts.appendChild(fresh); }
  else { acts.appendChild(copy); para('Sending a test needs dashboard login (pc dashboard-login on), or run pc alerts test on the Master.'); }
  body.appendChild(acts);
}

async function setupNotifyPhone(newTopic) {
  const res = await authPost('/api/notify-phone/setup', { new_topic: Boolean(newTopic) });
  if (!res || res.error) { showToast((res && res.error) || 'Could not set up notifications', 'bad'); return; }
  renderNotifyCard(res);
  showToast('Notifications are on. Scan the code with your phone.', 'ok');
  if (typeof loadSetupChecklist === 'function') loadSetupChecklist(true);
  document.getElementById('notify-card')?.scrollIntoView({ block: 'nearest' });
}

async function loadNotifyCard() {
  if (!getToken()) return;
  try {
    const r = await apiFetch('/api/notify-phone', { timeoutMs: 8000 });
    const d = await readJsonSafe(r);
    if (r.ok && d) renderNotifyCard(d);
  } catch (_e) { /* keep the last state */ }
}

// ---- Phone app (install to home screen) ----
let _deferredInstall = null;
let _installHttpsUrl = '';

function _isStandaloneApp() {
  return (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true;
}
function _isAppleMobile() {
  const ua = navigator.userAgent || '';
  return /iPhone|iPad|iPod/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
}

function renderAppInstallCard() {
  const pill = document.getElementById('app-install-pill');
  const body = document.getElementById('app-install-body');
  const btn = document.getElementById('btn-app-install');
  const headerBtn = document.getElementById('btn-header-install');
  if (!pill || !body || !btn) return;
  body.replaceChildren();
  const line = (text) => { const el = _usbhEl('div', '', text); el.style.margin = '4px 0'; body.appendChild(el); return el; };
  btn.hidden = !_deferredInstall;
  if (headerBtn) headerBtn.hidden = !_deferredInstall || _isStandaloneApp();
  if (_isStandaloneApp()) {
    pill.textContent = 'Installed'; pill.className = 'pill ok';
    line('You are using the installed app. To remove it, long-press its icon on the home screen.');
    return;
  }
  if (_deferredInstall) {
    pill.textContent = 'Ready to install'; pill.className = 'pill ok';
    line('Tap Install the app. It is added to your home screen and app list.');
    return;
  }
  if (!window.isSecureContext) {
    pill.textContent = 'Needs HTTPS'; pill.className = 'pill warn';
    line('Phones install apps only from HTTPS pages, and this page is plain HTTP on your home network.');
    if (_installHttpsUrl) {
      const l = line('Open the dashboard through Tailscale and install it from there: ');
      const a = document.createElement('a');
      a.href = _installHttpsUrl; a.textContent = _installHttpsUrl; a.rel = 'noopener';
      a.style.overflowWrap = 'anywhere';
      l.appendChild(a);
    } else {
      const l = line('The easy way to HTTPS is Tailscale: on the Master run ');
      const c = _usbhEl('code', 'mono', 'pc remote setup tailscale');
      c.title = 'Click or press Enter to copy';
      _makeCopyable(c, 'pc remote setup tailscale', 'Command copied');
      l.appendChild(c);
      l.appendChild(document.createTextNode(', then open the https://….ts.net address it prints on your phone and install from there.'));
    }
    line('Until then you can still add a bookmark to your home screen from the browser menu; it opens in the browser.');
    return;
  }
  if (_isAppleMobile()) {
    pill.textContent = 'Add from Safari'; pill.className = 'pill neutral';
    line('On iPhone and iPad: tap the Share button, then Add to Home Screen.');
    return;
  }
  pill.textContent = 'From the browser menu'; pill.className = 'pill neutral';
  line('Use your browser menu: Install app (Chrome, Edge) or Add to Home screen. If it is missing, this browser can\'t install web apps.');
}

async function installDashboardApp() {
  if (!_deferredInstall) { selectTab('settings', { fromUser: true }); document.getElementById('app-install-card')?.scrollIntoView(); return; }
  const ev = _deferredInstall;
  _deferredInstall = null;
  try {
    ev.prompt();
    const choice = await ev.userChoice;
    if (choice && choice.outcome === 'accepted') showToast('Installing the PhoneCluster app', 'ok');
  } catch (_e) { /* the browser declined */ }
  renderAppInstallCard();
}

async function loadAppInstallHttpsUrl() {
  if (window.isSecureContext || !getToken()) return;
  try {
    const r = await apiFetch('/api/remote-access', { timeoutMs: 8000 });
    const d = await readJsonSafe(r);
    const srv = d && d.tailscale && (d.tailscale.serve || [])[0];
    _installHttpsUrl = srv && /^https:\/\/[^\s"<>]+$/.test(srv.url) ? srv.url : '';
  } catch (_e) { _installHttpsUrl = ''; }
  renderAppInstallCard();
}

window.addEventListener('beforeinstallprompt', (ev) => {
  ev.preventDefault();  // show our own button instead of the browser's mini-bar
  _deferredInstall = ev;
  renderAppInstallCard();
});
window.addEventListener('appinstalled', () => {
  _deferredInstall = null;
  showToast('PhoneCluster is on your home screen', 'ok');
  renderAppInstallCard();
});

// The installed app's icon badge: how many problems the Needs attention list shows (cleared when none).
function setAppBadgeCount(n) {
  try {
    if (n > 0 && navigator.setAppBadge) navigator.setAppBadge(n).catch(() => {});
    else if (navigator.clearAppBadge) navigator.clearAppBadge().catch(() => {});
  } catch (_e) { /* not supported */ }
}

function refreshAll() {
  refreshLive({ fresh: true });
  if (document.getElementById('panel-overview')?.classList.contains('active') && getToken()) {
    loadAttentionPanel(true);
    loadSetupChecklist(true);
  }
  if (document.getElementById('panel-workloads').classList.contains('active')) loadWorkloads();
  if (document.getElementById('panel-network').classList.contains('active')) {
    loadNetworkCenter();
    loadRemotePanel();
  }
  if (document.getElementById('panel-apps')?.classList.contains('active')) {
    loadDeployedServices();
    loadReliabilityPanel();
    loadAppUpgrades();
    loadRadiosPanel();
  }
  if (document.getElementById('panel-deploy')?.classList.contains('active')) loadAppCatalog();
  if (document.getElementById('panel-logs')?.classList.contains('active')) loadLogsTab();
  if (document.getElementById('panel-ingress')?.classList.contains('active')) loadIngressRoutes();
  if (document.getElementById('panel-settings')?.classList.contains('active')) {
    loadLoginStatus();
    renderAppInstallCard();
    loadAppInstallHttpsUrl();
    loadNotifyCard();
    if (getToken()) {
      loadSafetySettings();
      loadThermalControls();
      loadAutoUpdateSection();
    }
  }
  if (document.getElementById('panel-setup').classList.contains('active') && getToken()) {
    loadAlertsSection();
    loadHardeningSuiteSection();
    loadWave1OpsSection();
    loadWave2ResilienceSection();
    pollPairingStatus();
    const usbCard = document.getElementById('setup-usb-card');
    if (usbCard && usbCard.style.display !== 'none') loadUsbHub();
  }
}

initPreferences();
updateAuthBadge();
onTermTargetChange();
try {
  if (localStorage.getItem('pc_advanced_open') === '1') toggleAdvancedTabs(true);
} catch (_e) { /* private mode */ }
loadLoginStatus();
setInterval(() => whenShown(loadLoginStatus), 60000);
(function restoreTab() {
  let saved = '';
  try { saved = sessionStorage.getItem('pc_tab') || ''; } catch (_e) { saved = ''; }
  // ?tab=apps (home-screen shortcuts) wins over the remembered tab, then leaves the address clean.
  try {
    const params = new URLSearchParams(location.search);
    const wanted = params.get('tab') || '';
    if (wanted) {
      saved = wanted;
      history.replaceState(null, '', location.pathname + location.hash);
    }
  } catch (_e) { /* old browser */ }
  const route = _hashRoute();
  if (route.tab) saved = route.tab;  // a link to #apps wins over the remembered tab
  if (saved && saved !== 'overview' && MAIN_TABS.concat(ADVANCED_TABS).includes(saved)) selectTab(saved);
  try { history.replaceState({ pcTab: _currentTab() }, '', location.href); } catch (_e) { /* sandboxed page */ }
  if (route.phone) {
    _applyingRoute = true;
    try { openPhonePage(route.phone); } finally { _applyingRoute = false; }
  }
})();
refreshLive({ fresh: false });
scheduleRefresh();
</script>
</body>
</html>
"""


def _with_app_categories(page: str) -> str:
    """Fill in the category buttons, compose-import choices and JS list from categories.py."""
    pills = "\n".join(
        f'          <button type="button" class="small" data-cat="{c.id}" aria-pressed="false" '
        f"title=\"{html.escape(c.about)}\" onclick=\"setAppCategory('{c.id}')\">{html.escape(c.short)}</button>"
        for c in CATEGORIES
    )
    options = "\n".join(
        f'                <option value="{c.id}"{" selected" if c.id == DEFAULT_CATEGORY else ""}>{html.escape(c.label)}</option>'
        for c in CATEGORIES
    )
    data = json.dumps(categories_for_ui(), ensure_ascii=True).replace("</", "<\\/")
    for marker, value in (
        ("<!--APP_CATEGORY_PILLS-->", pills),
        ("<!--APP_CATEGORY_OPTIONS-->", options),
        ("/*APP_CATEGORIES_JSON*/[]", data),
    ):
        if page.count(marker) != 1:
            raise RuntimeError(f"dashboard page lost its {marker} marker")
        page = page.replace(marker, value)
    return page


# Kept as UTF-8: a few emoji make Python store the text with 4 bytes for every character (2.8 MB instead of 0.7).
_DASHBOARD_UTF8 = _with_app_categories(DASHBOARD_HTML).encode("utf-8")
del DASHBOARD_HTML


def __getattr__(name: str) -> Any:
    """`DASHBOARD_HTML` as text, for the few who read it (tests); see `_DASHBOARD_UTF8`."""
    if name == "DASHBOARD_HTML":
        return _DASHBOARD_UTF8.decode("utf-8")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


_DASHBOARD_FILES_LOCK = threading.Lock()
_DASHBOARD_FILES: dict[str, tuple[str, bytes, bytes]] | None = None


def _split_dashboard_page(page: bytes) -> dict[str, tuple[str, bytes]]:
    """The dashboard page as the files a browser loads: {path: (content type, body)} for the page and its script.

    A browser keeps a script file together with its compiled form, which it cannot do for a script inside a page.
    The file is named after its content, so it never has to be asked for again and an update gives it a new name.
    The styles stay in the page, `/pwa/mobile.css` too: as files they would hold back the first paint.
    """
    from .pwa_assets import MOBILE_PWA_CSS, PWA_CSS_PATH

    head, _, rest = page.partition(b"\n<script>\n")
    script, _, tail = rest.partition(b"</script>\n")
    css_link = f'<link rel="stylesheet" href="{PWA_CSS_PATH}" />\n'.encode("ascii")
    title_end = b"</title>\n"
    if not script or b"<script" in tail or head.count(css_link) != 1 or head.count(title_end) != 1:
        raise RuntimeError("the dashboard page changed: its script or its mobile styles are not where they should be")
    path = f"/pwa/app-{_body_digest(script)}.js"
    head = head.replace(css_link, f"<style>\n{MOBILE_PWA_CSS}</style>\n".encode("utf-8"))
    # `defer`: fetched while the page is read, and run after it, as when it stood at the end of the page.
    tag = f'<script defer src="{path}" onerror="scriptMissing()"></script>\n'.encode("ascii")
    head = head.replace(title_end, title_end + tag)
    return {
        "/": ("text/html; charset=utf-8", head + b"\n" + tail),
        path: ("application/javascript; charset=utf-8", script),
    }


def _dashboard_file(path: str) -> tuple[str, bytes, bytes] | None:
    """(content type, bytes, gzip) of the page or its script, built once per process; None for any other path.

    Neither has per-user data or secrets, so the gzip form is safe to serve (no BREACH-style secret + reflection
    mix) and cuts a first page load over phone Wi-Fi by about 4x.
    """
    global _DASHBOARD_FILES
    files = _DASHBOARD_FILES
    if files is None:
        with _DASHBOARD_FILES_LOCK:
            files = _DASHBOARD_FILES
            if files is None:
                files = _DASHBOARD_FILES = {
                    name: (ctype, raw, gzip.compress(raw, compresslevel=9, mtime=0))
                    for name, (ctype, raw) in _split_dashboard_page(_DASHBOARD_UTF8).items()
                }
    return files.get("/" if path == "/index.html" else path)


@functools.lru_cache(maxsize=8)
def _body_digest(raw: bytes) -> str:
    """Short fingerprint of a page or list that is built once and sent many times (hashed once, too)."""
    return hashlib.sha256(raw).hexdigest()[:24]


def _accepts_gzip(accept_encoding: str | None) -> bool:
    """True when an `Accept-Encoding` header allows gzip (honours `q=0` refusals)."""
    for part in str(accept_encoding or "").split(","):
        token, _, params = part.partition(";")
        if token.strip().lower() not in ("gzip", "x-gzip"):
            continue
        for param in params.split(";"):
            key, _, val = param.strip().partition("=")
            if key.strip().lower() == "q":
                try:
                    return float(val.strip()) > 0
                except ValueError:
                    return False
        return True
    return False


class _SampledFleet:
    """The Master as seen by panels that only show numbers: `poll_health()` answers from the live sample."""

    def __init__(self, server: DashboardHTTPServer) -> None:
        self._server = server
        self.apps = SimpleNamespace(list_deployed=server.deployed_services)

    def poll_health(self) -> list[NodeSnapshot]:
        return self._server.sampled_phones()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._server.controller, name)


class DashboardHTTPServer(NoLookupHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        addr: tuple[str, int],
        controller: MasterController,
        config_path: Path | None = None,
        enable_pairing_beacon: bool = True,
        pairing_fail_delay_sec: float = 1.0,
        enable_usb_watchdog: bool = True,
        enable_transport_prober: bool = True,
        enable_ingress: bool = True,
        enable_alerts: bool = True,
        force_require_auth: bool = False,
    ) -> None:
        self.controller = controller
        self.config_path = config_path
        # `pc dashboard --require-auth`: login stays required even if cluster.json says otherwise.
        self.force_require_auth = bool(force_require_auth)
        if self.force_require_auth:
            controller.config.dashboard_require_auth = True
        self.sample_live_in_background = False
        self.latest_live: dict[str, Any] | None = None
        self._live_sampled_mono: float = 0.0
        self._live_state_lock = threading.Lock()
        self._live_invalidation_gen: int = 0
        self._live_sample_gen: int = 0
        self._live_cached_obj_id: int = 0
        self._live_cached_cfg_sig: tuple[Any, ...] = ()
        self._live_json_cache: dict[tuple[int, bool], bytes] = {}
        self._catalog_cache_lock = threading.Lock()
        self._catalog_cache: tuple[Any, bytes, bytes] | None = None
        self._live_sample_lock = threading.Lock()
        self._live_refresh_event = threading.Event()
        self._live_gzip_cache: dict[int, tuple[bytes, bytes]] = {}
        self._live_etag_salt = uuid.uuid4().hex[:12]  # sample numbers start again when the Master restarts
        self._digest_report: tuple[Any, dict[str, Any]] | None = None
        self._last_viewer_mono = float("-inf")
        self._fleet_state: tuple[Any, ...] = ()
        self._fleet_changed_mono = float("-inf")
        self.rate_limiter = AuthRateLimiter(max_failures=10, window_sec=60.0, block_sec=60.0)
        self._conn_sem = threading.BoundedSemaphore(64)
        self._ip_lock = threading.Lock()
        self._ip_conns: dict[str, int] = {}
        self._max_conns_per_ip = 16
        self._max_conns_loopback = 48
        self._usb_watchdog_lock = threading.Lock()
        self._usb_watchdog: UsbHubWatchdog | None = None
        clean_host = normalize_host(str(addr[0])) if addr[0] else ""
        if ":" in clean_host:
            self.address_family = socket.AF_INET6
        bind_addr = (clean_host, int(addr[1]))
        super().__init__(bind_addr, DashboardRequestHandler)
        self.pairing_manager = PairingManager(
            config=controller.config,
            config_path=config_path,
            pair_port=self.server_address[1],
            listen_host=clean_host or str(addr[0]),
            fail_delay_sec=pairing_fail_delay_sec,
            enable_beacon=enable_pairing_beacon,
            config_lock=controller.config_lock,
        )
        self.gateway_manager = GatewayManager(controller.config)
        if controller.config.gateway.enabled:
            ok, msg = self.gateway_manager.start()
            if ok:
                controller.gateway_port_override = self.gateway_manager.bound_port
            else:
                controller.gateway_port_override = -1
                LOG.warning("Master Network Guard failed to start on boot: %s", msg)
        if (
            enable_usb_watchdog
            and config_path is not None
            and any(n.adb is not None for n in controller.config.nodes)
        ):
            self.start_usb_watchdog()
        if enable_transport_prober:
            controller.transport.start_background_prober()
        self.ingress_manager = IngressManager(
            controller,
            extra_reserved_ports={int(self.server_address[1])},
        )
        controller._battery_ingress_manager = self.ingress_manager
        if config_path is not None:
            def _persist_battery_cfg() -> None:
                save_config(controller.config, config_path)
            controller._battery_save_config_fn = _persist_battery_cfg
        self._ingress_enabled = bool(enable_ingress)
        if enable_ingress:
            self.ingress_manager.start_configured_routes()
        self.autoupdate_engine = AutoUpdateEngine(
            controller,
            config_path=config_path or DEFAULT_CONFIG_PATH,
        )
        from .adb_rndis_hook import AdbRndisRecoveryHook
        from .log_stream import ClusterLogStream, SSEClientLimiter

        controller.log_stream = ClusterLogStream(controller, list_fn=self.deployed_services)
        self._shutdown_event = threading.Event()
        self.sse_limiter = SSEClientLimiter(max_clients=4)
        self.reliability_jobs: dict[str, dict[str, Any]] = {}  # dashboard-started backup/verify/restore per app
        self.reliability_jobs_lock = threading.Lock()
        self.offsite_test_lock = threading.Lock()  # one connection test at a time
        self.adb_rndis_hook = AdbRndisRecoveryHook(
            self.autoupdate_engine.state_dir,
            enabled=bool(getattr(controller.config.usb_watchdog, "enabled", False)),
        )
        self.usb_freeze_watchdog = UsbFreezeWatchdog(
            controller,
            is_node_intentionally_off=controller.charge_loop.is_node_intentionally_off,
            adb_rndis_hook=self.adb_rndis_hook.attempt,
        )
        if enable_usb_watchdog and controller.config.usb_watchdog.enabled:
            self.usb_freeze_watchdog.start()
        if enable_alerts and controller.config.alerts.enabled:
            controller.alerts.start()
        self._config_reloader: ConfigAutoReloader | None = (
            ConfigAutoReloader(
                controller,
                config_path,
                on_reload=self._on_auto_config_reload,
                prepare=self.pin_forced_settings,
            )
            if config_path is not None
            else None
        )

    def login_required(self) -> bool:
        """True when every dashboard page and API call needs the Master token (dashboard login ON)."""
        return self.force_require_auth or bool(self.controller.config.dashboard_require_auth)

    def pin_forced_settings(self, cfg: ClusterConfig) -> None:
        """Keep `--require-auth` in force on configs loaded or edited while the dashboard runs."""
        if self.force_require_auth:
            cfg.dashboard_require_auth = True

    def login_status(self) -> dict[str, Any]:
        """Public, secret-free description of dashboard login for the header indicator."""
        required = self.login_required()
        return {
            "login_required": required,
            "forced_by_flag": self.force_require_auth,
            "enable_command": "pc dashboard-login on",
            "show_token_command": "pc dashboard-login show",
            "hint": (
                "Login is ON: every page needs the dashboard token."
                if required
                else "Login is OFF: anyone on your network can view cluster status. "
                "Changes still need the token. Turn login on with: pc dashboard-login on"
            ),
        }

    def _on_auto_config_reload(self, fresh_cfg: ClusterConfig) -> None:
        """Propagate externally updated `cluster.json` (e.g. from CLI) into live Dashboard managers."""
        with self.controller.config_lock:
            with self.pairing_manager._lock:
                self.pairing_manager.config = fresh_cfg
            self.gateway_manager.config = fresh_cfg
        try:
            gw_ok, gw_msg = self.gateway_manager.sync_with_config()
            with self.controller.config_lock:
                if fresh_cfg.gateway.enabled:
                    self.controller.gateway_port_override = self.gateway_manager.bound_port if gw_ok else -1
                else:
                    self.controller.gateway_port_override = None
            if not gw_ok and fresh_cfg.gateway.enabled:
                LOG.warning("Auto-reload failed syncing Network Guard gateway: %s", gw_msg)
        except Exception as exc:
            LOG.warning("Auto-reload error syncing Network Guard gateway: %s", exc)
        try:
            self.controller.transport.sync_nodes()
        except Exception:
            pass
        if self._ingress_enabled:
            try:
                self.ingress_manager.sync_with_config()
            except Exception as exc:
                LOG.warning("Auto-reload error syncing Master ingress routes: %s", exc)
        self.invalidate_live()
        LOG.info(
            "Auto-reloaded updated config from %s (%d node(s), gateway=%s)",
            self.config_path,
            len(fresh_cfg.nodes),
            "on" if fresh_cfg.gateway.enabled else "off",
        )

    def maybe_reload_config(self) -> bool:
        """Check mtime/revision of `config_path` and auto-reload if changed on disk."""
        if self._config_reloader is None:
            return False
        return self._config_reloader.check_and_reload()

    def _live_config_sig(self) -> tuple[Any, ...]:
        """Cheap fingerprint of config / TLS metadata that affects `/api/live` payloads."""
        with self.controller.config_lock:
            cfg = self.controller.config
            return (
                id(cfg),
                bool(cfg.network.require_worker_tls),
                bool(cfg.dashboard_require_auth),
                tuple(sorted(getattr(cfg.network, "allow_http_fallback_nodes", ()) or ())),
                tuple(
                    (n.id, n.host, n.usb_host, n.wifi_host, n.tls_fingerprint)
                    for n in cfg.nodes
                ),
            )

    @staticmethod
    def _enrich_catalog_profiles(
        catalog: Any, profs: list[dict[str, Any]], *, complete: bool = False
    ) -> list[dict[str, Any]]:
        """Attach normalized arches/browser_gui/gamepad/stack-RAM metadata from `app_browser.summarize_profile`.

        `complete` says that `profs` is the whole catalog, so the apps of a stack need no second look at their files.
        """
        from .app_browser import summarize_profile

        get_profile = {p["name"]: p for p in profs}.__getitem__ if complete else catalog.get_profile

        enriched: list[dict[str, Any]] = []
        for p in profs:
            if not isinstance(p, dict):
                enriched.append(p)
                continue
            item = dict(p)
            try:
                summary = summarize_profile(p, get_profile=get_profile)
                for key in ("arches", "requires_amd64", "browser_gui", "gamepad", "total_min_ram_mb", "member_arches"):
                    if key in summary:
                        item[key] = summary[key]
            except Exception:
                pass
            enriched.append(item)
        return enriched

    def full_catalog_bytes(self, catalog: Any) -> tuple[bytes, bytes]:
        """`/api/apps/catalog` body (JSON, gzip) for the unfiltered catalog, rebuilt only when a profile file changes."""
        token = catalog.listing_token()
        with self._catalog_cache_lock:
            cached = self._catalog_cache
            if cached is not None and cached[0] == token:
                return cached[1], cached[2]
        # The page never shows these; `/api/apps/info` has the details of one app. They are 40% of the body.
        unused = {"adapters", "env_defaults", "healthcheck", "depends_on_health", "anti_affinity"}
        profs = [{k: v for k, v in p.items() if k not in unused}
                 for p in self._enrich_catalog_profiles(catalog, catalog.list_profiles(read_only=True), complete=True)]
        raw = safe_json_dumps({"profiles": profs, "count": len(profs)}).encode("utf-8")
        gz = gzip.compress(raw, compresslevel=6, mtime=0)
        with self._catalog_cache_lock:
            self._catalog_cache = (token, raw, gz)
        return raw, gz

    @functools.cached_property
    def split_plans(self) -> Any:
        """Plans people look at in the two split dialogs. Loaded when somebody opens one."""
        from .split_plans import SplitPlans

        return SplitPlans()

    def invalidate_live(self) -> None:
        """Mark cached `/api/live` snapshot stale and wake the background sampler immediately."""
        with self._live_state_lock:
            self._live_invalidation_gen += 1
            self.latest_live = None
            self._live_sampled_mono = 0.0
            self._live_cached_obj_id = 0
            self._live_cached_cfg_sig = ()
            self._live_json_cache.clear()
        self._live_refresh_event.set()

    def _commit_live_sample(
        self,
        live: dict[str, Any],
        *,
        started_invalidation_gen: int,
        cfg_sig: tuple[Any, ...],
    ) -> bool:
        """Store a freshly sampled live snapshot unless an invalidation happened while in flight."""
        with self._live_state_lock:
            if self._live_invalidation_gen != started_invalidation_gen:
                return False
            self._live_sample_gen += 1
            self.latest_live = live
            self._live_sampled_mono = time.monotonic()
            self._live_cached_obj_id = id(live)
            self._live_cached_cfg_sig = cfg_sig
            self._live_json_cache.clear()
            return True

    def get_live_snapshot(self, fresh: bool = False) -> dict[str, Any] | None:
        """Return cached background sample or trigger a coalesced live resample when `fresh=True`."""
        reloaded = self.maybe_reload_config()
        if reloaded:
            fresh = True
        cfg_sig = self._live_config_sig()
        with self._live_state_lock:
            if self.latest_live is not None and self._live_cached_cfg_sig and self._live_cached_cfg_sig != cfg_sig:
                fresh = True
        if not self.sample_live_in_background or fresh:
            with self._live_sample_lock:
                for _attempt in range(2):
                    now = time.monotonic()
                    cfg_sig = self._live_config_sig()
                    with self._live_state_lock:
                        cur_live = self.latest_live
                        cur_mono = self._live_sampled_mono
                        cur_sig = self._live_cached_cfg_sig
                        start_inv = self._live_invalidation_gen
                    if (
                        fresh
                        and self.sample_live_in_background
                        and cur_live is not None
                        and cur_sig == cfg_sig
                        and cur_mono > 0.0
                        and (now - cur_mono) < 0.4
                    ):
                        return cur_live
                    live = _collect_live(self.controller)
                    if self._commit_live_sample(live, started_invalidation_gen=start_inv, cfg_sig=cfg_sig):
                        return live
                    # Invalidated while sampling: resample once against the new state
                return self.latest_live
        return self.latest_live

    def _snapshots_of(self, live: dict[str, Any] | None) -> list[NodeSnapshot] | None:
        """The phones in a live sample, or None when it does not cover every configured phone."""
        summary = live.get("summary") if isinstance(live, dict) else None
        seen = {n.get("id"): n for n in (summary or {}).get("nodes") or [] if isinstance(n, dict)}
        with self.controller.config_lock:
            nodes = list(self.controller.config.nodes)
        if any(n.id not in seen for n in nodes):
            return None
        return [
            NodeSnapshot(
                node=n, online=bool(d.get("online")), latency_ms=d.get("latency_ms") or 0.0,
                health=dict(d.get("health") or {}), error=d.get("error") or "",
                unreachable=not d.get("online") and not d.get("health_unhealthy"),
            )
            for n in nodes
            for d in (seen[n.id],)
        ]

    def _recent_live(self) -> dict[str, Any] | None:
        """The background sample, unless it is old or something changed since."""
        if not self.sample_live_in_background:
            return None
        cfg_sig = self._live_config_sig()
        with self._live_state_lock:
            age = time.monotonic() - self._live_sampled_mono
            if self._live_sampled_mono > 0 and age <= SAMPLE_REUSE_SEC and self._live_cached_cfg_sig == cfg_sig:
                return self.latest_live
        return None

    def sampled_phones(self) -> list[NodeSnapshot]:
        """The phones as the overview shows them, without asking them once more.

        For panels that show readings. An old sample is replaced first, once for all pages that wait for it.
        """
        if self.sample_live_in_background:
            snaps = self._snapshots_of(self._recent_live() or self.get_live_snapshot(fresh=True))
            if snaps is not None:
                return snaps
        return self.controller.poll_health()

    def _phones_down(self) -> dict[str, NodeSnapshot]:
        """Phones the last live sample could not reach. Asking one again takes 0.75 to 3 s."""
        return {s.node.id: s for s in self._snapshots_of(self._recent_live()) or [] if s.unreachable}

    def _ask_phones(self, ask_all: Any, ask_one: Any, when_off: Any) -> list[Any]:
        """Ask every phone now, except those the live sample could not reach a few seconds ago."""
        ctrl, down = self.controller, self._phones_down()
        if not down:
            return ask_all()
        with ctrl.config_lock:
            nodes = list(ctrl.config.nodes)
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(nodes))) as pool:
            return list(pool.map(lambda n: when_off(down[n.id]) if n.id in down else ask_one(n), nodes))

    def polled_phones(self) -> list[NodeSnapshot]:
        """`poll_health()` without waiting for phones that are known to be off."""
        return self._ask_phones(self.controller.poll_health, self.controller.check_node_health, lambda snap: snap)

    def polled_jobs(self) -> list[dict[str, Any]]:
        """`get_all_jobs()` without waiting for phones that are known to be off."""
        return self._ask_phones(
            self.controller.get_all_jobs, self.controller.get_node_jobs,
            lambda snap: {"node_id": snap.node.id, "online": False, "error": snap.error or "unreachable",
                          "active": [], "recent": []},
        )

    def summary(self) -> dict[str, Any]:
        """The cluster summary of the live sample, which is replaced first when it is old."""
        if self.sample_live_in_background:
            live = self._recent_live() or self.get_live_snapshot(fresh=True)
            if live is not None:
                return live["summary"]
        return _cluster_summary_with_tls(self.controller)

    def deployed_services(self, node_ids: list[str] | None = None) -> list[dict[str, Any]]:
        """`apps.list_deployed()` without waiting for phones that are known to be off (they list nothing anyway)."""
        ctrl, down = self.controller, self._phones_down()
        if down:
            if node_ids is None:
                with ctrl.config_lock:
                    node_ids = [n.id for n in ctrl.config.nodes]
            node_ids = [i for i in node_ids if i not in down]
        return ctrl.apps.list_deployed() if node_ids is None else ctrl.apps.list_deployed(node_ids=node_ids)

    def image_digest_report(self) -> dict[str, Any]:
        """Which catalog images are pinned. Reads every profile, so it is kept until a profile file changes."""
        from .storage_guard import check_app_image_digests

        token = AppCatalog().listing_token()
        kept = self._digest_report
        if kept is None or kept[0] != token:
            kept = (token, check_app_image_digests())
            if not kept[1]["parse_errors"]:  # an unreadable file may be readable next time
                self._digest_report = kept
        return kept[1]

    def live_etag(self, raw: bytes, *, is_authed: bool, gzipped: bool) -> str:
        """Names a `/api/live` body by its sample, or "" when `raw` is no longer the current one."""
        with self._live_state_lock:
            gen = self._live_sample_gen
            if self._live_json_cache.get((gen, bool(is_authed))) is not raw:
                return ""
        return f'"{self._live_etag_salt}-{gen}{"-all" if is_authed else "-public"}{"-gz" if gzipped else ""}"'

    def get_live_json_bytes(self, *, is_authed: bool, fresh: bool = False) -> bytes | None:
        """Return strict UTF-8 JSON bytes for `/api/live`, cached by immutable sample generation and access level."""
        response = self.get_live_json_response(is_authed=is_authed, fresh=fresh)
        return response[0] if response is not None else None

    def get_live_json_response(self, *, is_authed: bool, fresh: bool = False) -> tuple[bytes, float] | None:
        """Pair the cached payload with the same generation's monotonic sample time."""
        reloaded = self.maybe_reload_config()
        if reloaded:
            fresh = True
        cfg_sig = self._live_config_sig()
        if not self.sample_live_in_background or fresh:
            live_obj = self.get_live_snapshot(fresh=True)
            if live_obj is None:
                return None
            cfg_sig = self._live_config_sig()
        else:
            with self._live_state_lock:
                if self.latest_live is None:
                    # A change just made the sample invalid: wait for the next one. Before the first one, say so.
                    needs_refresh = self._live_sample_gen > 0
                else:
                    needs_refresh = bool(self._live_cached_cfg_sig) and self._live_cached_cfg_sig != cfg_sig
            if needs_refresh:
                live_obj = self.get_live_snapshot(fresh=True)
                if live_obj is None:
                    return None
                cfg_sig = self._live_config_sig()

        access_key = bool(is_authed)
        with self._live_state_lock:
            live = self.latest_live
            if live is None:
                return None
            # Handle tests or callers that assign `server.latest_live` directly without `_commit_live_sample`
            if id(live) != self._live_cached_obj_id:
                self._live_sample_gen += 1
                self._live_sampled_mono = 0.0
                self._live_cached_obj_id = id(live)
                self._live_cached_cfg_sig = cfg_sig
                self._live_json_cache.clear()
            sample_gen = self._live_sample_gen
            sampled_mono = self._live_sampled_mono
            cached = self._live_json_cache.get((sample_gen, access_key))
            if cached is not None:
                return cached, sampled_mono

        payload = live
        if not access_key and isinstance(live, dict) and isinstance(live.get("summary"), dict):
            payload = {**live, "summary": _redact_unauthenticated_summary(live["summary"])}
        encoded = safe_json_dumps(payload).encode("utf-8")
        with self._live_state_lock:
            if self._live_sample_gen == sample_gen and self.latest_live is live:
                # Keep cache strictly bounded to the current immutable sample generation (at most 2 access levels)
                if len(self._live_json_cache) >= 2 and (sample_gen, access_key) not in self._live_json_cache:
                    self._live_json_cache.clear()
                self._live_json_cache[(sample_gen, access_key)] = encoded
        return encoded, sampled_mono

    def gzip_live(self, raw: bytes) -> bytes:
        """`raw` (a body from `get_live_json_response`) compressed, once per sample for all viewers.

        The chart history makes it over 100 KB, sent every few seconds to every open dashboard. It holds
        no login or token, and nothing from the request, so compressing it cannot leak one.
        """
        with self._live_state_lock:
            hit = self._live_gzip_cache.get(id(raw))
            if hit is not None and hit[0] is raw:
                return hit[1]
        packed = gzip.compress(raw, compresslevel=5, mtime=0)
        with self._live_state_lock:
            while len(self._live_gzip_cache) >= 2:  # one per access level
                self._live_gzip_cache.pop(next(iter(self._live_gzip_cache)))
            self._live_gzip_cache[id(raw)] = (raw, packed)
        return packed

    def note_viewer(self) -> None:
        """Somebody is looking at live data: sample quickly, starting now if the last sample is old."""
        now = time.monotonic()
        with self._live_state_lock:
            woke = now - self._last_viewer_mono > LIVE_VIEWER_SEC
            self._last_viewer_mono = now
            stale = self._live_sampled_mono > 0 and now - self._live_sampled_mono > LIVE_SAMPLE_SEC
        if woke and stale and self.sample_live_in_background:
            self._live_refresh_event.set()

    def next_sample_delay(self, live: dict[str, Any], interval_sec: float) -> float:
        """Seconds until the next poll of the phones: longer while nobody looks and nothing happens.

        Every poll wakes each phone's radio, day and night. Anything that needs attention (a phone that went
        away or came back, a change of power, a running job, a failover in progress) goes back to `interval_sec`.
        """
        now = time.monotonic()
        summary = live.get("summary") if isinstance(live.get("summary"), dict) else {}
        state = tuple(
            (n.get("id"), bool(n.get("online")), bool(n.get("overheated")), (n.get("health") or {}).get("battery_status"))
            for n in summary.get("nodes") or [] if isinstance(n, dict)
        )
        with self._live_state_lock:
            if state != self._fleet_state:
                self._fleet_state, self._fleet_changed_mono = state, now
            if now - self._last_viewer_mono <= LIVE_VIEWER_SEC or now - self._fleet_changed_mono <= FLEET_SETTLE_SEC:
                return interval_sec
        if summary.get("total_active_jobs") or self.controller.failover.watching() or self.controller.ups_guard.watching():
            return interval_sec
        return max(interval_sec, QUIET_SAMPLE_SEC)

    def usb_watchdog_status(self) -> dict[str, Any]:
        with self._usb_watchdog_lock:
            wd = self._usb_watchdog
        if wd is None:
            return {"running": False, "interval_sec": 5.0, "last_sync_ts": 0, "online_serials": []}
        return wd.snapshot()

    def start_usb_watchdog(self, interval_sec: float = 5.0) -> dict[str, Any]:
        clean_iv = max(2.0, min(300.0, float(interval_sec)))
        with self._usb_watchdog_lock:
            if self._usb_watchdog is not None and self._usb_watchdog.is_alive():
                return self._usb_watchdog.snapshot()
            with self.controller.config_lock:
                gw = self.controller.config.gateway
                gw_port = int(gw.port or 8888)
                gw_rev = True if self.config_path is not None else bool(gw.enabled)
            wd = UsbHubWatchdog(
                interval_sec=clean_iv,
                gateway_port=gw_port,
                enable_gateway_reverse=gw_rev,
                enable_peer_mesh=True,
                config_path=self.config_path,
                gateway_port_getter=lambda: self.gateway_manager.bound_port if self.gateway_manager.is_running else 0,
            )
            wd.start()
            self._usb_watchdog = wd
        LOG.info("Started built-in USB 3.0 Hub Auto-Heal Watchdog (interval=%.1fs)", clean_iv)
        return wd.snapshot()

    def stop_usb_watchdog(self) -> dict[str, Any]:
        with self._usb_watchdog_lock:
            wd = self._usb_watchdog
            self._usb_watchdog = None
        if wd is not None:
            wd.stop()
            wd.join(timeout=2.0)
            LOG.info("Stopped built-in USB 3.0 Hub Auto-Heal Watchdog.")
        return {"running": False, "interval_sec": 5.0, "last_sync_ts": 0, "online_serials": []}

    def _acquire_ip_slot(self, client_address: Any) -> str | None:
        raw_ip = str(client_address[0]) if client_address else ""
        key = AuthRateLimiter._norm_ip(raw_ip)
        is_lo = False
        try:
            ip_obj = ipaddress.ip_address(normalize_host(raw_ip))
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                ip_obj = ip_obj.ipv4_mapped
            is_lo = bool(ip_obj.is_loopback)
        except ValueError:
            is_lo = normalize_host(raw_ip) in {"127.0.0.1", "::1"}
        cap = self._max_conns_loopback if is_lo else self._max_conns_per_ip
        with self._ip_lock:
            cur = self._ip_conns.get(key, 0)
            if cur >= cap:
                return None
            self._ip_conns[key] = cur + 1
        return key

    def _release_ip_slot(self, key: str | None) -> None:
        if not key:
            return
        with self._ip_lock:
            cur = self._ip_conns.get(key, 0)
            if cur <= 1:
                self._ip_conns.pop(key, None)
            else:
                self._ip_conns[key] = cur - 1

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        ip_key = self._acquire_ip_slot(client_address)
        if ip_key is None:
            self._conn_sem.release()
            self.shutdown_request(request)
            return
        try:
            t = threading.Thread(
                target=self._process_request_thread_tracked,
                args=(request, client_address, ip_key),
                daemon=self.daemon_threads,
            )
            t.start()
        except Exception:
            self._release_ip_slot(ip_key)
            self._conn_sem.release()
            raise

    def _process_request_thread_tracked(self, request: Any, client_address: Any, ip_key: str) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release_ip_slot(ip_key)
            self._conn_sem.release()

    def shutdown(self) -> None:
        try:
            self.socket.shutdown(socket.SHUT_RDWR)  # wakes `serve_forever` now instead of at its next poll
        except OSError:
            pass
        super().shutdown()

    def server_close(self) -> None:
        # Also runs when binding the port fails inside __init__, before these helpers exist.
        try:
            if hasattr(self, "_shutdown_event"):
                self._shutdown_event.set()
            if hasattr(self, "ingress_manager"):
                self.ingress_manager.stop_all()
            if hasattr(self, "_usb_watchdog_lock"):
                self.controller.transport.stop_background_prober()
                self.controller.alerts.stop()
                self.stop_usb_watchdog()
            if hasattr(self, "usb_freeze_watchdog"):
                self.usb_freeze_watchdog.stop()
            if hasattr(self, "pairing_manager"):
                self.pairing_manager.close_session()
            if hasattr(self, "gateway_manager"):
                self.gateway_manager.stop()
        finally:
            super().server_close()


class DashboardRequestHandler(BaseHTTPRequestHandler):
    server: DashboardHTTPServer
    timeout = 15.0

    def version_string(self) -> str:
        return "PhoneCluster"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        msg = re.sub(r"[\x00-\x1f\x7f]", "?", format % args)
        LOG.info("dashboard %s - %s", self.address_string(), msg)

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        # Every open dashboard asks for this every few seconds. Written to the journal, that wears out an SD card.
        polled = code in (HTTPStatus.OK, HTTPStatus.NOT_MODIFIED) and self.path.split("?", 1)[0] == "/api/live"
        if polled and not LOG.isEnabledFor(logging.DEBUG):
            return
        super().log_request(code, size)

    def send_response(self, code: int, message: str | None = None) -> None:
        self._response_sent = True
        super().send_response(code, message)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Return hardened JSON with full security headers on unsupported methods/protocol errors."""
        err_msg = str(message or HTTPStatus(int(code)).phrase)
        try:
            self._send_json(int(code), {"error": err_msg})
        except OSError:
            pass

    def _write_security_headers(self, content_type: str, *, cache_control: str = "no-store") -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        )
        self.send_header("Cache-Control", cache_control)
        if content_type.startswith("text/html"):
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            )

    def _save_config_or_rollback(self, rollback_fn: Any) -> bool:
        """Roll back the in-memory edit if the config changed elsewhere or the save failed."""
        if self.server.config_path is None:
            self.server.invalidate_live()
            return True
        try:
            save_config(self.server.controller.config, self.server.config_path)
            self.server.invalidate_live()
            return True
        except Exception as exc:
            try:
                rollback_fn()
            except Exception as rb_exc:
                LOG.error("Rollback after failed config save also failed: %s", rb_exc)
            LOG.error("Failed to save cluster config: %s", exc)
            if isinstance(exc, ConfigConflictError):
                self._send_json(HTTPStatus.CONFLICT, {"error": f"{exc} Click 'Reload Config from Disk' or restart the dashboard."})
            else:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Failed to persist cluster config: {exc}"})
            return False

    def _client_has(self, etag: str) -> bool:
        known = {t.strip().removeprefix("W/") for t in str(self.headers.get("If-None-Match") or "").split(",")}
        return etag in known

    def _send_maybe_gzip(
        self, status: int, content_type: str, raw: bytes, gz: bytes, *, head_only: bool = False,
        cache_control: str = "private, no-cache",
    ) -> None:
        """Send pre-encoded bytes, gzip-compressed when the client accepts it.

        Only for bodies without secrets or request-reflected text (static page, public catalog):
        compressing secrets next to attacker-chosen input would open BREACH-style leaks.
        """
        use_gz = _accepts_gzip(self.headers.get("Accept-Encoding"))
        body = gz if use_gz else raw
        # With "no-cache" the browser may keep the body, but asks every time whether it is still the current one.
        etag = f'"{_body_digest(raw)}{"-gz" if use_gz else ""}"'
        unchanged = int(status) == HTTPStatus.OK and self._client_has(etag)
        # Chromium only asks with an ETag when the answer it kept says HTTP/1.1. One request per connection stays.
        self.protocol_version = "HTTP/1.1"
        self.send_response(int(HTTPStatus.NOT_MODIFIED if unchanged else status))
        self.send_header("Connection", "close")
        self.send_header("Content-Type", content_type)
        if not unchanged:
            self.send_header("Content-Length", str(len(body)))
            if use_gz:
                self.send_header("Content-Encoding", "gzip")
        self.send_header("ETag", etag)
        self.send_header("Vary", "Accept-Encoding")
        self._write_security_headers(content_type, cache_control=cache_control)
        self.end_headers()
        if head_only or unchanged:
            return
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def _send(
        self, status: int, content_type: str, raw: bytes, *, sampled_mono: float = 0.0, encoding: str = "",
        etag: str = "",
    ) -> None:
        unchanged = bool(etag) and int(status) == HTTPStatus.OK and self._client_has(etag)
        self.send_response(int(HTTPStatus.NOT_MODIFIED if unchanged else status))
        self.send_header("Content-Type", content_type)
        if not unchanged:
            self.send_header("Content-Length", str(len(raw)))
            if encoding:
                self.send_header("Content-Encoding", encoding)
        if encoding:
            self.send_header("Vary", "Accept-Encoding")
        if etag:
            self.send_header("ETag", etag)
        if sampled_mono > 0:
            self.send_header("X-PhoneCluster-Sample-Age", f"{max(0.0, time.monotonic() - sampled_mono):.3f}")
        self._write_security_headers(content_type)
        self.end_headers()
        if unchanged:
            return
        try:
            self.wfile.write(raw)
        except OSError:
            pass

    def _check_same_origin(self, *, allow_direct_nav: bool = False) -> bool:
        """Block cross-site/same-site browser requests (CSRF & lockout-DoS defense) while allowing CLI clients."""
        sfs_vals = [v.strip().lower() for v in (self.headers.get_all("Sec-Fetch-Site") or []) if v.strip()]
        if len(sfs_vals) > 1:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden: duplicate Sec-Fetch-Site header"})
            return False
        sec_fetch_site = sfs_vals[0] if sfs_vals else ""
        allowed_sfs = {"", "same-origin", "none"} if allow_direct_nav else {"", "same-origin"}
        if sec_fetch_site not in allowed_sfs:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": f"forbidden: cross-origin browser request rejected ({sec_fetch_site})"},
            )
            return False
        host_hdr = self.headers.get("Host", "").strip().lower()
        origins = [v.strip() for v in (self.headers.get_all("Origin") or []) if v.strip()]
        if len(origins) > 1:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden: duplicate Origin header"})
            return False
        if origins:
            origin = origins[0]
            try:
                parsed = urllib.parse.urlsplit(origin)
                _ = parsed.port
            except ValueError:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "forbidden: malformed Origin header on browser request"},
                )
                return False
            scheme = parsed.scheme.lower()
            if (
                scheme not in {"http", "https"}
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path not in {"", "/"}
                or parsed.query
                or parsed.fragment
                or not host_hdr
                or _host_with_default_port(parsed.netloc, scheme) != _host_with_default_port(host_hdr, scheme)
            ):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "forbidden: cross-origin browser request rejected"},
                )
                return False
            return True
        referers = [v.strip() for v in (self.headers.get_all("Referer") or []) if v.strip()]
        if len(referers) > 1:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden: duplicate Referer header"})
            return False
        if referers:
            referer = referers[0]
            try:
                parsed_ref = urllib.parse.urlsplit(referer)
                _ = parsed_ref.port
            except ValueError:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "forbidden: malformed Referer header on browser request"},
                )
                return False
            scheme = parsed_ref.scheme.lower()
            if (
                scheme not in {"http", "https"}
                or parsed_ref.username is not None
                or parsed_ref.password is not None
                or not host_hdr
                or _host_with_default_port(parsed_ref.netloc, scheme) != _host_with_default_port(host_hdr, scheme)
            ):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "forbidden: cross-origin Referer on browser request rejected"},
                )
                return False
        return True

    def _send_json(self, status: int, data: dict[str, Any]) -> None:
        self._send(status, "application/json", safe_json_dumps(data).encode("utf-8"))

    def _read_json(
        self,
        *,
        max_bytes: int = MAX_DASHBOARD_BODY,
        deadline_sec: float = 10.0,
    ) -> dict[str, Any] | None:
        length, err_status, err_msg = parse_strict_content_length(self.headers, max_bytes)
        if length is None:
            self._send_json(err_status, {"error": err_msg})
            return None
        ct_vals = [v.strip() for v in (self.headers.get_all("Content-Type") or []) if v.strip()]
        if len(ct_vals) > 1:
            self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "duplicate Content-Type header"})
            return None
        if ct_vals:
            media_type = ct_vals[0].split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                self._send_json(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                    {"error": "Content-Type must be application/json"},
                )
                return None
        elif any(
            self.headers.get(h)
            for h in ("Origin", "Referer", "Sec-Fetch-Site", "Sec-Fetch-Mode")
        ):
            self._send_json(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                {"error": "browser POST requires Content-Type: application/json"},
            )
            return None
        try:
            if length > 0:
                buf = bytearray()
                deadline = time.monotonic() + max(1.0, float(deadline_sec))
                read_fn = getattr(self.rfile, "read1", self.rfile.read)
                try:
                    while len(buf) < length:
                        rem_t = deadline - time.monotonic()
                        if rem_t <= 0:
                            self._send_json(HTTPStatus.REQUEST_TIMEOUT, {"error": "request body read timed out"})
                            return None
                        try:
                            self.connection.settimeout(min(self.timeout, rem_t))
                        except OSError:
                            pass
                        chunk = read_fn(min(65536, length - len(buf)))
                        if not chunk:
                            break
                        buf.extend(chunk)
                finally:
                    try:
                        self.connection.settimeout(self.timeout)
                    except OSError:
                        pass
                if len(buf) != length:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "truncated request body"})
                    return None
                raw = bytes(buf).decode("utf-8")
            else:
                raw = "{}"

            def _reject_nonfinite(tok: str) -> Any:
                raise ValueError(f"non-finite JSON constant '{tok}' not allowed")

            body = json.loads(raw, parse_constant=_reject_nonfinite)
            if not isinstance(body, dict):
                raise ValueError("JSON body must be an object")
            return body
        except socket.timeout:
            self._send_json(HTTPStatus.REQUEST_TIMEOUT, {"error": "request body read timed out"})
            return None
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError, RecursionError, OSError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid JSON: {exc}"})
            return None

    @staticmethod
    def _parse_int_arg(raw_val: Any, default: int | None = None) -> int:
        if raw_val is None:
            if default is None:
                raise ValueError("missing integer value")
            return default
        if isinstance(raw_val, bool):
            raise ValueError("expected integer, got boolean")
        if isinstance(raw_val, float):
            if not math.isfinite(raw_val) or not raw_val.is_integer():
                raise ValueError("expected finite integer")
            return int(raw_val)
        return int(raw_val)

    @staticmethod
    def _parse_bool_arg(body: dict[str, Any], key: str, default: bool) -> bool:
        if key not in body or body[key] is None:
            return default
        val = body[key]
        if not isinstance(val, bool):
            raise ValueError(f"'{key}' must be a boolean")
        return val

    def _tls_node_id_arg(self, body: dict[str, Any]) -> str | None:
        """Return the request's `node_id`, or send 400 and return None."""
        raw = body.get("node_id")
        if not isinstance(raw, str) or not raw.strip():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing node_id"})
            return None
        return raw.strip()

    def _require_auth(self) -> bool:
        client_ip = normalize_host(str(self.client_address[0]))
        blocked, retry_after = self.server.rate_limiter.is_blocked(client_ip)
        if blocked:
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": f"too many failed auth attempts; retry in {retry_after}s", "retry_after_sec": retry_after},
            )
            return False
        if not verify_token(self.headers, self.server.controller.config.auth_token):
            self.server.rate_limiter.record_failure(client_ip)
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized (invalid or missing auth_token)"})
            return False
        self.server.rate_limiter.record_success(client_ip)
        return True

    def _require_read_auth_if_locked(self) -> bool:
        if self.server.login_required():
            return self._require_auth()
        return True

    def _handle_reliability_action(self, path: str, body: dict[str, Any]) -> None:
        """Start a backup, a backup check or a failover restore in the background (one per app at a time)."""
        from .config import validate_app_name, validate_node_id

        ctrl = self.server.controller
        try:
            app = validate_app_name(str(body.get("app") or ""))
            to_node = validate_node_id(str(body["to_node"])) if body.get("to_node") else None
        except (ValueError, TypeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        if path == "/api/failover/restore":
            if not self._require_strict_dashboard_auth_lock():
                return
            if str(body.get("confirm") or "") != app:
                self._send_json(HTTPStatus.BAD_REQUEST, {
                    "error": f"Type the app name ({app}) to confirm. Changes made after its backup will be lost"})
                return
            try:
                plan = ctrl.failover.plan_restore(app, to_node=to_node)
                expected = {"expected_source": plan["from_node"], "expected_generation": plan["generation"],
                            "expected_snapshot": (plan.get("backup") or {}).get("snapshot_id", "")}
                if any(key in body and body[key] != value for key, value in expected.items()):
                    raise ValueError("The restore offer changed. Refresh the dashboard and review it again")
            except (KeyError, ValueError, RuntimeError, OSError) as exc:
                msg = exc.args[0] if isinstance(exc, KeyError) and exc.args else str(exc)
                self._send_json(HTTPStatus.CONFLICT, {"error": msg})
                return
            target = plan["to_node"]
            kind = "restore"

            def work() -> dict[str, Any]:
                return ctrl.failover.restore(app, to_node=target, confirmed=True, reason="dashboard restore",
                                             expected_plan=plan)
        elif path == "/api/backup/run":
            kind = "backup"

            def work() -> dict[str, Any]:
                return ctrl.app_backups.run_backup(app)
        elif path in {"/api/apps/upgrade", "/api/apps/rollback"}:
            kind = path.rsplit("/", 1)[1]
            flags = {k: body.get(k, False) for k in ("dry_run", "skip_backup", "allow_major")}
            if not all(isinstance(v, bool) for v in flags.values()):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "dry_run, skip_backup and allow_major must be true or false"})
                return
            if kind == "rollback":
                flags = {"dry_run": flags["dry_run"]}
            change = ctrl.app_upgrades.upgrade_app if kind == "upgrade" else ctrl.app_upgrades.rollback_app
            if flags["dry_run"]:
                try:
                    self._send_json(HTTPStatus.OK, change(app, **flags))
                except (KeyError, ValueError, RuntimeError, OSError) as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc.args[0]) if exc.args else str(exc)})
                return
            if not self._require_strict_dashboard_auth_lock():  # looking is open, replacing an app is not
                return

            def save() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            def tell(text: str) -> None:
                with self.server.reliability_jobs_lock:
                    self.server.reliability_jobs[app]["phase"] = text

            def work() -> dict[str, Any]:
                try:
                    return change(app, **flags, progress=tell, ingress_manager=self.server.ingress_manager,
                                  save_config_fn=save, start_ingress_listener=True)
                finally:
                    self.server.invalidate_live()
        else:
            kind = "verify"

            def work() -> dict[str, Any]:
                return ctrl.app_backups.run_verify(app)

        jobs = self.server.reliability_jobs
        with self.server.reliability_jobs_lock:
            running = jobs.get(app)
            if running and running.get("state") == "running":
                self._send_json(HTTPStatus.CONFLICT, {"error": f"A {running['kind']} of '{app}' is already running"})
                return
            jobs[app] = {"app": app, "kind": kind, "state": "running", "started_at": int(time.time())}

        def runner() -> None:
            extra: dict[str, Any] = {}
            try:
                res = work()
                ok, err = bool(res.get("ok")), str(res.get("error") or "")
                if kind in ("upgrade", "rollback"):
                    extra = {"result": res.get("result"), "message": str(res.get("message") or err), "warnings": res.get("warnings") or []}
            except Exception as exc:  # reported on the card instead of a silent thread death
                ok, err = False, str(exc)
                if kind in ("upgrade", "rollback"):
                    extra = {"message": err}
                if not (extra and isinstance(exc, ValueError)):  # a refusal gives its reason in plain words
                    LOG.exception("Dashboard %s of %s failed", kind, app)
            with self.server.reliability_jobs_lock:
                jobs[app] = {**extra, "app": app, "kind": kind, "state": "done" if ok else "failed", "error": err[:300],
                             "finished_at": int(time.time())}

        threading.Thread(target=runner, name=f"dash-{kind}-{app}", daemon=True).start()
        self._send_json(HTTPStatus.ACCEPTED, {"started": True, "app": app, "kind": kind, "to_node": to_node})

    def _notify_phone_view(self) -> dict[str, Any]:
        from .notify_phone import status
        from .qr import encode as qr_encode
        from .qr import to_svg

        with self.server.controller.config_lock:
            view = status(self.server.controller.config)
        view["qr_svg"] = to_svg(qr_encode(view["topic_url"])) if view["topic_url"] else ""
        view["can_change"] = self.server.login_required()
        return view

    def _offsite_status(self) -> dict[str, Any] | None:
        offsite = getattr(self.server.controller, "offsite", None)
        if offsite is None:
            return None
        try:
            return offsite.status()
        except (OSError, ValueError, RuntimeError) as exc:  # the local backups must stay visible
            return {"configured": True, "policy_error": str(exc)}

    def _handle_offsite_action(self, path: str, body: dict[str, Any]) -> None:
        """Copy backups offsite in the background, or test the connection within `OFFSITE_TEST_MAX_SEC`."""
        if not self._require_strict_dashboard_auth_lock():
            return
        ctrl = self.server.controller
        offsite = getattr(ctrl, "offsite", None)
        status = self._offsite_status() or {}
        if not status.get("configured"):
            self._send_json(HTTPStatus.CONFLICT, {
                "error": "Offsite copies are not set up yet. Run `pc backup offsite config` on the Master"})
            return
        if path.endswith("/push"):
            try:
                app = None if body.get("app") in (None, "") else validate_app_name(str(body["app"]))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            try:
                if app:
                    ctrl.app_backups.snapshots(app)  # an unknown app or an unreadable list ends here
                started = bool(offsite.push_async(app).get("started"))
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": exc.args[0] if exc.args else str(exc)})
                return
            except (ValueError, OSError, RuntimeError) as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                return
            if not started:
                self._send_json(HTTPStatus.CONFLICT, {"error": "An offsite copy is already running"})
                return
            self._send_json(HTTPStatus.ACCEPTED, {"started": True, "app": app})
            return

        lock = self.server.offsite_test_lock
        if not lock.acquire(blocking=False):
            self._send_json(HTTPStatus.CONFLICT, {"error": "A test is still running. Try again in a minute"})
            return
        result: list[dict[str, Any]] = []

        def runner() -> None:
            try:
                res = offsite.test()
                result.append({"ok": bool(res.get("ok")), "steps": list(res.get("steps") or []),
                               "error": str(res.get("error") or "")})
            except Exception as exc:  # shown on the card instead of a silent thread death
                LOG.exception("Offsite test failed")
                result.append({"ok": False, "steps": [], "error": str(exc)})
            finally:
                lock.release()

        thread = threading.Thread(target=runner, name="dash-offsite-test", daemon=True)
        try:
            thread.start()
        except RuntimeError:
            lock.release()
            raise
        thread.join(OFFSITE_TEST_MAX_SEC)
        self._send_json(HTTPStatus.OK, result[0] if result else {
            "ok": False, "steps": [], "error": f"No answer within {OFFSITE_TEST_MAX_SEC} seconds. "
                                               "Check the address and the Master's internet connection"})

    def _handle_reconcile(self, body: dict[str, Any]) -> None:
        """Look at an interrupted failover, or clear exactly the one that was shown. No worker is changed."""
        if not self._require_strict_dashboard_auth_lock():
            return
        confirm, operation = body.get("confirm", False), body.get("expected_operation_id")
        try:
            app = validate_app_name(str(body.get("app") or ""))
            if not isinstance(confirm, bool):
                raise ValueError("confirm must be true or false")
            if confirm and not (isinstance(operation, str) and operation):
                raise ValueError("Look at both copies first. Confirming needs the expected_operation_id shown there")
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        with self.server.reliability_jobs_lock:
            job = self.server.reliability_jobs.get(app) or {}
        if job.get("state") == "running":
            self._send_json(HTTPStatus.CONFLICT, {"error": f"A {job['kind']} of '{app}' is running. Wait for it to finish"})
            return
        try:
            res = self.server.controller.failover.reconcile(
                app, confirmed=confirm, expected_operation_id=operation if confirm else None)
        except (KeyError, ValueError, RuntimeError, OSError) as exc:
            msg = exc.args[0] if isinstance(exc, KeyError) and exc.args else str(exc)
            self._send_json(HTTPStatus.CONFLICT, {"error": msg})
            return
        self._send_json(HTTPStatus.OK, res)

    def _require_strict_dashboard_auth_lock(self) -> bool:
        """Enforce HTTP 403 lockout on sensitive mutating routes unless `--require-auth` is enabled."""
        if not self.server.login_required():
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": (
                        "forbidden: this change needs dashboard login. Turn it on with "
                        "`pc dashboard-login on` (or start the dashboard with --require-auth)"
                    )
                },
            )
            return False
        return True

    def _check_host(self) -> bool:
        """Defend against browser DNS rebinding & duplicate-Host smuggling."""
        if is_allowed_http_host(self.headers):
            return True
        # Phone names only ever allow more hosts, so they are collected for the rare request that needs them.
        with self.server.controller.config_lock:
            configured_hosts = {h for n in self.server.controller.config.nodes for h in n.all_hosts()}
        if not is_allowed_http_host(self.headers, extra_allowed_hosts=configured_hosts):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "forbidden: invalid or untrusted Host header (DNS rebinding guard)"},
            )
            return False
        return True

    def _dispatch_safe(self, fn: Any) -> None:
        self._response_sent = False
        try:
            fn()
        except Exception:
            LOG.exception("Unhandled error in dashboard %s %s", self.command, self.path)
            if not getattr(self, "_response_sent", False):
                try:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal server error"})
                except OSError:
                    pass

    def _send_dashboard_file(self, path: str, *, head_only: bool = False) -> bool:
        """Answer a request for the page or its script; False when `path` is neither."""
        found = _dashboard_file(path)
        if found is None:
            return False
        ctype, raw, gz = found
        # The page is asked for every time and names the current script, which itself never changes.
        cache_control = "private, no-cache" if ctype.startswith("text/html") else "public, max-age=31536000, immutable"
        self._send_maybe_gzip(HTTPStatus.OK, ctype, raw, gz, head_only=head_only, cache_control=cache_control)
        return True

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch_safe(self._handle_head)

    def _handle_head(self) -> None:
        if not self._check_host():
            return
        path = self.path.split("?", 1)[0]
        if not self._send_dashboard_file(path, head_only=True):
            self.send_response(int(HTTPStatus.NOT_FOUND))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "0")
            self._write_security_headers("application/json")
            self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch_safe(self._handle_get)

    def _handle_get(self) -> None:
        if not self._check_host():
            return
        path = self.path.split("?", 1)[0]
        if self._send_dashboard_file(path):
            return
        if path == "/favicon.ico":
            self._send(HTTPStatus.NO_CONTENT, "image/x-icon", b"")
            return
        if path.startswith("/pwa/"):
            from .pwa_assets import get_pwa_asset

            with self.server.controller.config_lock:
                cname = str(self.server.controller.config.cluster_name or "PhoneCluster")
            asset = get_pwa_asset(path, cluster_name=cname)
            if asset is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            raw_asset, ctype, extra_hdrs = asset
            self.send_response(int(HTTPStatus.OK))
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw_asset)))
            # Icons are the same for every page load, so the browser may keep them for a day.
            icon_cache = {"cache_control": extra_hdrs["Cache-Control"]} if ctype.startswith("image/") else {}
            self._write_security_headers(ctype, **icon_cache)
            for hk, hv in (extra_hdrs or {}).items():
                if hk.lower() != "cache-control":
                    self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(raw_asset)
            return
        if path.startswith("/api/") and not self._check_same_origin(allow_direct_nav=True):
            return
        if path.startswith("/api/"):
            self.server.maybe_reload_config()
        if path == "/api/pair/hello":
            status, data = self.server.pairing_manager.public_hello()
            self._send_json(status, data)
        elif path == "/api/pair/status":
            if self._require_auth():
                self._send_json(HTTPStatus.OK, self.server.pairing_manager.admin_status())
        elif path == "/api/auth/verify":
            if self._require_auth():
                self._send_json(HTTPStatus.OK, {"valid": True})
        elif path == "/api/auth/status":
            self._send_json(HTTPStatus.OK, self.server.login_status())
        elif path == "/api/settings":
            if not self._require_auth():
                return
            with self.server.controller.config_lock:
                s = self.server.controller.config.safety
                safety_payload = {
                    "max_temp_c": s.max_temp_c,
                    "resume_temp_c": s.resume_temp_c,
                    "pause_running_at_c": s.pause_running_at_c,
                    "min_free_ram_mb": s.min_free_ram_mb,
                    "battery_low_pct": s.battery_low_pct,
                    "battery_high_pct": s.battery_high_pct,
                    "battery_webhook_url": s.battery_webhook_url,
                }
            self._send_json(HTTPStatus.OK, safety_payload)
        elif path in {
            "/api/gateway/status",
            "/api/gateway/presets",
            "/api/network/audit",
            "/api/doctor",
            "/api/usb-hub",
            "/api/transport",
            "/api/discover",
            "/api/apps/catalog",
            "/api/apps/info",
            "/api/apps/deployed",
            "/api/apps/upgrades",
            "/api/topology",
            "/api/phone/details",
            "/api/apps/logs",
            "/api/ingress",
            "/api/thermal",
            "/api/autoupdate/status",
            "/api/autoupdate/backups",
            "/api/usb-hardening/status",
            "/api/usb-hardening/preview",
            "/api/alerts",
            "/api/stack/export",
            "/api/stack/plan",
            "/api/ingress/tls",
            "/api/ingress/caddyfile",
            "/api/storage/audit",
            "/api/apps/digests",
            "/api/logs/recent",
            "/api/logs/stream",
            "/api/power",
            "/api/phone-native/status",
            "/api/secrets",
            "/api/cron",
            "/api/reliability",
            "/api/backup/snapshots",
            "/api/serial-bridges",
            "/api/remote-access",
            "/api/attention",
            "/api/setup-checklist",
            "/api/notify-phone",
            "/api/standby",
            "/api/ingress/hostnames",
            "/api/ingress/dns-rewrites",
        }:
            # Always require Master auth for active local/LAN scans, audit logs, apps, ingress & thermal controls
            if not self._require_auth():
                return
            if path == "/api/alerts":
                st = self.server.controller.alerts.status(history_limit=25)
                st["dashboard_require_auth"] = bool(self.server.controller.config.dashboard_require_auth)
                self._send_json(HTTPStatus.OK, st)
            elif path == "/api/ingress/tls":
                from .tls_ca import get_ca_trust_info

                ca_info = get_ca_trust_info(ca_dir=getattr(self.server.ingress_manager, "ca_dir", None))
                routes = self.server.ingress_manager.list_routes()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ca": ca_info,
                        "routes": routes,
                        "dashboard_require_auth": bool(self.server.controller.config.dashboard_require_auth),
                    },
                )
            elif path == "/api/ingress/caddyfile":
                from .tls_ca import export_caddyfile

                with self.server.controller.config_lock:
                    cfg_snap = copy.deepcopy(self.server.controller.config)
                caddy_txt = export_caddyfile(cfg_snap, ca_dir=getattr(self.server.ingress_manager, "ca_dir", None))
                self._send_json(HTTPStatus.OK, {"caddyfile": caddy_txt})
            elif path == "/api/storage/audit":
                from .storage_guard import run_storage_audit

                raw = safe_json_dumps({
                    "storage": run_storage_audit(config_path=self.server.config_path),
                    "digests": self.server.image_digest_report(),
                    "dashboard_require_auth": bool(self.server.controller.config.dashboard_require_auth),
                }).encode("utf-8")
                # Over 100 KB of public image names. No secret, and nothing from the request, is compressed with it.
                if _accepts_gzip(self.headers.get("Accept-Encoding")):
                    self._send(HTTPStatus.OK, "application/json", gzip.compress(raw, compresslevel=5, mtime=0),
                               encoding="gzip")
                else:
                    self._send(HTTPStatus.OK, "application/json", raw)
            elif path == "/api/apps/digests":
                self._send_json(HTTPStatus.OK, self.server.image_digest_report())
            elif path == "/api/logs/recent":
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=False)
                node_q = (qs.get("node_id") or [""])[0].strip() or None
                stack_q = (qs.get("stack") or qs.get("app") or [""])[0].strip() or None
                level_q = (qs.get("level") or [""])[0].strip() or None
                try:
                    tail_n = max(1, min(500, int((qs.get("tail") or ["80"])[0])))
                    limit_n = max(1, min(1000, int((qs.get("limit") or ["200"])[0])))
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "tail and limit must be integers"})
                    return
                try:
                    entries = self.server.controller.log_stream.snapshot(
                        stack=stack_q,
                        node_id=node_q,
                        level=level_q,
                        tail=tail_n,
                        limit=limit_n,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"entries": entries})
            elif path == "/api/logs/stream":
                from .log_stream import stream_sse_response

                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=False)
                node_q = (qs.get("node_id") or [""])[0].strip() or None
                stack_q = (qs.get("stack") or qs.get("app") or [""])[0].strip() or None
                level_q = (qs.get("level") or [""])[0].strip() or None
                stream_sse_response(
                    self,
                    self.server.controller.log_stream,
                    stop_event=self.server._shutdown_event,
                    limiter=self.server.sse_limiter,
                    stack=stack_q,
                    node_id=node_q,
                    level=level_q,
                )
                return
            elif path == "/api/power":
                from .power import DEFAULT_KWH_RATE, estimate_cluster_power

                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=False)
                with self.server.controller.config_lock:
                    pm_cfg = dict(getattr(self.server.controller.config, "power_monitor", {}) or {})
                try:
                    kwh_rate = float((qs.get("kwh_rate") or [pm_cfg.get("kwh_rate", DEFAULT_KWH_RATE)])[0])
                except (TypeError, ValueError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid kwh_rate"})
                    return
                plug_cfg = pm_cfg.get("smart_plug") if isinstance(pm_cfg.get("smart_plug"), dict) else None
                try:
                    rep = estimate_cluster_power(
                        _SampledFleet(self.server),
                        tracker=self.server.controller.power_tracker,
                        kwh_rate=kwh_rate,
                        smart_plug_cfg=plug_cfg,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, rep)
            elif path == "/api/phone-native/status":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ups_guard": self.server.controller.ups_guard.status(),
                        "charge_loop": self.server.controller.charge_loop.status(),
                        "wan_failover": self.server.controller.wan_failover.status(),
                        "phone_sensors": self.server.controller.phone_sensors.status(),
                        "dashboard_require_auth": bool(self.server.controller.config.dashboard_require_auth),
                    },
                )
            elif path == "/api/secrets":
                try:
                    sec_list = self.server.controller.secrets_store.list_secrets()
                except (OSError, ValueError):
                    sec_list = []
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "secrets": sec_list,
                        "dashboard_require_auth": bool(self.server.controller.config.dashboard_require_auth),
                    },
                )
            elif path == "/api/reliability":
                ctrl = self.server.controller
                with self.server.reliability_jobs_lock:
                    jobs = [dict(j) for j in self.server.reliability_jobs.values()]
                self._send_json(HTTPStatus.OK, {
                    "backups": ctrl.app_backups.status(),
                    "failover": ctrl.failover.status(event_limit=20),
                    "offsite": self._offsite_status(),
                    "jobs": jobs,
                    "can_restore": self.server.login_required(),
                })
            elif path == "/api/backup/snapshots":
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
                try:
                    raw_app, = qs.get("app", [])
                    app = validate_app_name(raw_app)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected one valid app name"})
                    return
                try:
                    listed = self.server.controller.app_backups.snapshots(app)
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": exc.args[0]})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, listed)
            elif path == "/api/apps/upgrades":
                rows = self.server.controller.app_upgrades.check_deployed_upgrades()
                with self.server.reliability_jobs_lock:
                    jobs = [dict(j) for j in self.server.reliability_jobs.values() if j["kind"] in ("upgrade", "rollback")]
                self._send_json(HTTPStatus.OK, {"apps": rows, "jobs": jobs})
            elif path == "/api/serial-bridges":
                from .serial_bridge import dashboard_view

                with self.server.controller.config_lock:
                    cfg_snap = self.server.controller.config
                view = dashboard_view(cfg_snap)
                view["can_change"] = self.server.login_required()
                self._send_json(HTTPStatus.OK, view)
            elif path == "/api/notify-phone":
                self._send_json(HTTPStatus.OK, self._notify_phone_view())
            elif path == "/api/setup-checklist":
                from .setup_checklist import build

                self._send_json(HTTPStatus.OK, {"steps": build(self.server.controller,
                                                               login_required=self.server.login_required())})
            elif path == "/api/attention":
                from .attention import gather

                live = self.server.latest_live or {}
                nodes = [n for n in ((live.get("summary") or {}).get("nodes") or []) if n.get("role") != "master"]
                items = gather(self.server.controller, login_required=self.server.login_required(), nodes=nodes)
                self._send_json(HTTPStatus.OK, {"items": items, "checked_at": int(time.time())})
            elif path == "/api/remote-access":
                from .remote_access import dashboard_view as remote_view

                with self.server.controller.config_lock:
                    cfg_snap = self.server.controller.config
                try:
                    view = remote_view(cfg_snap)
                except ValueError as exc:
                    view = {"mode": "", "wireguard": None, "tailscale": None, "devices": [], "service": {},
                            "login_required": bool(cfg_snap.dashboard_require_auth), "error": str(exc)}
                view["can_change"] = self.server.login_required()
                self._send_json(HTTPStatus.OK, view)
            elif path == "/api/cron":
                st = self.server.controller.cron.status()
                st["dashboard_require_auth"] = bool(self.server.controller.config.dashboard_require_auth)
                self._send_json(HTTPStatus.OK, st)
            elif path == "/api/standby":
                from .master_standby import StandbyConfig, standby_status

                with self.server.controller.config_lock:
                    raw_sb = dict(getattr(self.server.controller.config, "standby", {}) or {})
                try:
                    sb_cfg = StandbyConfig.from_dict(raw_sb)
                except ValueError:
                    sb_cfg = StandbyConfig()
                st = standby_status(sb_cfg)
                st["dashboard_require_auth"] = bool(self.server.controller.config.dashboard_require_auth)
                self._send_json(HTTPStatus.OK, st)
            elif path == "/api/ingress/hostnames":
                with self.server.controller.config_lock:
                    h_port = int(getattr(self.server.controller.config, "hostname_https_port", 9443) or 9443)
                    dom = str(getattr(self.server.controller.config, "cluster_domain", "home.arpa") or "home.arpa")
                    req_auth = bool(self.server.controller.config.dashboard_require_auth)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "hostname_https_port": h_port,
                        "cluster_domain": dom,
                        "routes": self.server.ingress_manager.list_hostname_routes(),
                        "dashboard_require_auth": req_auth,
                    },
                )
            elif path == "/api/ingress/dns-rewrites":
                from .ingress_hostname import (
                    HostnameRoute,
                    build_adguard_dns_rewrites,
                    build_avahi_service_commands,
                    render_portless_redirect_docs,
                )

                with self.server.controller.config_lock:
                    h_port = int(getattr(self.server.controller.config, "hostname_https_port", 9443) or 9443)
                    raw_hr = list(getattr(self.server.controller.config, "hostname_routes", []) or [])
                master_ip = detect_local_ip()
                h_objs = [HostnameRoute.from_dict(r) for r in raw_hr if isinstance(r, dict)]
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "master_ip": master_ip,
                        "adguard_rewrites": build_adguard_dns_rewrites(h_objs, master_ip),
                        "avahi_commands": build_avahi_service_commands(h_objs, master_ip),
                        "portless_docs": render_portless_redirect_docs(listen_port=h_port),
                    },
                )
            elif path == "/api/stack/export":
                doc = export_cluster_stack(self.server.controller, config_path=self.server.config_path,
                                           live_svcs=self.server.deployed_services())
                self._send_json(HTTPStatus.OK, doc)
            elif path == "/api/stack/plan":
                live_svcs = self.server.deployed_services()
                doc = export_cluster_stack(
                    self.server.controller,
                    config_path=self.server.config_path,
                    live_svcs=live_svcs,
                )
                plan = plan_cluster_stack(
                    self.server.controller,
                    doc,
                    config_path=self.server.config_path,
                    live_svcs=live_svcs,
                )
                self._send_json(HTTPStatus.OK, plan)
            elif path == "/api/usb-hardening/status":
                with self.server.controller.config_lock:
                    cfg_snap = self.server.controller.config
                    req_auth = bool(cfg_snap.dashboard_require_auth)
                audit = collect_usb_security_audit(cfg_snap)
                wd_stat = self.server.usb_freeze_watchdog.status()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "audit": audit,
                        "watchdog": wd_stat,
                        "dashboard_require_auth": req_auth,
                    },
                )
            elif path == "/api/usb-hardening/preview":
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                kind = (qs.get("kind") or ["udev"])[0].strip().lower()
                with self.server.controller.config_lock:
                    cfg_snap = self.server.controller.config
                try:
                    if kind == "udev":
                        art = generate_udev_pin_artifacts(
                            cfg_snap,
                            config_path=str(self.server.config_path or DEFAULT_CONFIG_PATH),
                        )
                        txt = (
                            f"# {art['udev_rules_path']}\n{art['udev_rules']}\n"
                            f"# {art['systemd_unit_path']}\n{art['systemd_unit']}"
                        )
                        self._send_json(HTTPStatus.OK, {"kind": kind, "text": txt, "warnings": art.get("warnings", [])})
                    elif kind == "nft":
                        spec = generate_usb_isolation_rules(cfg_snap, allow_ntp=True)
                        self._send_json(HTTPStatus.OK, {"kind": kind, "text": spec["nft_ruleset"], "warnings": []})
                    elif kind == "usbguard":
                        pol = generate_usbguard_policy(cfg_snap)
                        self._send_json(HTTPStatus.OK, {"kind": kind, "text": pol["rules_conf"], "warnings": pol.get("warnings", [])})
                    elif kind == "helper":
                        units = generate_socket_helper_units(
                            config_path=str(Path(self.server.config_path or DEFAULT_CONFIG_PATH).resolve()),
                        )
                        txt = (
                            f"# {units['socket_unit_path']}\n{units['socket_unit']}\n"
                            f"# {units['service_unit_path']}\n{units['service_unit']}"
                        )
                        self._send_json(HTTPStatus.OK, {"kind": kind, "text": txt, "warnings": []})
                    else:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "kind must be udev, nft, usbguard, or helper"})
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            elif path == "/api/autoupdate/status":
                st = self.server.autoupdate_engine.status()
                st["dashboard_require_auth"] = bool(self.server.controller.config.dashboard_require_auth)
                self._send_json(HTTPStatus.OK, st)
            elif path == "/api/autoupdate/backups":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "snapshots": self.server.autoupdate_engine.vault.list_snapshots(),
                        "dashboard_require_auth": bool(self.server.controller.config.dashboard_require_auth),
                    },
                )
            elif path == "/api/gateway/status":
                self._send_json(HTTPStatus.OK, self.server.gateway_manager.status())
            elif path == "/api/gateway/presets":
                with self.server.controller.config_lock:
                    allowed = list(self.server.controller.config.gateway.allowed_domains)
                self._send_json(HTTPStatus.OK, {"presets": GATEWAY_PRESETS, "allowed_domains": allowed})
            elif path == "/api/apps/catalog":
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                cat_q = (qs.get("category") or [""])[0].strip().lower() or None
                search_q = (qs.get("search") or [""])[0].strip() or None
                catalog = self.server.controller.apps.catalog
                if cat_q is None and search_q is None:
                    # The dashboard always asks for the full catalog (it filters client side): serve
                    # cached JSON + gzip until a profile file changes.
                    raw, gz = self.server.full_catalog_bytes(catalog)
                    self._send_maybe_gzip(HTTPStatus.OK, "application/json", raw, gz)
                    return
                profs = self.server._enrich_catalog_profiles(
                    catalog,
                    catalog.list_profiles(
                        category=cat_q,
                        search=search_q,
                        read_only=True,
                    ),
                )
                self._send_json(HTTPStatus.OK, {"profiles": profs, "count": len(profs)})
            elif path == "/api/apps/info":
                from .app_browser import build_app_info

                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                raw_name = (qs.get("name") or [""])[0].strip()
                raw_node = (qs.get("node_id") or [""])[0].strip()
                raw_tier = (qs.get("tier") or [""])[0].strip()
                catalog = self.server.controller.apps.catalog
                try:
                    clean_name = validate_app_name(raw_name)
                    tier = int(raw_tier) if raw_tier else None
                    if tier is not None and tier not in (1, 2, 3):
                        raise ValueError("tier must be 1, 2 or 3")
                    profile = catalog.get_profile(clean_name)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"No app or stack profile named '{raw_name}'"})
                    return
                except (ValueError, TypeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                placement = AppManager(_SampledFleet(self.server), catalog=catalog).preview_placement(
                    profile["name"], target_node=raw_node or None, target_tier=tier, config_path=self.server.config_path
                )
                self._send_json(
                    HTTPStatus.OK, build_app_info(profile, get_profile=catalog.get_profile, placement=placement)
                )
            elif path == "/api/apps/deployed":
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
                apps = self.server.controller.apps
                if "node_id" not in qs:
                    services = self.server.deployed_services()
                else:
                    try:
                        raw_node, = qs["node_id"]
                        node_id = validate_node_id(raw_node)
                    except ValueError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected one valid node_id"})
                        return
                    try:
                        services = apps.list_deployed(node_ids=[node_id], require_complete=True)
                    except KeyError:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown node"})
                        return
                    except OSError:
                        self._send_json(HTTPStatus.BAD_GATEWAY, {"error": "Service inventory unavailable"})
                        return
                self._send_json(HTTPStatus.OK, {"services": services})
            elif path == "/api/topology":
                from .topology import build_topology

                ctrl = self.server.controller
                records = ctrl.apps.load_apps_state(config_path=self.server.config_path) if self.server.config_path is not None else {}
                self._send_json(HTTPStatus.OK, build_topology(self.server.summary(), records))
            elif path == "/api/phone/details":
                # Master-side records only: backups, failover readiness and the connection timeline.
                from .phone_details import build as build_phone_details

                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
                try:
                    raw_node, = qs.get("node_id", [])
                    node_id = validate_node_id(raw_node)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected one valid node_id"})
                    return
                try:
                    details = build_phone_details(self.server.controller, node_id,
                                                  watchdog=getattr(self.server, "usb_freeze_watchdog", None))
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown node"})
                    return
                except OSError:
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Phone details unavailable"})
                    return
                self._send_json(HTTPStatus.OK, details)
            elif path == "/api/apps/logs":
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                raw_name = (qs.get("name") or [""])[0].strip()
                raw_node = (qs.get("node_id") or [""])[0].strip()
                raw_tail = (qs.get("tail") or ["200"])[0].strip()
                try:
                    clean_name = validate_app_name(raw_name)
                    tail_n = max(1, min(1000, int(raw_tail)))
                except (ValueError, TypeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                try:
                    res = self.server.controller.apps.service_logs(clean_name, node_id=raw_node or None, tail=tail_n)
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)
            elif path == "/api/ingress":
                self._send_json(HTTPStatus.OK, {"routes": self.server.ingress_manager.list_routes()})
            elif path == "/api/thermal":
                snaps = self.server.polled_phones()
                with self.server.controller.config_lock:
                    safety = dataclasses.replace(self.server.controller.config.safety)
                blk_c = float(safety.max_temp_c)
                res_c = float(safety.resume_temp_c)
                pau_c = float(safety.pause_running_at_c)
                warn = (
                    "Li-Po safety warning: thresholds above 45°C block or 50°C auto-pause increase battery swelling risk."
                    if (blk_c > 45.0 or pau_c > 50.0)
                    else ""
                )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "cluster_safety": {
                            "block_temp_c": blk_c,
                            "resume_temp_c": res_c,
                            "pause_running_at_c": pau_c,
                        },
                        "lipo_warning": warn,
                        "nodes": [
                            {
                                "id": s.node.id,
                                "online": s.online,
                                "temp_c": s.health.get("temp_c"),
                                "overheated": bool(s.health.get("overheated")),
                                "thermal_override": dict(s.node.thermal_override),
                                "effective_thermal": s.node.effective_thermal_policy(safety),
                                "worker_reported_limits": s.health.get("thermal_limits") or {},
                            }
                            for s in snaps
                        ],
                    },
                )
            elif path == "/api/transport":
                self._send_json(HTTPStatus.OK, self.server.controller.transport.status())
            elif path == "/api/network/audit":
                self._send_json(
                    HTTPStatus.OK,
                    audit_cluster_network(
                        self.server.controller,
                        gateway_manager=self.server.gateway_manager,
                        snapshots=self.server.polled_phones(),
                    ),
                )
            elif path == "/api/doctor":
                report = run_doctor(
                    config_path=self.server.config_path, check_remote=True, controller=self.server.controller
                )
                self._send_json(HTTPStatus.OK, report)
            elif path == "/api/usb-hub":
                topo = detect_usb_hub_topology()
                ready_adb = [d for d in topo["adb_devices"] if d.get("state") == "device"]
                try:
                    with self.server.controller.config_lock:
                        cfg = self.server.controller.config
                        existing_nodes_copy = list(cfg.nodes)
                        adb_plan = plan_adb_usb_hub(
                            ready_adb,
                            gateway_port=int(cfg.gateway.port or 8888),
                            enable_gateway_reverse=bool(cfg.gateway.enabled),
                            existing_nodes=existing_nodes_copy,
                            quarantined_nodes=cfg.gateway.quarantined_nodes,
                        )
                        gw_port = int(cfg.gateway.port or 8888)
                except ValueError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                    return
                rndis_plan = (
                    plan_rndis_usb_hub(topo["usb_net_interfaces"], existing_nodes=existing_nodes_copy)
                    if topo["usb_net_interfaces"]
                    else {"mode": "rndis", "nodes": [], "cluster_cidr": "10.77.0.0/16"}
                )
                rndis_cmds = build_rndis_router_commands(rndis_plan, gateway_port=gw_port) if rndis_plan.get("nodes") else {"cluster_cidr": rndis_plan["cluster_cidr"], "host_commands": [], "phone_commands": {}}
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "topology": topo,
                        "adb_plan": adb_plan,
                        "rndis_plan": rndis_plan,
                        "rndis_commands": rndis_cmds,
                        "watchdog": self.server.usb_watchdog_status(),
                    },
                )
            elif path == "/api/discover":
                with self.server.controller.config_lock:
                    existing_hosts = {n.host for n in self.server.controller.config.nodes}
                found = discover_lan_nodes(timeout_sec=2.0)
                for item in found:
                    item["already_configured"] = item["host"] in existing_hosts
                self._send_json(HTTPStatus.OK, {"discovered": found})
        elif path in {
            "/api/status",
            "/api/metrics",
            "/api/live",
            "/api/jobs",
            "/api/workloads",
            "/api/services",
        }:
            if not self._require_read_auth_if_locked():
                return
            is_authed = verify_token(self.headers, self.server.controller.config.auth_token)
            if path == "/api/status":
                summary = self.server.summary()
                if not is_authed:
                    summary = _redact_unauthenticated_summary(summary)
                self._send_json(HTTPStatus.OK, summary)
            elif path == "/api/metrics":
                self._send_json(HTTPStatus.OK, self.server.controller.metrics_history.snapshot())
            elif path == "/api/live":
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                want_fresh = str((qs.get("fresh") or [""])[0]).strip().lower() in {"1", "true", "yes"}
                response = self.server.get_live_json_response(is_authed=is_authed, fresh=want_fresh)
                if response is None:
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Waiting for first health sample"})
                else:
                    live_bytes, sampled_mono = response
                    self.server.note_viewer()
                    # The ETag is for clients that remember it themselves: "no-store" keeps this out of browser caches.
                    use_gz = _accepts_gzip(self.headers.get("Accept-Encoding"))
                    etag = self.server.live_etag(live_bytes, is_authed=is_authed, gzipped=use_gz)
                    self._send(
                        HTTPStatus.OK, "application/json",
                        self.server.gzip_live(live_bytes) if use_gz else live_bytes,
                        sampled_mono=sampled_mono, encoding="gzip" if use_gz else "", etag=etag,
                    )
            elif path == "/api/jobs":
                self._send_json(HTTPStatus.OK, {"nodes": self.server.polled_jobs()})
            elif path == "/api/services":
                self._send_json(HTTPStatus.OK, self.server.controller.get_services_info(snapshots=self.server.polled_phones()))
            elif path == "/api/workloads":
                ctrl = self.server.controller
                snaps = self.server.polled_phones()
                quarantined = ctrl._quarantined_ids()
                ha_urls: list[str] = []
                docker_nodes: list[str] = []
                docker_snap_nodes: list[str] = []
                docker_socket_issues: list[str] = []
                for s in snaps:
                    if not s.online or s.node.id in quarantined:
                        continue
                    raw_svcs = s.health.get("services") if isinstance(s.health, dict) else None
                    svcs_d = raw_svcs if isinstance(raw_svcs, dict) else {}
                    raw_tools = s.health.get("tools") if isinstance(s.health, dict) else None
                    tools_d = raw_tools if isinstance(raw_tools, dict) else {}
                    if svcs_d.get("homeassistant_8123"):
                        ha_urls.append(f"http://{format_host_port(s.node.host, 8123)}")
                    has_dk = bool(tools_d.get("docker")) or resolve_node_tier_and_pool(s.node, s.health)[0] == 3
                    if has_dk:
                        docker_nodes.append(s.node.id)
                        if isinstance(s.health, dict) and s.health.get("docker_snap"):
                            docker_snap_nodes.append(s.node.id)
                        if isinstance(s.health, dict) and tools_d.get("docker") and not s.health.get("docker_socket_accessible", True):
                            docker_socket_issues.append(s.node.id)
                with ctrl.config_lock:
                    master_node = next(
                        (n for n in ctrl.config.nodes if n.role == "master"),
                        ctrl.config.nodes[0] if ctrl.config.nodes else None,
                    )
                    cfg_subnet = ctrl.config.network.lan_subnet
                seed_host = (
                    detect_local_ip()
                    if (master_node is None or is_loopback_or_unspecified_host(master_node.host))
                    else master_node.host
                )
                lan_subnet = infer_lan_subnet(seed_host, cfg_subnet)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "distcc_hosts": ctrl.build_distcc_hosts(snapshots=snaps),
                        "llama_rpc": ctrl.build_llama_rpc_arg(snapshots=snaps),
                        "mpi_hostfile": ctrl.build_mpi_hostfile(snapshots=snaps),
                        "home_assistant_urls": ha_urls,
                        "docker_nodes": docker_nodes,
                        "docker_snap_nodes": docker_snap_nodes,
                        "docker_socket_issues": docker_socket_issues,
                        "lan_subnet": lan_subnet,
                        "services_info": ctrl.get_services_info(snapshots=snaps),
                    },
                )
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch_safe(self._handle_post)

    def _handle_post(self) -> None:
        if not self._check_host():
            return
        path = self.path.split("?", 1)[0]
        if path == "/api/pair/complete":
            # Strictly CLI-to-Master (`pc join`): reject browser headers, enforce 64 KiB cap & rate limit
            if any(
                self.headers.get(h)
                for h in ("Origin", "Referer", "Sec-Fetch-Site")
            ):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "forbidden: browser requests to /api/pair/complete are not allowed"},
                )
                return
            client_ip = normalize_host(str(self.client_address[0]))
            blocked, retry_after = self.server.rate_limiter.is_blocked(client_ip)
            if blocked:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"error": f"too many failed attempts; retry in {retry_after}s", "retry_after_sec": retry_after},
                )
                return
            body = self._read_json(max_bytes=MAX_PAIR_COMPLETE_BODY, deadline_sec=10.0)
            if body is None:
                self.server.rate_limiter.record_failure(client_ip)
                return
            try:
                local_ip = str(self.connection.getsockname()[0])
            except OSError:
                local_ip = ""
            status, data = self.server.pairing_manager.complete_pairing(
                self.client_address[0], body, local_ip=local_ip
            )
            if status == HTTPStatus.OK:
                self.server.invalidate_live()
            self._send_json(status, data)
            return

        valid_paths = {
            "/api/exec",
            "/api/terminal/exec",
            "/api/map",
            "/api/pipeline",
            "/api/services/custom",
            "/api/services/custom/remove",
            "/api/services/probe",
            "/api/gateway/settings",
            "/api/gateway/presets",
            "/api/gateway/logs/clear",
            "/api/gateway/allow-domain",
            "/api/gateway/quarantine",
            "/api/gateway/check-isolation",
            "/api/network/profile",
            "/api/network/hardening",
            "/api/network/push-config",
            "/api/jobs/cancel",
            "/api/nodes/add",
            "/api/nodes/update",
            "/api/nodes/remove",
            "/api/tls/pin",
            "/api/tls/unpin",
            "/api/tls/allow-http",
            "/api/tls/deny-http",
            "/api/workloads/action",
            "/api/settings",
            "/api/settings/test-webhook",
            "/api/thermal",
            "/api/apps/deploy",
            "/api/apps/action",
            "/api/apps/credentials",
            "/api/apps/upgrade",
            "/api/apps/rollback",
            "/api/apps/import",
            "/api/apps/import-compose",
            "/api/apps/split-compose",
            "/api/apps/split-model",
            "/api/apps/profile/delete",
            "/api/ingress/expose",
            "/api/ingress/unexpose",
            "/api/pair/open",
            "/api/pair/close",
            "/api/usb-hub/setup",
            "/api/usb-hub/verify",
            "/api/usb-hub/watchdog",
            "/api/transport/config",
            "/api/transport/probe",
            "/api/transport/failover",
            "/api/config/reload",
            "/api/autoupdate/probe-path",
            "/api/autoupdate/config",
            "/api/autoupdate/run",
            "/api/autoupdate/rollback",
            "/api/autoupdate/backup",
            "/api/autoupdate/restore",
            "/api/autoupdate/unblock",
            "/api/usb-hardening/watchdog/config",
            "/api/usb-hardening/watchdog/run",
            "/api/alerts/config",
            "/api/alerts/test",
            "/api/nodes/cordon",
            "/api/nodes/drain",
            "/api/stack/plan",
            "/api/stack/apply",
            "/api/ingress/tls/init",
            "/api/ingress/tls/toggle",
            "/api/tls/rotate",
            "/api/ups/config",
            "/api/ups/resume",
            "/api/charge-loop/config",
            "/api/charge-loop/toggle",
            "/api/wan-failover/config",
            "/api/cron/trigger",
            "/api/cron/pause",
            "/api/backup/run",
            "/api/backup/verify",
            "/api/failover/restore",
            "/api/failover/reconcile",
            "/api/backup/offsite/push",
            "/api/backup/offsite/test",
            "/api/serial-bridges/add",
            "/api/serial-bridges/remove",
            "/api/remote-access/add",
            "/api/remote-access/remove",
            "/api/setup/backups-on",
            "/api/notify-phone/setup",
            "/api/notify-phone/test",
            "/api/nodes/no-battery",
            "/api/ingress/hostname/register",
            "/api/ingress/hostname/remove",
        }
        if path not in valid_paths:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        if not self._check_same_origin():
            return
        if not self._require_auth():
            return
        body_cap = (
            (MAX_PROFILE_BYTES + 4096)
            if path in {"/api/apps/import", "/api/apps/import-compose"}
            else 16 * 1024 if path == "/api/apps/split-model"
            else MAX_DASHBOARD_BODY
        )
        body = self._read_json(max_bytes=body_cap)
        if body is None:
            return

        ctrl = self.server.controller

        if path == "/api/pair/open":
            try:
                ttl = self._parse_int_arg(body.get("ttl_sec"), 120)
                slots = self._parse_int_arg(body.get("max_devices"), 1)
            except (TypeError, ValueError, OverflowError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "ttl_sec and max_devices must be integers"})
                return
            data = self.server.pairing_manager.open_session(ttl_sec=ttl, max_devices=slots)
            self._send_json(HTTPStatus.OK, data)
            return
        if path == "/api/pair/close":
            data = self.server.pairing_manager.close_session()
            self._send_json(HTTPStatus.OK, data)
            return

        def _parse_timeout(raw_val: Any) -> float | None:
            if raw_val in (None, ""):
                return float(ctrl.config.default_job_timeout_sec)
            if isinstance(raw_val, bool):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "timeout_sec must be a positive number"})
                return None
            try:
                val = float(raw_val)
                if not math.isfinite(val) or val <= 0 or val > 86400.0:
                    raise ValueError("timeout_sec must be a finite number between 0 and 86400")
                return val
            except (TypeError, ValueError, OverflowError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "timeout_sec must be a positive number <= 86400"})
                return None

        if path == "/api/exec":
            raw_cmd = body.get("command")
            if not isinstance(raw_cmd, str) or "\x00" in raw_cmd or not raw_cmd.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "command must be a non-empty string"})
                return
            command = raw_cmd.strip()
            raw_target = body.get("target")
            if raw_target is not None and not isinstance(raw_target, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "target must be a string"})
                return
            target = (raw_target or "auto").strip() or "auto"
            workload_hint = str(body.get("workload_hint") or body.get("workload") or "").strip()
            timeout = _parse_timeout(body.get("timeout_sec"))
            if timeout is None:
                return
            spec = JobSpec(
                index=0,
                job_id=f"web-{int(time.time())}-{uuid.uuid4().hex[:6]}",
                command=command,
                timeout_sec=timeout,
            )
            outcomes = ctrl.run_single(spec, target=target, workload_hint=workload_hint)
            self._send_json(HTTPStatus.OK, {"results": [o.to_dict() for o in outcomes]})

        elif path == "/api/terminal/exec":
            raw_cmd = body.get("command")
            if not isinstance(raw_cmd, str) or "\x00" in raw_cmd or not raw_cmd.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "command must be a non-empty string"})
                return
            command = raw_cmd.strip()
            raw_target = body.get("target")
            if raw_target is not None and not isinstance(raw_target, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "target must be a string"})
                return
            target = (raw_target or "auto").strip() or "auto"
            raw_cwd = body.get("cwd")
            if raw_cwd is not None and (not isinstance(raw_cwd, str) or "\x00" in raw_cwd):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "cwd must be a valid path string"})
                return
            cwd = (raw_cwd or "").strip() or None
            raw_jid = body.get("job_id")
            job_id: str | None = None
            if raw_jid not in (None, ""):
                if not isinstance(raw_jid, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", raw_jid.strip()):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "job_id must be 1-80 safe characters ([A-Za-z0-9._-])"})
                    return
                job_id = raw_jid.strip()
            workload_hint = str(body.get("workload_hint") or body.get("workload") or "").strip()
            timeout = _parse_timeout(body.get("timeout_sec"))
            if timeout is None:
                return
            try:
                results = ctrl.exec_terminal_command(
                    command=command,
                    target=target,
                    cwd=cwd,
                    timeout_sec=timeout,
                    job_id=job_id,
                    workload_hint=workload_hint,
                )
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"results": results})

        elif path == "/api/map":
            raw_mode = body.get("mode", "commands")
            if raw_mode is None:
                raw_mode = "commands"
            if not isinstance(raw_mode, str) or raw_mode.strip() not in {"commands", "script"}:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "mode must be 'commands' or 'script'"})
                return
            mode = raw_mode.strip()
            raw_target = body.get("target")
            if raw_target is not None and not isinstance(raw_target, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "target must be a string"})
                return
            target = (raw_target or "auto").strip() or "auto"
            workload_hint = str(body.get("workload_hint") or body.get("workload") or "").strip()
            timeout = _parse_timeout(body.get("timeout_sec"))
            if timeout is None:
                return
            jobs: list[JobSpec] = []
            batch_id = uuid.uuid4().hex[:6]
            if mode == "script":
                raw_script = body.get("script_content")
                raw_interp = body.get("interpreter", "python3")
                if not isinstance(raw_script, str) or "\x00" in raw_script or not raw_script.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "provide non-empty script_content string"})
                    return
                if raw_interp is not None and (not isinstance(raw_interp, str) or "\x00" in raw_interp):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "interpreter must be a string"})
                    return
                script_content = raw_script
                interpreter = (raw_interp or "python3").strip() or "python3"
                args_lines = body.get("args_lines") or []
                if not isinstance(args_lines, list) or not args_lines:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "provide script_content and non-empty args_lines"})
                    return
                if len(args_lines) > 2000:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "maximum 2000 jobs per batch"})
                    return
                for idx, line in enumerate(args_lines):
                    if line is not None and (not isinstance(line, str) or "\x00" in line):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"argument line {idx + 1} must be a string"})
                        return
                    try:
                        parsed_args = shlex.split(line or "")
                    except ValueError as exc:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": f"Invalid arguments on line {idx + 1}: {exc}"},
                        )
                        return
                    jobs.append(
                        JobSpec(
                            index=idx,
                            job_id=f"webmap-{batch_id}-{idx:04d}",
                            script_content=script_content,
                            script_name="web_job.py" if "python" in interpreter else "web_job.sh",
                            interpreter=interpreter,
                            args=parsed_args,
                            timeout_sec=timeout,
                            env={"PHONECLUSTER_TASK_INDEX": str(idx)},
                        )
                    )
            else:
                commands = body.get("commands") or []
                if not isinstance(commands, list) or not commands:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "provide non-empty commands list"})
                    return
                if len(commands) > 2000:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "maximum 2000 jobs per batch"})
                    return
                for idx, cmd in enumerate(commands):
                    if cmd is None:
                        continue
                    if not isinstance(cmd, str) or "\x00" in cmd:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"command {idx + 1} must be a string"})
                        return
                    cmd_s = cmd.strip()
                    if cmd_s:
                        jobs.append(
                            JobSpec(
                                index=idx,
                                job_id=f"webmap-{batch_id}-{idx:04d}",
                                command=cmd_s,
                                timeout_sec=timeout,
                                env={"PHONECLUSTER_TASK_INDEX": str(idx)},
                            )
                        )
                if not jobs:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "provide at least one non-empty command"})
                    return
            t0 = time.monotonic()
            outcomes = ctrl.map_jobs(jobs, retries=1, target=target, workload_hint=workload_hint)
            wall = round(time.monotonic() - t0, 2)
            dist: dict[str, int] = {}
            for o in outcomes:
                dist[o.node_id] = dist.get(o.node_id, 0) + 1
            ok_count = sum(1 for o in outcomes if o.ok)
            self._send_json(
                HTTPStatus.OK,
                {
                    "wall_sec": wall,
                    "ok_count": ok_count,
                    "fail_count": len(outcomes) - ok_count,
                    "distribution": dist,
                    "results": [o.to_dict() for o in outcomes],
                },
            )

        elif path == "/api/pipeline":
            steps = body.get("steps")
            if not isinstance(steps, list) or not steps or not all(isinstance(s, dict) for s in steps):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "provide a non-empty 'steps' array of pipeline step objects"},
                )
                return
            if len(steps) > 100:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "maximum 100 steps per pipeline"},
                )
                return
            try:
                stop_on_error = self._parse_bool_arg(body, "stop_on_error", True)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            res = ctrl.run_pipeline(steps, stop_on_error=stop_on_error)
            self._send_json(HTTPStatus.OK, res)

        elif path == "/api/services/custom":
            raw_name = str(body.get("name") or "").strip().lower()
            url = str(body.get("url") or "").strip()
            if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,39}", raw_name):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "service name must be 1-40 chars (letters, digits, '_' or '-')"},
                )
                return
            if len(url) > 512:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "url exceeds maximum length (512 chars)"})
                return
            allowed_schemes = {"http", "https", "mqtt", "tcp", "redis", "postgresql", "ssh"}
            url_ok = False
            svc_host = ""
            svc_port: int | None = None
            if url and not any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
                try:
                    p_svc = urllib.parse.urlsplit(url)
                    svc_port = p_svc.port
                    if (
                        p_svc.scheme.lower() in allowed_schemes
                        and bool(p_svc.hostname)
                        and p_svc.username is None
                        and p_svc.password is None
                        and (svc_port is None or 1 <= svc_port <= 65535)
                    ):
                        svc_host = validate_host(p_svc.hostname)
                        url_ok = True
                except ValueError:
                    url_ok = False
            if not url_ok:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "url must be a valid http://, https://, mqtt://, tcp://, redis://, postgresql://, or ssh:// URL with a valid hostname, port, and no embedded credentials"},
                )
                return
            if _is_endpoint_host_unsafe(svc_host, svc_port or 80):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "service endpoint blocked by SSRF guard (link-local, cloud metadata, unspecified, or multicast targets are disallowed)"},
                )
                return
            with ctrl.config_lock:
                prev_existed = raw_name in ctrl.config.custom_services
                if not prev_existed and len(ctrl.config.custom_services) >= MAX_CUSTOM_SERVICES:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"maximum {MAX_CUSTOM_SERVICES} custom services allowed"},
                    )
                    return
                prev_val = ctrl.config.custom_services.get(raw_name)
                ctrl.config.custom_services[raw_name] = url

                def _rb_svc_add() -> None:
                    if prev_existed and prev_val is not None:
                        ctrl.config.custom_services[raw_name] = prev_val
                    else:
                        ctrl.config.custom_services.pop(raw_name, None)

                if not self._save_config_or_rollback(_rb_svc_add):
                    return
                custom_copy = dict(ctrl.config.custom_services)
            self._send_json(
                HTTPStatus.OK,
                {"name": raw_name, "url": url, "custom_services": custom_copy},
            )

        elif path == "/api/services/custom/remove":
            raw_name = str(body.get("name") or "").strip()
            with ctrl.config_lock:
                matched_key: str | None = None
                if raw_name in ctrl.config.custom_services:
                    matched_key = raw_name
                else:
                    lower_name = raw_name.lower()
                    matched_key = next(
                        (k for k in ctrl.config.custom_services if k.lower() == lower_name),
                        None,
                    )
                if not matched_key:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"custom service '{raw_name}' not found"})
                    return
                removed_val = ctrl.config.custom_services.pop(matched_key, None)

                def _rb_svc_rm() -> None:
                    if matched_key is not None and removed_val is not None:
                        ctrl.config.custom_services[matched_key] = removed_val

                if not self._save_config_or_rollback(_rb_svc_rm):
                    return
            self._send_json(HTTPStatus.OK, {"removed": matched_key})

        elif path == "/api/services/probe":
            host = normalize_host(str(body.get("host") or ""))
            try:
                port = self._parse_int_arg(body.get("port"), 0)
            except (TypeError, ValueError, OverflowError):
                port = 0
            if not host or port <= 0 or port > 65535:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "valid host and port required"})
                return
            if _is_endpoint_host_unsafe(host, port):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "probe target blocked by SSRF guard"},
                )
                return
            # Restrict probes strictly to endpoints already registered in the live Service Mesh
            svc_entries = ctrl.get_services_info().get("services", [])
            allowed = any(
                normalize_host(str(e.get("host") or "")) == host and int(e.get("port") or 0) == port
                for e in svc_entries
            )
            if not allowed:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "probe allowed only for registered Service Mesh endpoints"},
                )
                return
            self._send_json(HTTPStatus.OK, ctrl.probe_tcp_endpoint(host, port))

        elif path == "/api/gateway/settings":
            with ctrl.config_lock:
                prev_gw = ctrl.config.gateway

                def _gw_val(key: str, fallback: Any) -> Any:
                    val = body.get(key)
                    return fallback if val is None else val

                merged = {
                    "enabled": _gw_val("enabled", prev_gw.enabled),
                    "bind_host": _gw_val("bind_host", prev_gw.bind_host),
                    "port": _gw_val("port", prev_gw.port),
                    "mode": _gw_val("mode", prev_gw.mode),
                    "allowed_domains": _gw_val("allowed_domains", prev_gw.allowed_domains),
                    "blocked_domains": _gw_val("blocked_domains", prev_gw.blocked_domains),
                    "allowed_ports": _gw_val("allowed_ports", prev_gw.allowed_ports),
                    "block_private_ips": _gw_val("block_private_ips", prev_gw.block_private_ips),
                    "inject_proxy_env": _gw_val("inject_proxy_env", prev_gw.inject_proxy_env),
                    "max_connections": _gw_val("max_connections", prev_gw.max_connections),
                    "idle_timeout_sec": _gw_val("idle_timeout_sec", prev_gw.idle_timeout_sec),
                    "quarantined_nodes": _gw_val("quarantined_nodes", prev_gw.quarantined_nodes),
                    "max_requests_per_min_per_node": _gw_val(
                        "max_requests_per_min_per_node", prev_gw.max_requests_per_min_per_node
                    ),
                }
                for list_key, cap in (
                    ("allowed_domains", MAX_GATEWAY_RULES),
                    ("blocked_domains", MAX_GATEWAY_RULES),
                    ("quarantined_nodes", MAX_CLUSTER_NODES),
                ):
                    if isinstance(merged[list_key], list) and len(merged[list_key]) > cap:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": f"{list_key} exceeds maximum {cap} entries"},
                        )
                        return
                try:
                    updated_gw = GatewayConfig.from_dict(merged)
                    for q_id in updated_gw.quarantined_nodes:
                        validate_node_id(q_id)
                except (ValueError, TypeError, OverflowError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                master_ids = {n.id for n in ctrl.config.nodes if n.role == "master"}
                if any(nid in master_ids for nid in updated_gw.quarantined_nodes):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "cannot quarantine the Master node"})
                    return
                newly_quarantined = set(updated_gw.quarantined_nodes) - set(prev_gw.quarantined_nodes)
                ctrl.config.gateway = updated_gw
                ok, msg = self.server.gateway_manager.sync_with_config()
                if not ok:
                    # Roll back to previous working gateway config so a bad port doesn't break a running proxy
                    ctrl.config.gateway = prev_gw
                    if prev_gw.enabled:
                        self.server.gateway_manager.sync_with_config()
                        ctrl.gateway_port_override = (
                            self.server.gateway_manager.bound_port
                            if self.server.gateway_manager.is_running
                            else -1
                        )
                    else:
                        ctrl.gateway_port_override = None
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": msg})
                    return
                for q_nid in newly_quarantined:
                    self.server.gateway_manager.disconnect_node(q_nid)
                prev_port_override = ctrl.gateway_port_override
                ctrl.gateway_port_override = (
                    self.server.gateway_manager.bound_port if updated_gw.enabled else None
                )

                def _rb_gw_settings() -> None:
                    ctrl.config.gateway = prev_gw
                    self.server.gateway_manager.sync_with_config()
                    ctrl.gateway_port_override = prev_port_override

                if not self._save_config_or_rollback(_rb_gw_settings):
                    return
            self._send_json(HTTPStatus.OK, self.server.gateway_manager.status())

        elif path == "/api/gateway/logs/clear":
            self.server.gateway_manager.audit_log.clear()
            self._send_json(HTTPStatus.OK, {"cleared": True})

        elif path == "/api/gateway/allow-domain":
            try:
                dom = validate_domain_pattern(str(body.get("domain") or ""))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            with ctrl.config_lock:
                prev_allowed = list(ctrl.config.gateway.allowed_domains)
                prev_blocked = list(ctrl.config.gateway.blocked_domains)
                if dom not in ctrl.config.gateway.allowed_domains:
                    if len(ctrl.config.gateway.allowed_domains) >= MAX_GATEWAY_RULES:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": f"allowed_domains exceeds maximum {MAX_GATEWAY_RULES} entries"},
                        )
                        return
                    ctrl.config.gateway.allowed_domains.append(dom)
                ctrl.config.gateway.blocked_domains = [
                    d for d in ctrl.config.gateway.blocked_domains if d != dom
                ]

                def _rb_allow_dom() -> None:
                    ctrl.config.gateway.allowed_domains = prev_allowed
                    ctrl.config.gateway.blocked_domains = prev_blocked

                if not self._save_config_or_rollback(_rb_allow_dom):
                    return
                allowed_copy = list(ctrl.config.gateway.allowed_domains)
            self._send_json(HTTPStatus.OK, {"allowed": dom, "allowed_domains": allowed_copy})

        elif path == "/api/gateway/quarantine":
            node_id = str(body.get("node_id") or "").strip()
            try:
                quarantine = self._parse_bool_arg(body, "quarantine", True)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            with ctrl.config_lock:
                if not node_id or not any(n.id == node_id for n in ctrl.config.nodes):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"node '{node_id}' not found"})
                    return
                target_n = ctrl.config.get_node(node_id)
                if target_n.role == "master":
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "cannot quarantine the master node"})
                    return
                prev_q = list(ctrl.config.gateway.quarantined_nodes)
                q_set = set(prev_q)
                if quarantine:
                    q_set.add(node_id)
                else:
                    q_set.discard(node_id)
                ctrl.config.gateway.quarantined_nodes = sorted(q_set)

                def _rb_quarantine() -> None:
                    ctrl.config.gateway.quarantined_nodes = prev_q

                if not self._save_config_or_rollback(_rb_quarantine):
                    return
                q_copy = list(ctrl.config.gateway.quarantined_nodes)
                q_adb_serial = (
                    target_n.adb.serial
                    if (quarantine and target_n.adb is not None)
                    else ""
                )
            closed_tunnels = (
                self.server.gateway_manager.disconnect_node(node_id) if quarantine else 0
            )
            adb_revoked = False
            if q_adb_serial:
                adb_revoked, _ = revoke_adb_device_reverses(q_adb_serial)
            self._send_json(
                HTTPStatus.OK,
                {
                    "node_id": node_id,
                    "quarantined": quarantine,
                    "quarantined_nodes": q_copy,
                    "disconnected_tunnels": closed_tunnels,
                    "adb_reverses_revoked": adb_revoked,
                },
            )

        elif path == "/api/network/profile":
            profile = str(body.get("profile") or "").strip()
            with ctrl.config_lock:
                prev_gw = GatewayConfig.from_dict(ctrl.config.to_dict().get("gateway"))
                prev_req_auth = ctrl.config.dashboard_require_auth
                prev_net = NetworkHardeningConfig.from_dict(ctrl.config.to_dict().get("network"))
                prev_port_override = ctrl.gateway_port_override
                try:
                    res = apply_security_profile(ctrl.config, profile)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                ok, msg = self.server.gateway_manager.sync_with_config()
                if not ok:
                    ctrl.config.gateway = prev_gw
                    ctrl.config.dashboard_require_auth = prev_req_auth
                    ctrl.config.network = prev_net
                    if prev_gw.enabled:
                        self.server.gateway_manager.sync_with_config()
                        ctrl.gateway_port_override = (
                            self.server.gateway_manager.bound_port
                            if self.server.gateway_manager.is_running
                            else -1
                        )
                    else:
                        ctrl.gateway_port_override = None
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": msg})
                    return
                ctrl.gateway_port_override = (
                    self.server.gateway_manager.bound_port if ctrl.config.gateway.enabled else None
                )
                self.server.pin_forced_settings(ctrl.config)

                def _rb_profile() -> None:
                    ctrl.config.gateway = prev_gw
                    ctrl.config.dashboard_require_auth = prev_req_auth
                    ctrl.config.network = prev_net
                    self.server.gateway_manager.sync_with_config()
                    ctrl.gateway_port_override = prev_port_override

                if not self._save_config_or_rollback(_rb_profile):
                    return
            pushed = ctrl.push_config_to_all()
            self._send_json(
                HTTPStatus.OK,
                {**res, "gateway": self.server.gateway_manager.status(), "pushed": pushed},
            )

        elif path == "/api/network/hardening":
            # Pre-resolve detected LAN IP outside config_lock in case Master is configured on loopback (ADB USB hub)
            detected_lan = normalize_host(detect_local_ip())
            with ctrl.config_lock:
                cur_net = ctrl.config.network
                try:
                    new_req_auth = self._parse_bool_arg(
                        body, "dashboard_require_auth", ctrl.config.dashboard_require_auth
                    )
                    new_src_ip = self._parse_bool_arg(
                        body, "enforce_worker_source_ip", cur_net.enforce_worker_source_ip
                    )
                    new_signed = self._parse_bool_arg(
                        body, "require_signed_requests", cur_net.require_signed_requests
                    )
                    new_req_tls = self._parse_bool_arg(body, "require_worker_tls", cur_net.require_worker_tls)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                if new_req_tls and not cur_net.require_worker_tls:
                    # Same rule as `pc tls require on`: every node, same-host ones included, must be pinned first.
                    tls_blockers = require_tls_blockers(ctrl.config.nodes)
                    if tls_blockers:
                        local_ids = [nid for nid, mode in tls_blockers.items() if mode == MODE_LOCAL_HTTP]
                        local_hint = (
                            f" For this machine's own worker ({local_ids[0]}), use 'Pin This Machine's Certificate' "
                            f"in its TLS panel (`pc tls pin {local_ids[0]} --local`)."
                            if local_ids
                            else ""
                        )
                        self._send_json(
                            HTTPStatus.CONFLICT,
                            {
                                "error": f"Not pinned yet: {', '.join(tls_blockers)}. Their workers would refuse the "
                                f"Master once they refuse plain HTTP. Pin them first (`pc sync`, re-pairing, or each "
                                f"phone's TLS panel).{local_hint}",
                                "not_pinned": list(tls_blockers),
                            },
                        )
                        return
                master_node = next(
                    (n for n in ctrl.config.nodes if n.role == "master"),
                    ctrl.config.nodes[0] if ctrl.config.nodes else None,
                )
                raw_ips = body.get("allowed_master_ips", cur_net.allowed_master_ips)
                ips: list[str] = []
                if isinstance(raw_ips, list):
                    seen_ips: set[str] = set()
                    for item in raw_ips:
                        if item is None:
                            continue
                        if not isinstance(item, str):
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "allowed_master_ips entries must be strings"})
                            return
                        s_item = item.strip()
                        if not s_item:
                            continue
                        try:
                            validated_ip = validate_allowed_master_entry(s_item)
                        except ValueError as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                            return
                        if validated_ip not in seen_ips:
                            seen_ips.add(validated_ip)
                            ips.append(validated_ip)
                elif raw_ips is not None:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "allowed_master_ips must be a list"})
                    return
                else:
                    ips = list(cur_net.allowed_master_ips)
                # Ensure Master's own IP (or detected LAN IP when Master is loopback) is preserved within 32-entry cap
                m_host = normalize_host(master_node.host) if master_node is not None else ""
                if not m_host or is_loopback_or_unspecified_host(m_host):
                    m_host = detected_lan if (detected_lan and not is_loopback_or_unspecified_host(detected_lan)) else ""
                if m_host and not is_loopback_or_unspecified_host(m_host):
                    if m_host in ips:
                        ips = ips[:32]
                        if m_host not in ips:
                            ips = ips[:31] + [m_host]
                    else:
                        ips = ips[:31] + [m_host]
                else:
                    ips = ips[:32]
                raw_ag = body.get("adguard_url", cur_net.adguard_url)
                ag_url = str("" if raw_ag is None else raw_ag).strip()
                if ag_url:
                    if len(ag_url) > 512:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "adguard_url exceeds maximum length"})
                        return
                    try:
                        p_ag = urllib.parse.urlsplit(ag_url)
                        ag_port = p_ag.port
                        ag_host = validate_host(p_ag.hostname or "")
                    except ValueError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "adguard_url is malformed"})
                        return
                    if (
                        any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in ag_url)
                        or p_ag.scheme.lower() not in {"http", "https"}
                        or p_ag.username is not None
                        or p_ag.password is not None
                        or (ag_port is not None and not (1 <= ag_port <= 65535))
                        or _is_endpoint_host_unsafe(ag_host, ag_port or 80)
                    ):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "adguard_url must be a safe http:// or https:// URL without embedded credentials"})
                        return
                raw_sub = body.get("lan_subnet", cur_net.lan_subnet)
                lan_sub = str("" if raw_sub is None else raw_sub).strip()
                if lan_sub:
                    try:
                        lan_sub = str(ipaddress.ip_network(lan_sub, strict=False))
                    except ValueError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid lan_subnet CIDR '{lan_sub}'"})
                        return
                # Apply mutations only after ALL inputs validated cleanly, with rollback on disk save failure
                prev_req_auth = ctrl.config.dashboard_require_auth
                prev_net_obj = ctrl.config.network
                ctrl.config.dashboard_require_auth = new_req_auth
                # replace() keeps fields this form does not edit (llama_rpc_clients) instead of resetting them.
                ctrl.config.network = dataclasses.replace(
                    cur_net,
                    enforce_worker_source_ip=new_src_ip,
                    require_signed_requests=new_signed,
                    require_worker_tls=new_req_tls,
                    allowed_master_ips=ips,
                    adguard_url=ag_url,
                    lan_subnet=lan_sub,
                )

                def _rb_hardening() -> None:
                    ctrl.config.dashboard_require_auth = prev_req_auth
                    ctrl.config.network = prev_net_obj

                self.server.pin_forced_settings(ctrl.config)
                if not self._save_config_or_rollback(_rb_hardening):
                    return
                resp_hardening = {
                    "saved": True,
                    "dashboard_require_auth": ctrl.config.dashboard_require_auth,
                    "enforce_worker_source_ip": ctrl.config.network.enforce_worker_source_ip,
                    "require_signed_requests": ctrl.config.network.require_signed_requests,
                    "require_worker_tls": ctrl.config.network.require_worker_tls,
                    "allowed_master_ips": list(ctrl.config.network.allowed_master_ips),
                }
            resp_hardening["pushed"] = ctrl.push_config_to_all()
            self._send_json(HTTPStatus.OK, resp_hardening)

        elif path == "/api/network/push-config":
            raw_ids = body.get("node_ids")
            node_ids = [str(x).strip() for x in raw_ids if x is not None and str(x).strip()] if isinstance(raw_ids, list) else None
            self._send_json(HTTPStatus.OK, ctrl.push_config_to_all(node_ids=node_ids))

        elif path == "/api/gateway/check-isolation":
            results = ctrl.check_workers_wan_isolation()
            self._send_json(HTTPStatus.OK, {"workers": results})

        elif path == "/api/jobs/cancel":
            node_id = str(body.get("node_id") or "").strip()
            job_id = str(body.get("job_id") or "").strip()
            if not node_id or not job_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing node_id or job_id"})
                return
            try:
                res = ctrl.cancel_node_job(node_id, job_id)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            if res.get("cancelled"):
                self.server.invalidate_live()
            status = HTTPStatus.OK if res.get("cancelled") else HTTPStatus.NOT_FOUND
            self._send_json(status, res)

        elif path == "/api/workloads/action":
            action = str(body.get("action") or "").strip()
            if action == "docker-status":
                self._send_json(HTTPStatus.OK, ctrl.docker_cluster_status())
                return
            if action == "docker-swarm-init":
                mgr_id = str(body.get("manager_node_id") or "").strip() or None
                adv = str(body.get("advertise_addr") or "").strip()
                if adv:
                    try:
                        adv = validate_host(adv)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid advertise_addr: {exc}"})
                        return
                self._send_json(HTTPStatus.OK, ctrl.docker_swarm_setup(manager_node_id=mgr_id, advertise_addr=adv))
                return
            if action == "llama-rpc-stop":
                self._send_json(HTTPStatus.OK, {"action": action, "results": ctrl.stop_llama_rpc()})
                return
            cidr = str(body.get("cidr") or "").strip()
            if not cidr:
                with ctrl.config_lock:
                    master_node = next(
                        (n for n in ctrl.config.nodes if n.role == "master"),
                        ctrl.config.nodes[0] if ctrl.config.nodes else None,
                    )
                    cfg_subnet = ctrl.config.network.lan_subnet
                seed_host = (
                    detect_local_ip()
                    if (master_node is None or is_loopback_or_unspecified_host(master_node.host))
                    else master_node.host
                )
                cidr = infer_lan_subnet(seed_host, cfg_subnet)
            elif action == "distcc-start":
                try:
                    net_c = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid CIDR subnet '{cidr}'"})
                    return
                min_prefix = 8 if isinstance(net_c, ipaddress.IPv4Network) else 48
                if net_c.prefixlen < min_prefix:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"CIDR '{cidr}' is too broad for unauthenticated distccd (prefix must be >= /{min_prefix})"},
                    )
                    return
                cidr = str(net_c)
            action_args_map = {
                "distcc-start": ["distcc-start", cidr],
                "distcc-stop": ["distcc-stop"],
                "llama-rpc-start": ["llama-rpc-start"],
            }
            script_args = action_args_map.get(action)
            if not script_args:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"unsupported action '{action}'"})
                return
            # Ship 05_workload_helpers.sh inline so it works regardless of install directory on each phone!
            wl_job_id = f"wl-{action}-{uuid.uuid4().hex[:6]}"
            helper = bundled_script("05_workload_helpers.sh")
            try:
                script = helper.read_text(encoding="utf-8") if helper else ""
            except (OSError, UnicodeError):
                script = ""
            if not script:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Workload helper missing. Reinstall PhoneCluster."})
                return
            spec = JobSpec(
                index=0, job_id=wl_job_id, script_content=script, script_name=helper.name,
                interpreter="bash", args=script_args, timeout_sec=30.0,
            )
            if action != "llama-rpc-start":
                outcomes = ctrl.run_single(spec, target="all")
            else:
                outcomes = ctrl.start_llama_rpc(spec)
            self._send_json(HTTPStatus.OK, {"action": action, "results": [o.to_dict() for o in outcomes]})

        elif path == "/api/nodes/add":
            try:
                host = validate_host(str(body.get("host") or ""))
                ssh_user = validate_ssh_user(str(body.get("ssh_user") or ""))
                pool_name = validate_pool_name(str(body.get("pool") or "auto"))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            try:
                tier = self._parse_int_arg(body.get("tier"), 0)
                worker_port = self._parse_int_arg(body.get("worker_port"), DEFAULT_WORKER_PORT)
                ssh_port = self._parse_int_arg(body.get("ssh_port"), DEFAULT_SSH_PORT)
                max_conc = self._parse_int_arg(body.get("max_concurrency"), 2)
                if not (1 <= max_conc <= 32):
                    raise ValueError("max_concurrency must be between 1 and 32")
                raw_w = body.get("weight", 1.0)
                if raw_w is None:
                    weight = 1.0
                elif isinstance(raw_w, bool):
                    raise ValueError("weight must be a number, not boolean")
                else:
                    weight = float(raw_w)
                if not math.isfinite(weight) or not (0.1 <= weight <= 1000.0):
                    raise ValueError("weight must be between 0.1 and 1000")
            except (TypeError, ValueError, OverflowError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid numeric node parameter: {exc}"})
                return
            if tier not in {0, 1, 2, 3}:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "tier must be 0, 1, 2, or 3"})
                return
            if not (1 <= worker_port <= 65535 and 1 <= ssh_port <= 65535):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "ports must be between 1 and 65535"})
                return
            with ctrl.config_lock:
                if len(ctrl.config.nodes) >= MAX_CLUSTER_NODES:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"maximum {MAX_CLUSTER_NODES} nodes allowed"},
                    )
                    return
                existing_ids = {n.id for n in ctrl.config.nodes}
                idx = len(ctrl.config.nodes)
                while f"node{idx}" in existing_ids:
                    idx += 1
                try:
                    node_id = validate_node_id(str(body.get("id") or f"node{idx}"))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                if node_id in existing_ids:
                    self._send_json(HTTPStatus.CONFLICT, {"error": f"node id '{node_id}' already exists"})
                    return
                new_node = NodeConfig(
                    id=node_id,
                    host=host,
                    role="worker",
                    auth_token=generate_auth_token(),
                    worker_port=worker_port,
                    ssh_port=ssh_port,
                    ssh_user=ssh_user,
                    max_concurrency=max_conc,
                    weight=weight,
                    tier=tier,
                    pool=pool_name,
                    tags=["worker"],
                    notes="Added via Web Control Center",
                )
                ctrl.config.nodes.append(new_node)
                if not self._save_config_or_rollback(lambda: ctrl.config.nodes.pop()):
                    return
                new_tls = _worker_tls_info(new_node, ctrl.config.network.require_worker_tls)
            add_resp: dict[str, Any] = {
                "node": {"id": new_node.id, "host": new_node.host, "tier": new_node.tier, "pool": new_node.pool},
                "worker_tls": new_tls,
            }
            if new_tls["mode"] != MODE_TLS:
                # A new phone has no pinned certificate, so the Master refuses it until `pc sync` or pairing pins it.
                add_resp["next_step"] = _PIN_NEXT_STEP.format(node_id=new_node.id)
            self._send_json(HTTPStatus.OK, add_resp)

        elif path == "/api/nodes/update":
            node_id = str(body.get("id") or "").strip()
            if not node_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing node id"})
                return
            # Validate ALL fields upfront so an invalid later field never leaves partial in-memory mutations!
            new_tier: int | None = None
            new_pool: str | None = None
            new_mc: int | None = None
            new_weight: float | None = None
            new_notes: str | None = None
            new_usb_host: str | None = None
            new_wifi_host: str | None = None
            new_usb_wport: int | None = None
            new_wifi_wport: int | None = None
            new_usb_sport: int | None = None
            if "tier" in body:
                try:
                    t_val = self._parse_int_arg(body["tier"])
                except (TypeError, ValueError, OverflowError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "tier must be 0, 1, 2, or 3"})
                    return
                if t_val not in {0, 1, 2, 3}:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "tier must be 0, 1, 2, or 3"})
                    return
                new_tier = t_val
            if "pool" in body:
                try:
                    new_pool = validate_pool_name(str(body["pool"] or "auto"))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
            if "max_concurrency" in body:
                try:
                    mc_val = self._parse_int_arg(body["max_concurrency"])
                    if not (1 <= mc_val <= 32):
                        raise ValueError("must be between 1 and 32")
                    new_mc = mc_val
                except (TypeError, ValueError, OverflowError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "max_concurrency must be an integer between 1 and 32"})
                    return
            if "weight" in body:
                try:
                    raw_w = body["weight"]
                    if isinstance(raw_w, bool):
                        raise ValueError("weight must be a number, not boolean")
                    w_val = float(raw_w)
                    if not math.isfinite(w_val) or not (0.1 <= w_val <= 1000.0):
                        raise ValueError("must be between 0.1 and 1000")
                    new_weight = w_val
                except (TypeError, ValueError, OverflowError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid weight"})
                    return
            if "notes" in body:
                new_notes = _CTRL_CHARS_STRIP_RE.sub("", str(body["notes"] or "")).strip()[:240]
            if "usb_host" in body:
                raw_uh = body["usb_host"]
                if raw_uh is not None and not isinstance(raw_uh, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "usb_host must be a string"})
                    return
                s_uh = (raw_uh or "").strip()
                if s_uh:
                    try:
                        new_usb_host = validate_host(s_uh)
                        if _is_endpoint_host_unsafe(new_usb_host, DEFAULT_WORKER_PORT):
                            raise ValueError("usb_host cannot target link-local, metadata, multicast, or unspecified addresses")
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid usb_host: {exc}"})
                        return
                else:
                    new_usb_host = ""
            if "wifi_host" in body:
                raw_wh = body["wifi_host"]
                if raw_wh is not None and not isinstance(raw_wh, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "wifi_host must be a string"})
                    return
                s_wh = (raw_wh or "").strip()
                if s_wh:
                    try:
                        new_wifi_host = validate_host(s_wh)
                        if _is_endpoint_host_unsafe(new_wifi_host, DEFAULT_WORKER_PORT):
                            raise ValueError("wifi_host cannot target link-local, metadata, multicast, or unspecified addresses")
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid wifi_host: {exc}"})
                        return
                else:
                    new_wifi_host = ""
            for fld_name in ("usb_worker_port", "wifi_worker_port", "usb_ssh_port"):
                if fld_name in body:
                    try:
                        p_val = self._parse_int_arg(body[fld_name], 0)
                        if not (0 <= p_val <= 65535):
                            raise ValueError("must be between 0 and 65535")
                    except (TypeError, ValueError, OverflowError):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"{fld_name} must be an integer between 0 and 65535"})
                        return
                    if fld_name == "usb_worker_port":
                        new_usb_wport = p_val
                    elif fld_name == "wifi_worker_port":
                        new_wifi_wport = p_val
                    else:
                        new_usb_sport = p_val

            with ctrl.config_lock:
                target_node = next((n for n in ctrl.config.nodes if n.id == node_id), None)
                if target_node is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"node '{node_id}' not found"})
                    return
                prev_node_fields = (
                    target_node.tier,
                    target_node.pool,
                    target_node.max_concurrency,
                    target_node.weight,
                    target_node.notes,
                    target_node.usb_host,
                    target_node.wifi_host,
                    target_node.usb_worker_port,
                    target_node.wifi_worker_port,
                    target_node.usb_ssh_port,
                )
                prev_allowed_ips = list(ctrl.config.network.allowed_master_ips)
                if new_tier is not None:
                    target_node.tier = new_tier
                if new_pool is not None:
                    target_node.pool = new_pool
                if new_mc is not None:
                    target_node.max_concurrency = new_mc
                if new_weight is not None:
                    target_node.weight = new_weight
                if new_notes is not None:
                    target_node.notes = new_notes
                if new_usb_host is not None:
                    target_node.usb_host = new_usb_host
                if new_wifi_host is not None:
                    target_node.wifi_host = new_wifi_host
                if new_usb_wport is not None:
                    target_node.usb_worker_port = new_usb_wport
                if new_wifi_wport is not None:
                    target_node.wifi_worker_port = new_wifi_wport
                if new_usb_sport is not None:
                    target_node.usb_ssh_port = new_usb_sport
                rndis_m = _rndis_master_host_for_node(target_node)
                if rndis_m and rndis_m not in ctrl.config.network.allowed_master_ips:
                    ctrl.config.network.allowed_master_ips.append(rndis_m)

                def _rb_node_upd() -> None:
                    (
                        target_node.tier,
                        target_node.pool,
                        target_node.max_concurrency,
                        target_node.weight,
                        target_node.notes,
                        target_node.usb_host,
                        target_node.wifi_host,
                        target_node.usb_worker_port,
                        target_node.wifi_worker_port,
                        target_node.usb_ssh_port,
                    ) = prev_node_fields
                    ctrl.config.network.allowed_master_ips = prev_allowed_ips

                if not self._save_config_or_rollback(_rb_node_upd):
                    return
                updated_rec = {
                    "id": target_node.id,
                    "tier": target_node.tier,
                    "pool": target_node.pool,
                    "max_concurrency": target_node.max_concurrency,
                    "weight": target_node.weight,
                    "usb_host": target_node.usb_host,
                    "wifi_host": target_node.wifi_host,
                    "usb_worker_port": target_node.usb_worker_port,
                    "wifi_worker_port": target_node.wifi_worker_port,
                    "usb_ssh_port": target_node.usb_ssh_port,
                }
            ctrl.transport.sync_nodes()
            pushed = ctrl.push_config_to_all(node_ids=[node_id])
            self._send_json(HTTPStatus.OK, {"node": updated_rec, "pushed": pushed})

        elif path == "/api/nodes/remove":
            node_id = str(body.get("id") or "").strip()
            if not node_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing node id"})
                return
            with ctrl.config_lock:
                target_node = next((n for n in ctrl.config.nodes if n.id == node_id), None)
                if target_node is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"node '{node_id}' not found"})
                    return
                if target_node.role == "master":
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "cannot remove the master node"})
                    return
                if len(ctrl.config.nodes) <= 1:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "cannot remove the last remaining node in cluster"})
                    return
                prev_nodes = list(ctrl.config.nodes)
                prev_q_nodes = list(ctrl.config.gateway.quarantined_nodes)
                ctrl.config.nodes = [n for n in ctrl.config.nodes if n.id != node_id]
                if node_id in ctrl.config.gateway.quarantined_nodes:
                    ctrl.config.gateway.quarantined_nodes = [
                        q for q in ctrl.config.gateway.quarantined_nodes if q != node_id
                    ]

                def _rb_node_rm() -> None:
                    ctrl.config.nodes = prev_nodes
                    ctrl.config.gateway.quarantined_nodes = prev_q_nodes

                if not self._save_config_or_rollback(_rb_node_rm):
                    return
            self.server.gateway_manager.disconnect_node(node_id)
            self._send_json(HTTPStatus.OK, {"removed": node_id})

        elif path == "/api/tls/pin":
            # Mirrors `pc tls pin`. The fingerprint is one the operator typed after reading `pc tls show` on the
            # phone itself, or (`local: true`) this machine's own worker certificate read from disk. The dashboard
            # never pins whatever certificate the network presents.
            node_id = self._tls_node_id_arg(body)
            if node_id is None:
                return
            try:
                use_local = self._parse_bool_arg(body, "local", False)
                fingerprint = validate_tls_fingerprint(body.get("fingerprint"))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            if use_local and fingerprint:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Pass either a fingerprint or \"local\": true, not both."})
                return
            if use_local:
                try:
                    identity = load_worker_identity()
                except TLSIdentityError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                    return
                if identity is None:
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"error": "This machine has no worker TLS certificate yet. Start its worker first (it creates one with openssl)."},
                    )
                    return
                fingerprint = identity.fingerprint
            elif not fingerprint:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Type the SHA-256 fingerprint that `pc tls show` prints on the phone itself (64 hex characters, colons optional)."},
                )
                return
            with ctrl.config_lock:
                pin_target = next((n for n in ctrl.config.nodes if n.id == node_id), None)
                if pin_target is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"node '{node_id}' not found"})
                    return
                if use_local and not _node_is_same_host(pin_target):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"'{node_id}' is not on this machine, so its certificate cannot be read here. "
                                  "Type the fingerprint that `pc tls show` prints on that phone."},
                    )
                    return
                prev_pin = (pin_target.tls_fingerprint, pin_target.legacy_http)
                pin_result = pin_node(pin_target, fingerprint)
                if pin_result["status"] != "unchanged" or pin_result["legacy_http_cleared"]:

                    def _rb_pin() -> None:
                        pin_target.tls_fingerprint, pin_target.legacy_http = prev_pin

                    if not self._save_config_or_rollback(_rb_pin):
                        return
                pin_info = _worker_tls_info(pin_target, ctrl.config.network.require_worker_tls)
            self._send_json(
                HTTPStatus.OK,
                {
                    **pin_result,
                    "fingerprint_display": format_fingerprint(fingerprint),
                    "source": "local" if use_local else "typed",
                    "worker_tls": pin_info,
                },
            )

        elif path == "/api/tls/unpin":
            node_id = self._tls_node_id_arg(body)
            if node_id is None:
                return
            with ctrl.config_lock:
                unpin_target = next((n for n in ctrl.config.nodes if n.id == node_id), None)
                if unpin_target is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"node '{node_id}' not found"})
                    return
                prev_fp = unpin_target.tls_fingerprint
                prev_legacy = unpin_target.legacy_http
                if prev_fp or prev_legacy:
                    unpin_target.tls_fingerprint = ""
                    unpin_target.legacy_http = False

                    def _rb_unpin() -> None:
                        unpin_target.tls_fingerprint = prev_fp
                        unpin_target.legacy_http = prev_legacy

                    if not self._save_config_or_rollback(_rb_unpin):
                        return
                require_tls_now = ctrl.config.network.require_worker_tls
                unpin_info = _worker_tls_info(unpin_target, require_tls_now)
            unpin_resp: dict[str, Any] = {
                "node_id": node_id,
                "status": "unpinned" if prev_fp else "unchanged",
                "previous": prev_fp,
                "worker_tls": unpin_info,
            }
            if prev_fp and require_tls_now:
                unpin_resp["warning"] = (
                    "network.require_worker_tls is on, so this phone's worker refuses the Master until it is pinned again."
                )
            self._send_json(HTTPStatus.OK, unpin_resp)

        elif path in {"/api/tls/allow-http", "/api/tls/deny-http"}:
            # Mirrors `pc tls allow-http [--unpinned]` and `pc tls deny-http [--all]`.
            allow_http = path == "/api/tls/allow-http"
            flag = "unpinned" if allow_http else "all"
            try:
                use_flag = self._parse_bool_arg(body, flag, False)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            raw_ids = body.get("node_ids")
            http_ids: list[str] = []
            if raw_ids is not None:
                if (
                    not isinstance(raw_ids, list)
                    or len(raw_ids) > MAX_CLUSTER_NODES
                    or not all(isinstance(x, str) for x in raw_ids)
                ):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "node_ids must be a list of node ID strings"})
                    return
                http_ids = list(dict.fromkeys(x.strip() for x in raw_ids if x.strip()))
            if use_flag == bool(http_ids):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Pass either node_ids or \"{flag}\": true."})
                return
            with ctrl.config_lock:
                if use_flag:
                    http_targets = http_fallback_targets(ctrl.config.nodes, allow_http)
                else:
                    by_id = {n.id: n for n in ctrl.config.nodes}
                    missing = [nid for nid in http_ids if nid not in by_id]
                    if missing:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"unknown node(s): {', '.join(missing)}"})
                        return
                    http_targets = [by_id[nid] for nid in http_ids]
                prev_http = [(n, n.legacy_http) for n in http_targets]
                changed_ids, skipped_ids = set_http_fallback(http_targets, allow_http)
                if changed_ids:

                    def _rb_http() -> None:
                        for n_prev, was_http in prev_http:
                            n_prev.legacy_http = was_http

                    if not self._save_config_or_rollback(_rb_http):
                        return
                require_tls_now = ctrl.config.network.require_worker_tls
                http_infos = {n.id: _worker_tls_info(n, require_tls_now) for n in http_targets}
            http_resp: dict[str, Any] = {
                "legacy_http": allow_http,
                "changed": changed_ids,
                "skipped_pinned": skipped_ids,
                "now_refused": [nid for nid, i in http_infos.items() if i["mode"] == MODE_UNPINNED],
                "nodes": http_infos,
            }
            if allow_http and changed_ids:
                http_resp["warning"] = (
                    "Commands, job output and deploy env (including generated app passwords) sent to "
                    f"{', '.join(changed_ids)} are readable by anyone on the same Wi-Fi. Pin them as soon as possible."
                    + (
                        " network.require_worker_tls is on, so their workers refuse plain HTTP anyway until pinned."
                        if require_tls_now
                        else ""
                    )
                )
            self._send_json(HTTPStatus.OK, http_resp)

        elif path == "/api/settings":
            with ctrl.config_lock:
                cur_s = ctrl.config.safety

                def _set_val(k: str, fallback: Any) -> Any:
                    v = body.get(k)
                    return fallback if v is None else v

                try:
                    raw_max_t = _set_val("max_temp_c", cur_s.max_temp_c)
                    raw_pause_t = body.get("pause_running_at_c")
                    eff_pause_t = (
                        raw_pause_t
                        if raw_pause_t is not None
                        else max(float(cur_s.pause_running_at_c), float(raw_max_t))
                    )
                    updated = SafetyConfig.from_dict(
                        {
                            "max_temp_c": raw_max_t,
                            "resume_temp_c": _set_val("resume_temp_c", cur_s.resume_temp_c),
                            "pause_running_at_c": eff_pause_t,
                            "min_free_ram_mb": _set_val("min_free_ram_mb", cur_s.min_free_ram_mb),
                            "battery_low_pct": _set_val("battery_low_pct", cur_s.battery_low_pct),
                            "battery_high_pct": _set_val("battery_high_pct", cur_s.battery_high_pct),
                            "battery_poll_sec": cur_s.battery_poll_sec,
                            "webhook_cooldown_sec": cur_s.webhook_cooldown_sec,
                            "battery_webhook_url": _set_val("battery_webhook_url", cur_s.battery_webhook_url),
                        }
                    )
                except (ValueError, TypeError, OverflowError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                if updated.battery_webhook_url and is_webhook_target_unsafe(updated.battery_webhook_url):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "webhook URL blocked by SSRF guard (link-local, cloud metadata, unspecified, or multicast targets are disallowed)"},
                    )
                    return
                ctrl.config.safety = updated

                def _rb_safety() -> None:
                    ctrl.config.safety = cur_s

                if not self._save_config_or_rollback(_rb_safety):
                    return
            pushed = ctrl.push_config_to_all()
            self._send_json(HTTPStatus.OK, {"saved": True, "pushed": pushed})

        elif path == "/api/settings/test-webhook":
            with ctrl.config_lock:
                fallback_webhook = ctrl.config.safety.battery_webhook_url
            url = str(body.get("battery_webhook_url") or fallback_webhook).strip()
            try:
                p_url = urllib.parse.urlsplit(url)
                p_port = p_url.port
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "enter a valid http:// or https:// webhook URL"})
                return
            if (
                not url
                or len(url) > 1024
                or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url)
                or p_url.scheme.lower() not in {"http", "https"}
                or not p_url.hostname
                or (p_port is not None and not (1 <= p_port <= 65535))
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "enter a valid http:// or https:// webhook URL"})
                return
            if is_webhook_target_unsafe(url):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "webhook URL blocked by SSRF guard (link-local, cloud metadata, unspecified, or multicast targets are disallowed)"},
                )
                return
            test_payload = {
                "event": "test",
                "node_id": "master",
                "message": "PhoneCluster test battery/thermal webhook notification.",
                "timestamp": int(time.time()),
            }
            req = urllib.request.Request(
                url,
                data=safe_json_dumps(test_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with _WEBHOOK_OPENER.open(req, timeout=5.0) as resp:
                    resp.read(1024)
                    self._send_json(HTTPStatus.OK, {"delivered": True, "http_status": resp.status})
            except urllib.error.HTTPError as exc:
                code = exc.code
                try:
                    exc.close()
                except OSError:
                    pass
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"webhook returned HTTP {code}"})
            except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})

        elif path == "/api/usb-hub/setup":
            mode = str(body.get("mode") or "auto").strip().lower()
            if mode not in {"auto", "adb", "rndis"}:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "mode must be 'auto', 'adb', or 'rndis'"})
                return
            try:
                auto_detect = self._parse_bool_arg(body, "auto_detect", True)
                peer_mesh = self._parse_bool_arg(body, "peer_mesh", True)
                start_wd = self._parse_bool_arg(body, "start_watchdog", True)
                nat_wan = self._parse_bool_arg(body, "nat_wan", False)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            topo = detect_usb_hub_topology()
            if mode == "auto":
                mode = str(topo.get("recommended_mode") or "adb")
            if mode == "adb":
                ready_adb = [d for d in topo.get("adb_devices") or [] if d.get("state") == "device"]
                if not ready_adb:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No authorized ADB phones found on USB hub."})
                    return
                if auto_detect:
                    enriched = []
                    for dev in ready_adb:
                        prof = probe_adb_device_profile(dev["serial"])
                        item = dict(dev)
                        if prof.get("os_env") != "unknown":
                            item["os_env"] = prof["os_env"]
                            item["remote_ssh_port"] = prof["remote_ssh_port"]
                        if prof.get("ssh_user"):
                            item["ssh_user"] = prof["ssh_user"]
                        enriched.append(item)
                    ready_adb = enriched
                with ctrl.config_lock:
                    try:
                        plan = plan_adb_usb_hub(
                            ready_adb,
                            gateway_port=int(ctrl.config.gateway.port or 8888),
                            enable_gateway_reverse=bool(ctrl.config.gateway.enabled),
                            enable_peer_mesh=peer_mesh,
                            existing_nodes=ctrl.config.nodes,
                            quarantined_nodes=ctrl.config.gateway.quarantined_nodes,
                        )
                    except ValueError as exc:
                        self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                        return
                apply_res = apply_adb_usb_hub(plan)
                if not apply_res.get("ok"):
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": "ADB tunnel setup failed", "plan": plan, "apply": apply_res})
                    return
                with ctrl.config_lock:
                    prev_nodes = copy.deepcopy(ctrl.config.nodes)
                    prev_allowed = list(ctrl.config.network.allowed_master_ips)

                    def _rb_usb_adb() -> None:
                        ctrl.config.nodes = prev_nodes
                        ctrl.config.network.allowed_master_ips = prev_allowed

                    try:
                        updated = sync_usb_hub_into_config(ctrl.config, plan)
                    except ValueError as exc:
                        _rb_usb_adb()
                        self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                        return
                    if not self._save_config_or_rollback(_rb_usb_adb):
                        return
                wd_state = self.server.start_usb_watchdog() if start_wd else self.server.usb_watchdog_status()
                self._send_json(
                    HTTPStatus.OK,
                    {"mode": "adb", "plan": plan, "apply": apply_res, "updated_nodes": updated, "watchdog": wd_state},
                )
            else:
                try:
                    prefix = validate_subnet_prefix(str(body.get("subnet_prefix") or DEFAULT_USB_SUBNET_PREFIX))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                ifaces = list(topo.get("usb_net_interfaces") or [])
                if not ifaces:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No USB-Ethernet / RNDIS phone gadgets detected."})
                    return
                with ctrl.config_lock:
                    prev_nodes = copy.deepcopy(ctrl.config.nodes)
                    prev_allowed = list(ctrl.config.network.allowed_master_ips)
                    gw_port = int(ctrl.config.gateway.port or 8888)

                    def _rb_usb_rndis() -> None:
                        ctrl.config.nodes = prev_nodes
                        ctrl.config.network.allowed_master_ips = prev_allowed

                    try:
                        plan = plan_rndis_usb_hub(ifaces, subnet_prefix=prefix, existing_nodes=ctrl.config.nodes)
                        updated = sync_usb_hub_into_config(ctrl.config, plan)
                    except ValueError as exc:
                        _rb_usb_rndis()
                        self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                        return
                    if not self._save_config_or_rollback(_rb_usb_rndis):
                        return
                cmds = build_rndis_router_commands(plan, nat_wan=nat_wan, gateway_port=gw_port)
                self._send_json(
                    HTTPStatus.OK,
                    {"mode": "rndis", "plan": plan, "commands": cmds, "updated_nodes": updated, "watchdog": self.server.usb_watchdog_status()},
                )

        elif path == "/api/usb-hub/verify":
            report = verify_usb_hub_connectivity(ctrl)
            self._send_json(HTTPStatus.OK, report)

        elif path == "/api/usb-hub/watchdog":
            try:
                enabled = self._parse_bool_arg(body, "enabled", True)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            if enabled:
                raw_iv = body.get("interval_sec")
                if raw_iv is None:
                    iv = 5.0
                else:
                    try:
                        if isinstance(raw_iv, bool):
                            raise ValueError("interval_sec must be a number, not boolean")
                        iv = float(raw_iv)
                        if not math.isfinite(iv) or not (2.0 <= iv <= 300.0):
                            raise ValueError("interval_sec must be between 2 and 300")
                    except (TypeError, ValueError, OverflowError) as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return
                wd = self.server.start_usb_watchdog(interval_sec=iv)
            else:
                wd = self.server.stop_usb_watchdog()
            self._send_json(HTTPStatus.OK, {"watchdog": wd})

        elif path == "/api/transport/config":
            with ctrl.config_lock:
                cur = ctrl.config.transport
                merged = {
                    "mode": body.get("mode", cur.mode),
                    "probe_interval_sec": body.get("probe_interval_sec", cur.probe_interval_sec),
                    "failover_threshold": body.get("failover_threshold", cur.failover_threshold),
                    "recovery_threshold": body.get("recovery_threshold", cur.recovery_threshold),
                    "probe_timeout_sec": body.get("probe_timeout_sec", cur.probe_timeout_sec),
                    "auto_failover": body.get("auto_failover", cur.auto_failover),
                    "auto_recover": body.get("auto_recover", cur.auto_recover),
                }
            try:
                new_tcfg = TransportConfig.from_dict(merged)
            except (TypeError, ValueError, OverflowError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            with ctrl.config_lock:
                prev_tcfg = copy.deepcopy(ctrl.config.transport)
                mode_changed = prev_tcfg.mode != new_tcfg.mode
                ctrl.config.transport = new_tcfg

                def _rb_tr() -> None:
                    ctrl.config.transport = prev_tcfg

                if not self._save_config_or_rollback(_rb_tr):
                    return
            if mode_changed:
                t_stat = ctrl.transport.apply_mode(new_tcfg.mode)
            else:
                ctrl.transport.sync_nodes()
                t_stat = ctrl.transport.status()
            self._send_json(HTTPStatus.OK, {"transport": t_stat})

        elif path == "/api/transport/probe":
            raw_nid = body.get("node_id")
            if raw_nid is not None and not isinstance(raw_nid, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "node_id must be a string"})
                return
            nid = (raw_nid or "").strip()
            if nid:
                try:
                    node_stat = ctrl.transport.probe_node(nid)
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                self.server.invalidate_live()
                self._send_json(HTTPStatus.OK, {"node": node_stat, "transport": ctrl.transport.status()})
            else:
                t_stat = ctrl.transport.probe_all()
                self.server.invalidate_live()
                self._send_json(HTTPStatus.OK, {"transport": t_stat})

        elif path == "/api/transport/failover":
            action = str(body.get("action") or "").strip().lower()
            raw_nid = body.get("node_id")
            if raw_nid is not None and not isinstance(raw_nid, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "node_id must be a string"})
                return
            nid = (raw_nid or "").strip()
            if action == "recover":
                try:
                    t_stat = ctrl.transport.trigger_recovery(nid or None)
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                self.server.invalidate_live()
                self._send_json(HTTPStatus.OK, {"transport": t_stat})
                return
            if not nid:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing node_id"})
                return
            raw_plane = body.get("plane")
            if not isinstance(raw_plane, str) or raw_plane.strip().lower() not in {"usb", "wifi", "auto"}:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "plane must be 'usb', 'wifi', or 'auto'"})
                return
            try:
                node_stat = ctrl.transport.force_failover(nid, raw_plane.strip().lower())
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK, {"node": node_stat, "transport": ctrl.transport.status()})

        elif path == "/api/config/reload":
            if self.server.config_path is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Dashboard has no backing config_path to reload."})
                return
            try:
                fresh_cfg = load_config(self.server.config_path)
            except (OSError, ValueError, TypeError, KeyError, OverflowError) as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Failed to reload config: {exc}"})
                return
            with ctrl.config_lock:
                ctrl.config = fresh_cfg
                ctrl.apps.invalidate_inventory()
                with self.server.pairing_manager._lock:
                    self.server.pairing_manager.config = fresh_cfg
                self.server.gateway_manager.config = fresh_cfg
                gw_ok, gw_msg = self.server.gateway_manager.sync_with_config()
                if fresh_cfg.gateway.enabled:
                    ctrl.gateway_port_override = self.server.gateway_manager.bound_port if gw_ok else -1
                else:
                    ctrl.gateway_port_override = None
                node_count = len(fresh_cfg.nodes)
                cluster_name = fresh_cfg.cluster_name
            ctrl.transport.sync_nodes()
            self.server.ingress_manager.stop_all()
            self.server.ingress_manager.start_configured_routes()
            self.server.invalidate_live()
            self._send_json(
                HTTPStatus.OK,
                {
                    "reloaded": True,
                    "cluster_name": cluster_name,
                    "node_count": node_count,
                    "gateway_ok": gw_ok,
                    "gateway_msg": gw_msg,
                },
            )

        elif path == "/api/gateway/presets":
            preset_key = str(body.get("preset") or "").strip().lower()
            act = str(body.get("action") or "add").strip().lower()
            if preset_key not in GATEWAY_PRESETS:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"unknown gateway preset '{preset_key}'"})
                return
            if act not in {"add", "remove"}:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "action must be 'add' or 'remove'"})
                return
            preset_domains = [validate_domain_pattern(d) for d in GATEWAY_PRESETS[preset_key]["domains"]]
            with ctrl.config_lock:
                prev_domains = list(ctrl.config.gateway.allowed_domains)
                if act == "add":
                    merged = list(prev_domains)
                    for dom in preset_domains:
                        if dom not in merged:
                            merged.append(dom)
                    if len(merged) > MAX_GATEWAY_RULES:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"allowed_domains limit ({MAX_GATEWAY_RULES}) exceeded"})
                        return
                    ctrl.config.gateway.allowed_domains = merged
                else:
                    rm_set = set(preset_domains)
                    ctrl.config.gateway.allowed_domains = [d for d in prev_domains if d not in rm_set]

                def _rb_gw_preset() -> None:
                    ctrl.config.gateway.allowed_domains = prev_domains

                if not self._save_config_or_rollback(_rb_gw_preset):
                    return
                updated_domains = list(ctrl.config.gateway.allowed_domains)
            if self.server._config_reloader is not None:
                try:
                    self.server._config_reloader.sync_signature()
                except Exception:
                    pass
            self._send_json(
                HTTPStatus.OK,
                {"preset": preset_key, "action": act, "allowed_domains": updated_domains},
            )

        elif path == "/api/thermal":
            raw_nid = body.get("node_id")
            if raw_nid is not None and not isinstance(raw_nid, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "node_id must be a string"})
                return
            nid = (raw_nid or "").strip()
            try:
                clear_ov = self._parse_bool_arg(body, "clear_override", False)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            with ctrl.config_lock:
                if nid:
                    try:
                        node = ctrl.config.get_node(nid)
                    except KeyError as exc:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                        return
                    prev_ov = dict(node.thermal_override)
                    node_tags = {str(t).strip().lower() for t in (node.tags or [])}
                    node_has_battery = True
                    if node_tags & {"no-battery", "sbc", "batteryless"}:
                        node_has_battery = False
                    else:
                        # Check last cached live health for has_battery === False
                        cached_live = self.server.sampler.latest_snapshot() if hasattr(self.server, "sampler") else None
                        if isinstance(cached_live, dict):
                            for nd_info in (cached_live.get("summary") or {}).get("nodes") or []:
                                if isinstance(nd_info, dict) and nd_info.get("id") == node.id:
                                    if (nd_info.get("health") or {}).get("has_battery") is False:
                                        node_has_battery = False
                                    break
                        if node_has_battery and node.role == "master" and (
                            is_loopback_or_unspecified_host(node.host) or node.host == detect_local_ip()
                        ):
                            from .telemetry import detect_has_battery

                            if not detect_has_battery():
                                node_has_battery = False
                    try:
                        if clear_ov:
                            node.thermal_override = {}
                            eff = node.effective_thermal_policy(ctrl.config.safety)
                            clean_pol, lipo_warn = validate_thermal_policy(
                                eff["block_temp_c"], eff["resume_temp_c"], eff["pause_running_at_c"],
                                has_battery=node_has_battery,
                            )
                        else:
                            cur = node.effective_thermal_policy(ctrl.config.safety)
                            blk = cur["block_temp_c"] if body.get("block_temp_c") is None else body.get("block_temp_c")
                            res_t = cur["resume_temp_c"] if body.get("resume_temp_c") is None else body.get("resume_temp_c")
                            pau = cur["pause_running_at_c"] if body.get("pause_running_at_c") is None else body.get("pause_running_at_c")
                            clean_pol, lipo_warn = validate_thermal_policy(blk, res_t, pau, has_battery=node_has_battery)
                            node.thermal_override = {
                                "block_temp_c": clean_pol["block_temp_c"],
                                "resume_temp_c": clean_pol["resume_temp_c"],
                                "pause_running_at_c": clean_pol["pause_running_at_c"],
                            }
                    except (TypeError, ValueError) as exc:
                        node.thermal_override = prev_ov
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return

                    def _rb_th_node() -> None:
                        node.thermal_override = prev_ov

                    if not self._save_config_or_rollback(_rb_th_node):
                        return
                    target_ids: list[str] | None = [node.id]
                else:
                    cur_s = copy.deepcopy(ctrl.config.safety)
                    try:
                        blk = cur_s.max_temp_c if body.get("block_temp_c") is None else body.get("block_temp_c")
                        res_t = cur_s.resume_temp_c if body.get("resume_temp_c") is None else body.get("resume_temp_c")
                        pau = cur_s.pause_running_at_c if body.get("pause_running_at_c") is None else body.get("pause_running_at_c")
                        clean_pol, lipo_warn = validate_thermal_policy(blk, res_t, pau)
                        ctrl.config.safety.max_temp_c = clean_pol["block_temp_c"]
                        ctrl.config.safety.resume_temp_c = clean_pol["resume_temp_c"]
                        ctrl.config.safety.pause_running_at_c = clean_pol["pause_running_at_c"]
                    except (TypeError, ValueError) as exc:
                        ctrl.config.safety = cur_s
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return

                    def _rb_th_cluster() -> None:
                        ctrl.config.safety = cur_s

                    if not self._save_config_or_rollback(_rb_th_cluster):
                        return
                    target_ids = None
            pushed = ctrl.push_thermal_to_all(node_ids=target_ids)
            self._send_json(
                HTTPStatus.OK,
                {
                    "saved": True,
                    "scope": nid or "cluster",
                    "policy": clean_pol,
                    "warning": lipo_warn,
                    "pushed": pushed,
                },
            )

        elif path == "/api/apps/deploy":
            raw_name = body.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing app or stack 'name'"})
                return
            try:
                clean_name = validate_app_name(raw_name)
                expose_flag = self._parse_bool_arg(body, "expose", True)
                raw_tier = body.get("tier")
                tier_val = self._parse_int_arg(raw_tier) if raw_tier not in (None, "") else None
                if tier_val is not None and tier_val not in {1, 2, 3}:
                    raise ValueError("tier must be 1, 2, or 3")
            except (TypeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            raw_node = body.get("node_id")
            if raw_node is not None and not isinstance(raw_node, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "node_id must be a string"})
                return
            raw_env = body.get("env")
            if raw_env is not None and not isinstance(raw_env, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "env must be a JSON object"})
                return
            try:
                allow_from = validate_allow_from(body.get("allow_from"))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            def _save_if_disk() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            try:
                res = ctrl.apps.deploy(
                    clean_name,
                    target_node=(raw_node or "").strip() or None,
                    target_tier=tier_val,
                    env_overrides=raw_env or {},
                    allow_from=allow_from or None,
                    expose=expose_flag,
                    ingress_manager=self.server.ingress_manager,
                    save_config_fn=_save_if_disk,
                    start_ingress_listener=True,
                    config_path=self.server.config_path,
                )
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)

        elif path == "/api/apps/action":
            raw_name = body.get("name")
            raw_act = str(body.get("action") or "").strip().lower()
            raw_node = body.get("node_id")
            if not isinstance(raw_name, str) or not raw_name.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing service 'name'"})
                return
            if raw_act not in {"start", "stop", "restart", "remove"}:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "action must be start, stop, restart, or remove"})
                return
            if raw_node is not None and not isinstance(raw_node, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "node_id must be a string"})
                return
            try:
                clean_name = validate_app_name(raw_name)
                purge_data = self._parse_bool_arg(body, "purge_data", False)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            def _save_if_disk_rm() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            try:
                res = ctrl.apps.service_action(
                    clean_name,
                    raw_act,
                    node_id=(raw_node or "").strip() or None,
                    purge_data=purge_data,
                    ingress_manager=(self.server.ingress_manager if raw_act == "remove" else None),
                    save_config_fn=_save_if_disk_rm,
                    config_path=self.server.config_path,
                )
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)

        elif path == "/api/apps/credentials":
            raw_name = body.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing app 'name'"})
                return
            try:
                res = ctrl.apps.get_credentials(validate_app_name(raw_name))
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, res)

        elif path == "/api/apps/import":
            raw_profile = body.get("profile")
            if not isinstance(raw_profile, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing 'profile' JSON object"})
                return
            if len(json.dumps(raw_profile, ensure_ascii=False).encode("utf-8")) > MAX_PROFILE_BYTES:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {"valid": False, "error": f"Profile exceeds maximum allowed size ({MAX_PROFILE_BYTES} bytes)"},
                )
                return
            try:
                dry_run = self._parse_bool_arg(body, "dry_run", True)
                overwrite = self._parse_bool_arg(body, "overwrite", False)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            res = ctrl.apps.catalog.import_profile(raw_profile, overwrite=overwrite, dry_run=dry_run)
            status_code = HTTPStatus.OK if res.get("valid") else HTTPStatus.BAD_REQUEST
            self._send_json(status_code, res)

        elif path == "/api/apps/import-compose":
            from .compose_import import ComposeError, convert_compose_service, parse_compose

            raw_compose = body.get("compose")
            if not isinstance(raw_compose, str) or not raw_compose.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "missing non-empty 'compose' YAML/JSON string"})
                return
            if len(raw_compose.encode("utf-8")) > MAX_PROFILE_BYTES:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {"ok": False, "error": f"Compose file exceeds maximum allowed size ({MAX_PROFILE_BYTES} bytes)"},
                )
                return
            raw_service = body.get("service")
            raw_name = body.get("name")
            raw_cat = body.get("category")
            raw_desc = body.get("description")
            if any(v is not None and not isinstance(v, str) for v in (raw_service, raw_name, raw_cat, raw_desc)):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "service, name, category, and description must be strings"})
                return
            try:
                compose_data = parse_compose(raw_compose)
            except ComposeError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            service_names = sorted(str(k) for k in (compose_data.get("services") or {}).keys())
            try:
                res = convert_compose_service(
                    compose_data,
                    service=(raw_service or "").strip() or None,
                    name=(raw_name or "").strip() or None,
                    category=(raw_cat or "").strip() or DEFAULT_CATEGORY,
                    apps_dir=ctrl.apps.catalog.apps_dir,
                    description=(raw_desc or "").strip(),
                )
            except (ComposeError, ValueError) as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": str(exc), "services": service_names},
                )
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "name": res["name"],
                    "service": res["service"],
                    "services": service_names,
                    "profile": res["profile"],
                    "secrets": res["secrets"],
                    "pinned": res["pinned"],
                    "warnings": res["warnings"],
                    "notes": res["notes"],
                },
            )

        elif path in {"/api/apps/split-compose", "/api/apps/split-model"}:
            from .split_plans import PlanRefused

            def _save_after_split() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            def _deploy_split(name: str, **where: Any) -> dict[str, Any]:
                try:
                    return ctrl.apps.deploy(
                        name, ingress_manager=self.server.ingress_manager, save_config_fn=_save_after_split,
                        start_ingress_listener=True, config_path=self.server.config_path, **where)
                finally:
                    self.server.invalidate_live()

            try:
                answer = self.server.split_plans.handle(
                    path.rsplit("-", 1)[1], body, controller=ctrl, phones=self.server.polled_phones,
                    config_path=self.server.config_path, deploy=_deploy_split)
            except PlanRefused as exc:
                self._send_json(exc.status, {"ok": False, "error": str(exc), **exc.extra})
                return
            self._send_json(HTTPStatus.OK if answer["ok"] else HTTPStatus.BAD_GATEWAY, answer)

        elif path == "/api/apps/profile/delete":
            raw_name = body.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing custom profile 'name'"})
                return
            try:
                clean_name = validate_app_name(raw_name)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            deleted = ctrl.apps.catalog.delete_custom_profile(clean_name)
            if not deleted:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"custom profile '{clean_name}' not found", "deleted": False})
                return
            self._send_json(HTTPStatus.OK, {"deleted": True, "name": clean_name})

        elif path == "/api/ingress/expose":
            try:
                route = IngressRouteConfig.from_dict(
                    {
                        "listen_port": self._parse_int_arg(body.get("listen_port")),
                        "target_node": str(body.get("target_node") or "").strip(),
                        "target_port": self._parse_int_arg(body.get("target_port")),
                        "proto": str(body.get("proto") or "tcp").strip().lower(),
                        "bind_host": str(body.get("bind_host") or "0.0.0.0").strip(),
                        "app_name": str(body.get("app_name") or "").strip(),
                        "max_connections": self._parse_int_arg(body.get("max_connections"), 128),
                        "max_sessions": self._parse_int_arg(body.get("max_sessions"), 256),
                        "idle_timeout_sec": body.get("idle_timeout_sec", 60.0),
                        "enabled": self._parse_bool_arg(body, "enabled", True),
                        "tls": self._parse_bool_arg(body, "tls", False),
                        "allow_from": body.get("allow_from"),
                    }
                )
            except (TypeError, ValueError, OverflowError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            def _save_ing() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            try:
                info = self.server.ingress_manager.expose(route, start_listener=True, save_fn=_save_ing)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except ConfigConflictError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": f"{exc} Click 'Reload Config from Disk' or restart the dashboard."})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            except OSError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": f"Could not bind Master ingress port {route.listen_port}: {exc}"})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK, {"route": info})

        elif path == "/api/ingress/unexpose":
            try:
                listen_port = self._parse_int_arg(body.get("listen_port"))
                proto = str(body.get("proto") or "tcp").strip().lower()
                if proto not in {"tcp", "udp"}:
                    raise ValueError("proto must be 'tcp' or 'udp'")
            except (TypeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            def _save_uning() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            try:
                removed = self.server.ingress_manager.unexpose(listen_port, proto=proto, save_fn=_save_uning)
            except ConfigConflictError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": f"{exc} Click 'Reload Config from Disk' or restart the dashboard."})
                return
            if not removed:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"ingress route {proto.upper()}:{listen_port} not found"})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK, {"removed": True, "listen_port": listen_port, "proto": proto})

        elif path == "/api/autoupdate/probe-path":
            raw_p = body.get("path")
            if not isinstance(raw_p, str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"valid": False, "error": "path must be a string"})
                return
            role = str(body.get("role") or "master").strip().lower()
            if role not in {"master", "worker"}:
                self._send_json(HTTPStatus.BAD_REQUEST, {"valid": False, "error": "role must be 'master' or 'worker'"})
                return
            node_id = str(body.get("node_id") or "").strip()
            try:
                res = self.server.autoupdate_engine.vault.probe_location(raw_p, role=role, node_id=node_id)
            except (KeyError, ValueError, OSError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"valid": False, "error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, res)

        elif path == "/api/autoupdate/config":
            if not self._require_strict_dashboard_auth_lock():
                return
            try:
                saved = self.server.autoupdate_engine.update_config(body)
            except ConfigConflictError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": f"{exc} Click 'Reload Config from Disk' or restart the dashboard."})
                return
            except (KeyError, ValueError, TypeError, OSError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"saved": True, "auto_update": saved})

        elif path == "/api/autoupdate/backup":
            if not self._require_strict_dashboard_auth_lock():
                return
            app_name = str(body.get("app_name") or "").strip()
            node_id = str(body.get("node_id") or "").strip()
            try:
                nodes_filter = None
                if node_id:
                    with ctrl.config_lock:
                        nodes_filter = [ctrl.config.get_node(node_id)]
                rec = self.server.autoupdate_engine.vault.create_pre_update_snapshot(
                    from_ref="manual-backup",
                    to_ref=app_name or "all-profiles",
                    nodes=nodes_filter,
                    app_filter=validate_app_name(app_name) if app_name else "",
                )
            except (KeyError, ValueError, OSError, RuntimeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, rec)

        elif path == "/api/autoupdate/run":
            if not self._require_strict_dashboard_auth_lock():
                return
            try:
                dry_run = self._parse_bool_arg(body, "dry_run", False)
                force = self._parse_bool_arg(body, "force", False)
                skip_fetch = self._parse_bool_arg(body, "skip_fetch", False)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            target_ref = str(body.get("ref") or "").strip()
            try:
                res = self.server.autoupdate_engine.run(
                    trigger="api",
                    target_ref=target_ref,
                    dry_run=dry_run,
                    force=force,
                    skip_fetch=skip_fetch,
                )
            except (KeyError, ValueError, OSError, RuntimeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)

        elif path == "/api/autoupdate/rollback":
            if not self._require_strict_dashboard_auth_lock():
                return
            try:
                restore_state = self._parse_bool_arg(body, "restore_state", False)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            try:
                res = self.server.autoupdate_engine.rollback(
                    snapshot_id=str(body.get("snapshot_id") or "").strip(),
                    to_ref=str(body.get("to_ref") or "").strip(),
                    restore_state=restore_state,
                )
            except (KeyError, ValueError, OSError, RuntimeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)

        elif path == "/api/autoupdate/restore":
            if not self._require_strict_dashboard_auth_lock():
                return
            snap_id = str(body.get("snapshot_id") or "").strip()
            source = str(body.get("source") or "auto").strip().lower()
            if not snap_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing snapshot_id"})
                return
            try:
                restore_master = self._parse_bool_arg(body, "restore_master", True)
                restore_workers = self._parse_bool_arg(body, "restore_workers", True)
                res = self.server.autoupdate_engine.vault.restore_snapshot(
                    snap_id,
                    source=source,
                    restore_master=restore_master,
                    restore_workers=restore_workers,
                )
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except (ValueError, OSError, RuntimeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)

        elif path == "/api/autoupdate/unblock":
            if not self._require_strict_dashboard_auth_lock():
                return
            ref = str(body.get("ref") or "").strip()
            if not ref:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing ref"})
                return
            res = self.server.autoupdate_engine.unblock_ref(ref)
            self._send_json(HTTPStatus.OK, res)

        elif path == "/api/usb-hardening/watchdog/config":
            if not self._require_strict_dashboard_auth_lock():
                return
            with ctrl.config_lock:
                prev_wd = copy.deepcopy(ctrl.config.usb_watchdog)
                merged = prev_wd.to_dict()
                for key in (
                    "enabled",
                    "usb_fail_threshold",
                    "cooldown_sec",
                    "max_resets_per_hour",
                    "allow_uhubctl",
                    "poll_interval_sec",
                    "dual_plane_wifi_reconcile",
                ):
                    if key in body:
                        merged[key] = body[key]
                try:
                    new_wd = UsbWatchdogConfig.from_dict(merged)
                except (TypeError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                ctrl.config.usb_watchdog = new_wd

                def _rb_wd() -> None:
                    ctrl.config.usb_watchdog = prev_wd

                if not self._save_config_or_rollback(_rb_wd):
                    return
            if new_wd.enabled:
                self.server.usb_freeze_watchdog.start()
            else:
                self.server.usb_freeze_watchdog.stop()
            self._send_json(HTTPStatus.OK, {"saved": True, "usb_watchdog": new_wd.to_dict()})

        elif path == "/api/usb-hardening/watchdog/run":
            if not self._require_strict_dashboard_auth_lock():
                return
            events = self.server.usb_freeze_watchdog.run_once()
            self._send_json(HTTPStatus.OK, {"ok": True, "events": events, "watchdog": self.server.usb_freeze_watchdog.status()})

        elif path == "/api/alerts/config":
            if not self._require_strict_dashboard_auth_lock():
                return
            with ctrl.config_lock:
                prev_al = copy.deepcopy(ctrl.config.alerts)
                merged = prev_al.to_dict()
                for key in ("enabled", "cooldown_sec", "min_severity", "deadman_interval_sec"):
                    if key in body:
                        merged[key] = body[key]
                for key in ("telegram_chat_id",):
                    if key in body and isinstance(body[key], str):
                        merged[key] = body[key].strip()
                # Secret / redacted-URL fields: empty string or redacted '***' placeholder keeps saved value
                # unless `clear_<key>=true` is explicitly passed.
                for skey in (
                    "ntfy_url",
                    "ntfy_token",
                    "telegram_bot_token",
                    "discord_webhook_url",
                    "webhook_url",
                    "webhook_hmac_secret",
                    "deadman_ping_url",
                ):
                    if body.get(f"clear_{skey}") is True:
                        merged[skey] = ""
                    elif skey in body and isinstance(body[skey], str):
                        sval = body[skey].strip()
                        if sval and "***" not in sval:
                            merged[skey] = sval
                try:
                    new_al = AlertsConfig.from_dict(merged)
                    for attr, ch_name in (
                        ("ntfy_url", "ntfy"),
                        ("discord_webhook_url", "discord"),
                        ("webhook_url", "webhook"),
                        ("deadman_ping_url", "deadman"),
                    ):
                        u = getattr(new_al, attr, "")
                        if u:
                            validate_alert_url(u, channel=ch_name, config=ctrl.config)
                except (TypeError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                ctrl.config.alerts = new_al

                def _rb_al() -> None:
                    ctrl.config.alerts = prev_al

                if not self._save_config_or_rollback(_rb_al):
                    return
                redacted = redact_alerts_config(new_al)
            if new_al.enabled:
                ctrl.alerts.start()
            else:
                ctrl.alerts.stop()
            self._send_json(HTTPStatus.OK, {"saved": True, "alerts": redacted})

        elif path == "/api/alerts/test":
            if not self._require_strict_dashboard_auth_lock():
                return
            msg = str(body.get("message") or "").strip()[:400]
            res = ctrl.alerts.send_test_alert(message=msg)
            self._send_json(HTTPStatus.OK, res)

        elif path == "/api/nodes/cordon":
            if not self._require_strict_dashboard_auth_lock():
                return
            raw_nid = str(body.get("node_id") or body.get("id") or "").strip()
            if not raw_nid:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing node_id"})
                return
            try:
                want_cordon = self._parse_bool_arg(body, "cordoned", True)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            reason = str(body.get("reason") or "").strip()[:200]

            def _save_cordon() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            try:
                if want_cordon:
                    res = cordon_node(ctrl, raw_nid, reason=reason, save_config_fn=_save_cordon)
                else:
                    res = uncordon_node(ctrl, raw_nid, save_config_fn=_save_cordon)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except ConfigConflictError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": f"{exc} Click 'Reload Config from Disk' or restart the dashboard."})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK, res)

        elif path == "/api/nodes/drain":
            if not self._require_strict_dashboard_auth_lock():
                return
            raw_nid = str(body.get("node_id") or body.get("id") or "").strip()
            if not raw_nid:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing node_id"})
                return
            raw_target = str(body.get("target_node") or "").strip() or None
            try:
                dry_run = self._parse_bool_arg(body, "dry_run", False)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            def _save_drain() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            try:
                res = drain_node(
                    ctrl,
                    raw_nid,
                    target_node=raw_target,
                    dry_run=dry_run,
                    config_path=self.server.config_path,
                    ingress_manager=self.server.ingress_manager,
                    save_config_fn=_save_drain,
                )
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except ConfigConflictError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": f"{exc} Click 'Reload Config from Disk' or restart the dashboard."})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK, res)

        elif path == "/api/stack/plan":
            raw_stack = body.get("stack") if isinstance(body.get("stack"), dict) else body
            try:
                plan = plan_cluster_stack(ctrl, raw_stack, config_path=self.server.config_path)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, plan)

        elif path == "/api/stack/apply":
            if not self._require_strict_dashboard_auth_lock():
                return
            raw_stack = body.get("stack")
            if not isinstance(raw_stack, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing 'stack' JSON object"})
                return
            try:
                dry_run = self._parse_bool_arg(body, "dry_run", False)
                restore_latest = self._parse_bool_arg(body, "restore_latest_backup", False)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            def _save_stack() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            try:
                res = apply_cluster_stack(
                    ctrl,
                    raw_stack,
                    config_path=self.server.config_path,
                    ingress_manager=self.server.ingress_manager,
                    save_config_fn=_save_stack,
                    restore_latest_backup=restore_latest,
                    dry_run=dry_run,
                )
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)

        elif path == "/api/ingress/tls/init":
            if not self._require_strict_dashboard_auth_lock():
                return
            from .tls_ca import LocalCAError, init_local_cluster_ca

            raw_sans = body.get("extra_sans") or []
            if not isinstance(raw_sans, list) or len(raw_sans) > 32 or not all(isinstance(s, str) for s in raw_sans):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "extra_sans must be a list of up to 32 strings"})
                return
            try:
                force = self._parse_bool_arg(body, "force", False)
                with ctrl.config_lock:
                    cfg_snap = copy.deepcopy(ctrl.config)
                res = init_local_cluster_ca(
                    config=cfg_snap,
                    ca_dir=getattr(self.server.ingress_manager, "ca_dir", None),
                    extra_sans=[s.strip() for s in raw_sans if s.strip()],
                    force=force,
                )
                reloaded = self.server.ingress_manager.reload_tls_contexts()
                res["reloaded_routes"] = reloaded
            except (LocalCAError, ValueError, OSError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, res)

        elif path == "/api/ingress/tls/toggle":
            if not self._require_strict_dashboard_auth_lock():
                return
            try:
                listen_port = self._parse_int_arg(body.get("listen_port"))
                enabled = self._parse_bool_arg(body, "enabled", True)
                proto = str(body.get("proto") or "tcp").strip().lower()
            except (TypeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            def _save_tls_rt() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            try:
                info = self.server.ingress_manager.set_route_tls(
                    listen_port,
                    enabled=enabled,
                    proto=proto,
                    save_fn=_save_tls_rt,
                )
            except (KeyError, ValueError, OSError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK, {"route": info})

        elif path == "/api/tls/rotate":
            if not self._require_strict_dashboard_auth_lock():
                return
            from .tls_rotate import rotate_worker_tls

            node_id = str(body.get("node_id") or "").strip() or None
            try:
                rotate_all = self._parse_bool_arg(body, "rotate_all", node_id is None)
                dry_run = self._parse_bool_arg(body, "dry_run", False)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            def _save_rot() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            try:
                res = rotate_worker_tls(
                    ctrl,
                    node_id=node_id,
                    rotate_all=rotate_all,
                    dry_run=dry_run,
                    config_path=self.server.config_path,
                    save_config_fn=_save_rot,
                )
            except (KeyError, ValueError, OSError, RuntimeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK, res)

        elif path == "/api/ups/config":
            if not self._require_strict_dashboard_auth_lock():
                return
            from .ups_guard import UpsGuardConfig

            with ctrl.config_lock:
                known = UpsGuardConfig.__dataclass_fields__
                try:
                    parsed_cfg = UpsGuardConfig.merged(
                        getattr(ctrl.config, "ups_guard", None), {k: v for k, v in body.items() if k in known})
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                prev = dict(getattr(ctrl.config, "ups_guard", {}) or {})
                ctrl.config.ups_guard = parsed_cfg.to_dict()
                if self.server.config_path is not None:
                    try:
                        save_config(ctrl.config, self.server.config_path)
                    except (OSError, ConfigConflictError) as exc:
                        ctrl.config.ups_guard = prev
                        self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                        return
            self._send_json(HTTPStatus.OK, {"ok": True, "ups_guard": ctrl.ups_guard.status()})

        elif path == "/api/ups/resume":
            if not self._require_strict_dashboard_auth_lock():
                return
            done = ctrl.ups_guard.resume_now(ctrl.poll_health())
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK, {"ok": all(r["ok"] for r in done), "results": done})

        elif path == "/api/charge-loop/config":
            if not self._require_strict_dashboard_auth_lock():
                return
            from .charge_loop import ChargeLoopConfig

            with ctrl.config_lock:
                merged = dict(getattr(ctrl.config, "charge_loop", {}) or {})
                merged.update({k: v for k, v in body.items() if k in {
                    "enabled", "high_pct", "low_pct", "backend", "node_plugs", "min_toggle_interval_sec",
                }})
                try:
                    parsed_cfg = ChargeLoopConfig.from_dict(merged)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                prev = dict(getattr(ctrl.config, "charge_loop", {}) or {})
                ctrl.config.charge_loop = parsed_cfg.to_dict()
                if self.server.config_path is not None:
                    try:
                        save_config(ctrl.config, self.server.config_path)
                    except (OSError, ConfigConflictError) as exc:
                        ctrl.config.charge_loop = prev
                        self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                        return
            self._send_json(HTTPStatus.OK, {"ok": True, "charge_loop": ctrl.charge_loop.status()})

        elif path == "/api/charge-loop/toggle":
            if not self._require_strict_dashboard_auth_lock():
                return
            raw_nid = str(body.get("node_id") or "").strip()
            if not raw_nid:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "node_id is required"})
                return
            try:
                power_on = self._parse_bool_arg(body, "on", True)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            try:
                res = ctrl.charge_loop.set_manual_power(raw_nid, power_on)
            except (KeyError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, res)

        elif path == "/api/wan-failover/config":
            if not self._require_strict_dashboard_auth_lock():
                return
            from .wan_failover import WanFailoverConfig

            with ctrl.config_lock:
                merged = dict(getattr(ctrl.config, "wan_failover", {}) or {})
                merged.update({k: v for k, v in body.items() if k in {
                    "enabled", "sim_node_id", "probe_targets", "fail_threshold", "recover_threshold",
                    "probe_timeout_sec", "data_cap_mb", "fallback_metric", "allowed_cellular_services",
                }})
                try:
                    parsed_cfg = WanFailoverConfig.from_dict(merged)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                prev = dict(getattr(ctrl.config, "wan_failover", {}) or {})
                ctrl.config.wan_failover = parsed_cfg.to_dict()
                if self.server.config_path is not None:
                    try:
                        save_config(ctrl.config, self.server.config_path)
                    except (OSError, ConfigConflictError) as exc:
                        ctrl.config.wan_failover = prev
                        self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                        return
            self._send_json(HTTPStatus.OK, {"ok": True, "wan_failover": ctrl.wan_failover.status()})

        elif path in {"/api/backup/run", "/api/backup/verify", "/api/failover/restore", "/api/apps/upgrade", "/api/apps/rollback"}:
            self._handle_reliability_action(path, body)

        elif path == "/api/failover/reconcile":
            self._handle_reconcile(body)

        elif path in {"/api/backup/offsite/push", "/api/backup/offsite/test"}:
            self._handle_offsite_action(path, body)

        elif path in {"/api/serial-bridges/add", "/api/serial-bridges/remove"}:
            # Sharing a radio opens a TCP port to it, so this needs dashboard login like other risky changes.
            if not self._require_strict_dashboard_auth_lock():
                return
            from . import serial_bridge as sb

            try:
                if path.endswith("/add"):
                    spec = {k: body.get(k) for k in ("name", "device", "port", "baud", "rtscts", "allow") if k in body}
                    saved = sb.add_bridge(spec)
                    self._send_json(HTTPStatus.OK, {"ok": True, "bridge": saved.__dict__})
                else:
                    sb.remove_bridge(sb.validate_name(body.get("name")))
                    self._send_json(HTTPStatus.OK, {"ok": True})
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": exc.args[0] if exc.args else str(exc)})
            except (ValueError, TypeError, OSError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

        elif path == "/api/nodes/no-battery":
            if not self._require_strict_dashboard_auth_lock():
                return
            from .battery_guard import set_no_battery

            raw_nid = str(body.get("node_id") or "").strip()
            want = body.get("no_battery")
            if not raw_nid or not isinstance(want, bool):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "node_id and no_battery (true/false) are required"})
                return

            def _save_nb() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)

            try:
                res = set_no_battery(ctrl, raw_nid, want, save_config_fn=_save_nb)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": exc.args[0] if exc.args else str(exc)})
                return
            except (ValueError, OSError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self.server.invalidate_live()
            self._send_json(HTTPStatus.OK, res)

        elif path in {"/api/notify-phone/setup", "/api/notify-phone/test"}:
            if not self._require_strict_dashboard_auth_lock():
                return
            from . import notify_phone as npm

            if path.endswith("/test"):
                ok, detail = npm.test_delivered(ctrl.alerts.send_test_alert(message="PhoneCluster can reach your phone."))
                self._send_json(HTTPStatus.OK, {"ok": ok, "detail": detail[:300]})
                return
            with ctrl.config_lock:
                prev_al = copy.deepcopy(ctrl.config.alerts)
                try:
                    url = npm.plan(ctrl.config, server=body.get("server"), new=bool(body.get("new_topic")))
                    new_al = npm.apply(ctrl.config, url)
                    validate_alert_url(new_al.ntfy_url, channel="ntfy", config=ctrl.config)
                except (TypeError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                ctrl.config.alerts = new_al

                def _rb_np() -> None:
                    ctrl.config.alerts = prev_al

                if not self._save_config_or_rollback(_rb_np):
                    return
            ctrl.alerts.start()
            self._send_json(HTTPStatus.OK, self._notify_phone_view())

        elif path == "/api/setup/backups-on":
            if not self._require_strict_dashboard_auth_lock():
                return
            from .setup_checklist import turn_on_backups

            if turn_on_backups(self.server.controller, self._save_config_or_rollback):
                self._send_json(HTTPStatus.OK, {"ok": True, "backups": dict(self.server.controller.config.backups)})

        elif path in {"/api/remote-access/add", "/api/remote-access/remove"}:
            # A new device key lets someone into the network from outside: dashboard login only.
            if not self._require_strict_dashboard_auth_lock():
                return
            from . import remote_access as ra
            from .qr import encode as qr_encode
            from .qr import to_svg

            try:
                if path.endswith("/add"):
                    device, private, state = ra.add_device(str(body.get("name") or ""))
                    with self.server.controller.config_lock:
                        cfg_snap = self.server.controller.config
                    from .net_config import wireguard_firewall

                    conf = ra.client_config(state, device, private, dashboard_port=int(cfg_snap.dashboard_port or 8080),
                                            exposed=wireguard_firewall(cfg_snap, table=ra.NFT_TABLE)["ingress"])
                    public = {k: device[k] for k in ("name", "ip", "created")}
                    self._send_json(HTTPStatus.OK, {"ok": True, "device": public, "config": conf,
                                                    "qr_svg": to_svg(qr_encode(ra.qr_payload(conf)))})
                else:
                    ra.remove_device(str(body.get("name") or ""))
                    self._send_json(HTTPStatus.OK, {"ok": True})
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": exc.args[0] if exc.args else str(exc)})
            except (ValueError, TypeError, OSError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

        elif path == "/api/cron/trigger":
            if not self._require_strict_dashboard_auth_lock():
                return
            job_id = str(body.get("job_id") or "").strip()
            if not job_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "job_id is required"})
                return
            try:
                res = ctrl.cron.trigger_builtin_job(job_id)
            except (KeyError, ValueError, PermissionError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, res)

        elif path == "/api/cron/pause":
            if not self._require_strict_dashboard_auth_lock():
                return
            job_id = str(body.get("job_id") or "").strip()
            if not job_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "job_id is required"})
                return
            try:
                paused = self._parse_bool_arg(body, "paused", True)
                res = ctrl.cron.set_job_paused(job_id, paused, allow_command_jobs=False)
            except (KeyError, ValueError, PermissionError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "job": res})

        elif path == "/api/ingress/hostname/register":
            if not self._require_strict_dashboard_auth_lock():
                return
            def _save_hroute() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)
            try:
                out = self.server.ingress_manager.register_hostname_route(body, save_fn=_save_hroute)
            except (ValueError, KeyError, OSError, ConfigConflictError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, out)

        elif path == "/api/ingress/hostname/remove":
            if not self._require_strict_dashboard_auth_lock():
                return
            hostname = str(body.get("hostname") or "").strip()
            if not hostname:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "hostname is required"})
                return
            def _save_hrm() -> None:
                if self.server.config_path is not None:
                    save_config(ctrl.config, self.server.config_path)
            try:
                removed = self.server.ingress_manager.unregister_hostname_route(hostname, save_fn=_save_hrm)
            except (ValueError, OSError, ConfigConflictError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "removed": removed, "hostname": hostname})


def _collect_live(controller: MasterController) -> dict[str, Any]:
    if callable(getattr(controller, "cluster_summary_and_jobs", None)):
        summary, jobs = controller.cluster_summary_and_jobs()
        summary = _attach_worker_tls(controller, summary)
    else:
        summary = _cluster_summary_with_tls(controller)
        jobs = controller.get_all_jobs()
    return {
        "summary": summary,
        "jobs": jobs,
        "history": controller.metrics_history.snapshot(),
    }


def _start_background_sampler(
    server: DashboardHTTPServer,
    stop_event: threading.Event,
    interval_sec: float = LIVE_SAMPLE_SEC,
) -> threading.Thread:
    """Share one fleet sample across dashboard viewers.

    To stop it, set `stop_event` and then `server._live_refresh_event`, which wakes it.
    """
    server.sample_live_in_background = True
    def _loop() -> None:
        while True:
            server._live_refresh_event.clear()
            if stop_event.is_set():  # checked after the clear, so a stop cannot be missed
                break
            delay = interval_sec
            try:
                server.maybe_reload_config()
                with server._live_sample_lock:
                    cfg_sig = server._live_config_sig()
                    with server._live_state_lock:
                        start_inv = server._live_invalidation_gen
                    live = _collect_live(server.controller)
                    committed = server._commit_live_sample(
                        live, started_invalidation_gen=start_inv, cfg_sig=cfg_sig
                    )
                    if not committed:
                        server._live_refresh_event.set()
                delay = server.next_sample_delay(live, interval_sec)
            except Exception:
                LOG.exception("Dashboard live sampling failed")
            server._live_refresh_event.wait(delay)

    t = threading.Thread(target=_loop, name="metrics-sampler", daemon=True)
    t.start()
    return t


def serve_dashboard(
    bind_host: str,
    port: int,
    controller: MasterController,
    config_path: Path | None = None,
    enable_usb_watchdog: bool = True,
    enable_transport_prober: bool = True,
    force_require_auth: bool = False,
) -> None:
    """Start the Master Phone's accessible btop Web Control Center."""
    server = DashboardHTTPServer(
        (bind_host, port),
        controller,
        config_path=config_path,
        enable_usb_watchdog=enable_usb_watchdog,
        enable_transport_prober=enable_transport_prober,
        force_require_auth=force_require_auth,
    )
    stop_event = threading.Event()
    if config_path is not None:
        # This process is the Master daemon: let it run backup schedules and automatic failover.
        controller.failover._config_path = Path(config_path)
        controller.app_backups._config_path = Path(config_path)
        controller.reliability_daemon = True
    _start_background_sampler(server, stop_event)

    sigterm_event = threading.Event()
    watcher_stop = threading.Event()

    def _sigterm_watcher() -> None:
        sigterm_event.wait()
        if not watcher_stop.is_set():
            LOG.info("Received SIGTERM; shutting down Master Dashboard...")
            stop_event.set()
            server._live_refresh_event.set()
            server._shutdown_event.set()
            server.shutdown()

    threading.Thread(target=_sigterm_watcher, name="dashboard-sigterm", daemon=True).start()

    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        sigterm_event.set()

    prev_sigterm: Any = None
    sigterm_installed = False
    try:
        prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
        sigterm_installed = True
    except ValueError:
        pass  # Not on main thread

    lan_ip = detect_local_ip()
    actual_port = server.server_address[1]
    print(f"PhoneCluster Web Control Center -> http://{format_host_port(lan_ip, actual_port)}")
    if server.login_required():
        print("Dashboard login is ON: log in with the token from `pc dashboard-login show`.")
    else:
        print("Dashboard login is OFF: status is visible on your network (turn it on: pc dashboard-login on).")
        print("Changes in the web UI need the token from `pc dashboard-login show`.")
    print("Press Ctrl+C to stop.")
    LOG.info(
        "PhoneCluster Web Control Center listening on http://%s (LAN: http://%s)",
        format_host_port(bind_host, actual_port),
        format_host_port(lan_ip, actual_port),
    )
    try:
        # `shutdown()` wakes the wait on Linux. Elsewhere a short wait notices it.
        server.serve_forever(poll_interval=60.0 if sys.platform.startswith("linux") else 0.5)
    except KeyboardInterrupt:
        pass
    finally:
        if sigterm_installed:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except ValueError:
                pass
        watcher_stop.set()
        sigterm_event.set()  # lets the watcher thread end
        stop_event.set()
        server._live_refresh_event.set()
        server._shutdown_event.set()
        server.server_close()
