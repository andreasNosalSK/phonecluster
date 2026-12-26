"""Socket-Isolated, Lock-Aware, Rate-Limited USB Freeze Watchdog for PhoneCluster.

Zero external dependencies (Python 3.9+ stdlib only). Integrates cleanly with
`TransportManager` and `AutoUpdateEngine`:
- Defers immediately while `.phonecluster/update.lock` is held (auto-update,
  rollback, or Profile Vault backup in progress).
- Distinguishes physically absent devices (`device_absent`) from wedged USB links
  by inspecting `/sys/bus/usb/devices/` for the node's enrolled serial.
- Enforces `usb_fail_threshold`, per-node `cooldown_sec`, and `max_resets_per_hour`.
- Zero `sudo` (compatible with `NoNewPrivileges=yes`): communicates over a
  `0660` Unix domain socket (`/run/phonecluster/usb-recover.sock`) authenticated
  via `SO_PEERCRED` to the root-owned `phonecluster-usb-recover.py` helper.
- Mode-aware 3-stage escalation (`adb` vs Layer-3 `/30`) with Pi-safe `uhubctl`
  checks that refuse power cuts to batteryless phones, ganged hubs or hubs
  sharing Ethernet/mounted disks.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import socket
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .config import ClusterConfig, NodeConfig, UsbWatchdogConfig
from .state_vault import _atomic_write_bytes, ensure_secure_dir, is_update_lock_held
from .usb_hardening import (
    HOST_ETH_USB_DRIVERS,
    PROC_MOUNTS_PATH,
    SYS_BUS_USB_DIR,
    _mounted_usb_storage_mountpoints,
    find_usb_device_by_serial,
    inspect_sysfs_usb_devices,
    node_pinned_iface,
    node_usb_mode,
    node_usb_serial,
    node_usb_subnet_info,
    reconcile_phone_ip_via_wifi,
    validate_usb_pin_serial,
)
from .usbhub import apply_adb_usb_hub, list_adb_devices, plan_adb_usb_hub

LOG = logging.getLogger("phonecluster.usb_watchdog")

MAX_WATCHDOG_EVENTS = 100
# Outcomes that say "still waiting". They come back on every round for as long as the reason lasts (an
# unplugged phone: for days), so a repeat refreshes the event in memory instead of adding and saving one.
_WAITING_ACTIONS = frozenset({"device_absent", "deferred_update_lock", "rate_limited_hourly"})
MAX_SOCKET_RESP_BYTES = 16384
_HUB_LOC_RE = re.compile(r"^[0-9]+(?:-[0-9]+(?:\.[0-9]+)*)?$")

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]
SocketCallFn = Callable[[str, dict[str, Any], float], dict[str, Any]]


# ---------------------------------------------------------------------------
# Pi-Safe `uhubctl` Safety Verifier (Hard-Refuses Ganged Hubs & Shared NIC/Disks)
# ---------------------------------------------------------------------------

def _parent_hub_bus_port(bus_port: str) -> tuple[str, int]:
    """Split a sysfs USB bus-port path (e.g. `1-1.2.3`) into `(parent_hub='1-1.2', port=3)`."""
    clean = str(bus_port or "").strip()
    if "." in clean:
        parent, port_s = clean.rsplit(".", 1)
        if port_s.isdigit():
            return parent, int(port_s)
    if "-" in clean:
        bus, port_s = clean.split("-", 1)
        if bus.isdigit() and port_s.isdigit():
            return bus, int(port_s)
    return "", 0


def _shares_hub_prefix(dev_bus_port: str, hub_loc: str) -> bool:
    """Return True if `dev_bus_port` is attached downstream of `hub_loc`."""
    if not hub_loc or not dev_bus_port:
        return False
    if "-" in hub_loc:
        return dev_bus_port == hub_loc or dev_bus_port.startswith(f"{hub_loc}.")
    return dev_bus_port.startswith(f"{hub_loc}-")


def usb_power_cut_refusal(cfg: ClusterConfig, node: NodeConfig) -> str:
    """Keep the supply on even if another node ID points to the same USB device."""
    serial = node_usb_serial(node)
    if node.no_battery or any(
        other.no_battery and node_usb_serial(other) == serial for other in cfg.nodes
    ):
        return "USB power must stay on for a phone configured without a battery (no_battery=true)."
    return ""


def verify_uhubctl_safety(
    serial: str,
    *,
    sys_bus_usb: Path = SYS_BUS_USB_DIR,
    proc_mounts: Path = PROC_MOUNTS_PATH,
    sys_block_dir: Path = Path("/sys/block"),
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Verify Stage 3 `uhubctl` power cycling is physically safe for `serial`.

    Hard-refuses if:
    1. Device serial is not present in sysfs or parent hub/port cannot be determined.
    2. `uhubctl` / `lsusb` reports a ganged-power hub or cannot prove **per-port** power switching.
    3. ANY device sharing the target hub is a host Ethernet adapter (`smsc95xx`/`lan78xx`/`r8152`,
       critical on Raspberry Pi 3B!) OR a mounted USB root/backup storage disk.
    """
    clean_ser = validate_usb_pin_serial(serial)
    dev = find_usb_device_by_serial(clean_ser, sys_bus_usb=sys_bus_usb)
    if dev is None:
        return {"safe": False, "reason": f"USB device serial '{clean_ser}' is not present in sysfs"}

    hub_loc, port_num = _parent_hub_bus_port(str(dev.get("bus_port") or ""))
    if not hub_loc or port_num <= 0 or not _HUB_LOC_RE.fullmatch(hub_loc):
        return {"safe": False, "reason": f"Cannot determine parent hub/port for '{dev.get('bus_port')}'"}

    # Check every sibling on the same hub for host Ethernet adapters or mounted root/backup disks
    all_devs = inspect_sysfs_usb_devices(sys_bus_usb=sys_bus_usb)
    usb_mounts = _mounted_usb_storage_mountpoints(proc_mounts=proc_mounts, sys_block_dir=sys_block_dir)
    for sib in all_devs:
        sbp = str(sib.get("bus_port") or "")
        if not _shares_hub_prefix(sbp, hub_loc):
            continue
        sib_drvs = set(sib.get("drivers") or [])
        eth_hits = sorted(sib_drvs & HOST_ETH_USB_DRIVERS)
        if eth_hits:
            return {
                "safe": False,
                "hub_location": hub_loc,
                "port": port_num,
                "reason": (
                    f"Refused uhubctl on hub '{hub_loc}': shares USB hub with host Ethernet adapter "
                    f"({', '.join(eth_hits)} at {sbp}) — cycling would sever Master network connectivity."
                ),
            }
        if sbp in usb_mounts:
            mnts = ", ".join(usb_mounts[sbp])
            return {
                "safe": False,
                "hub_location": hub_loc,
                "port": port_num,
                "reason": (
                    f"Refused uhubctl on hub '{hub_loc}': shares USB hub with mounted storage/backup disk "
                    f"({sbp} mounted at {mnts})."
                ),
            }

    # Verify live per-port power switching capability via `uhubctl -l <hub_loc>` (never ganged!)
    runner = cmd_runner or subprocess.run
    if cmd_runner is None and not shutil.which("uhubctl"):
        return {
            "safe": False,
            "hub_location": hub_loc,
            "port": port_num,
            "reason": "uhubctl binary is not installed",
        }
    try:
        res = runner(
            ["uhubctl", "-l", hub_loc],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=6.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"safe": False, "hub_location": hub_loc, "port": port_num, "reason": f"uhubctl query failed: {exc}"}

    combined = f"{res.stdout}\n{res.stderr}".lower()
    if res.returncode != 0:
        return {
            "safe": False,
            "hub_location": hub_loc,
            "port": port_num,
            "reason": f"uhubctl could not inspect hub '{hub_loc}': {(res.stderr or res.stdout).strip()[:200]}",
        }
    if "ganged" in combined:
        return {
            "safe": False,
            "hub_location": hub_loc,
            "port": port_num,
            "reason": f"Refused uhubctl on hub '{hub_loc}': hub uses ganged power switching (would power-cycle ALL ports).",
        }
    if "per-port" not in combined and "individual" not in combined and "ppps" not in combined:
        # Also allow checking `lsusb -v` fallback if uhubctl output didn't print switching mode
        return {
            "safe": False,
            "hub_location": hub_loc,
            "port": port_num,
            "reason": f"Refused uhubctl on hub '{hub_loc}': could not confirm individual per-port power switching (PPPS).",
        }

    return {
        "safe": True,
        "hub_location": hub_loc,
        "port": port_num,
        "bus_port": dev["bus_port"],
        "reason": f"Verified per-port power switching on hub {hub_loc} port {port_num} with no shared NIC/disks.",
    }


# ---------------------------------------------------------------------------
# Zero-`sudo` Unix Socket Client & Systemd Unit Generator
# ---------------------------------------------------------------------------

def send_socket_recovery_request(
    socket_path: str,
    payload: dict[str, Any],
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """Send a bounded JSON recovery request to `/run/phonecluster/usb-recover.sock` (zero `sudo`)."""
    sp = Path(socket_path)
    if not sp.exists():
        return {
            "ok": False,
            "helper_missing": True,
            "error": f"Privileged USB recovery socket not available at {socket_path} (install phonecluster-usb-recover.socket).",
        }
    raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    if len(raw) > 4096:
        return {"ok": False, "error": "Recovery request exceeds 4096-byte bound"}

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(max(1.0, float(timeout_sec)))
        sock.connect(str(sp))
        sock.sendall(raw)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        chunks = bytearray()
        while len(chunks) < MAX_SOCKET_RESP_BYTES:
            part = sock.recv(4096)
            if not part:
                break
            chunks.extend(part)
        if not chunks:
            return {"ok": False, "error": "Empty response from USB recovery helper"}
        parsed = json.loads(chunks.decode("utf-8", errors="replace"))
        return parsed if isinstance(parsed, dict) else {"ok": False, "error": "Malformed helper response"}
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"USB recovery socket error: {exc}"}
    finally:
        try:
            sock.close()
        except OSError:
            pass


_UNIT_SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._@+/-]+$")


def _unit_safe_path(raw: str, field: str) -> str:
    """Absolute path with no whitespace/quotes/specifiers, safe to embed in a root systemd unit."""
    path = str(raw or "").strip()
    if not _UNIT_SAFE_PATH_RE.fullmatch(path) or ".." in path.split("/"):
        raise ValueError(f"{field} must be an absolute path of letters, digits, '._@+-/' only (got {raw!r})")
    return path


def generate_socket_helper_units(
    *,
    config_path: str = "/etc/phonecluster/cluster.json",
    helper_path: str = "/opt/phonecluster/scripts/phonecluster-usb-recover.py",
    package_root: str = "/opt/phonecluster",
    socket_path: str = "/run/phonecluster/usb-recover.sock",
    socket_group: str = "phonecluster",
) -> dict[str, str]:
    """Generate systemd `.socket` + `.service` units for zero-`sudo` `NoNewPrivileges=yes` USB recovery.

    The root service runs `python3 -I` on the helper from a root-owned install (`package_root`,
    e.g. the `.deb` in `/opt/phonecluster`); the helper refuses any tree a non-root user could edit.
    """
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", socket_group):
        raise ValueError(f"Invalid SocketGroup name: {socket_group!r}")
    config_path = _unit_safe_path(config_path, "config_path")
    helper_path = _unit_safe_path(helper_path, "helper_path")
    package_root = _unit_safe_path(package_root, "package_root")
    socket_path = _unit_safe_path(socket_path, "socket_path")
    socket_unit = f"""[Unit]
Description=PhoneCluster Privileged USB Recovery Socket (SO_PEERCRED Authenticated)

[Socket]
ListenStream={socket_path}
SocketMode=0660
SocketUser=root
SocketGroup={socket_group}
RuntimeDirectory=phonecluster
RuntimeDirectoryMode=0750
Accept=no

[Install]
WantedBy=sockets.target
"""
    service_unit = f"""[Unit]
Description=PhoneCluster Privileged USB Recovery Helper (Socket-Activated)
Requires=phonecluster-usb-recover.socket

[Service]
Type=simple
User=root
Restart=on-failure
RestartSec=2
ExecStart=/usr/bin/python3 -I {helper_path} --package-root {package_root} --config {config_path} --socket {socket_path} --allowed-group {socket_group}
PrivateTmp=yes
ProtectHome=read-only
RestrictAddressFamilies=AF_UNIX AF_NETLINK
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN CAP_DAC_READ_SEARCH
UMask=0077
"""
    return {
        "socket_unit_path": "/etc/systemd/system/phonecluster-usb-recover.socket",
        "service_unit_path": "/etc/systemd/system/phonecluster-usb-recover.service",
        "helper_install_path": helper_path,
        "package_root": package_root,
        "socket_unit": socket_unit,
        "service_unit": service_unit,
    }


# ---------------------------------------------------------------------------
# Opt-In, Lock-Aware, Rate-Limited USB Freeze Watchdog
# ---------------------------------------------------------------------------

class UsbFreezeWatchdog:
    """Rate-limited, lock-aware 3-stage USB recovery coordinator."""

    def __init__(
        self,
        controller: Any,
        *,
        state_dir: Path | None = None,
        sys_bus_usb: Path = SYS_BUS_USB_DIR,
        proc_mounts: Path = PROC_MOUNTS_PATH,
        sys_block_dir: Path = Path("/sys/block"),
        socket_call_fn: SocketCallFn | None = None,
        cmd_runner: CommandRunner | None = None,
        adb_reconcile_fn: Callable[[NodeConfig], dict[str, Any]] | None = None,
        wifi_reconcile_fn: Callable[[NodeConfig], dict[str, Any]] | None = None,
        is_node_intentionally_off: Callable[[str], bool] | None = None,
        adb_rndis_hook: Callable[[NodeConfig], dict[str, Any]] | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.controller = controller
        self.state_dir = (
            Path(state_dir).resolve()
            if state_dir is not None
            else (Path.home() / ".phonecluster").resolve()
        )
        self.sys_bus_usb = sys_bus_usb
        self.proc_mounts = proc_mounts
        self.sys_block_dir = sys_block_dir
        self._socket_call_fn = socket_call_fn or send_socket_recovery_request
        self._cmd_runner = cmd_runner
        self._adb_reconcile_fn = adb_reconcile_fn
        self._wifi_reconcile_fn = wifi_reconcile_fn
        self._is_node_intentionally_off = is_node_intentionally_off
        self._adb_rndis_hook = adb_rndis_hook
        self._now_fn = now_fn or time.time
        self._elapsed_fn = now_fn or time.monotonic  # a clock that is set back must not stop the resets for hours

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        # Per-node runtime escalation & rate-limit state
        self._node_stage: dict[str, int] = {}
        self._last_reset_ts: dict[str, float] = {}
        self._reset_history: dict[str, list[float]] = {}
        self._manual_fail_counts: dict[str, int] = {}
        self._events: list[dict[str, Any]] = self._load_events()

    def _events_path(self) -> Path:
        return self.state_dir / "usb_watchdog_events.json"

    def _load_events(self) -> list[dict[str, Any]]:
        p = self._events_path()
        if not p.is_file() or p.is_symlink():
            return []
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                return [item for item in raw if isinstance(item, dict)][-MAX_WATCHDOG_EVENTS:]
        except (OSError, ValueError):
            pass
        return []

    def _repeated_event_locked(self, entry: dict[str, Any]) -> dict[str, Any] | None:
        """The newest event of this phone if `entry` only says the same thing again, else None."""
        if entry.get("action") not in _WAITING_ACTIONS:
            return None
        last = next((e for e in reversed(self._events) if e.get("node_id") == entry.get("node_id")), None)
        same = last is not None and {**last, "ts": 0} == {**entry, "ts": 0}
        return last if same else None

    def _record_event(self, event: dict[str, Any]) -> dict[str, Any]:
        entry = {"ts": int(self._now_fn()), **event}
        with self._lock:
            repeat = self._repeated_event_locked(entry)
            if repeat is not None:
                self._events.remove(repeat)
            self._events.append(entry)
            self._events = self._events[-MAX_WATCHDOG_EVENTS:]
            snapshot = list(self._events)
        if repeat is None:
            try:
                ensure_secure_dir(self.state_dir)
                _atomic_write_bytes(
                    self._events_path(),
                    (json.dumps(snapshot, indent=2) + "\n").encode("utf-8"),
                    mode=0o600,
                )
            except OSError as exc:
                LOG.warning("Failed persisting usb_watchdog_events.json: %s", exc)
        alerts_mgr = getattr(self.controller, "alerts", None)
        act = str(event.get("action") or "")
        if alerts_mgr is not None and act and act not in {"deferred_update_lock", "healthy_or_below_threshold", "cooldown_active", "intentionally_powered_off"}:
            nid = str(event.get("node_id") or "")
            sev = "critical" if act in {"rate_limited_hourly", "device_absent"} or not event.get("ok", True) else "warning"
            try:
                alerts_mgr.dispatch(
                    f"usb_watchdog:{nid}:{act}",
                    f"USB Watchdog ({act}) on {nid or 'node'}",
                    str(event.get("detail") or act),
                    severity=sev,
                    node_id=nid,
                    metadata={"action": act, "stage": event.get("stage")},
                )
            except Exception as exc:
                LOG.warning("Failed dispatching USB watchdog alert for %s: %s", nid, exc)
        return entry

    def _wd_cfg(self) -> UsbWatchdogConfig:
        with self.controller.config_lock:
            return self.controller.config.usb_watchdog

    def _usb_failures_for_node(self, node: NodeConfig) -> int:
        """Return consecutive failed USB probes from TransportManager (or manual override in tests)."""
        if node.id in self._manual_fail_counts:
            return int(self._manual_fail_counts[node.id])
        tr = getattr(self.controller, "transport", None)
        if tr is not None:
            try:
                st = tr.status()
                for row in st.get("nodes") or []:
                    if row.get("node_id") == node.id:
                        usb_info = row.get("usb") or {}
                        return int(usb_info.get("consecutive_failures") or 0)
            except Exception as exc:
                LOG.warning("Failed reading USB probe failure count for %s: %s", node.id, exc)
        return 0

    def _default_adb_reconcile(self, node: NodeConfig) -> dict[str, Any]:
        """Stage 1 for `adb`-mode nodes: reconcile `adb forward` / `adb reverse` tunnels without privileges."""
        with self.controller.config_lock:
            cfg = self.controller.config
            nodes_copy = list(cfg.nodes)
            gw_port = int(cfg.gateway.port or 8888)
            gw_en = bool(cfg.gateway.enabled)
            quar = list(cfg.gateway.quarantined_nodes)
        devs = list_adb_devices()
        target_ser = node_usb_serial(node)
        matched = [d for d in devs if d.get("serial") == target_ser and d.get("state") == "device"]
        if not matched:
            return {"ok": False, "error": f"ADB serial '{target_ser}' not ready in `adb devices`"}
        plan = plan_adb_usb_hub(
            matched,
            gateway_port=gw_port,
            enable_gateway_reverse=gw_en,
            existing_nodes=nodes_copy,
            registered_only=True,
            quarantined_nodes=quar,
        )
        res = apply_adb_usb_hub(plan)
        return {"ok": bool(res.get("ok")), "applied": res.get("applied", 0), "errors": res.get("errors", [])}

    def evaluate_node(self, node: NodeConfig, *, force: bool = False, stage_override: int | None = None) -> dict[str, Any]:
        """Evaluate one USB node and perform at most one rate-limited recovery stage if wedged."""
        cfg = self._wd_cfg()
        mode = node_usb_mode(node)
        if not mode:
            return {"node_id": node.id, "action": "skip_non_usb", "ok": True}

        # Safety Interlock 1: Never reset USB during active auto-update, rollback, or Profile Vault backup!
        lock_held, lock_meta = is_update_lock_held(self.state_dir)
        if lock_held:
            ev = self._record_event(
                {
                    "node_id": node.id,
                    "mode": mode,
                    "action": "deferred_update_lock",
                    "ok": True,
                    "detail": f"Deferred USB recovery while update/backup lock is active ({lock_meta.get('reason', 'active')})",
                }
            )
            return ev

        # Safety Interlock 1b: Never trigger freeze recovery on nodes intentionally powered off by ChargeLoop!
        off_fn = self._is_node_intentionally_off
        if off_fn is None:
            cl = getattr(self.controller, "charge_loop", None)
            if cl is not None and callable(getattr(cl, "is_node_intentionally_off", None)):
                off_fn = cl.is_node_intentionally_off
        if off_fn is not None and not force:
            try:
                if bool(off_fn(node.id)):
                    return {
                        "node_id": node.id,
                        "mode": mode,
                        "action": "intentionally_powered_off",
                        "ok": True,
                        "detail": f"Node '{node.id}' is intentionally powered off by charge-loop; skipping USB watchdog.",
                    }
            except Exception as exc:
                LOG.warning("Charge-loop off-guard check failed for %s: %s", node.id, exc)

        serial = node_usb_serial(node)
        if not serial:
            return {"node_id": node.id, "mode": mode, "action": "skip_no_serial", "ok": False, "detail": "Node has no enrolled USB serial"}

        # Safety Interlock 2: Check threshold unless explicitly forced by operator
        fails = self._usb_failures_for_node(node)
        if not force and fails < cfg.usb_fail_threshold:
            if fails == 0:
                with self._lock:
                    self._node_stage.pop(node.id, None)
            return {
                "node_id": node.id,
                "mode": mode,
                "action": "healthy_or_below_threshold",
                "consecutive_failures": fails,
                "threshold": cfg.usb_fail_threshold,
                "ok": True,
            }

        # Safety Interlock 3: Absent vs. Wedged detection via `/sys/bus/usb/devices/`
        live_dev = find_usb_device_by_serial(serial, sys_bus_usb=self.sys_bus_usb)
        if live_dev is None:
            ev = self._record_event(
                {
                    "node_id": node.id,
                    "mode": mode,
                    "serial": serial,
                    "action": "device_absent",
                    "ok": True,
                    "detail": f"Serial '{serial}' is physically absent from /sys/bus/usb/devices (unplugged or power-cycled); skipping reset.",
                }
            )
            return ev

        # Safety Interlock 4: Cooldown + rolling 1-hour max resets cap
        now = float(self._elapsed_fn())
        with self._lock:
            last_ts = self._last_reset_ts.get(node.id, 0.0)
            if not force and last_ts > 0 and (now - last_ts) < float(cfg.cooldown_sec):
                rem = int(float(cfg.cooldown_sec) - (now - last_ts))
                return {
                    "node_id": node.id,
                    "mode": mode,
                    "action": "cooldown_active",
                    "retry_after_sec": max(1, rem),
                    "ok": True,
                }
            hist = [t for t in self._reset_history.get(node.id, []) if (now - t) < 3600.0]
            self._reset_history[node.id] = hist
            if not force and len(hist) >= cfg.max_resets_per_hour:
                ev = self._record_event(
                    {
                        "node_id": node.id,
                        "mode": mode,
                        "serial": serial,
                        "action": "rate_limited_hourly",
                        "ok": False,
                        "detail": f"Reached max_resets_per_hour ({cfg.max_resets_per_hour}) for '{node.id}'; manual inspection needed.",
                    }
                )
                return ev

            # Select next escalation stage (1 -> 2 -> 3)
            cur_stage = stage_override if stage_override in {1, 2, 3} else (self._node_stage.get(node.id, 0) + 1)
            if cur_stage > 3:
                cur_stage = 3

        # Determine Layer-3 interface/subnet info when applicable
        prefix, idx, host_ip, _phone_ip = node_usb_subnet_info(node, fallback_index=1)
        iface = node_pinned_iface(node, idx) if mode == "rndis" else ""
        host_cidr = f"{host_ip}/30" if mode == "rndis" else ""

        # Execute mode-aware recovery stage
        result: dict[str, Any]
        if cur_stage == 1 and mode == "adb":
            fn = self._adb_reconcile_fn or self._default_adb_reconcile
            res = fn(node)
            result = {
                "node_id": node.id,
                "mode": "adb",
                "serial": serial,
                "stage": 1,
                "action": "stage1_adb_reconcile",
                "ok": bool(res.get("ok")),
                "detail": str(res.get("error") or f"Reconciled ADB tunnels (applied={res.get('applied', 0)})"),
            }
        elif cur_stage == 1:
            resp = self._socket_call_fn(
                cfg.socket_path,
                {"node_id": node.id, "serial": serial, "iface": iface, "host_cidr": host_cidr, "stage": 1},
                15.0,
            )
            wifi_rec = None
            if cfg.dual_plane_wifi_reconcile and node.has_dual_plane():
                wfn = self._wifi_reconcile_fn or (lambda n: reconcile_phone_ip_via_wifi(self.controller, n))
                wifi_rec = wfn(node)
            wifi_note = ""
            if isinstance(wifi_rec, dict) and not wifi_rec.get("ok"):
                wifi_note = f" (Wi-Fi IP reconcile failed: {wifi_rec.get('error') or 'unknown'})"
            adb_rndis_rec = None
            if not bool(resp.get("ok")) and self._adb_rndis_hook is not None:
                try:
                    adb_rndis_rec = self._adb_rndis_hook(node)
                except Exception as exc:
                    adb_rndis_rec = {"ok": False, "error": str(exc)}
            result = {
                "node_id": node.id,
                "mode": "rndis",
                "serial": serial,
                "iface": iface,
                "stage": 1,
                "action": "stage1_link_bounce",
                "ok": bool(resp.get("ok")) or bool(isinstance(adb_rndis_rec, dict) and adb_rndis_rec.get("ok") and adb_rndis_rec.get("action") == "adb_rndis_restored"),
                "wifi_reconcile": wifi_rec,
                "adb_rndis_hook": adb_rndis_rec,
                "detail": str(resp.get("detail") or resp.get("error") or "Bounced pcusb link via socket helper") + wifi_note,
            }
        elif cur_stage == 2:
            resp = self._socket_call_fn(
                cfg.socket_path,
                {"node_id": node.id, "serial": serial, "iface": iface, "host_cidr": host_cidr, "stage": 2},
                25.0,
            )
            wifi_rec = None
            if mode == "rndis" and cfg.dual_plane_wifi_reconcile and node.has_dual_plane():
                wfn = self._wifi_reconcile_fn or (lambda n: reconcile_phone_ip_via_wifi(self.controller, n))
                wifi_rec = wfn(node)
            wifi_note = ""
            if isinstance(wifi_rec, dict) and not wifi_rec.get("ok"):
                wifi_note = f" (Wi-Fi IP reconcile failed: {wifi_rec.get('error') or 'unknown'})"
            result = {
                "node_id": node.id,
                "mode": mode,
                "serial": serial,
                "iface": iface,
                "stage": 2,
                "action": "stage2_sysfs_reenumerate",
                "ok": bool(resp.get("ok")),
                "wifi_reconcile": wifi_rec,
                "detail": str(resp.get("detail") or resp.get("error") or "Sysfs authorized toggle via socket helper") + wifi_note,
            }
        else:
            # Stage 3: Opt-in per-port uhubctl power cycle with Pi-safe hub/NIC/disk checks!
            if not cfg.allow_uhubctl:
                result = {
                    "node_id": node.id,
                    "mode": mode,
                    "serial": serial,
                    "stage": 3,
                    "action": "stage3_uhubctl_disabled",
                    "ok": False,
                    "detail": "Stage 3 uhubctl is disabled (usb_watchdog.allow_uhubctl=false).",
                }
            else:
                # Forced recovery bypasses cooldown, never the phone's power policy.
                with self.controller.config_lock:
                    refusal = usb_power_cut_refusal(self.controller.config, node)
                if refusal:
                    safety = {"safe": False, "reason": refusal}
                else:
                    safety = verify_uhubctl_safety(
                        serial,
                        sys_bus_usb=self.sys_bus_usb,
                        proc_mounts=self.proc_mounts,
                        sys_block_dir=self.sys_block_dir,
                        cmd_runner=self._cmd_runner,
                    )
                if not safety.get("safe"):
                    result = {
                        "node_id": node.id,
                        "mode": mode,
                        "serial": serial,
                        "stage": 3,
                        "action": "stage3_uhubctl_refused",
                        "ok": False,
                        "detail": str(safety.get("reason") or "uhubctl safety check failed"),
                    }
                else:
                    resp = self._socket_call_fn(
                        cfg.socket_path,
                        {
                            "node_id": node.id,
                            "serial": serial,
                            "iface": iface,
                            "stage": 3,
                            "hub_location": safety["hub_location"],
                            "port": safety["port"],
                        },
                        30.0,
                    )
                    result = {
                        "node_id": node.id,
                        "mode": mode,
                        "serial": serial,
                        "stage": 3,
                        # The helper may see a newer cluster.json than the watchdog.
                        "action": "stage3_uhubctl_refused" if resp.get("power_cut_refused") else "stage3_uhubctl_cycle",
                        "hub_location": safety["hub_location"],
                        "port": safety["port"],
                        "ok": bool(resp.get("ok")),
                        "detail": str(resp.get("detail") or resp.get("error") or "Cycled hub port via socket helper"),
                    }

        helper_missing = (not result.get("ok")) and (
            bool(result.get("helper_missing"))
            or "not available" in str(result.get("detail") or "").lower()
            or "not found" in str(result.get("detail") or "").lower()
            or "no such file" in str(result.get("detail") or "").lower()
            or "connection refused" in str(result.get("detail") or "").lower()
        )
        with self._lock:
            self._last_reset_ts[node.id] = now
            if not helper_missing:
                self._node_stage[node.id] = cur_stage
                if result.get("action") not in {"stage3_uhubctl_disabled", "stage3_uhubctl_refused"}:
                    self._reset_history.setdefault(node.id, []).append(now)

        return self._record_event(result)

    def run_once(self) -> list[dict[str, Any]]:
        """Evaluate every configured USB node once."""
        with self.controller.config_lock:
            nodes = [n for n in self.controller.config.nodes if node_usb_mode(n)]
        return [self.evaluate_node(n) for n in nodes]

    def start(self) -> bool:
        """Start background USB freeze watchdog loop if `usb_watchdog.enabled` is True."""
        if not self._wd_cfg().enabled:
            return False
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return True
            self._stop_event.clear()
            t = threading.Thread(target=self._loop, name="usb-freeze-watchdog", daemon=True)
            t.start()
            self._thread = t
            return True

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            t = self._thread
            self._thread = None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.5)

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                if self._wd_cfg().enabled:
                    self.run_once()
            except Exception as exc:  # pragma: no cover - background loop resilience
                LOG.warning("USB freeze watchdog iteration error: %s", exc)
            iv = max(5, int(self._wd_cfg().poll_interval_sec))
            self._stop_event.wait(iv)

    def status(self, *, event_limit: int = 30) -> dict[str, Any]:
        """Return live USB freeze watchdog configuration, socket health, update lock state, and recent events."""
        cfg = self._wd_cfg()
        sp = Path(cfg.socket_path)
        try:
            sock_ok = stat.S_ISSOCK(sp.stat().st_mode)
        except OSError:
            sock_ok = False
        lock_held, lock_meta = is_update_lock_held(self.state_dir)
        with self._lock:
            running = bool(self._thread is not None and self._thread.is_alive())
            events = list(reversed(self._events[-max(1, int(event_limit)) :]))
            node_stages = dict(self._node_stage)
        return {
            "config": cfg.to_dict(),
            "running": running,
            "socket_available": sock_ok,
            "update_lock_active": lock_held,
            "update_lock_meta": lock_meta,
            "node_stages": node_stages,
            "events": events,
        }
