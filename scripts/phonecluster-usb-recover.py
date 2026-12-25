#!/usr/bin/env python3
"""Root-owned systemd socket-activated USB recovery helper (`/opt/phonecluster/scripts/phonecluster-usb-recover.py`).

Designed for zero-`sudo`, `NoNewPrivileges=yes` compatibility:
- Imports PhoneCluster only from `--package-root` (default `/opt/phonecluster`, the `.deb` install).
  When running as root it refuses a tree that any non-root user owns or can write, so the
  unprivileged PhoneCluster account cannot turn its own checkout into root code execution.
- Listens on `/run/phonecluster/usb-recover.sock` (`SocketMode=0660`, `SocketGroup=phonecluster`).
- Verifies caller UID/GID via `SO_PEERCRED` before reading or executing anything.
- Parses a single bounded JSON request (`<= 4096` bytes): `{node_id, serial, iface, stage, ...}`.
- Re-validates `node_id` and `serial` directly against `config/cluster.json` (never trusting
  arbitrary serials, interfaces, or hub ports from the caller).
- Executes ONLY whitelisted recovery stages (1: `pcusbX` link bounce, 2: sysfs `authorized`
  re-enumeration after re-checking exact serial, 3: opt-in `uhubctl` after server-side
  per-port & shared-NIC/disk verification) with `shell=False`.
"""

from __future__ import annotations

import argparse
import grp
import ipaddress
import json
import os
import pwd
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

DEFAULT_PACKAGE_ROOT = Path("/opt/phonecluster")


def package_root_from_argv(argv: list[str]) -> Path:
    """Return `--package-root` from argv, else `/opt/phonecluster` when installed, else this checkout."""
    for idx, arg in enumerate(argv):
        if arg == "--package-root" and idx + 1 < len(argv):
            return Path(argv[idx + 1])
        if arg.startswith("--package-root="):
            return Path(arg.split("=", 1)[1])
    if (DEFAULT_PACKAGE_ROOT / "phonecluster" / "__init__.py").is_file():
        return DEFAULT_PACKAGE_ROOT
    return Path(__file__).resolve().parent.parent


def assert_root_owned_tree(
    package_root: Path,
    *,
    owner_uid: int = 0,
    stat_fn: Callable[[str], os.stat_result] = os.lstat,
) -> Path:
    """Refuse to import code that anyone except `owner_uid` (root) could have modified.

    Checks the package root, every ancestor directory, and everything under `phonecluster/`
    (including `__pycache__`, whose bytecode Python would load in place of the sources).
    """
    raw_p = Path(package_root)
    try:
        raw_st = stat_fn(str(raw_p))
    except FileNotFoundError as exc:
        raise RuntimeError(f"No PhoneCluster package under {raw_p} (path does not exist)") from exc
    if stat.S_ISLNK(raw_st.st_mode):
        raise RuntimeError(f"Refusing symlink in privileged import path: {raw_p}")
    root = Path(os.path.realpath(str(raw_p)))
    pkg = root / "phonecluster"
    if not (pkg / "__init__.py").is_file():
        raise RuntimeError(f"No PhoneCluster package under {root} (expected {pkg}/__init__.py)")
    top_entries = [p for p in sorted(root.iterdir()) if p != pkg and (p.is_file() or p.is_symlink())]
    checked = [*reversed(root.parents), root, *top_entries, pkg, *sorted(pkg.rglob("*"))]
    for path in checked:
        st = stat_fn(str(path))
        if stat.S_ISLNK(st.st_mode):
            raise RuntimeError(f"Refusing symlink in privileged import path: {path}")
        if st.st_uid != owner_uid or (st.st_mode & 0o022):
            raise RuntimeError(
                f"Refusing to run as root with PhoneCluster code under {root}: {path} must be owned by uid "
                f"{owner_uid} and not group/world-writable. Install a root-owned copy "
                "(`sudo apt install ./dist/phonecluster_*_all.deb` from scripts/build_deb.sh) and pass --package-root."
            )
    return root


PACKAGE_ROOT = package_root_from_argv(sys.argv[1:])
if os.geteuid() == 0:
    try:
        PACKAGE_ROOT = assert_root_owned_tree(PACKAGE_ROOT)
    except (OSError, RuntimeError) as _exc:
        print(f"phonecluster-usb-recover: {_exc}", file=sys.stderr)
        raise SystemExit(78) from None  # EX_CONFIG
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from phonecluster.config import load_config
from phonecluster.usb_hardening import (
    HOST_ETH_USB_DRIVERS,
    SYS_BUS_USB_DIR,
    VALID_PCUSB_IFACE_RE,
    _mounted_usb_storage_mountpoints,
    find_usb_device_by_serial,
    node_pinned_iface,
    node_usb_mode,
    node_usb_serial,
    node_usb_subnet_info,
    validate_usb_pin_serial,
)
from phonecluster.usb_watchdog import usb_power_cut_refusal, verify_uhubctl_safety

MAX_REQUEST_BYTES = 4096
# Started by systemd's socket, the helper stops after this long without a request instead of keeping a root
# process and its memory around. systemd keeps listening and starts it again for the next request.
IDLE_EXIT_SEC = 300.0
SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


def get_peer_credentials(conn: socket.socket) -> tuple[int, int, int]:
    """Return `(pid, uid, gid)` of the Unix domain socket peer via `SO_PEERCRED`."""
    raw = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("iII"))
    pid, uid, gid = struct.unpack("iII", raw)
    return int(pid), int(uid), int(gid)


def _peer_supplementary_gids(pid: int, uid: int, primary_gid: int) -> set[int]:
    """Resolve supplementary GIDs for a peer process (via `/proc/<pid>/status` and `os.getgrouplist`)."""
    gids: set[int] = {int(primary_gid)}
    if pid > 0:
        try:
            for line in Path(f"/proc/{int(pid)}/status").read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("Groups:"):
                    for tok in line.split(":", 1)[1].split():
                        if tok.isdigit():
                            gids.add(int(tok))
                    break
        except OSError:
            pass
    try:
        pw = pwd.getpwuid(int(uid))
        if hasattr(os, "getgrouplist"):
            for g in os.getgrouplist(pw.pw_name, int(primary_gid)):
                gids.add(int(g))
        else:
            for gr in grp.getgrall():
                if pw.pw_name in gr.gr_mem:
                    gids.add(int(gr.gr_gid))
    except (KeyError, OSError):
        pass
    return gids


def is_peer_authorized(
    uid: int,
    gid: int,
    *,
    pid: int = 0,
    allowed_uids: set[int] | None = None,
    allowed_gids: set[int] | None = None,
) -> bool:
    """Authorize root (uid 0), an explicitly permitted UID, or a peer holding a permitted primary/supplementary GID."""
    if uid == 0:
        return True
    if allowed_uids and uid in allowed_uids:
        return True
    if allowed_gids:
        if gid in allowed_gids:
            return True
        if _peer_supplementary_gids(pid, uid, gid) & allowed_gids:
            return True
    return False


def _send_json_safe(conn: socket.socket, resp: dict[str, Any]) -> None:
    try:
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    except OSError:
        pass


_VALID_HUB_LOC_RE = re.compile(r"^[0-9]+(?:-[0-9]+(?:\.[0-9]+)*)?$")
_VALID_RECOVERY_ACTIONS = frozenset({"uhubctl_off", "uhubctl_on", "wan_route_enable", "wan_route_disable"})


def _power_cut_refused(reason: str) -> dict[str, Any]:
    """Tell the watchdog that no power command was issued."""
    return {"ok": False, "error": reason, "power_cut_refused": True}


def execute_recovery_request(
    req: dict[str, Any],
    *,
    config_path: Path,
    sys_bus_usb: Path = SYS_BUS_USB_DIR,
    proc_mounts: Path = Path("/proc/mounts"),
    sys_block_dir: Path = Path("/sys/block"),
    cmd_runner: CommandRunner | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Validate `req` against `cluster.json` and execute ONLY the requested whitelisted stage or action."""
    if not isinstance(req, dict):
        return {"ok": False, "error": "Request must be a JSON object"}

    node_id = str(req.get("node_id") or "").strip()
    raw_serial = str(req.get("serial") or "").strip()
    raw_action = str(req.get("action") or "").strip().lower()
    raw_stage = req.get("stage")
    if raw_action:
        if raw_action not in _VALID_RECOVERY_ACTIONS:
            return {"ok": False, "error": f"Unsupported recovery action: {raw_action!r}"}
        stage = 0
    else:
        if isinstance(raw_stage, bool) or not isinstance(raw_stage, int) or raw_stage not in {1, 2, 3}:
            return {"ok": False, "error": "stage must be integer 1, 2, or 3"}
        stage = int(raw_stage)

    try:
        req_serial = validate_usb_pin_serial(raw_serial)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    try:
        cfg = load_config(config_path)
        node = cfg.get_node(node_id)
    except (OSError, KeyError, ValueError) as exc:
        return {"ok": False, "error": f"Unknown or invalid node '{node_id}' in {config_path}: {exc}"}

    enrolled_serial = node_usb_serial(node)
    if not enrolled_serial or enrolled_serial != req_serial:
        return {
            "ok": False,
            "error": f"Serial mismatch for node '{node_id}': requested '{req_serial}' does not match cluster.json",
        }

    mode = node_usb_mode(node)
    if not mode:
        return {"ok": False, "error": f"Node '{node_id}' is not configured as a USB node"}

    runner = cmd_runner or subprocess.run

    # Stage 3 and ChargeLoop must enforce the same policy for any power cut.
    if stage == 3 or raw_action in {"uhubctl_off", "uhubctl_on"}:
        if not cfg.usb_watchdog.allow_uhubctl:
            reason = "uhubctl is disabled in cluster.json (usb_watchdog.allow_uhubctl=false)"
            if stage == 3:
                return _power_cut_refused(f"Stage 3 {reason}")
            return {"ok": False, "error": reason}
        if stage == 3 or raw_action == "uhubctl_off":
            refusal = usb_power_cut_refusal(cfg, node)
            if refusal:
                return _power_cut_refused(refusal)
            safety = verify_uhubctl_safety(
                enrolled_serial,
                sys_bus_usb=sys_bus_usb,
                proc_mounts=proc_mounts,
                sys_block_dir=sys_block_dir,
                cmd_runner=cmd_runner,
            )
            if not safety.get("safe"):
                return _power_cut_refused(str(safety.get("reason") or "uhubctl safety verification failed"))
            hub_loc = str(safety["hub_location"])
            port_num = int(safety["port"])
            # The hub probe can take several seconds. Check for configuration
            # changes and hot swaps before acting on the earlier port mapping.
            try:
                current = load_config(config_path)
                target = current.get_node(node_id)
            except (OSError, KeyError, ValueError):
                return _power_cut_refused("Cannot revalidate the USB power policy")
            if (
                not current.usb_watchdog.allow_uhubctl
                or node_usb_mode(target) != mode
                or node_usb_serial(target) != enrolled_serial
            ):
                return _power_cut_refused("USB configuration changed during hub probe")
            refusal = usb_power_cut_refusal(current, target)
            if refusal:
                return _power_cut_refused(refusal)
            live = find_usb_device_by_serial(enrolled_serial, sys_bus_usb=sys_bus_usb)
            if not live or not safety.get("bus_port") or live.get("bus_port") != safety["bus_port"]:
                return _power_cut_refused("USB device changed during hub probe")
            power_arg = "cycle" if stage == 3 else "off"
        else:
            hub_loc = str(req.get("hub_location") or "").strip()
            raw_port = req.get("port")
            if not _VALID_HUB_LOC_RE.fullmatch(hub_loc):
                return {"ok": False, "error": f"Invalid hub_location: {hub_loc!r}"}
            if isinstance(raw_port, bool) or not isinstance(raw_port, int) or not (1 <= raw_port <= 32):
                return {"ok": False, "error": f"Invalid hub port: {raw_port!r}"}
            port_num = int(raw_port)
            # Re-verify hub supports per-port switching (never ganged) before toggling power on
            probe = runner(
                ["uhubctl", "-l", hub_loc],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10.0,
            )
            probe_out = f"{probe.stdout or ''}\n{probe.stderr or ''}".lower()
            if probe.returncode != 0 or "ganged" in probe_out or not any(k in probe_out for k in ("per-port", "individual", "ppps")):
                return {"ok": False, "error": f"Hub '{hub_loc}' did not confirm per-port power switching"}
            power_arg = "on"
        delay = ["-d", "2"] if stage == 3 else []
        r = runner(
            ["uhubctl", "-a", power_arg, *delay, "-l", hub_loc, "-p", str(port_num)],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        if r.returncode != 0:
            return {"ok": False, "error": f"uhubctl {power_arg} failed: {(r.stderr or r.stdout).strip()[:200]}"}
        if stage == 3:
            return {
                "ok": True,
                "stage": 3,
                "hub_location": hub_loc,
                "port": port_num,
                "detail": f"Power-cycled hub {hub_loc} port {port_num} for '{node_id}' ({enrolled_serial})",
            }
        return {
            "ok": True,
            "action": raw_action,
            "hub_location": hub_loc,
            "port": port_num,
            "detail": f"Set hub {hub_loc} port {port_num} {power_arg} for '{node_id}' ({enrolled_serial})",
        }

    # Opt-in Action: Scoped high-metric WAN failover fallback route strictly for configured SIM worker
    if raw_action in {"wan_route_enable", "wan_route_disable"}:
        if mode != "rndis":
            return {"ok": False, "error": "WAN failover route requires a Layer-3 USB (rndis) node"}
        wf_cfg = cfg.wan_failover if isinstance(getattr(cfg, "wan_failover", None), dict) else {}
        # The route may still be there when the feature was switched off during a failover: removing it is always fine.
        if raw_action == "wan_route_enable" and not bool(wf_cfg.get("enabled", False)):
            return {"ok": False, "error": "WAN failover is not enabled in cluster.json"}
        sim_id = str(wf_cfg.get("sim_node_id") or "").strip()
        if not sim_id or sim_id != node_id:
            return {"ok": False, "error": f"Node '{node_id}' is not the configured WAN failover SIM node '{sim_id or '<unset>'}'"}
        _prefix, idx, _host_ip, phone_ip = node_usb_subnet_info(node, fallback_index=1)
        expected_iface = node_pinned_iface(node, idx)
        req_iface = str(req.get("iface") or expected_iface).strip()
        if req_iface != expected_iface or not VALID_PCUSB_IFACE_RE.fullmatch(req_iface):
            return {"ok": False, "error": f"Interface '{req_iface}' does not match pinned '{expected_iface}'"}
        try:
            ipaddress.IPv4Address(phone_ip)
        except ValueError as exc:
            return {"ok": False, "error": f"Invalid phone gateway IP: {exc}"}
        raw_metric = req.get("metric", 600)
        if isinstance(raw_metric, bool) or not isinstance(raw_metric, int) or not (100 <= raw_metric <= 65000):
            return {"ok": False, "error": "metric must be an integer between 100 and 65000"}
        op = "replace" if raw_action == "wan_route_enable" else "del"
        argv = ["ip", "route", op, "default", "via", phone_ip, "dev", expected_iface, "metric", str(int(raw_metric))]
        r = runner(argv, shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10.0)
        if r.returncode != 0:
            return {"ok": False, "error": f"{' '.join(argv)} failed: {(r.stderr or r.stdout).strip()[:200]}"}
        return {
            "ok": True,
            "action": raw_action,
            "iface": expected_iface,
            "via": phone_ip,
            "metric": int(raw_metric),
            "detail": f"Applied {raw_action} via {phone_ip} dev {expected_iface} metric {int(raw_metric)}",
        }

    # Stage 1: Soft link bounce on pinned `pcusb<idx>` interface (Layer-3 only)
    if stage == 1:
        if mode != "rndis":
            return {"ok": False, "error": "Stage 1 link bounce applies only to Layer-3 USB nodes"}
        _prefix, idx, host_ip, _phone_ip = node_usb_subnet_info(node, fallback_index=1)
        expected_iface = node_pinned_iface(node, idx)
        req_iface = str(req.get("iface") or expected_iface).strip()
        if req_iface != expected_iface or not VALID_PCUSB_IFACE_RE.fullmatch(req_iface):
            return {"ok": False, "error": f"Interface '{req_iface}' does not match pinned '{expected_iface}'"}
        host_cidr = f"{host_ip}/30"
        try:
            ipaddress.IPv4Interface(host_cidr)
        except ValueError as exc:
            return {"ok": False, "error": f"Invalid host CIDR: {exc}"}

        for argv in (
            ["ip", "link", "set", expected_iface, "down"],
            ["ip", "addr", "replace", host_cidr, "dev", expected_iface],
            ["ip", "link", "set", expected_iface, "up"],
        ):
            r = runner(argv, shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10.0)
            if r.returncode != 0:
                return {"ok": False, "error": f"{' '.join(argv)} failed: {(r.stderr or r.stdout).strip()[:200]}"}
        return {"ok": True, "stage": 1, "iface": expected_iface, "detail": f"Bounced {expected_iface} and verified {host_cidr}"}

    # Stage 2: Single-device sysfs `authorized` toggle (verifying exact serial immediately before writing!)
    if stage == 2:
        dev = find_usb_device_by_serial(enrolled_serial, sys_bus_usb=sys_bus_usb)
        if dev is None:
            return {"ok": False, "error": f"USB device serial '{enrolled_serial}' is not present in sysfs"}
        dev_dir = Path(dev["sysfs_path"])
        serial_file = dev_dir / "serial"
        auth_file = dev_dir / "authorized"
        if serial_file.is_symlink() or auth_file.is_symlink():
            return {"ok": False, "error": "Refusing to write through sysfs symlink"}
        try:
            live_serial = serial_file.read_text(encoding="utf-8", errors="ignore").strip()
        except OSError as exc:
            return {"ok": False, "error": f"Cannot verify sysfs serial before toggle: {exc}"}
        if live_serial != enrolled_serial:
            return {"ok": False, "error": f"Race detected: sysfs serial changed ({live_serial!r} != {enrolled_serial!r})"}

        dev_drvs = set(dev.get("drivers") or [])
        eth_hits = sorted(dev_drvs & HOST_ETH_USB_DRIVERS)
        if eth_hits:
            return {
                "ok": False,
                "error": f"Refusing Stage 2 sysfs toggle on host USB Ethernet NIC ({', '.join(eth_hits)})",
            }
        usb_mounts = _mounted_usb_storage_mountpoints(proc_mounts=proc_mounts, sys_block_dir=sys_block_dir)
        if str(dev.get("bus_port") or "") in usb_mounts:
            mnts = ", ".join(usb_mounts[str(dev["bus_port"])])
            return {
                "ok": False,
                "error": f"Refusing Stage 2 sysfs toggle on mounted USB storage device ({mnts})",
            }

        try:
            auth_file.write_text("0\n", encoding="utf-8")
            sleep_fn(2.0)
            # Re-verify serial directory & symlink safety before re-authorizing
            if serial_file.is_symlink() or auth_file.is_symlink():
                return {"ok": False, "error": "Refusing to re-authorize through sysfs symlink"}
            post_serial = serial_file.read_text(encoding="utf-8", errors="ignore").strip()
            if post_serial != enrolled_serial:
                return {"ok": False, "error": f"Post-sleep sysfs serial mismatch ({post_serial!r} != {enrolled_serial!r})"}
            auth_file.write_text("1\n", encoding="utf-8")
        except OSError as exc:
            return {"ok": False, "error": f"Failed toggling sysfs authorized: {exc}"}
        return {
            "ok": True,
            "stage": 2,
            "bus_port": dev["bus_port"],
            "detail": f"Re-enumerated {dev['bus_port']} (serial={enrolled_serial}) via sysfs authorized toggle",
        }

    return {"ok": False, "error": "Unsupported recovery request"}


def handle_client_connection(
    conn: socket.socket,
    *,
    config_path: Path,
    allowed_uids: set[int] | None = None,
    allowed_gids: set[int] | None = None,
    sys_bus_usb: Path = SYS_BUS_USB_DIR,
    proc_mounts: Path = Path("/proc/mounts"),
    sys_block_dir: Path = Path("/sys/block"),
    cmd_runner: CommandRunner | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Authenticate one Unix socket client via `SO_PEERCRED`, process bounded JSON, and reply."""
    conn.settimeout(5.0)
    try:
        pid, uid, gid = get_peer_credentials(conn)
    except OSError as exc:
        resp = {"ok": False, "error": f"SO_PEERCRED verification failed: {exc}"}
        _send_json_safe(conn, resp)
        return resp

    if not is_peer_authorized(uid, gid, pid=pid, allowed_uids=allowed_uids, allowed_gids=allowed_gids):
        resp = {"ok": False, "error": f"Unauthorized socket peer uid={uid} gid={gid}"}
        _send_json_safe(conn, resp)
        return resp

    buf = bytearray()
    try:
        while len(buf) <= MAX_REQUEST_BYTES:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in chunk:
                break
    except OSError as exc:
        resp = {"ok": False, "error": f"Failed reading request: {exc}"}
        _send_json_safe(conn, resp)
        return resp

    if len(buf) > MAX_REQUEST_BYTES:
        resp = {"ok": False, "error": f"Request exceeds {MAX_REQUEST_BYTES} byte limit"}
        _send_json_safe(conn, resp)
        return resp

    try:
        parsed = json.loads(buf.decode("utf-8").strip())
    except (UnicodeDecodeError, ValueError) as exc:
        resp = {"ok": False, "error": f"Invalid JSON request: {exc}"}
        _send_json_safe(conn, resp)
        return resp

    resp = execute_recovery_request(
        parsed,
        config_path=config_path,
        sys_bus_usb=sys_bus_usb,
        proc_mounts=proc_mounts,
        sys_block_dir=sys_block_dir,
        cmd_runner=cmd_runner,
        sleep_fn=sleep_fn,
    )
    _send_json_safe(conn, resp)
    return resp


def _resolve_allowed_group_gid(group_name: str) -> set[int]:
    if not group_name:
        return set()
    try:
        return {int(grp.getgrnam(group_name).gr_gid)}
    except KeyError:
        return set()


def _listen_socket(socket_path: Path) -> tuple[socket.socket, bool]:
    """Adopt systemd socket-activation FD 3 (`LISTEN_FDS=1`) or bind `socket_path` directly.

    Also returns whether systemd owns the socket.
    """
    listen_fds = int(os.environ.get("LISTEN_FDS") or "0")
    listen_pid = int(os.environ.get("LISTEN_PID") or "0")
    if listen_fds >= 1 and listen_pid == os.getpid():
        return socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM), True
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    if socket_path.exists():
        socket_path.unlink()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(socket_path))
    os.chmod(str(socket_path), 0o660)
    srv.listen(8)
    return srv, False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PhoneCluster socket-isolated privileged USB recovery helper.")
    parser.add_argument("--config", required=True, help="Path to Master cluster.json")
    parser.add_argument("--socket", default="/run/phonecluster/usb-recover.sock", help="Unix socket path")
    parser.add_argument("--allowed-group", default="phonecluster", help="Unix group allowed via SO_PEERCRED")
    parser.add_argument("--allowed-uid", type=int, action="append", default=[], help="Extra allowed Unix UID")
    parser.add_argument(
        "--package-root",
        default=str(PACKAGE_ROOT),
        help="Root-owned PhoneCluster install to import from (read before startup; default /opt/phonecluster)",
    )
    args = parser.parse_args(argv)

    cfg_path = Path(args.config).resolve()
    allowed_gids = _resolve_allowed_group_gid(args.allowed_group)
    allowed_uids = {int(u) for u in args.allowed_uid}

    srv, from_systemd = _listen_socket(Path(args.socket))
    try:
        while True:
            # A request that arrives while the helper stops waits in systemd's socket and starts it again.
            if from_systemd and not select.select([srv], [], [], IDLE_EXIT_SEC)[0]:
                return 0
            conn, _ = srv.accept()
            try:
                handle_client_connection(
                    conn,
                    config_path=cfg_path,
                    allowed_uids=allowed_uids,
                    allowed_gids=allowed_gids,
                )
            except Exception as exc:
                print(f"phonecluster-usb-recover: client error: {exc}", file=sys.stderr)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
    except KeyboardInterrupt:
        return 0
    finally:
        srv.close()


if __name__ == "__main__":
    raise SystemExit(main())
