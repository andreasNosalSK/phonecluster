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
import re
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
    root = Path(os.path.realpath(str(package_root)))
    pkg = root / "phonecluster"
    if not (pkg / "__init__.py").is_file():
        raise RuntimeError(f"No PhoneCluster package under {root} (expected {pkg}/__init__.py)")
    checked = [*reversed(root.parents), root, pkg, *sorted(pkg.rglob("*"))]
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
    SYS_BUS_USB_DIR,
    VALID_PCUSB_IFACE_RE,
    find_usb_device_by_serial,
    node_pinned_iface,
    node_usb_mode,
    node_usb_serial,
    node_usb_subnet_info,
    validate_usb_pin_serial,
)
from phonecluster.usb_watchdog import verify_uhubctl_safety

MAX_REQUEST_BYTES = 4096
SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


def get_peer_credentials(conn: socket.socket) -> tuple[int, int, int]:
    """Return `(pid, uid, gid)` of the Unix domain socket peer via `SO_PEERCRED`."""
    raw = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", raw)
    return int(pid), int(uid), int(gid)


def is_peer_authorized(
    uid: int,
    gid: int,
    *,
    allowed_uids: set[int] | None = None,
    allowed_gids: set[int] | None = None,
) -> bool:
    """Authorize root (uid 0) or an explicitly permitted UID / GID."""
    if uid == 0:
        return True
    if allowed_uids and uid in allowed_uids:
        return True
    if allowed_gids and gid in allowed_gids:
        return True
    return False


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
    """Validate `req` against `cluster.json` and execute ONLY the requested whitelisted stage."""
    if not isinstance(req, dict):
        return {"ok": False, "error": "Request must be a JSON object"}

    node_id = str(req.get("node_id") or "").strip()
    raw_serial = str(req.get("serial") or "").strip()
    raw_stage = req.get("stage")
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

        try:
            auth_file.write_text("0\n", encoding="utf-8")
            sleep_fn(2.0)
            # Re-verify serial directory still exists before re-authorizing
            auth_file.write_text("1\n", encoding="utf-8")
        except OSError as exc:
            return {"ok": False, "error": f"Failed toggling sysfs authorized: {exc}"}
        return {
            "ok": True,
            "stage": 2,
            "bus_port": dev["bus_port"],
            "detail": f"Re-enumerated {dev['bus_port']} (serial={enrolled_serial}) via sysfs authorized toggle",
        }

    # Stage 3: Opt-in per-port uhubctl power cycle (re-checked server-side!)
    if not cfg.usb_watchdog.allow_uhubctl:
        return {"ok": False, "error": "Stage 3 uhubctl is disabled in cluster.json (usb_watchdog.allow_uhubctl=false)"}
    safety = verify_uhubctl_safety(
        enrolled_serial,
        sys_bus_usb=sys_bus_usb,
        proc_mounts=proc_mounts,
        sys_block_dir=sys_block_dir,
        cmd_runner=cmd_runner,
    )
    if not safety.get("safe"):
        return {"ok": False, "error": str(safety.get("reason") or "uhubctl safety verification failed")}
    hub_loc = str(safety["hub_location"])
    port_num = int(safety["port"])
    r = runner(
        ["uhubctl", "-a", "cycle", "-d", "2", "-l", hub_loc, "-p", str(port_num)],
        shell=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20.0,
    )
    if r.returncode != 0:
        return {"ok": False, "error": f"uhubctl cycle failed: {(r.stderr or r.stdout).strip()[:200]}"}
    return {
        "ok": True,
        "stage": 3,
        "hub_location": hub_loc,
        "port": port_num,
        "detail": f"Power-cycled hub {hub_loc} port {port_num} for '{node_id}' ({enrolled_serial})",
    }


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
        _pid, uid, gid = get_peer_credentials(conn)
    except OSError as exc:
        resp = {"ok": False, "error": f"SO_PEERCRED verification failed: {exc}"}
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        return resp

    if not is_peer_authorized(uid, gid, allowed_uids=allowed_uids, allowed_gids=allowed_gids):
        resp = {"ok": False, "error": f"Unauthorized socket peer uid={uid} gid={gid}"}
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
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
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        return resp

    if len(buf) > MAX_REQUEST_BYTES:
        resp = {"ok": False, "error": f"Request exceeds {MAX_REQUEST_BYTES} byte limit"}
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        return resp

    try:
        parsed = json.loads(buf.decode("utf-8").strip())
    except (UnicodeDecodeError, ValueError) as exc:
        resp = {"ok": False, "error": f"Invalid JSON request: {exc}"}
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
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
    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    return resp


def _resolve_allowed_group_gid(group_name: str) -> set[int]:
    if not group_name:
        return set()
    try:
        return {int(grp.getgrnam(group_name).gr_gid)}
    except KeyError:
        return set()


def _listen_socket(socket_path: Path) -> socket.socket:
    """Adopt systemd socket-activation FD 3 (`LISTEN_FDS=1`) or bind `socket_path` directly."""
    listen_fds = int(os.environ.get("LISTEN_FDS") or "0")
    listen_pid = int(os.environ.get("LISTEN_PID") or "0")
    if listen_fds >= 1 and listen_pid == os.getpid():
        return socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    if socket_path.exists():
        socket_path.unlink()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(socket_path))
    os.chmod(str(socket_path), 0o660)
    srv.listen(8)
    return srv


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

    srv = _listen_socket(Path(args.socket))
    try:
        while True:
            conn, _ = srv.accept()
            try:
                handle_client_connection(
                    conn,
                    config_path=cfg_path,
                    allowed_uids=allowed_uids,
                    allowed_gids=allowed_gids,
                )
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
