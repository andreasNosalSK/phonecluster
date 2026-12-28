"""Mode-Aware USB Hardening, Serial-Pinned Interfaces, IPv4/IPv6 Isolation & USBGuard Policy.

Zero external dependencies (Python 3.9+ stdlib only). Supports both PhoneCluster
USB topologies cleanly:
- Layer-3 `/30` USB networking (`cdc_ncm`, `cdc_ether`, `rndis_host` on Ubuntu Touch
  Halium 10 / MIUI-kernel LineageOS) with deterministic `pcusb<idx>` udev pinning
  (`75-phonecluster-usb.rules` + `phonecluster-usb@.service`), persistent phone-side
  `/30` IP reconciliation, and Dual-Plane pinned-TLS Wi-Fi fallback reconcile.
- Zero-root ADB Peer Mesh (`adb`-mode) preserving `ff:42:01` in USBGuard and
  `power/control="on"` in udev without creating unused `pcusb*` net rules.
- Dedicated `table inet phonecluster_usb` IPv4+IPv6 nftables isolation (with
  `iptables`+`ip6tables` fallback) scoped strictly to `pcusb*` interfaces.
- Mode-switch-safe USBGuard policy blocking HID (`03:*:*`) & Mass Storage (`08:*:*`)
  BadUSB impersonation on enrolled phone serials while preserving hubs, keyboards,
  and mounted Profile Vault USB backup drives.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .auth import build_signed_auth_headers, safe_json_dumps
from .config import ClusterConfig, NodeConfig
from .ssh_host_keys import known_hosts_path, ssh_options
from .usbhub import (
    DEFAULT_USB_SUBNET_PREFIX,
    SYS_NET_DIR,
    validate_iface_name,
    validate_subnet_prefix,
)
from .workertls import (
    WorkerTLSPolicyError,
    build_worker_opener,
    worker_request,
)

LOG = logging.getLogger("phonecluster.usb_hardening")

SYS_BUS_USB_DIR = Path("/sys/bus/usb/devices")
PROC_MOUNTS_PATH = Path("/proc/mounts")
DEFAULT_UDEV_RULES_PATH = Path("/etc/udev/rules.d/75-phonecluster-usb.rules")
DEFAULT_USB_SYSTEMD_UNIT_PATH = Path("/etc/systemd/system/phonecluster-usb@.service")
DEFAULT_USB_IFUP_SCRIPT_PATH = Path("/usr/local/libexec/phonecluster-usb-ifup.sh")
DEFAULT_USBGUARD_RULES_PATH = Path("/etc/usbguard/rules.conf")
DEFAULT_USB_ISOLATION_PERSIST_PATH = Path("/etc/phonecluster/usb_isolation.nft")
DEFAULT_USB_ISOLATION_SERVICE_PATH = Path("/etc/systemd/system/phonecluster-usb-isolation.service")
DEFAULT_NFT_TABLE = "phonecluster_usb"
REBOOT_VERIFIED_FILENAME = "reboot_verified.json"

VALID_VID_RE = re.compile(r"^[0-9a-fA-F]{4}$")
VALID_PIN_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:-]{4,64}$")
VALID_PCUSB_IFACE_RE = re.compile(r"^pcusb([1-9][0-9]*)$")
VALID_NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_SAFE_ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]+$")

PREFERRED_USB_NET_DRIVERS = frozenset({"cdc_ncm", "cdc_ether"})
SUPPORTED_USB_NET_DRIVERS = frozenset({"cdc_ncm", "cdc_ether", "rndis_host", "cdc_eem", "ipheth"})
HOST_ETH_USB_DRIVERS = frozenset({"smsc95xx", "lan78xx", "r8152", "asix", "ax88179_178a", "rtl8150"})

# USBGuard interface class patterns for Layer-3 networking (CDC NCM, CDC ECM, CDC Data, RNDIS)
USBGUARD_L3_INTERFACES = ("02:0d:*", "02:06:*", "0a:00:*", "e0:01:03", "ef:04:01")
USBGUARD_ADB_INTERFACE = "ff:42:01"
USBGUARD_BADUSB_INTERFACES = ("03:*:*", "08:*:*")

RX_TX_ERROR_WARN_THRESHOLD = 10
RX_TX_DROP_WARN_THRESHOLD = 100

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


# ---------------------------------------------------------------------------
# Strict Input Validation & Mode Helpers
# ---------------------------------------------------------------------------

def validate_usb_vendor_id(raw_vid: str) -> str:
    """Validate a 4-hex USB idVendor string (blocks udev/USBGuard injection)."""
    raw_s = str(raw_vid or "")
    if any(ch in raw_s for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"Invalid USB idVendor {raw_vid!r} (control characters forbidden)")
    clean = raw_s.strip().lower()
    if not VALID_VID_RE.fullmatch(clean):
        raise ValueError(f"Invalid USB idVendor {raw_vid!r} (expected 4 hex digits, e.g. '18d1')")
    return clean


def validate_usb_pin_serial(raw_serial: str) -> str:
    """Validate a USB serial number strictly against `^[A-Za-z0-9._:-]{4,64}$`."""
    raw_s = str(raw_serial or "")
    if any(ch in raw_s for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"Invalid USB serial {raw_serial!r} (control characters forbidden)")
    clean = raw_s.strip()
    if not VALID_PIN_SERIAL_RE.fullmatch(clean) or clean.startswith("-"):
        raise ValueError(
            f"Invalid USB serial {raw_serial!r} (must match ^[A-Za-z0-9._:-]{{4,64}}$ without quotes or metacharacters)"
        )
    return clean


def _validate_usb_node_id(raw_node_id: str) -> str:
    """Validate a PhoneCluster node ID strictly against `^[a-z0-9][a-z0-9_-]{0,31}$`."""
    raw_s = str(raw_node_id or "")
    if any(ch in raw_s for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"Invalid node_id {raw_node_id!r} (control characters forbidden)")
    clean = raw_s.strip()
    if not VALID_NODE_ID_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid node_id {raw_node_id!r} (must match ^[a-z0-9][a-z0-9_-]{{0,31}}$)"
        )
    return clean


def node_usb_mode(node: NodeConfig) -> str:
    """Return `'adb'`, `'rndis'`, or `''` for a configured node."""
    tags = set(node.tags or [])
    if node.adb is not None or "usb-mode:adb" in tags:
        return "adb"
    if (
        "usb-mode:rndis" in tags
        or "usb-mode:ncm" in tags
        or (node.usb_iface and node.usb_iface.startswith("pcusb"))
        or bool(node.usb_host and node.usb_host not in {"127.0.0.1", "::1", "localhost"})
        or ("usb-hub" in tags and node.host not in {"127.0.0.1", "::1", "localhost"})
    ):
        return "rndis"
    return ""


def node_usb_serial(node: NodeConfig) -> str:
    """Resolve a node's enrolled USB hardware serial from `usb_serial`, `adb.serial`, or `usb-serial:` tag."""
    if node.usb_serial:
        return node.usb_serial.strip()
    if node.adb is not None and node.adb.serial:
        return node.adb.serial.strip()
    for tag in node.tags or []:
        if tag.startswith("usb-serial:"):
            val = tag.split(":", 1)[1].strip()
            if val:
                return val
    return ""


def node_usb_vendor_id(node: NodeConfig) -> str:
    """Resolve a node's configured 4-hex USB vendor ID from `usb_vendor_id` or `usb-vid:` tag."""
    if node.usb_vendor_id:
        return node.usb_vendor_id.strip().lower()
    for tag in node.tags or []:
        if tag.startswith("usb-vid:"):
            val = tag.split(":", 1)[1].strip().lower()
            if val:
                return val
    return ""


def node_usb_subnet_info(
    node: NodeConfig,
    *,
    fallback_index: int = 1,
    default_prefix: str = DEFAULT_USB_SUBNET_PREFIX,
) -> tuple[str, int, str, str]:
    """Return `(prefix, idx, host_ip, phone_ip)` for a Layer-3 USB node.

    Honors the node's configured `/30` USB IP (whether `10.77.<idx>.2`, `10.99.<idx>.2`,
    or any RFC1918 `/16` prefix) and falls back to `default_prefix` + `fallback_index`.
    """
    eff_host = node.effective_usb_host()
    if eff_host:
        try:
            ip_obj = ipaddress.IPv4Address(eff_host)
            octets = str(ip_obj).split(".")
            cand_prefix = f"{octets[0]}.{octets[1]}"
            idx = int(octets[2])
            if 1 <= idx <= 254 and int(octets[3]) == 2:
                validate_subnet_prefix(cand_prefix)
                return cand_prefix, idx, f"{cand_prefix}.{idx}.1", f"{cand_prefix}.{idx}.2"
        except (ValueError, IndexError):
            pass
    clean_prefix = validate_subnet_prefix(default_prefix)
    idx = max(1, min(62, int(fallback_index)))
    return clean_prefix, idx, f"{clean_prefix}.{idx}.1", f"{clean_prefix}.{idx}.2"


def node_pinned_iface(node: NodeConfig, idx: int) -> str:
    """Return the deterministic `pcusb<idx>` interface name for a Layer-3 node."""
    if node.usb_iface and VALID_PCUSB_IFACE_RE.fullmatch(node.usb_iface):
        return node.usb_iface
    for tag in node.tags or []:
        if tag.startswith("usb-iface:"):
            cand = tag.split(":", 1)[1].strip()
            if VALID_PCUSB_IFACE_RE.fullmatch(cand):
                return cand
    return f"pcusb{max(1, min(62, int(idx)))}"


def _read_text(path: Path, default: str = "") -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return default


def _read_int(path: Path, default: int = 0) -> int:
    raw = _read_text(path, "")
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


# ---------------------------------------------------------------------------
# 1. Pure-Stdlib Sysfs USB Device & Link Health Telemetry
# ---------------------------------------------------------------------------

def _is_usb_device_dir_name(name: str) -> bool:
    """Match sysfs USB device directories (`1-1`, `1-1.2`, `usb1`), excluding interface dirs (`1-1:1.0`)."""
    if ":" in name:
        return False
    return bool(re.fullmatch(r"(?:usb[0-9]+|[0-9]+-[0-9]+(?:\.[0-9]+)*)", name))


def _collect_device_interfaces(dev_dir: Path) -> list[dict[str, str]]:
    """Collect USB interface descriptors (`CC:SS:PP` + driver name) under a sysfs USB device directory."""
    prefix = f"{dev_dir.name}:"
    ifaces: list[dict[str, str]] = []
    try:
        children = sorted(dev_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return ifaces
    for child in children:
        if not child.name.startswith(prefix) or not child.is_dir():
            continue
        cls = _read_text(child / "bInterfaceClass").lower().zfill(2) if (child / "bInterfaceClass").exists() else ""
        sub = _read_text(child / "bInterfaceSubClass").lower().zfill(2) if (child / "bInterfaceSubClass").exists() else ""
        proto = _read_text(child / "bInterfaceProtocol").lower().zfill(2) if (child / "bInterfaceProtocol").exists() else ""
        drv = ""
        drv_link = child / "driver"
        if drv_link.exists():
            try:
                drv = drv_link.resolve().name
            except OSError:
                drv = ""
        code = f"{cls}:{sub}:{proto}" if (cls and sub and proto) else ""
        ifaces.append({"name": child.name, "code": code, "class": cls, "subclass": sub, "protocol": proto, "driver": drv})
    return ifaces


def inspect_sysfs_usb_devices(
    sys_bus_usb: Path = SYS_BUS_USB_DIR, *, only_serial: str | None = None
) -> list[dict[str, Any]]:
    """Inspect attached USB devices from `/sys/bus/usb/devices/` using pure stdlib.

    `only_serial` skips every other device after reading its serial number.
    """
    if not sys_bus_usb.is_dir():
        return []
    devices: list[dict[str, Any]] = []
    try:
        entries = sorted(sys_bus_usb.iterdir(), key=lambda p: p.name)
    except OSError:
        return []

    for entry in entries:
        if not _is_usb_device_dir_name(entry.name) or not entry.is_dir():
            continue
        serial = _read_text(entry / "serial")
        if only_serial is not None and serial != only_serial:
            continue
        vid = _read_text(entry / "idVendor").lower()
        pid = _read_text(entry / "idProduct").lower()
        if not vid:
            continue
        speed = _read_text(entry / "speed")
        power_control = _read_text(entry / "power" / "control") or "unknown"
        authorized = _read_text(entry / "authorized")
        dev_class = _read_text(entry / "bDeviceClass").lower().zfill(2) if (entry / "bDeviceClass").exists() else ""
        manufacturer = _read_text(entry / "manufacturer")
        product = _read_text(entry / "product")
        ifaces = _collect_device_interfaces(entry)
        iface_codes = [i["code"] for i in ifaces if i.get("code")]
        drivers = sorted({i["driver"] for i in ifaces if i.get("driver")})
        is_hub = dev_class == "09" or any(i.get("class") == "09" for i in ifaces)
        is_root_hub = entry.name.startswith("usb")
        is_hid_keyboard = any(
            i.get("code") == "03:01:01" or (i.get("class") == "03" and "keyboard" in product.lower())
            for i in ifaces
        )
        is_mass_storage = any(i.get("class") == "08" for i in ifaces)
        has_host_eth = bool(set(drivers) & HOST_ETH_USB_DRIVERS)

        devices.append(
            {
                "bus_port": entry.name,
                "sysfs_path": str(entry),
                "id_vendor": vid,
                "id_product": pid,
                "serial": serial,
                "manufacturer": manufacturer,
                "product": product,
                "speed_mbps": speed,
                "power_control": power_control,
                "authorized": authorized != "0",
                "device_class": dev_class,
                "interfaces": ifaces,
                "interface_codes": iface_codes,
                "drivers": drivers,
                "is_hub": is_hub,
                "is_root_hub": is_root_hub,
                "is_hid_keyboard": is_hid_keyboard,
                "is_mass_storage": is_mass_storage,
                "has_host_eth": has_host_eth,
            }
        )
    return devices


def find_usb_device_by_serial(
    serial: str,
    *,
    sys_bus_usb: Path = SYS_BUS_USB_DIR,
) -> dict[str, Any] | None:
    """Locate a physically present USB device in sysfs by exact hardware serial."""
    clean = str(serial or "").strip()
    if not clean:
        return None
    return next(iter(inspect_sysfs_usb_devices(sys_bus_usb=sys_bus_usb, only_serial=clean)), None)


def _climb_to_usb_parent(dev_dir: Path) -> Path | None:
    """Walk up from `/sys/class/net/<if>/device` or `/sys/block/<sdX>/device` to its USB device dir."""
    try:
        cur = dev_dir.resolve()
    except OSError:
        cur = dev_dir
    for _ in range(10):
        if (cur / "idVendor").is_file():
            return cur
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def inspect_usb_net_link_health(
    *,
    sys_net_dir: Path = SYS_NET_DIR,
    sys_bus_usb: Path = SYS_BUS_USB_DIR,
) -> list[dict[str, Any]]:
    """Inspect driver, USB speed, autosuspend state, and RX/TX error counters for USB net interfaces."""
    if not sys_net_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    try:
        entries = sorted(sys_net_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return []

    usb_by_serial = {
        d["serial"]: d
        for d in inspect_sysfs_usb_devices(sys_bus_usb=sys_bus_usb)
        if d.get("serial")
    }

    for entry in entries:
        iface = entry.name
        if iface == "lo":
            continue
        dev_link = entry / "device"
        driver = ""
        if dev_link.exists():
            drv_link = dev_link / "driver"
            if drv_link.exists():
                try:
                    driver = drv_link.resolve().name
                except OSError:
                    driver = ""
        is_usb_gadget = iface.startswith(("pcusb", "usb", "rndis")) or driver in SUPPORTED_USB_NET_DRIVERS
        if not is_usb_gadget or driver in HOST_ETH_USB_DRIVERS:
            continue

        usb_parent = _climb_to_usb_parent(dev_link) if dev_link.exists() else None
        vid = _read_text(usb_parent / "idVendor").lower() if usb_parent else ""
        pid = _read_text(usb_parent / "idProduct").lower() if usb_parent else ""
        serial = _read_text(usb_parent / "serial") if usb_parent else ""
        speed_mbps = _read_text(usb_parent / "speed") if usb_parent else ""
        power_control = (_read_text(usb_parent / "power" / "control") or "unknown") if usb_parent else "unknown"
        bus_port = usb_parent.name if usb_parent else ""

        if serial and serial in usb_by_serial and not speed_mbps:
            speed_mbps = str(usb_by_serial[serial].get("speed_mbps") or "")
            power_control = str(usb_by_serial[serial].get("power_control") or power_control)
            vid = vid or str(usb_by_serial[serial].get("id_vendor") or "")

        stats_dir = entry / "statistics"
        rx_errors = _read_int(stats_dir / "rx_errors", 0)
        tx_errors = _read_int(stats_dir / "tx_errors", 0)
        rx_dropped = _read_int(stats_dir / "rx_dropped", 0)
        tx_dropped = _read_int(stats_dir / "tx_dropped", 0)
        operstate = _read_text(entry / "operstate", "unknown").lower()
        mac = _read_text(entry / "address", "").lower()

        if driver in PREFERRED_USB_NET_DRIVERS:
            driver_tier = "preferred"
            driver_note = f"Optimal Linux gadget driver ({driver})"
        elif driver == "rndis_host":
            driver_tier = "info_legacy"
            driver_note = "Supported legacy RNDIS driver (normal on Linux 4.14 Halium/MIUI phones; prefer cdc_ncm when kernel supports it)"
        else:
            driver_tier = "info"
            driver_note = f"USB net driver: {driver or 'unknown'}"

        error_spike = (rx_errors + tx_errors) >= RX_TX_ERROR_WARN_THRESHOLD or (
            rx_dropped + tx_dropped
        ) >= RX_TX_DROP_WARN_THRESHOLD

        out.append(
            {
                "iface": iface,
                "pinned": bool(VALID_PCUSB_IFACE_RE.fullmatch(iface)),
                "driver": driver or "unknown",
                "driver_tier": driver_tier,
                "driver_note": driver_note,
                "operstate": operstate,
                "mac": mac,
                "id_vendor": vid,
                "id_product": pid,
                "serial": serial,
                "bus_port": bus_port,
                "speed_mbps": speed_mbps,
                "power_control": power_control,
                "rx_errors": rx_errors,
                "tx_errors": tx_errors,
                "rx_dropped": rx_dropped,
                "tx_dropped": tx_dropped,
                "error_spike": error_spike,
            }
        )
    return out


# ---------------------------------------------------------------------------
# 2. Hardware Serial-Number Pinning (`75-phonecluster-usb.rules` + `phonecluster-usb@.service`)
# ---------------------------------------------------------------------------

def generate_udev_pin_artifacts(
    config: ClusterConfig,
    *,
    sys_bus_usb: Path = SYS_BUS_USB_DIR,
    sys_net_dir: Path = SYS_NET_DIR,
    default_prefix: str = DEFAULT_USB_SUBNET_PREFIX,
    config_path: str = "/etc/phonecluster/cluster.json",
    ifup_script_path: str = str(DEFAULT_USB_IFUP_SCRIPT_PATH),
) -> dict[str, Any]:
    """Generate `75-phonecluster-usb.rules`, `phonecluster-usb@.service`, and helper ifup script.

    - Strictly validates `idVendor` (`^[0-9a-fA-F]{4}$`) and `serial` (`^[A-Za-z0-9._:-]{4,64}$`).
    - Emits TWO separate rules per Layer-3 node:
      1) `SUBSYSTEM=="usb"` rule setting `ATTR{power/control}="on"`
      2) `SUBSYSTEM=="net", SUBSYSTEMS=="usb"` rule setting `NAME="pcusb<idx>"`,
         `ENV{NM_UNMANAGED}="1"`, `TAG+="systemd"`,
         `ENV{SYSTEMD_WANTS}="phonecluster-usb@pcusb<idx>.service"` (explicit name, NEVER `%k`).
    - For `adb`-mode nodes: emits ONLY the `SUBSYSTEM=="usb"` `power/control="on"` rule and skips `pcusb*`.
    """
    clean_prefix = validate_subnet_prefix(default_prefix)
    live_usb = inspect_sysfs_usb_devices(sys_bus_usb=sys_bus_usb)
    live_net = inspect_usb_net_link_health(sys_net_dir=sys_net_dir, sys_bus_usb=sys_bus_usb)
    vid_by_serial: dict[str, str] = {}
    for d in live_usb:
        if d.get("serial") and d.get("id_vendor"):
            vid_by_serial[str(d["serial"])] = str(d["id_vendor"]).lower()
    for ln in live_net:
        if ln.get("serial") and ln.get("id_vendor"):
            vid_by_serial.setdefault(str(ln["serial"]), str(ln["id_vendor"]).lower())

    rules_lines: list[str] = [
        "# /etc/udev/rules.d/75-phonecluster-usb.rules",
        "# Generated by PhoneCluster (`pc usb-hub pin-udev`).",
        "# Numbered 75- strictly BEFORE Debian's 80-net-setup-link.rules so predictable naming never overrides pcusb*.",
        "",
    ]
    ifup_map_lines: list[str] = []
    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    l3_idx_counter = 0

    for node in config.nodes:
        mode = node_usb_mode(node)
        if not mode:
            continue
        raw_serial = node_usb_serial(node)
        if not raw_serial:
            warnings.append(f"Node '{node.id}' ({mode}) has no enrolled USB serial; skipped from udev pinning.")
            continue
        serial = validate_usb_pin_serial(raw_serial)

        raw_vid = node_usb_vendor_id(node) or vid_by_serial.get(serial, "")
        if not raw_vid:
            warnings.append(
                f"Node '{node.id}' (serial={serial}) has no idVendor in config or live sysfs; "
                "plug the phone in or set `usb_vendor_id` in cluster.json."
            )
            continue
        vid = validate_usb_vendor_id(raw_vid)

        # Rule 1 (ALL USB modes): disable USB autosuspend cleanly on the USB device itself
        rules_lines.append(f"# Node {node.id} ({mode}, serial={serial})")
        rules_lines.append(
            f'ACTION=="add|change", SUBSYSTEM=="usb", ATTR{{idVendor}}=="{vid}", ATTR{{serial}}=="{serial}", '
            f'TEST=="power/control", ATTR{{power/control}}="on"'
        )

        if mode == "adb":
            # ADB-mode nodes do NOT use pcusb* Layer-3 interfaces
            rules_lines.append("")
            entries.append(
                {
                    "node_id": node.id,
                    "mode": "adb",
                    "id_vendor": vid,
                    "serial": serial,
                    "iface": "",
                    "host_cidr": "",
                    "phone_ip": "",
                }
            )
            continue

        l3_idx_counter += 1
        prefix, idx, host_ip, phone_ip = node_usb_subnet_info(
            node, fallback_index=l3_idx_counter, default_prefix=clean_prefix
        )
        pinned_if = node_pinned_iface(node, idx)
        rp_mode = "2" if node.has_dual_plane() else "1"

        # Rule 2 (Layer-3 ONLY): deterministic pcusb<idx> rename + NM bypass + explicit SYSTEMD_WANTS (NEVER %k).
        # Emit BOTH ACTION=="add" and ACTION=="move" so Debian's usb0 -> pcusb<idx> rename always triggers bring-up.
        rules_lines.append(
            f'ACTION=="add", SUBSYSTEM=="net", SUBSYSTEMS=="usb", ATTRS{{idVendor}}=="{vid}", '
            f'ATTRS{{serial}}=="{serial}", NAME="{pinned_if}", ENV{{NM_UNMANAGED}}="1", '
            f'TAG+="systemd", ENV{{SYSTEMD_WANTS}}="phonecluster-usb@{pinned_if}.service", '
            f'RUN+="/usr/bin/systemctl --no-block start phonecluster-usb@{pinned_if}.service"'
        )
        rules_lines.append(
            f'ACTION=="move", SUBSYSTEM=="net", KERNEL=="{pinned_if}", ENV{{NM_UNMANAGED}}="1", '
            f'TAG+="systemd", ENV{{SYSTEMD_WANTS}}+="phonecluster-usb@{pinned_if}.service", '
            f'RUN+="/usr/bin/systemctl --no-block start phonecluster-usb@{pinned_if}.service"'
        )
        rules_lines.append("")

        ifup_map_lines.append(f'  {pinned_if}) HOST_CIDR="{host_ip}/30"; RP_MODE="{rp_mode}" ;;')
        entries.append(
            {
                "node_id": node.id,
                "mode": "rndis",
                "id_vendor": vid,
                "serial": serial,
                "iface": pinned_if,
                "prefix": prefix,
                "index": idx,
                "host_cidr": f"{host_ip}/30",
                "phone_ip": phone_ip,
                "dual_plane": node.has_dual_plane(),
            }
        )

    udev_rules = "\n".join(rules_lines).rstrip() + "\n"

    # Build helper ifup script executed by phonecluster-usb@.service (idempotent on boot/replug)
    case_block = "\n".join(ifup_map_lines) if ifup_map_lines else '  pcusb*) HOST_CIDR="" ;;'
    ifup_script = f"""#!/usr/bin/env bash
# {ifup_script_path} — Idempotent bring-up for pinned pcusb<idx> interfaces.
set -euo pipefail

IFACE="${{1:-}}"
if [[ ! "${{IFACE}}" =~ ^pcusb([1-9][0-9]*)$ ]]; then
  echo "Refusing invalid interface name: ${{IFACE}}" >&2
  exit 2
fi
IDX="${{BASH_REMATCH[1]}}"
HOST_CIDR="{clean_prefix}.${{IDX}}.1/30"
RP_MODE="1"

case "${{IFACE}}" in
{case_block}
esac

# Enforce IPv6 disabled, RA blocked, and strict/loose rp_filter before raising link
sysctl -w "net.ipv6.conf.${{IFACE}}.disable_ipv6=1" >/dev/null 2>&1 || true
sysctl -w "net.ipv6.conf.${{IFACE}}.accept_ra=0" >/dev/null 2>&1 || true
sysctl -w "net.ipv4.conf.${{IFACE}}.rp_filter=${{RP_MODE}}" >/dev/null 2>&1 || true

if command -v nmcli >/dev/null 2>&1; then
  nmcli dev set "${{IFACE}}" managed no >/dev/null 2>&1 || true
fi

ip addr flush dev "${{IFACE}}" 2>/dev/null || true
ip addr add "${{HOST_CIDR}}" dev "${{IFACE}}"
ip link set "${{IFACE}}" up

# Reapply dedicated nftables isolation table if present
if command -v nft >/dev/null 2>&1 && [[ -f /etc/phonecluster/usb_isolation.nft ]]; then
  nft -f /etc/phonecluster/usb_isolation.nft >/dev/null 2>&1 || true
fi
"""

    systemd_unit = f"""[Unit]
Description=PhoneCluster Pinned USB Interface Setup (%i)
BindsTo=sys-subsystem-net-devices-%i.device
After=sys-subsystem-net-devices-%i.device network-pre.target
Before=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={ifup_script_path} %i
"""

    return {
        "udev_rules_path": str(DEFAULT_UDEV_RULES_PATH),
        "systemd_unit_path": str(DEFAULT_USB_SYSTEMD_UNIT_PATH),
        "ifup_script_path": ifup_script_path,
        "udev_rules": udev_rules,
        "systemd_unit": systemd_unit,
        "ifup_script": ifup_script,
        "entries": entries,
        "warnings": warnings,
        "config_path": config_path,
    }


def _atomic_write_text(dest: Path, content: str, *, mode: int = 0o644) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {dest}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(dest))
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def apply_udev_pin_artifacts(
    artifacts: dict[str, Any],
    *,
    dry_run: bool = True,
    udev_rules_path: Path | None = None,
    systemd_unit_path: Path | None = None,
    ifup_script_path: Path | None = None,
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Write `75-phonecluster-usb.rules`, `phonecluster-usb@.service`, and ifup helper, then reload udev/systemd."""
    if dry_run:
        return {"applied": False, "dry_run": True, **artifacts}

    rules_dst = udev_rules_path or Path(artifacts["udev_rules_path"])
    unit_dst = systemd_unit_path or Path(artifacts["systemd_unit_path"])
    ifup_dst = ifup_script_path or Path(artifacts["ifup_script_path"])

    _atomic_write_text(rules_dst, str(artifacts["udev_rules"]), mode=0o644)
    _atomic_write_text(unit_dst, str(artifacts["systemd_unit"]), mode=0o644)
    _atomic_write_text(ifup_dst, str(artifacts["ifup_script"]), mode=0o755)

    runner = cmd_runner or subprocess.run
    reloaded: list[str] = []
    reload_errors: list[str] = []
    for argv in (
        ["systemctl", "daemon-reload"],
        ["udevadm", "control", "--reload-rules"],
        ["udevadm", "trigger", "--subsystem-match=net"],
    ):
        if cmd_runner is None and not shutil.which(argv[0]):
            continue
        res = runner(argv, shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0)
        if res.returncode == 0:
            reloaded.append(" ".join(argv))
        else:
            reload_errors.append(f"{' '.join(argv)}: {(res.stderr or res.stdout or f'rc={res.returncode}').strip()[:160]}")
    all_warnings = list(artifacts.get("warnings", []))
    for rerr in reload_errors:
        all_warnings.append(f"Reload failed ({rerr})")
    return {
        "applied": len(reload_errors) == 0,
        "dry_run": False,
        "files_written": [str(rules_dst), str(unit_dst), str(ifup_dst)],
        "reloaded": reloaded,
        "reload_errors": reload_errors,
        "entries": artifacts.get("entries", []),
        "warnings": all_warnings,
    }


def _prune_ifup_script_ifaces(ifup_script_path: Path, ifaces: set[str], *, dry_run: bool) -> bool:
    """Remove matching `pcusb<idx>)` case lines from the helper ifup script if present."""
    if not ifaces or not ifup_script_path.is_file():
        return False
    raw = _read_text(ifup_script_path, "")
    if not raw:
        return False
    lines = raw.splitlines()
    kept: list[str] = []
    removed_any = False
    for ln in lines:
        m = re.match(r"^\s*(pcusb[1-9][0-9]*)\)\s", ln)
        if m and m.group(1) in ifaces:
            removed_any = True
            continue
        kept.append(ln)
    if not removed_any:
        return False
    # Ensure the bash `case` block stays valid even if the last pinned interface line was removed
    rebuilt: list[str] = []
    i = 0
    while i < len(kept):
        rebuilt.append(kept[i])
        if kept[i].strip() == 'case "${IFACE}" in' and i + 1 < len(kept) and kept[i + 1].strip() == "esac":
            rebuilt.append('  pcusb*) HOST_CIDR="" ;;')
        i += 1
    if not dry_run:
        _atomic_write_text(ifup_script_path, "\n".join(rebuilt).rstrip("\n") + "\n", mode=0o755)
    return True


def remove_udev_pin(
    node_id_or_iface: str,
    *,
    dry_run: bool = False,
    udev_rules_path: Path = DEFAULT_UDEV_RULES_PATH,
    systemd_unit_path: Path = DEFAULT_USB_SYSTEMD_UNIT_PATH,
    ifup_script_path: Path = DEFAULT_USB_IFUP_SCRIPT_PATH,
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Cleanly remove a node's udev pinning stanza, stop/disable its `phonecluster-usb@` unit, and reload udev/systemd."""
    raw_target = str(node_id_or_iface or "")
    if any(ch in raw_target for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"Invalid node_id or interface {node_id_or_iface!r} (control characters forbidden)")
    target = raw_target.strip()
    is_iface_target = bool(VALID_PCUSB_IFACE_RE.fullmatch(target))
    if (target.startswith("pcusb") and not is_iface_target) or not (
        is_iface_target or VALID_NODE_ID_RE.fullmatch(target)
    ):
        raise ValueError(
            f"Invalid node_id or interface {node_id_or_iface!r} "
            "(must match ^[a-z0-9][a-z0-9_-]{0,31}$ or ^pcusb[1-9][0-9]*$)"
        )

    matched_ifaces: set[str] = set()
    removed_lines: list[str] = []
    warnings: list[str] = []
    found = False
    remaining_rules = ""

    if udev_rules_path.is_file():
        raw_rules = udev_rules_path.read_text(encoding="utf-8", errors="ignore")
        lines = raw_rules.splitlines()

        # Group file into header lines, `# Node <id> (...)` stanzas, and any standalone lines
        node_header_re = re.compile(r"^#\s*Node\s+([A-Za-z0-9._-]+)\b")
        target_iface_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(target)}(?![A-Za-z0-9_])")
        any_pcusb_re = re.compile(r"(?<![A-Za-z0-9_])(pcusb[1-9][0-9]*)(?![A-Za-z0-9_])")

        blocks: list[dict[str, Any]] = []
        current_node_block: dict[str, Any] | None = None
        for ln in lines:
            hm = node_header_re.match(ln)
            if hm:
                if current_node_block is not None:
                    blocks.append(current_node_block)
                current_node_block = {"kind": "node", "node_id": hm.group(1), "lines": [ln]}
                continue
            if current_node_block is not None:
                if ln.strip() == "":
                    current_node_block["lines"].append(ln)
                    blocks.append(current_node_block)
                    current_node_block = None
                else:
                    current_node_block["lines"].append(ln)
            else:
                blocks.append({"kind": "line", "node_id": "", "lines": [ln]})
        if current_node_block is not None:
            blocks.append(current_node_block)

        kept_lines: list[str] = []
        for blk in blocks:
            blk_lines: list[str] = blk["lines"]
            blk_text = "\n".join(blk_lines)
            if blk["kind"] == "node":
                matches = (blk["node_id"] == target) or (is_iface_target and bool(target_iface_re.search(blk_text)))
                if matches:
                    found = True
                    for ifc in any_pcusb_re.findall(blk_text):
                        matched_ifaces.add(ifc)
                    removed_lines.extend(l for l in blk_lines if l.strip())
                    continue
                kept_lines.extend(blk_lines)
            else:
                ln = blk_lines[0]
                if is_iface_target and ln.strip() and not ln.lstrip().startswith("#") and target_iface_re.search(ln):
                    found = True
                    matched_ifaces.add(target)
                    removed_lines.append(ln)
                    continue
                kept_lines.append(ln)

        # Collapse duplicate consecutive blank lines
        cleaned_lines: list[str] = []
        for ln in kept_lines:
            if ln.strip() == "" and cleaned_lines and cleaned_lines[-1].strip() == "":
                continue
            cleaned_lines.append(ln)
        remaining_rules = "\n".join(cleaned_lines).rstrip("\n") + "\n"
    else:
        warnings.append(f"Udev rules file not found: {udev_rules_path}")

    if is_iface_target and found:
        matched_ifaces.add(target)

    sorted_ifaces = sorted(matched_ifaces)
    if dry_run:
        ifup_would_update = _prune_ifup_script_ifaces(ifup_script_path, matched_ifaces, dry_run=True) if found else False
        return {
            "removed": False,
            "found": found,
            "dry_run": True,
            "target": target,
            "matched_ifaces": sorted_ifaces,
            "removed_lines": removed_lines,
            "udev_rules_path": str(udev_rules_path),
            "systemd_unit_path": str(systemd_unit_path),
            "ifup_script_path": str(ifup_script_path),
            "ifup_updated": ifup_would_update,
            "services_stopped": [],
            "reloaded": [],
            "reload_errors": [],
            "warnings": warnings,
            "remaining_rules": remaining_rules,
        }

    if not found:
        return {
            "removed": False,
            "found": False,
            "dry_run": False,
            "target": target,
            "matched_ifaces": sorted_ifaces,
            "removed_lines": [],
            "udev_rules_path": str(udev_rules_path),
            "systemd_unit_path": str(systemd_unit_path),
            "ifup_script_path": str(ifup_script_path),
            "ifup_updated": False,
            "services_stopped": [],
            "reloaded": [],
            "reload_errors": [],
            "warnings": warnings,
            "remaining_rules": remaining_rules,
        }

    _atomic_write_text(udev_rules_path, remaining_rules, mode=0o644)
    ifup_updated = _prune_ifup_script_ifaces(ifup_script_path, matched_ifaces, dry_run=False)

    runner = cmd_runner or subprocess.run
    services_stopped: list[str] = []
    reloaded: list[str] = []
    reload_errors: list[str] = []

    for iface in sorted_ifaces:
        unit_name = f"phonecluster-usb@{iface}.service"
        for action in ("stop", "disable"):
            argv = ["systemctl", action, unit_name]
            if cmd_runner is None and not shutil.which("systemctl"):
                continue
            try:
                res = runner(argv, shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0)
                if res.returncode == 0 and action == "stop" and unit_name not in services_stopped:
                    services_stopped.append(unit_name)
                elif res.returncode != 0:
                    msg = (res.stderr or res.stdout or "").strip()
                    if "not loaded" not in msg.lower() and "does not exist" not in msg.lower():
                        warnings.append(f"{' '.join(argv)}: {msg[:160]}")
            except (OSError, subprocess.SubprocessError) as exc:
                warnings.append(f"{' '.join(argv)} failed: {exc}")

    for argv in (
        ["systemctl", "daemon-reload"],
        ["udevadm", "control", "--reload-rules"],
    ):
        if cmd_runner is None and not shutil.which(argv[0]):
            continue
        try:
            res = runner(argv, shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0)
            if res.returncode == 0:
                reloaded.append(" ".join(argv))
            else:
                reload_errors.append(
                    f"{' '.join(argv)}: {(res.stderr or res.stdout or f'rc={res.returncode}').strip()[:160]}"
                )
        except (OSError, subprocess.SubprocessError) as exc:
            reload_errors.append(f"{' '.join(argv)}: {exc}")

    for rerr in reload_errors:
        warnings.append(f"Reload failed ({rerr})")

    return {
        "removed": len(reload_errors) == 0,
        "found": True,
        "dry_run": False,
        "target": target,
        "matched_ifaces": sorted_ifaces,
        "removed_lines": removed_lines,
        "udev_rules_path": str(udev_rules_path),
        "systemd_unit_path": str(systemd_unit_path),
        "ifup_script_path": str(ifup_script_path),
        "ifup_updated": ifup_updated,
        "services_stopped": services_stopped,
        "reloaded": reloaded,
        "reload_errors": reload_errors,
        "warnings": warnings,
        "remaining_rules": remaining_rules,
    }


# ---------------------------------------------------------------------------
# 3. Persistent Phone-Side `/30` Reconciler & Pinned-TLS Wi-Fi Fallback
# ---------------------------------------------------------------------------

def generate_phone_persist_bundle(
    node: NodeConfig,
    *,
    idx: int | None = None,
    default_prefix: str = DEFAULT_USB_SUBNET_PREFIX,
) -> dict[str, Any]:
    """Generate phone-side persistent `/30` reconciler for Tier 3 Ubuntu Touch & Tier 2 Debian/Magisk.

    Ensures the phone's USB gadget interface (`rndis0`/`usb0`/`ncm0`) retains its assigned
    `<prefix>.<idx>.2/30` IP whenever the USB gadget re-enumerates — even with ADB disabled.
    """
    prefix, eff_idx, host_ip, phone_ip = node_usb_subnet_info(
        node, fallback_index=(idx or 1), default_prefix=default_prefix
    )
    dual_plane = node.has_dual_plane()
    cluster_cidr = f"{prefix}.0.0/16"
    route_suffix = " metric 200" if dual_plane else ""
    # The kernel's file is read first: this runs every 5 seconds, and starting `sysctl` each time costs battery.
    rp_line = "\n  ".join(
        f'V=""; read -r V 2>/dev/null < "/proc/sys/net/ipv4/conf/{name}/rp_filter" || true\n'
        f'  [ "$V" = {val} ] || sysctl -w "net.ipv4.conf.{name}.rp_filter={val}" >/dev/null 2>&1 || true'
        for name, val in ([("all", 2), ("${IFACE}", 2)] if dual_plane else [("${IFACE}", 1)])
    )

    reconciler_script = f"""#!/bin/sh
# PhoneCluster Persistent Phone-Side USB /30 Reconciler ({node.id})
# Survives USB re-enumeration & resets (e.g. Ubuntu Touch 10.15.19.82 fallback) without ADB.
set -eu

PHONE_IP="{phone_ip}"
HOST_IP="{host_ip}"
CLUSTER_CIDR="{cluster_cidr}"

find_iface() {{
  for c in rndis0 usb0 ncm0; do
    if [ -d "/sys/class/net/${{c}}" ]; then
      echo "${{c}}"
      return 0
    fi
  done
  return 1
}}

apply_once() {{
  IFACE="$(find_iface)" || return 0
  case "$(ip -4 -o addr show dev "${{IFACE}}" 2>/dev/null)" in
    *"${{PHONE_IP}}/30"*) ;;
    *)
      command -v nmcli >/dev/null 2>&1 && nmcli dev set "${{IFACE}}" managed no >/dev/null 2>&1 || true
      ip addr flush dev "${{IFACE}}" 2>/dev/null || true
      ip addr add "${{PHONE_IP}}/30" dev "${{IFACE}}" 2>/dev/null || true
      ip link set "${{IFACE}}" up 2>/dev/null || true
      ;;
  esac
  {rp_line}
  ip route replace "${{CLUSTER_CIDR}}" via "${{HOST_IP}}" dev "${{IFACE}}"{route_suffix} 2>/dev/null || true
}}

if [ "${{1:-}}" = "--watch" ]; then
  while true; do
    apply_once
    sleep 5
  done
else
  apply_once
fi
"""

    ut_service = f"""[Unit]
Description=PhoneCluster USB /30 Persistent Reconciler ({node.id})
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/libexec/phonecluster-usb-phone-reconcile.sh --watch
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
"""

    ut_udev_rule = (
        'ACTION=="add|change", SUBSYSTEM=="net", KERNEL=="rndis0|usb0|ncm0", '
        'RUN+="/usr/local/libexec/phonecluster-usb-phone-reconcile.sh"'
    )

    from .android_helpers import render_magisk_usb_boot_script

    safe_node_id = node.id if VALID_NODE_ID_RE.fullmatch(node.id or "") else ""
    magisk_boot_script = render_magisk_usb_boot_script(eff_idx, prefix=prefix, node_id=safe_node_id)

    return {
        "node_id": node.id,
        "prefix": prefix,
        "index": eff_idx,
        "host_ip": host_ip,
        "phone_ip": phone_ip,
        "dual_plane": dual_plane,
        "reconciler_script": reconciler_script,
        "ubuntu_touch_service": ut_service,
        "ubuntu_touch_udev_rule": ut_udev_rule,
        "tier2_magisk_script": magisk_boot_script,
    }


def reconcile_phone_ip_via_wifi(
    controller: Any,
    node: NodeConfig,
    *,
    idx: int | None = None,
    default_prefix: str = DEFAULT_USB_SUBNET_PREFIX,
    timeout_sec: float = 12.0,
) -> dict[str, Any]:
    """Trigger phone-side `/30` IP re-application over the pinned-TLS Wi-Fi control plane."""
    wifi_host, wifi_port = node.plane_endpoint("wifi")
    if not wifi_host or not wifi_port:
        return {"ok": False, "error": f"Node '{node.id}' has no Wi-Fi plane configured for fallback reconciliation"}

    prefix, eff_idx, host_ip, phone_ip = node_usb_subnet_info(
        node, fallback_index=(idx or 1), default_prefix=default_prefix
    )
    payload = {
        "index": eff_idx,
        "prefix": prefix,
        "dual_plane": node.has_dual_plane(),
        "iface": "auto",
    }
    raw_body = safe_json_dumps(payload).encode("utf-8")
    with controller.config_lock:
        tok = controller.config.token_for_node(node)
        term = controller.config.master_term
    headers = build_signed_auth_headers(tok, method="POST", path="/usb/reconcile-ip", body=raw_body, term=term)
    headers["Content-Type"] = "application/json"

    opener = build_worker_opener(allow_plaintext=False)
    try:
        req = worker_request(
            node,
            wifi_host,
            wifi_port,
            "/usb/reconcile-ip",
            data=raw_body,
            headers=headers,
            method="POST",
            require_tls=True,
        )
        with opener.open(req, timeout=timeout_sec) as resp:
            body = json.loads(resp.read(65536).decode("utf-8") or "{}")
            return {"ok": bool(body.get("ok", True)), "via": f"{wifi_host}:{wifi_port}", "phone_ip": phone_ip, "host_ip": host_ip, **body}
    except WorkerTLSPolicyError as exc:
        return {"ok": False, "error": f"Pinned TLS required for Wi-Fi fallback reconcile: {exc}"}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "error": f"Worker HTTP {exc.code} during /usb/reconcile-ip"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "error": f"Wi-Fi fallback reconcile failed: {exc}"}


# ---------------------------------------------------------------------------
# 4. Strict IPv4 + IPv6 USB Isolation (`table inet phonecluster_usb`)
# ---------------------------------------------------------------------------

def _validate_port(port: int, name: str) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"{name} must be an integer between 1 and 65535 (got {port!r})")
    return int(port)


def generate_usb_isolation_rules(
    config: ClusterConfig,
    *,
    allow_ntp: bool = False,
    allow_dns: bool = False,
    allow_mqtt: bool = False,
    mqtt_port: int = 1883,
    allow_discovery: bool = False,
    allow_swarm: bool = False,
    serial_bridge_ports: Any = (),
) -> dict[str, Any]:
    """Build dedicated `table inet phonecluster_usb` nftables ruleset + iptables/ip6tables fallback.

    - Strictly scoped to `iifname "pcusb*"` / `oifname "pcusb*"` (never touches `eth0`, `wlan0`,
      `docker0`, WireGuard/Tailscale, or flushes host/Docker tables).
    - Blocks ALL IPv6 on `pcusb*` (eliminates `fe80::` link-local bypass to Master SSH/Dashboard).
    - Preserves `established,related` (Master-initiated pinned-TLS `:8765`, `pc sync`, `pc expose`).
    - Dynamically opens Tab 5 Network Guard proxy port ONLY if enabled in `cluster.json`.
    - Drops all other unsolicited inbound packets from `pcusb*` (blocking `:22` & `:8080`).
    - Blocks lateral `pcusb*` -> `pcusb*` forwarding unless `--allow-swarm` opens Swarm overlay ports.
    """
    clean_mqtt = _validate_port(int(mqtt_port), "mqtt_port")
    # Serial bridges (`pc serial-bridge`) share USB radios with the phones; each checks its own allow list.
    bridge_ports = sorted({_validate_port(int(p), "serial bridge port") for p in serial_bridge_ports or ()})
    gw_enabled = bool(config.gateway.enabled)
    gw_port = _validate_port(int(config.gateway.port or 8888), "gateway.port") if gw_enabled else 0

    in_rules: list[str] = [
        '    iifname != "pcusb*" return',
        "    ct state established,related accept",
        '    meta nfproto ipv6 counter drop comment "drop all IPv6 on USB phones (blocks fe80:: SSH/Dashboard bypass)"',
        "    ip protocol icmp icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } accept",
    ]
    if gw_enabled and gw_port:
        in_rules.append(f'    tcp dport {gw_port} accept comment "PhoneCluster Tab 5 Network Guard proxy"')
    if allow_ntp:
        in_rules.append('    udp dport 123 accept comment "NTP for air-gapped TLS and HMAC clock accuracy"')
    if allow_dns:
        in_rules.append('    udp dport 53 accept comment "Local DNS for USB phones"')
        in_rules.append('    tcp dport 53 accept comment "Local DNS TCP for USB phones"')
    if allow_mqtt:
        in_rules.append(f'    tcp dport {clean_mqtt} accept comment "Cluster MQTT broker"')
    if allow_discovery:
        in_rules.append('    udp dport 8766 accept comment "Opt-in PhoneCluster UDP discovery"')
    for port in bridge_ports:
        in_rules.append(f'    tcp dport {port} accept comment "PhoneCluster serial bridge (USB radio shared with phones)"')
    in_rules.append(
        '    counter drop comment "Block unsolicited USB worker access to Master SSH (:22), Dashboard (:8080), etc."'
    )

    fwd_rules: list[str] = [
        '    iifname != "pcusb*" oifname != "pcusb*" return',
        '    meta nfproto ipv6 iifname "pcusb*" counter drop',
        '    meta nfproto ipv6 oifname "pcusb*" counter drop',
    ]
    if allow_swarm:
        fwd_rules.extend(
            [
                '    iifname "pcusb*" oifname "pcusb*" ct state established,related accept',
                '    iifname "pcusb*" oifname "pcusb*" tcp dport { 2377, 7946 } accept comment "Docker Swarm control/gossip"',
                '    iifname "pcusb*" oifname "pcusb*" udp dport { 4789, 7946 } accept comment "Docker Swarm VXLAN/gossip"',
            ]
        )
    fwd_rules.extend(
        [
            '    iifname "pcusb*" oifname "pcusb*" counter drop comment "Block lateral phone-to-phone forwarding"',
            '    iifname "pcusb*" oifname != "pcusb*" ct state established,related accept',
            '    iifname "pcusb*" oifname != "pcusb*" counter drop comment "Keep USB phones air-gapped from LAN/WAN"',
        ]
    )

    nft_ruleset = (
        f"# Dedicated PhoneCluster USB IPv4 + IPv6 Isolation Table\n"
        f"# Scoped strictly to pcusb* interfaces — never touches eth0, wlan0, docker0, or VPNs.\n"
        f"add table inet {DEFAULT_NFT_TABLE}\n"
        f"flush table inet {DEFAULT_NFT_TABLE}\n\n"
        f"table inet {DEFAULT_NFT_TABLE} {{\n"
        f"  chain input {{\n"
        f"    type filter hook input priority 0; policy accept;\n"
        + "\n".join(in_rules)
        + "\n  }\n\n"
        f"  chain forward {{\n"
        f"    type filter hook forward priority 0; policy accept;\n"
        + "\n".join(fwd_rules)
        + "\n  }\n"
        f"}}\n"
    )

    # Clean iptables + ip6tables fallback (strictly dedicated chains scoped to pcusb+)
    ipt_cmds: list[list[str]] = [
        ["iptables", "-N", "PHONECLUSTER_USB_IN"],
        ["iptables", "-F", "PHONECLUSTER_USB_IN"],
        ["iptables", "-A", "PHONECLUSTER_USB_IN", "-i", "pcusb+", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ["iptables", "-A", "PHONECLUSTER_USB_IN", "-i", "pcusb+", "-p", "icmp", "-j", "ACCEPT"],
    ]
    if gw_enabled and gw_port:
        ipt_cmds.append(["iptables", "-A", "PHONECLUSTER_USB_IN", "-i", "pcusb+", "-p", "tcp", "--dport", str(gw_port), "-j", "ACCEPT"])
    if allow_ntp:
        ipt_cmds.append(["iptables", "-A", "PHONECLUSTER_USB_IN", "-i", "pcusb+", "-p", "udp", "--dport", "123", "-j", "ACCEPT"])
    if allow_dns:
        ipt_cmds.append(["iptables", "-A", "PHONECLUSTER_USB_IN", "-i", "pcusb+", "-p", "udp", "--dport", "53", "-j", "ACCEPT"])
        ipt_cmds.append(["iptables", "-A", "PHONECLUSTER_USB_IN", "-i", "pcusb+", "-p", "tcp", "--dport", "53", "-j", "ACCEPT"])
    if allow_mqtt:
        ipt_cmds.append(["iptables", "-A", "PHONECLUSTER_USB_IN", "-i", "pcusb+", "-p", "tcp", "--dport", str(clean_mqtt), "-j", "ACCEPT"])
    if allow_discovery:
        ipt_cmds.append(["iptables", "-A", "PHONECLUSTER_USB_IN", "-i", "pcusb+", "-p", "udp", "--dport", "8766", "-j", "ACCEPT"])
    for port in bridge_ports:
        ipt_cmds.append(["iptables", "-A", "PHONECLUSTER_USB_IN", "-i", "pcusb+", "-p", "tcp", "--dport", str(port), "-j", "ACCEPT"])
    ipt_cmds.extend(
        [
            ["iptables", "-A", "PHONECLUSTER_USB_IN", "-i", "pcusb+", "-j", "DROP"],
            ["iptables", "-N", "PHONECLUSTER_USB_FWD"],
            ["iptables", "-F", "PHONECLUSTER_USB_FWD"],
        ]
    )
    if allow_swarm:
        ipt_cmds.extend(
            [
                ["iptables", "-A", "PHONECLUSTER_USB_FWD", "-i", "pcusb+", "-o", "pcusb+", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                ["iptables", "-A", "PHONECLUSTER_USB_FWD", "-i", "pcusb+", "-o", "pcusb+", "-p", "tcp", "-m", "multiport", "--dports", "2377,7946", "-j", "ACCEPT"],
                ["iptables", "-A", "PHONECLUSTER_USB_FWD", "-i", "pcusb+", "-o", "pcusb+", "-p", "udp", "-m", "multiport", "--dports", "4789,7946", "-j", "ACCEPT"],
            ]
        )
    ipt_cmds.extend(
        [
            ["iptables", "-A", "PHONECLUSTER_USB_FWD", "-i", "pcusb+", "-o", "pcusb+", "-j", "DROP"],
            ["iptables", "-A", "PHONECLUSTER_USB_FWD", "-i", "pcusb+", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
            ["iptables", "-A", "PHONECLUSTER_USB_FWD", "-i", "pcusb+", "-j", "DROP"],
            # IPv6 drop on pcusb+
            ["ip6tables", "-N", "PHONECLUSTER_USB6_IN"],
            ["ip6tables", "-F", "PHONECLUSTER_USB6_IN"],
            ["ip6tables", "-A", "PHONECLUSTER_USB6_IN", "-i", "pcusb+", "-j", "DROP"],
            ["ip6tables", "-N", "PHONECLUSTER_USB6_FWD"],
            ["ip6tables", "-F", "PHONECLUSTER_USB6_FWD"],
            ["ip6tables", "-A", "PHONECLUSTER_USB6_FWD", "-i", "pcusb+", "-j", "DROP"],
            ["ip6tables", "-A", "PHONECLUSTER_USB6_FWD", "-o", "pcusb+", "-j", "DROP"],
        ]
    )

    return {
        "table": DEFAULT_NFT_TABLE,
        "nft_ruleset": nft_ruleset,
        "iptables_fallback": ipt_cmds,
        "options": {
            "gateway_port": gw_port if gw_enabled else None,
            "allow_ntp": bool(allow_ntp),
            "allow_dns": bool(allow_dns),
            "allow_mqtt": bool(allow_mqtt),
            "mqtt_port": clean_mqtt if allow_mqtt else None,
            "serial_bridge_ports": bridge_ports,
            "allow_discovery": bool(allow_discovery),
            "allow_swarm": bool(allow_swarm),
        },
    }


def _validate_abs_file_path(path: Path | str, name: str) -> str:
    """Validate an absolute filesystem path for safe systemd unit / script rendering."""
    raw = str(path or "")
    if any(ch in raw for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"Invalid {name} {path!r} (control characters forbidden)")
    clean = raw.strip()
    p = Path(clean)
    if (
        not clean
        or clean == "/"
        or not clean.startswith("/")
        or ".." in p.parts
        or not _SAFE_ABS_PATH_RE.fullmatch(clean)
    ):
        raise ValueError(f"Invalid {name} {path!r} (expected safe absolute path)")
    return clean


def render_usb_isolation_systemd_unit(
    persist_path: Path = DEFAULT_USB_ISOLATION_PERSIST_PATH,
) -> str:
    """Render boot-time `phonecluster-usb-isolation.service` oneshot unit for `nft -f <persist_path>`."""
    clean_path = _validate_abs_file_path(persist_path, "persist_path")
    return (
        "[Unit]\n"
        f"Description=PhoneCluster USB IPv4/IPv6 Isolation (table inet {DEFAULT_NFT_TABLE})\n"
        "After=network-pre.target\n"
        "Before=network.target\n"
        f"ConditionPathExists={clean_path}\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        f"ExecStart=/usr/sbin/nft -f {clean_path}\n"
        f"ExecReload=/usr/sbin/nft -f {clean_path}\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def apply_usb_isolation(
    spec: dict[str, Any],
    *,
    dry_run: bool = True,
    persist_path: Path = DEFAULT_USB_ISOLATION_PERSIST_PATH,
    isolation_service_path: Path | None = None,
    install_systemd_unit: bool = False,
    prefer_nft: bool | None = None,
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Apply `table inet phonecluster_usb` via `nft -f -` (falling back to iptables/ip6tables if `nft` absent).

    Persists the nftables ruleset atomically to `persist_path` and optionally installs + enables the
    boot-restore oneshot unit (`phonecluster-usb-isolation.service`). Never silently swallows
    persistence errors: always returns `persisted`, `persist_path`, and `persist_error`.
    """
    persist_dst = Path(persist_path)
    unit_target: Path | None
    if isolation_service_path is not None:
        unit_target = Path(isolation_service_path)
    elif install_systemd_unit:
        unit_target = DEFAULT_USB_ISOLATION_SERVICE_PATH
    elif (
        persist_dst == DEFAULT_USB_ISOLATION_PERSIST_PATH
        and DEFAULT_USB_ISOLATION_SERVICE_PATH.parent.is_dir()
        and os.access(DEFAULT_USB_ISOLATION_SERVICE_PATH.parent, os.W_OK)
    ):
        unit_target = DEFAULT_USB_ISOLATION_SERVICE_PATH
    else:
        unit_target = None

    if dry_run:
        return {
            "applied": False,
            "dry_run": True,
            "persisted": False,
            "persist_path": str(persist_dst),
            "persist_error": "",
            "systemd_unit_installed": False,
            "systemd_unit_path": str(unit_target or DEFAULT_USB_ISOLATION_SERVICE_PATH),
            "systemd_unit": render_usb_isolation_systemd_unit(persist_dst),
            **spec,
        }
    runner = cmd_runner or subprocess.run
    if prefer_nft is None:
        has_nft = bool(shutil.which("nft")) if cmd_runner is None else True
    else:
        has_nft = bool(prefer_nft)
    if has_nft:
        res = runner(
            ["nft", "-f", "-"],
            input=str(spec["nft_ruleset"]),
            shell=False,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        if res.returncode != 0:
            return {
                "applied": False,
                "backend": "nftables",
                "persisted": False,
                "persist_path": str(persist_dst),
                "persist_error": "",
                "error": (res.stderr or res.stdout or "nft failed").strip()[:300],
            }
        persisted = False
        persist_error = ""
        try:
            _atomic_write_text(persist_dst, str(spec["nft_ruleset"]), mode=0o644)
            persisted = True
        except OSError as exc:
            persist_error = str(exc)
            LOG.warning("Failed to persist USB isolation ruleset to %s: %s", persist_dst, exc)

        systemd_unit_installed = False
        systemd_unit_enabled = False
        systemd_unit_path_str = ""
        systemd_unit_error = ""
        if persisted and unit_target is not None:
            systemd_unit_path_str = str(unit_target)
            try:
                unit_text = render_usb_isolation_systemd_unit(persist_dst)
                _atomic_write_text(unit_target, unit_text, mode=0o644)
                systemd_unit_installed = True
            except (OSError, ValueError) as exc:
                systemd_unit_error = str(exc)
                LOG.warning("Failed to install USB isolation systemd unit %s: %s", unit_target, exc)
            if systemd_unit_installed and (cmd_runner is not None or shutil.which("systemctl")):
                enable_errs: list[str] = []
                for argv in (
                    ["systemctl", "daemon-reload"],
                    ["systemctl", "enable", unit_target.name],
                ):
                    try:
                        r_sys = runner(
                            argv,
                            shell=False,
                            stdin=subprocess.DEVNULL,
                            capture_output=True,
                            text=True,
                            timeout=15.0,
                        )
                        if r_sys.returncode != 0:
                            enable_errs.append(
                                f"{' '.join(argv)}: {(r_sys.stderr or r_sys.stdout or f'rc={r_sys.returncode}').strip()[:160]}"
                            )
                        elif argv[1] == "enable":
                            systemd_unit_enabled = True
                    except (OSError, subprocess.SubprocessError) as exc:
                        enable_errs.append(f"{' '.join(argv)}: {exc}")
                if enable_errs:
                    systemd_unit_error = "; ".join(enable_errs)

        return {
            "applied": True,
            "backend": "nftables",
            "table": spec["table"],
            "options": spec["options"],
            "persisted": persisted,
            "persist_path": str(persist_dst),
            "persist_error": persist_error,
            "systemd_unit_installed": systemd_unit_installed,
            "systemd_unit_path": systemd_unit_path_str,
            "systemd_unit_enabled": systemd_unit_enabled,
            "systemd_unit_error": systemd_unit_error,
        }

    # Fallback to iptables + ip6tables (BOTH required so IPv6 link-local is never left open!)
    if cmd_runner is None:
        missing_bins = [b for b in ("iptables", "ip6tables") if not shutil.which(b)]
        if missing_bins:
            return {
                "applied": False,
                "backend": "iptables",
                "persisted": False,
                "persist_path": str(persist_dst),
                "persist_error": "",
                "error": f"Cannot apply complete IPv4+IPv6 USB isolation: missing {', '.join(missing_bins)} (and nft not available)",
            }
    for argv in spec.get("iptables_fallback") or []:
        res = runner(argv, shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10.0)
        # `-N` exits 1 when the chain already exists; every other rule command MUST succeed!
        is_create_chain = len(argv) >= 2 and argv[1] == "-N"
        if res.returncode != 0 and not is_create_chain:
            return {
                "applied": False,
                "backend": "iptables",
                "persisted": False,
                "persist_path": str(persist_dst),
                "persist_error": "",
                "error": f"{' '.join(argv)} failed: {(res.stderr or res.stdout or f'rc={res.returncode}').strip()[:240]}",
            }
    for tbl_bin, hook, chain in (
        ("iptables", "INPUT", "PHONECLUSTER_USB_IN"),
        ("iptables", "FORWARD", "PHONECLUSTER_USB_FWD"),
        ("ip6tables", "INPUT", "PHONECLUSTER_USB6_IN"),
        ("ip6tables", "FORWARD", "PHONECLUSTER_USB6_FWD"),
    ):
        chk = runner([tbl_bin, "-C", hook, "-j", chain], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10.0)
        if chk.returncode != 0:
            ins = runner([tbl_bin, "-I", hook, "1", "-j", chain], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10.0)
            if ins.returncode != 0:
                return {
                    "applied": False,
                    "backend": "iptables",
                    "persisted": False,
                    "persist_path": str(persist_dst),
                    "persist_error": "",
                    "error": f"{tbl_bin} -I {hook} 1 -j {chain} failed: {(ins.stderr or ins.stdout or f'rc={ins.returncode}').strip()[:240]}",
                }
    return {
        "applied": True,
        "backend": "iptables",
        "table": spec["table"],
        "options": spec["options"],
        "persisted": False,
        "persist_path": str(persist_dst),
        "persist_error": "",
        "systemd_unit_installed": False,
        "systemd_unit_path": "",
        "systemd_unit_enabled": False,
        "systemd_unit_error": "",
    }


def remove_usb_isolation(
    *,
    dry_run: bool = True,
    persist_path: Path | None = None,
    isolation_service_path: Path | None = None,
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Remove ONLY `table inet phonecluster_usb` (and fallback chains), never touching host/Docker tables.

    The saved rules and their boot service go first: the service, a phone being plugged in and the hub
    router all load the saved file again.
    """
    saved = DEFAULT_USB_ISOLATION_PERSIST_PATH if persist_path is None else Path(persist_path)
    unit = DEFAULT_USB_ISOLATION_SERVICE_PATH if isolation_service_path is None else Path(isolation_service_path)
    if dry_run:
        return {"removed": False, "dry_run": True, "command": "\n".join((
            f"systemctl disable {unit.name}", f"rm -f {unit} {saved}", f"nft delete table inet {DEFAULT_NFT_TABLE}"))}
    runner = cmd_runner or subprocess.run
    removed_backends: list[str] = []
    removed_files: list[str] = []
    errors: list[str] = []
    has_systemctl = cmd_runner is not None or bool(shutil.which("systemctl"))

    def systemctl(*argv: str) -> None:
        if not has_systemctl:
            return
        try:
            done = runner(["systemctl", *argv], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0)
            if done.returncode != 0:
                LOG.warning("systemctl %s: %s", " ".join(argv), (done.stderr or done.stdout or "").strip()[:200])
        except (OSError, subprocess.SubprocessError) as exc:
            LOG.warning("systemctl %s: %s", " ".join(argv), exc)

    had_unit = os.path.lexists(unit)
    if had_unit:
        systemctl("disable", unit.name)
    for path in (unit, saved):
        try:
            path.unlink()
            removed_files.append(str(path))
        except FileNotFoundError:
            pass
        except OSError as exc:
            errors.append(f"could not delete {path}: {exc.strerror or exc}")
    if had_unit:
        systemctl("daemon-reload")
    if cmd_runner is not None or shutil.which("nft"):
        res = runner(
            ["nft", "delete", "table", "inet", DEFAULT_NFT_TABLE],
            shell=False,
            env={**os.environ, "LC_ALL": "C"},  # the error text is read below
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        if res.returncode == 0:
            removed_backends.append("nftables")
        elif "no such file" not in (res.stderr or "").lower():  # nft's words for "there is no such table"
            errors.append(f"nft: {(res.stderr or res.stdout or f'rc={res.returncode}').strip()[:240]}")
    for tbl_bin, hook, chain in (
        ("iptables", "INPUT", "PHONECLUSTER_USB_IN"),
        ("iptables", "FORWARD", "PHONECLUSTER_USB_FWD"),
        ("ip6tables", "INPUT", "PHONECLUSTER_USB6_IN"),
        ("ip6tables", "FORWARD", "PHONECLUSTER_USB6_FWD"),
    ):
        if cmd_runner is None and not shutil.which(tbl_bin):
            continue
        runner([tbl_bin, "-D", hook, "-j", chain], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5.0)
        runner([tbl_bin, "-F", chain], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5.0)
        r = runner([tbl_bin, "-X", chain], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5.0)
        if r.returncode == 0 and tbl_bin not in removed_backends:
            removed_backends.append(tbl_bin)
    return {"removed": not errors, "backends": removed_backends, "files_removed": removed_files, "error": "; ".join(errors)}


def _is_permission_error_text(text: str) -> bool:
    low = (text or "").lower()
    return any(
        needle in low
        for needle in (
            "permission denied",
            "operation not permitted",
            "must be root",
            "you must be root",
        )
    )


def inspect_usb_isolation_status(
    *,
    cmd_runner: CommandRunner | None = None,
    persist_path: Path = DEFAULT_USB_ISOLATION_PERSIST_PATH,
) -> dict[str, Any]:
    """Inspect whether `table inet phonecluster_usb` (or iptables fallback) is active and enforces IPv4+IPv6."""
    runner = cmd_runner or subprocess.run
    permission_denied = False
    try:
        config_present = bool(persist_path.is_file())
    except PermissionError:
        config_present = False
        permission_denied = True
    except OSError:
        config_present = False
    config_path_str = str(persist_path)

    if cmd_runner is not None or shutil.which("nft"):
        try:
            res = runner(
                ["nft", "list", "table", "inet", DEFAULT_NFT_TABLE],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            if res.returncode == 0 and "chain input" in res.stdout:
                txt = res.stdout
                ipv6_blocked = "nfproto ipv6" in txt and "drop" in txt
                lateral_blocked = 'iifname "pcusb*" oifname "pcusb*"' in txt and "drop" in txt
                ntp_allowed = "udp dport 123" in txt or "udp dport ntp" in txt
                established_ok = "established,related" in txt and "accept" in txt
                return {
                    "active": True,
                    "backend": "nftables",
                    "table": DEFAULT_NFT_TABLE,
                    "ipv6_blocked": ipv6_blocked,
                    "lateral_blocked": lateral_blocked,
                    "ntp_allowed": ntp_allowed,
                    "established_ok": established_ok,
                    "permission_denied": False,
                    "config_present": config_present,
                    "config_path": config_path_str,
                    "raw": txt[:4000],
                }
            if res.returncode != 0 and _is_permission_error_text((res.stderr or "") + "\n" + (res.stdout or "")):
                permission_denied = True
        except PermissionError:
            permission_denied = True
        except (OSError, subprocess.SubprocessError):
            pass

    if cmd_runner is not None or shutil.which("iptables"):
        try:
            r4 = runner(["iptables", "-S", "PHONECLUSTER_USB_IN"], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5.0)
            if r4.returncode != 0 and _is_permission_error_text((r4.stderr or "") + "\n" + (r4.stdout or "")):
                permission_denied = True
            elif r4.returncode == 0 and "-j DROP" in r4.stdout:
                r4_in = runner(["iptables", "-S", "INPUT"], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5.0)
                if r4_in.returncode == 0 and r4_in.stdout.strip() and "-j PHONECLUSTER_USB_IN" not in r4_in.stdout:
                    return {
                        "active": False,
                        "backend": "iptables",
                        "table": "PHONECLUSTER_USB_IN",
                        "ipv6_blocked": False,
                        "lateral_blocked": False,
                        "ntp_allowed": False,
                        "established_ok": False,
                        "permission_denied": False,
                        "config_present": config_present,
                        "config_path": config_path_str,
                        "raw": r4.stdout[:4000],
                    }
                r4_fwd = runner(["iptables", "-S", "PHONECLUSTER_USB_FWD"], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5.0)
                r4_fwd_top = runner(["iptables", "-S", "FORWARD"], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5.0)
                fwd_hooked = not (r4_fwd_top.returncode == 0 and r4_fwd_top.stdout.strip()) or ("-j PHONECLUSTER_USB_FWD" in r4_fwd_top.stdout)
                lateral_ok = (
                    r4_fwd.returncode == 0
                    and fwd_hooked
                    and "pcusb+" in r4_fwd.stdout
                    and "-j DROP" in r4_fwd.stdout
                )
                r6_ok = False
                if cmd_runner is not None or shutil.which("ip6tables"):
                    r6 = runner(["ip6tables", "-S", "PHONECLUSTER_USB6_IN"], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5.0)
                    r6_in = runner(["ip6tables", "-S", "INPUT"], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5.0)
                    r6_hooked = not (r6_in.returncode == 0 and r6_in.stdout.strip()) or ("-j PHONECLUSTER_USB6_IN" in r6_in.stdout)
                    r6_ok = r6.returncode == 0 and r6_hooked and "-j DROP" in r6.stdout
                return {
                    "active": True,
                    "backend": "iptables",
                    "table": "PHONECLUSTER_USB_IN",
                    "ipv6_blocked": r6_ok,
                    "lateral_blocked": lateral_ok,
                    "ntp_allowed": "--dport 123" in r4.stdout,
                    "established_ok": "ESTABLISHED" in r4.stdout,
                    "permission_denied": False,
                    "config_present": config_present,
                    "config_path": config_path_str,
                    "raw": r4.stdout[:4000],
                }
        except PermissionError:
            permission_denied = True
        except (OSError, subprocess.SubprocessError):
            pass

    return {
        "active": False,
        "backend": "none",
        "table": DEFAULT_NFT_TABLE,
        "ipv6_blocked": False,
        "lateral_blocked": False,
        "ntp_allowed": False,
        "established_ok": False,
        "permission_denied": permission_denied,
        "config_present": config_present,
        "config_path": config_path_str,
        "raw": "",
    }


# ---------------------------------------------------------------------------
# 5. Mode-Switch-Safe USBGuard Policy Generator (BadUSB Protection)
# ---------------------------------------------------------------------------

def _mounted_usb_storage_mountpoints(
    proc_mounts: Path = PROC_MOUNTS_PATH,
    sys_block_dir: Path = Path("/sys/block"),
) -> dict[str, list[str]]:
    """Map USB storage device sysfs paths/serials to currently mounted mountpoints (e.g. `/mnt/backup`)."""
    mounts_by_dev: dict[str, list[str]] = {}
    try:
        lines = proc_mounts.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return {}
    for ln in lines:
        parts = ln.split()
        if len(parts) < 2:
            continue
        dev_node, mnt = parts[0], parts[1]
        if not dev_node.startswith("/dev/"):
            continue
        base = Path(dev_node).name
        # Strip partition suffix (sda1 -> sda, nvme0n1p1 -> nvme0n1)
        blk = re.sub(r"(?:p)?[0-9]+$", "", base) if base.startswith(("sd", "hd", "vd")) else base
        mounts_by_dev.setdefault(blk, []).append(mnt)

    usb_mounts: dict[str, list[str]] = {}
    if not sys_block_dir.is_dir():
        return usb_mounts
    for blk, mnts in mounts_by_dev.items():
        dev_link = sys_block_dir / blk / "device"
        if not dev_link.exists():
            continue
        usb_parent = _climb_to_usb_parent(dev_link)
        if usb_parent is not None and (usb_parent / "idProduct").is_file():
            usb_mounts[usb_parent.name] = sorted(set(mnts))
    return usb_mounts


def generate_usbguard_policy(
    config: ClusterConfig,
    *,
    allow_adb: bool = False,
    sys_bus_usb: Path = SYS_BUS_USB_DIR,
    proc_mounts: Path = PROC_MOUNTS_PATH,
    sys_block_dir: Path = Path("/sys/block"),
) -> dict[str, Any]:
    """Generate a mode-switch-safe `/etc/usbguard/rules.conf` with strict BadUSB precedence.

    Precedence order:
    1. TOP-PRIORITY BadUSB rejects on enrolled phones: block HID (`03:*:*`) & Mass Storage (`08:*:*`).
    2. Preserve Master hardware: root hubs, attached external USB hubs, attached interactive USB keyboards
       (with loud lockout warning), and attached mounted USB storage/backup drives (itemized).
    3. Allow enrolled phones across mode switches (`id <vid>:* serial "<serial>"`):
       - Layer-3 nodes: CDC NCM/ECM/Data/RNDIS (`02:0d:* 02:06:* 0a:00:* e0:01:03 ef:04:01`; `ff:42:01` ONLY if `allow_adb`).
       - `adb`-mode nodes: always include `ff:42:01`.
    4. Default-reject unrecognized newly plugged USB devices.
    """
    live_devs = inspect_sysfs_usb_devices(sys_bus_usb=sys_bus_usb)
    usb_mounts = _mounted_usb_storage_mountpoints(proc_mounts=proc_mounts, sys_block_dir=sys_block_dir)
    live_by_serial = {d["serial"]: d for d in live_devs if d.get("serial")}

    enrolled_phones: list[dict[str, str]] = []
    enrolled_serials: set[str] = set()
    warnings: list[str] = []

    for node in config.nodes:
        mode = node_usb_mode(node)
        if not mode:
            continue
        raw_ser = node_usb_serial(node)
        if not raw_ser:
            warnings.append(f"Node '{node.id}' ({mode}) has no USB serial; skipped from USBGuard policy.")
            continue
        serial = validate_usb_pin_serial(raw_ser)
        raw_vid = node_usb_vendor_id(node) or str((live_by_serial.get(serial) or {}).get("id_vendor") or "")
        if not raw_vid:
            warnings.append(f"Node '{node.id}' (serial={serial}) has no idVendor; connect phone or set usb_vendor_id.")
            continue
        vid = validate_usb_vendor_id(raw_vid)
        enrolled_serials.add(serial)
        enrolled_phones.append({"node_id": node.id, "mode": mode, "id_vendor": vid, "serial": serial})

    rules: list[str] = [
        "# /etc/usbguard/rules.conf — Generated by PhoneCluster (`pc usb-hub usbguard generate`)",
        "# Strict precedence: (1) Block BadUSB HID/Mass-Storage on phones, (2) Preserve Master hubs/drives/keyboards,",
        "# (3) Allow enrolled phones across mode switches, (4) Default-reject unrecognized USB devices.",
        "",
        "# 1. TOP-PRIORITY BadUSB protection on enrolled phones (block keyboard & rogue mass-storage emulation)",
    ]
    for ph in enrolled_phones:
        bad_if = " ".join(USBGUARD_BADUSB_INTERFACES)
        rules.append(
            f'reject id {ph["id_vendor"]}:* serial "{ph["serial"]}" with-interface one-of {{ {bad_if} }}'
        )

    rules.extend(
        [
            "",
            "# 2. Preserve Master USB root hubs, external USB hubs, host Ethernet, and attached backup/storage drives",
            "allow with-interface equals { 09:00:* }",
        ]
    )

    preserved_drives: list[dict[str, Any]] = []
    preserved_hubs: list[dict[str, Any]] = []
    attached_keyboards: list[dict[str, Any]] = []

    for dev in live_devs:
        ser = str(dev.get("serial") or "")
        vid = str(dev.get("id_vendor") or "").lower()
        pid = str(dev.get("id_product") or "").lower()
        if not VALID_VID_RE.fullmatch(vid) or not VALID_VID_RE.fullmatch(pid):
            continue
        if ser and ser in enrolled_serials:
            continue
        if dev.get("is_root_hub"):
            continue
        ser_clause = ""
        if ser and VALID_PIN_SERIAL_RE.fullmatch(ser):
            ser_clause = f' serial "{ser}"'

        if dev.get("is_hub"):
            rules.append(f'allow id {vid}:{pid}{ser_clause} with-interface one-of {{ 09:00:* }}')
            preserved_hubs.append({"id": f"{vid}:{pid}", "product": dev.get("product") or "USB Hub", "bus_port": dev["bus_port"]})
        elif dev.get("has_host_eth"):
            rules.append(f'allow id {vid}:{pid}{ser_clause} # Host USB Ethernet ({",".join(dev.get("drivers") or [])})')
        elif dev.get("is_mass_storage") and dev["bus_port"] in usb_mounts:
            mnts = usb_mounts[dev["bus_port"]]
            rules.append(f'allow id {vid}:{pid}{ser_clause} with-interface one-of {{ 08:*:* }} # Mounted drive: {",".join(mnts)}')
            preserved_drives.append(
                {
                    "id": f"{vid}:{pid}",
                    "serial": ser,
                    "product": dev.get("product") or "USB Storage Drive",
                    "mountpoints": mnts,
                    "bus_port": dev["bus_port"],
                }
            )
        elif dev.get("is_hid_keyboard"):
            rules.append(f'allow id {vid}:{pid}{ser_clause} with-interface one-of {{ 03:*:* }} # Interactive USB keyboard')
            attached_keyboards.append({"id": f"{vid}:{pid}", "product": dev.get("product") or "USB Keyboard", "bus_port": dev["bus_port"]})
            warnings.append(
                f"CONSOLE LOCKOUT WARNING: Interactive USB keyboard detected ({vid}:{pid} '{dev.get('product') or 'Keyboard'}'). "
                "It has been allowlisted above; test with `--apply --test-seconds 60` before committing permanently."
            )

    rules.extend(["", "# 3. Allow enrolled PhoneCluster phones across USB gadget mode switches (VID:* + serial)"])
    for ph in enrolled_phones:
        ifaces = list(USBGUARD_L3_INTERFACES)
        if ph["mode"] == "adb" or allow_adb:
            ifaces.append(USBGUARD_ADB_INTERFACE)
        if_spec = " ".join(ifaces)
        rules.append(
            f'allow id {ph["id_vendor"]}:* serial "{ph["serial"]}" with-interface one-of {{ {if_spec} }}'
        )

    rules.extend(
        [
            "",
            "# 4. Default-reject unrecognized newly plugged USB devices",
            "reject",
            "",
        ]
    )

    return {
        "rules_path": str(DEFAULT_USBGUARD_RULES_PATH),
        "rules_conf": "\n".join(rules),
        "enrolled_phones": enrolled_phones,
        "preserved_hubs": preserved_hubs,
        "preserved_drives": preserved_drives,
        "attached_keyboards": attached_keyboards,
        "warnings": warnings,
        "allow_adb": bool(allow_adb),
    }


def audit_usbguard_policy(
    *,
    rules_path: Path = DEFAULT_USBGUARD_RULES_PATH,
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Audit live USBGuard daemon status and verify BadUSB HID/Mass-Storage rejects precede allows."""
    runner = cmd_runner or subprocess.run
    installed = bool(shutil.which("usbguard")) if cmd_runner is None else True
    service_active = False
    if installed:
        try:
            r = runner(
                ["systemctl", "is-active", "usbguard"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=4.0,
            )
            service_active = r.returncode == 0 and r.stdout.strip() == "active"
        except (OSError, subprocess.SubprocessError):
            service_active = False

    rules_text = _read_text(rules_path, "")
    lines = [ln.strip() for ln in rules_text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    first_badusb_reject_idx = next(
        (i for i, ln in enumerate(lines) if ln.startswith("reject ") and "03:*:*" in ln and "08:*:*" in ln),
        -1,
    )
    first_phone_allow_idx = next(
        (i for i, ln in enumerate(lines) if ln.startswith("allow id ") and "serial " in ln and ("02:0d:*" in ln or "ff:42:01" in ln)),
        -1,
    )
    badusb_blocks_present = first_badusb_reject_idx >= 0
    precedence_ok = badusb_blocks_present and (first_phone_allow_idx < 0 or first_badusb_reject_idx < first_phone_allow_idx)
    default_reject = bool(lines and lines[-1] == "reject")

    return {
        "installed": installed,
        "active": service_active,
        "rules_present": bool(rules_text),
        "rules_path": str(rules_path),
        "badusb_blocks_present": badusb_blocks_present,
        "precedence_ok": precedence_ok,
        "default_reject": default_reject,
        "rule_count": len(lines),
    }


def apply_usbguard_policy(
    policy: dict[str, Any],
    *,
    dry_run: bool = True,
    test_seconds: int = 0,
    rules_path: Path | None = None,
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Install `/etc/usbguard/rules.conf` with optional `--test-seconds` dead-man's rollback."""
    if dry_run:
        return {"applied": False, "dry_run": True, "test_seconds": int(test_seconds), **policy}
    dst = rules_path or Path(policy["rules_path"])
    prev_backup = dst.read_text(encoding="utf-8", errors="ignore") if dst.is_file() else None
    runner = cmd_runner or subprocess.run
    backup_file = dst.parent / ".rules.conf.phonecluster-rollback"

    # First the way back, then the new rules: they may cut off the keyboard of the person who tries them.
    rollback_scheduled = False
    if int(test_seconds) > 0:
        secs = max(10, min(600, int(test_seconds)))
        # Dead-man's rollback via systemd-run (positional args, no quoting risk). It fails while an earlier test still
        # waits for its answer; the backup of that one must stay as it is.
        try:
            r_rb = runner(
                [
                    "systemd-run",
                    "--unit=phonecluster-usbguard-rollback",
                    f"--on-active={secs}s",
                    "/bin/sh",
                    "-c",
                    'if [ -f "$1" ]; then cp -- "$1" "$2" && systemctl restart usbguard; fi',
                    "_",
                    str(backup_file),
                    str(dst),
                ],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10.0,
            )
            rollback_scheduled = r_rb.returncode == 0
            detail = (r_rb.stderr or r_rb.stdout or f"rc={r_rb.returncode}").strip()[:200]
        except (OSError, subprocess.SubprocessError) as exc:
            detail = str(exc)[:200]
        if not rollback_scheduled:
            return {"applied": False, "error": f"Nothing was changed: the automatic rollback could not be prepared ({detail})."}
        _atomic_write_text(backup_file, prev_backup if prev_backup is not None else "allow\n", mode=0o600)

    _atomic_write_text(dst, str(policy["rules_conf"]), mode=0o600)
    if cmd_runner is not None or shutil.which("systemctl"):
        r = runner(["systemctl", "restart", "usbguard"], shell=False, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0)
        if r.returncode != 0:
            if prev_backup is not None:
                _atomic_write_text(dst, prev_backup, mode=0o600)
            return {"applied": False, "error": (r.stderr or r.stdout or "Failed restarting usbguard").strip()[:300]}

    return {
        "applied": True,
        "dry_run": False,
        "rules_path": str(dst),
        "test_seconds": int(test_seconds),
        "rollback_scheduled": rollback_scheduled,
        "confirm_hint": (
            f"Run `sudo rm -f {dst.parent / '.rules.conf.phonecluster-rollback'}` within {test_seconds}s to confirm."
            if rollback_scheduled
            else ""
        ),
    }


# ---------------------------------------------------------------------------
# 6. Unified USB Security & Link Health Audit (for `pc doctor` & Dashboard Tab 5)
# ---------------------------------------------------------------------------

def audit_udev_pinning_file(
    config: ClusterConfig,
    *,
    udev_rules_path: Path = DEFAULT_UDEV_RULES_PATH,
) -> dict[str, Any]:
    """Verify `75-phonecluster-usb.rules` exists, uses `NM_UNMANAGED=1`, and pins Layer-3 serials without `%k`."""
    l3_nodes = [n for n in config.nodes if node_usb_mode(n) == "rndis"]
    raw = _read_text(udev_rules_path, "")
    if not raw:
        return {
            "present": False,
            "path": str(udev_rules_path),
            "nm_unmanaged": False,
            "uses_bad_kernel_var": False,
            "pinned_serials": [],
            "missing_l3_nodes": [n.id for n in l3_nodes],
            "ok": len(l3_nodes) == 0,
        }
    nm_ok = 'ENV{NM_UNMANAGED}=="1"' in raw or 'ENV{NM_UNMANAGED}="1"' in raw
    uses_bad_k = "phonecluster-usb@%k.service" in raw
    pinned_serials = sorted(set(re.findall(r'ATTRS?\{serial\}=="([^"]+)"', raw)))
    missing_l3 = [n.id for n in l3_nodes if node_usb_serial(n) and node_usb_serial(n) not in pinned_serials]
    return {
        "present": True,
        "path": str(udev_rules_path),
        "nm_unmanaged": nm_ok,
        "uses_bad_kernel_var": uses_bad_k,
        "pinned_serials": pinned_serials,
        "missing_l3_nodes": missing_l3,
        "ok": nm_ok and not uses_bad_k and not missing_l3,
    }


def audit_adbkey_permissions(*, home_dir: Path | None = None) -> dict[str, Any]:
    """Verify `~/.android/adbkey` has strict `0600` permissions when present."""
    hp = (home_dir if home_dir is not None else Path.home()).resolve()
    key_path = hp / ".android" / "adbkey"
    if not key_path.exists():
        return {"present": False, "path": str(key_path), "mode_octal": "", "ok": True}
    try:
        mode = stat.S_IMODE(key_path.stat().st_mode)
    except OSError:
        return {"present": True, "path": str(key_path), "mode_octal": "unknown", "ok": False}
    return {
        "present": True,
        "path": str(key_path),
        "mode_octal": oct(mode),
        "ok": (mode & 0o077) == 0,
    }


def collect_usb_security_audit(
    config: ClusterConfig,
    *,
    sys_net_dir: Path = SYS_NET_DIR,
    sys_bus_usb: Path = SYS_BUS_USB_DIR,
    udev_rules_path: Path = DEFAULT_UDEV_RULES_PATH,
    usbguard_rules_path: Path = DEFAULT_USBGUARD_RULES_PATH,
    home_dir: Path | None = None,
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Collect complete mode-aware USB hardening, link health, isolation, and USBGuard status."""
    links = inspect_usb_net_link_health(sys_net_dir=sys_net_dir, sys_bus_usb=sys_bus_usb)
    usb_devs = inspect_sysfs_usb_devices(sys_bus_usb=sys_bus_usb)
    link_by_serial = {l["serial"]: l for l in links if l.get("serial")}
    link_by_iface = {l["iface"]: l for l in links}
    dev_by_serial = {d["serial"]: d for d in usb_devs if d.get("serial")}

    udev_info = audit_udev_pinning_file(config, udev_rules_path=udev_rules_path)
    iso_info = inspect_usb_isolation_status(cmd_runner=cmd_runner)
    ug_info = audit_usbguard_policy(rules_path=usbguard_rules_path, cmd_runner=cmd_runner)
    adbkey_info = audit_adbkey_permissions(home_dir=home_dir)

    node_rows: list[dict[str, Any]] = []
    l3_idx = 0
    l3_with_adb_enabled: list[str] = []
    error_spike_nodes: list[str] = []
    airgapped_l3_count = 0

    for node in config.nodes:
        mode = node_usb_mode(node)
        if not mode:
            continue
        ser = node_usb_serial(node)
        vid = node_usb_vendor_id(node)
        live_dev = dev_by_serial.get(ser) if ser else None
        if live_dev and not vid:
            vid = str(live_dev.get("id_vendor") or "")

        if mode == "rndis":
            l3_idx += 1
            prefix, idx, host_ip, phone_ip = node_usb_subnet_info(node, fallback_index=l3_idx)
            pinned_if = node_pinned_iface(node, idx)
            link = (link_by_serial.get(ser) if ser else None) or link_by_iface.get(pinned_if)
            if not node.has_dual_plane():
                airgapped_l3_count += 1
            # Detect whether ADB interface (ff:42:01) is still exposed on a production Layer-3 phone
            if live_dev and USBGUARD_ADB_INTERFACE in (live_dev.get("interface_codes") or []):
                l3_with_adb_enabled.append(node.id)
            if link and link.get("error_spike"):
                error_spike_nodes.append(node.id)
            node_rows.append(
                {
                    "node_id": node.id,
                    "mode": "rndis",
                    "serial": ser,
                    "id_vendor": vid,
                    "iface": (link or {}).get("iface") or pinned_if,
                    "pinned": bool(link and link.get("pinned")),
                    "host_ip": host_ip,
                    "phone_ip": phone_ip,
                    "present": bool(live_dev or link),
                    "driver": (link or {}).get("driver") or "offline",
                    "driver_tier": (link or {}).get("driver_tier") or "info",
                    "speed_mbps": (link or {}).get("speed_mbps") or (live_dev or {}).get("speed_mbps") or "",
                    "power_control": (link or {}).get("power_control") or (live_dev or {}).get("power_control") or "unknown",
                    "operstate": (link or {}).get("operstate") or "down",
                    "rx_errors": int((link or {}).get("rx_errors") or 0),
                    "tx_errors": int((link or {}).get("tx_errors") or 0),
                    "rx_dropped": int((link or {}).get("rx_dropped") or 0),
                    "tx_dropped": int((link or {}).get("tx_dropped") or 0),
                    "error_spike": bool(link and link.get("error_spike")),
                    "dual_plane": node.has_dual_plane(),
                }
            )
        else:
            node_rows.append(
                {
                    "node_id": node.id,
                    "mode": "adb",
                    "serial": ser,
                    "id_vendor": vid,
                    "iface": f"adb:{node.worker_port}",
                    "pinned": True,
                    "host_ip": "127.0.0.1",
                    "phone_ip": "127.0.0.1",
                    "present": bool(live_dev),
                    "driver": "adb",
                    "driver_tier": "preferred",
                    "speed_mbps": (live_dev or {}).get("speed_mbps") or "",
                    "power_control": (live_dev or {}).get("power_control") or "unknown",
                    "operstate": "up" if live_dev else "down",
                    "rx_errors": 0,
                    "tx_errors": 0,
                    "rx_dropped": 0,
                    "tx_dropped": 0,
                    "error_spike": False,
                    "dual_plane": node.has_dual_plane(),
                }
            )

    socket_path = Path(config.usb_watchdog.socket_path)
    try:
        socket_present = stat.S_ISSOCK(socket_path.stat().st_mode)
    except OSError:
        socket_present = False

    return {
        "nodes": node_rows,
        "udev": udev_info,
        "isolation": iso_info,
        "usbguard": ug_info,
        "adbkey": adbkey_info,
        "socket_helper": {
            "socket_path": str(socket_path),
            "available": socket_present,
        },
        "l3_with_adb_enabled": l3_with_adb_enabled,
        "error_spike_nodes": error_spike_nodes,
        "airgapped_l3_without_ntp": bool(airgapped_l3_count > 0 and iso_info.get("active") and not iso_info.get("ntp_allowed")),
        "unassigned_usb_links": [l for l in links if l["serial"] not in {r["serial"] for r in node_rows if r.get("serial")}],
    }


# ---------------------------------------------------------------------------
# 7. Automated Hands-Free Reboot Verifier & ADB Lockdown Safety Interlock
# ---------------------------------------------------------------------------

def _reboot_verified_path(state_dir: Path | None = None) -> Path:
    base = Path(state_dir) if state_dir is not None else (Path.home() / ".phonecluster")
    return base / REBOOT_VERIFIED_FILENAME


def _load_reboot_verified_map(path: Path) -> dict[str, dict[str, Any]]:
    if not path.is_file() or path.is_symlink():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    nodes_obj = raw.get("nodes") if isinstance(raw.get("nodes"), dict) else raw
    out: dict[str, dict[str, Any]] = {}
    for k, v in nodes_obj.items():
        if not isinstance(k, str) or not VALID_NODE_ID_RE.fullmatch(k):
            continue
        if isinstance(v, dict) and isinstance(v.get("verified_at"), (int, float)) and not isinstance(v.get("verified_at"), bool):
            out[k] = dict(v)
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            ts = float(v)
            out[k] = {
                "verified_at": ts,
                "verified_at_iso": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
            }
    return out


def record_reboot_verified(
    node_id: str,
    *,
    state_dir: Path | None = None,
    timestamp: float | None = None,
) -> dict[str, Any]:
    """Persist a node's successful hands-free reboot verification timestamp (`0600` atomic write)."""
    clean_id = _validate_usb_node_id(node_id)
    if timestamp is not None:
        if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
            raise ValueError(f"timestamp must be a finite numeric epoch (got {timestamp!r})")
        ts = float(timestamp)
    else:
        ts = float(time.time())
    iso_str = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    dest = _reboot_verified_path(state_dir)
    existing = _load_reboot_verified_map(dest)
    existing[clean_id] = {"verified_at": ts, "verified_at_iso": iso_str}
    payload = {"version": 1, "nodes": existing}
    _atomic_write_text(dest, json.dumps(payload, indent=2, sort_keys=True) + "\n", mode=0o600)
    return {
        "node_id": clean_id,
        "verified_at": ts,
        "verified_at_iso": iso_str,
        "path": str(dest),
    }


def get_reboot_verified_at(
    node_id: str,
    *,
    state_dir: Path | None = None,
) -> float | None:
    """Return the last successful hands-free reboot verification epoch timestamp for `node_id`, or `None`."""
    clean_id = _validate_usb_node_id(node_id)
    dest = _reboot_verified_path(state_dir)
    data = _load_reboot_verified_map(dest)
    entry = data.get(clean_id)
    if not isinstance(entry, dict):
        return None
    val = entry.get("verified_at")
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    return None


def check_adb_disable_interlock(
    node_id: str,
    *,
    force: bool = False,
    state_dir: Path | None = None,
) -> tuple[bool, str]:
    """Gate disabling ADB on a prior verified hands-free reboot (unless `force=True`)."""
    clean_id = _validate_usb_node_id(node_id)
    if force:
        return True, f"ADB disable safety interlock bypassed with --force for node '{clean_id}'."
    verified_at = get_reboot_verified_at(clean_id, state_dir=state_dir)
    if verified_at is not None:
        iso_str = datetime.fromtimestamp(verified_at, tz=timezone.utc).isoformat()
        return True, f"Node '{clean_id}' passed hands-free reboot verification at {iso_str}; safe to disable ADB."
    return (
        False,
        f"Refusing to disable ADB on node '{clean_id}': hands-free reboot verification has not passed yet. "
        f"Run `pc usb-hub verify-reboot {clean_id}` first to confirm automatic USB + worker recovery, "
        "or pass `--force` to override.",
    )


def _probe_plain_http_refused(host: str, port: int, timeout: float = 3.0) -> bool:
    """Actively probe plain HTTP `/health` to confirm a pinned-TLS worker refuses unencrypted traffic."""
    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        resp.read(512)
        return resp.status in {400, 403, 426, 497}
    except (OSError, http.client.HTTPException, socket.timeout):
        return True
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def _normalize_poll_result(
    raw: Any,
    node: NodeConfig,
    *,
    live_plain_http_probe: bool,
    controller: Any,
) -> dict[str, Any]:
    """Normalize a `poll_fn(node)` dict or `NodeSnapshot` into a uniform health check record."""
    if raw is None:
        return {
            "online": False,
            "status": 0,
            "tls_ok": False,
            "plain_http_refused": False,
            "health": {},
            "error": "no response",
        }
    if hasattr(raw, "online") and hasattr(raw, "health"):
        online = bool(getattr(raw, "online", False))
        health = dict(getattr(raw, "health", {}) or {})
        status = 200 if online else 0
        error = str(getattr(raw, "error", "") or "")
        explicit_tls: bool | None = None
        explicit_plain_refused: bool | None = None
    elif isinstance(raw, dict):
        if "health" in raw and isinstance(raw["health"], dict):
            health = dict(raw["health"])
            online = bool(raw.get("online", True))
        else:
            health = dict(raw)
            online = bool(raw.get("online", raw.get("ready_for_jobs", False)))
        raw_status = raw.get("status", 200 if online else 0)
        status = int(raw_status) if isinstance(raw_status, int) and not isinstance(raw_status, bool) else (200 if online else 0)
        error = str(raw.get("error", "") or "")
        explicit_tls = bool(raw["tls"]) if isinstance(raw.get("tls"), bool) else None
        explicit_plain_refused = bool(raw["plain_http_refused"]) if "plain_http_refused" in raw else None
    else:
        return {
            "online": False,
            "status": 0,
            "tls_ok": False,
            "plain_http_refused": False,
            "health": {},
            "error": f"unsupported poll result type: {type(raw).__name__}",
        }

    tls_info = health.get("tls") if isinstance(health.get("tls"), dict) else {}
    if explicit_tls is not None:
        tls_ok = explicit_tls
    elif tls_info:
        tls_ok = bool(tls_info.get("enabled")) and bool(node.tls_fingerprint or tls_info.get("fingerprint_sha256"))
    else:
        tls_ok = bool(node.tls_fingerprint)

    if explicit_plain_refused is not None:
        plain_http_refused = explicit_plain_refused
    elif "plain_http_allowed" in tls_info:
        plain_http_refused = not bool(tls_info.get("plain_http_allowed"))
    elif online and live_plain_http_probe:
        try:
            ctl_host, ctl_port, _ = controller.transport.control_endpoint(node)
        except Exception:
            ctl_host = node.effective_usb_host() or node.host
            ctl_port = node.worker_port
        plain_http_refused = _probe_plain_http_refused(ctl_host, ctl_port)
    else:
        plain_http_refused = False

    return {
        "online": online,
        "status": status,
        "tls_ok": tls_ok,
        "plain_http_refused": plain_http_refused,
        "health": health,
        "error": error,
    }


def _find_node_in_controller(controller: Any, node_id: str) -> NodeConfig | None:
    cfg = getattr(controller, "config", None)
    if cfg is None:
        return None
    lock = getattr(controller, "config_lock", None)
    if lock is not None:
        with lock:
            getter = getattr(cfg, "get_node", None)
            if callable(getter):
                return getter(node_id)
            return next((n for n in getattr(cfg, "nodes", []) if n.id == node_id), None)
    getter = getattr(cfg, "get_node", None)
    if callable(getter):
        return getter(node_id)
    return next((n for n in getattr(cfg, "nodes", []) if n.id == node_id), None)


def _is_ubuntu_touch_node(node: NodeConfig) -> bool:
    tags = {str(t).lower() for t in (node.tags or [])}
    if "ubuntu-touch" in tags or "ubports" in tags:
        return True
    if str(getattr(node, "ssh_user", "") or "").strip() == "phablet":
        return True
    if str(getattr(node, "os_type", "") or "").strip().lower() in {"ubuntu-touch", "ubports"}:
        return True
    return False


def _is_debian_chroot_context(
    node: NodeConfig,
    *,
    health: dict[str, Any] | None = None,
    probe_runtime: dict[str, str] | None = None,
) -> bool:
    """Return True when a node represents a Tier 2 Debian chroot worker."""
    h = health or {}
    rt = str(h.get("runtime_env") or "").strip().lower()
    os_env = str(h.get("os_env") or "").strip().lower()
    if rt == "debian-chroot" or os_env.startswith("debian") or bool(h.get("chroot_installed")):
        return True
    pr = probe_runtime or {}
    if pr.get("DEBIAN_CHROOT") == "1" or str(pr.get("OS_ENV") or "").strip().lower().startswith("debian"):
        return True
    tags = {str(t).lower() for t in (node.tags or [])}
    if tags & {"debian-chroot", "debian-13", "debian", "chroot"}:
        return True
    if str(getattr(node, "os_type", "") or "").strip().lower().startswith("debian"):
        return True
    return False


def _build_ssh_target(node: NodeConfig) -> tuple[str, int]:
    host = node.effective_usb_host() or node.host
    user = str(node.ssh_user or "").strip()
    port = _validate_port(int(node.ssh_port or 22), "ssh_port")
    if not host or any(ch in host for ch in ("\x00", "\n", "\r", " ", ";", "|", "&", "$", "`", "'", '"')):
        raise ValueError(f"Invalid SSH host {host!r}")
    if user:
        if any(ch in user for ch in ("\x00", "\n", "\r", " ", ";", "|", "&", "$", "`", "'", '"')) or user.startswith("-"):
            raise ValueError(f"Invalid SSH user {user!r}")
        return f"{user}@{host}", port
    return host, port


def verify_node_reboot(
    controller: Any,
    node_id: str,
    *,
    timeout_sec: float = 120.0,
    state_dir: Path | None = None,
    cmd_runner: CommandRunner | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    poll_fn: Callable[[NodeConfig], dict[str, Any]] | None = None,
    sys_bus_usb: Path = SYS_BUS_USB_DIR,
    sys_net_dir: Path = SYS_NET_DIR,
) -> dict[str, Any]:
    """Trigger a real node reboot and verify full hands-free recovery across all 5 layers.

    Layers verified:
    1. `usb_gadget_reenumerated`: pinned serial present in sysfs with active USB net driver
       (`rndis_host`, `cdc_ncm`, or `cdc_ether`).
    2. `master_pcusb_bringup`: `ip -br addr show dev pcusb<idx>` holds `<prefix>.<idx>.1/30`
       AND `journalctl -u phonecluster-usb@pcusb<idx>.service` logged a post-reboot `Finished` line.
    3. `phone_usb_persistence`: `rndis0`/`usb0` holds `<prefix>.<idx>.2/30` + `pref 5000` rule
       (and `/data/local/tmp/pc-usb-boot.log` has post-reboot entries on Android).
    4. `worker_tls_telemetry`: pinned HTTPS `/health` returns `200 OK`, `ready_for_jobs: True`,
       plain HTTP refused, and live CPU/RAM/TEMP/BAT telemetry populated.
    5. `battery_guard_survival`: if `vr-25/acc` is installed and `battery_pct > 60`, confirms
       `battery_status != "CHARGING"`.

    Persists `reboot_verified.json` (`0600`) ONLY when all checks pass.
    """
    clean_node_id = _validate_usb_node_id(node_id)
    if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)) or float(timeout_sec) <= 0:
        raise ValueError(f"timeout_sec must be a positive number (got {timeout_sec!r})")
    eff_timeout = float(timeout_sec)

    node = _find_node_in_controller(controller, clean_node_id)
    if node is None:
        return {
            "ok": False,
            "node_id": clean_node_id,
            "error": f"Unknown node '{clean_node_id}'",
            "checks": [],
            "last_reboot_verified_at": get_reboot_verified_at(clean_node_id, state_dir=state_dir),
            "duration_sec": 0.0,
        }

    from .android_helpers import adb_run, adb_run_root

    runner = cmd_runner or subprocess.run
    start_mono = time.monotonic()
    reboot_epoch = time.time()

    raw_serial = node_usb_serial(node)
    clean_serial = validate_usb_pin_serial(raw_serial) if raw_serial else ""
    is_ut = _is_ubuntu_touch_node(node)
    is_android = not is_ut
    prefix, idx, host_ip, phone_ip = node_usb_subnet_info(node)
    pinned_if = node_pinned_iface(node, idx)
    cluster_cidr = f"{prefix}.0.0/16"

    # 0. Trigger reboot via ADB (Android) or SSH (Ubuntu Touch / non-ADB fallback)
    reboot_triggered = False
    reboot_method = ""
    reboot_error = ""

    if clean_serial and is_android:
        try:
            r_reb = adb_run(clean_serial, ["reboot"], timeout=15.0, cmd_runner=cmd_runner)
            if r_reb.returncode == 0:
                reboot_triggered = True
                reboot_method = f"adb -s {clean_serial} reboot"
            else:
                reboot_error = (r_reb.stderr or r_reb.stdout or f"adb reboot rc={r_reb.returncode}").strip()[:200]
        except (OSError, subprocess.SubprocessError) as exc:
            reboot_error = f"adb reboot failed: {exc}"

    if not reboot_triggered:
        try:
            ssh_target, ssh_port = _build_ssh_target(node)
            r_ssh = runner(
                [
                    "ssh",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=8",
                    *ssh_options(node.id, known_hosts_path(getattr(controller, "config", None))),
                    "-p",
                    str(ssh_port),
                    ssh_target,
                    "sudo reboot || reboot",
                ],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            stderr_low = (r_ssh.stderr or "").lower()
            ssh_refused = any(
                k in stderr_low
                for k in ("permission denied", "connection refused", "could not resolve", "no route to host")
            )
            if r_ssh.returncode == 0 or (r_ssh.returncode == 255 and not ssh_refused):
                reboot_triggered = True
                reboot_method = f"ssh -p {ssh_port} {ssh_target} 'sudo reboot || reboot'"
            else:
                reboot_error = (r_ssh.stderr or r_ssh.stdout or f"ssh reboot rc={r_ssh.returncode}").strip()[:200]
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            if not reboot_error:
                reboot_error = f"ssh reboot failed: {exc}"

    def _do_poll() -> dict[str, Any]:
        try:
            raw_p = poll_fn(node) if poll_fn is not None else controller.check_node_health(node)
        except Exception as exc:
            raw_p = {"online": False, "error": str(exc)}
        return _normalize_poll_result(
            raw_p,
            node,
            live_plain_http_probe=(poll_fn is None),
            controller=controller,
        )

    # Wait for disconnect + automatic reconnect within timeout_sec.
    # Track both real elapsed time and simulated sleep_fn steps so offline unit tests never spin.
    poll_step = min(3.0, max(0.5, eff_timeout / 20.0))
    disconnect_budget = min(30.0, eff_timeout / 3.0)
    simulated_elapsed = 0.0
    saw_disconnect = False
    reconnected = False
    last_poll: dict[str, Any] = {
        "online": False,
        "status": 0,
        "tls_ok": False,
        "plain_http_refused": False,
        "health": {},
        "error": reboot_error or "not polled",
    }

    if reboot_triggered:
        # Phase A: observe disconnect
        while max(time.monotonic() - start_mono, simulated_elapsed) < disconnect_budget:
            last_poll = _do_poll()
            if not last_poll["online"]:
                saw_disconnect = True
                break
            sleep_fn(poll_step)
            simulated_elapsed += poll_step

        # Phase B: wait for automatic reconnect
        while max(time.monotonic() - start_mono, simulated_elapsed) < eff_timeout:
            last_poll = _do_poll()
            if last_poll["online"]:
                reconnected = True
                break
            sleep_fn(poll_step)
            simulated_elapsed += poll_step

    checks: list[dict[str, Any]] = []

    # Layer 1: usb_gadget_reenumerated
    valid_l3_drivers = {"rndis_host", "cdc_ncm", "cdc_ether"}
    live_dev = find_usb_device_by_serial(clean_serial, sys_bus_usb=sys_bus_usb) if clean_serial else None
    live_links = inspect_usb_net_link_health(sys_net_dir=sys_net_dir, sys_bus_usb=sys_bus_usb)
    matching_link = next(
        (
            ln
            for ln in live_links
            if (clean_serial and ln.get("serial") == clean_serial) or ln.get("iface") == pinned_if
        ),
        None,
    )
    dev_drivers = set((live_dev or {}).get("drivers") or [])
    if matching_link and matching_link.get("driver"):
        dev_drivers.add(str(matching_link["driver"]))
    active_net_drivers = sorted(dev_drivers & valid_l3_drivers)
    layer1_ok = bool(clean_serial and live_dev is not None and active_net_drivers)
    checks.append(
        {
            "name": "usb_gadget_reenumerated",
            "ok": layer1_ok,
            "detail": (
                f"Serial '{clean_serial}' present in sysfs with active driver(s): {', '.join(active_net_drivers)}"
                if layer1_ok
                else (
                    f"Node '{clean_node_id}' has no enrolled USB serial"
                    if not clean_serial
                    else (
                        f"Serial '{clean_serial}' not found in {sys_bus_usb}"
                        if live_dev is None
                        else f"Serial '{clean_serial}' present, but no active USB net driver in {sorted(valid_l3_drivers)} (found: {sorted(dev_drivers)})"
                    )
                )
            ),
        }
    )

    # Layer 2: master_pcusb_bringup
    ip_has_host_cidr = False
    ip_detail = ""
    try:
        r_ip = runner(
            ["ip", "-br", "addr", "show", "dev", pinned_if],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        ip_out = (r_ip.stdout or "").strip()
        ip_has_host_cidr = r_ip.returncode == 0 and f"{host_ip}/30" in ip_out
        ip_detail = ip_out or (r_ip.stderr or "").strip() or f"rc={r_ip.returncode}"
    except (OSError, subprocess.SubprocessError) as exc:
        ip_detail = str(exc)

    journal_post_reboot_finished = False
    journal_detail = ""
    try:
        r_jnl = runner(
            [
                "journalctl",
                "-u",
                f"phonecluster-usb@{pinned_if}.service",
                "--since",
                f"@{max(0, int(reboot_epoch) - 2)}",
                "--no-pager",
                "--output=short-unix",
            ],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        j_out = (r_jnl.stdout or "").strip()
        if r_jnl.returncode == 0 and j_out:
            for jline in j_out.splitlines():
                if "Finished" not in jline:
                    continue
                ts_m = re.match(r"^(\d+(?:\.\d+)?)\s", jline.strip())
                if ts_m:
                    if float(ts_m.group(1)) >= reboot_epoch - 5.0:
                        journal_post_reboot_finished = True
                        journal_detail = jline.strip()[:200]
                        break
                else:
                    journal_post_reboot_finished = True
                    journal_detail = jline.strip()[:200]
                    break
        if not journal_detail:
            journal_detail = j_out[:180] or (r_jnl.stderr or "").strip()[:180] or "no post-reboot Finished entry"
    except (OSError, subprocess.SubprocessError) as exc:
        journal_detail = str(exc)

    layer2_ok = bool(ip_has_host_cidr and journal_post_reboot_finished)
    checks.append(
        {
            "name": "master_pcusb_bringup",
            "ok": layer2_ok,
            "detail": (
                f"{pinned_if} holds {host_ip}/30 and phonecluster-usb@{pinned_if}.service logged post-reboot Finished"
                if layer2_ok
                else f"ip_ok={ip_has_host_cidr} ({ip_detail[:100]}); journal_finished_ok={journal_post_reboot_finished} ({journal_detail[:100]})"
            ),
        }
    )

    # Layer 3: phone_usb_persistence (+ inspect Tier 2 Debian chroot runtime & vr-25/acc for Layers 4-5)
    health = last_poll.get("health") if isinstance(last_poll.get("health"), dict) else {}
    phone_probe_script = (
        "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/system/bin:/system/xbin:$PATH\n"
        "echo '---ADDR---'\n"
        "(/system/bin/ip -4 addr show 2>/dev/null || ip -4 addr show 2>/dev/null || true)\n"
        "echo '---RULE---'\n"
        "(/system/bin/ip rule show 2>/dev/null || ip rule show 2>/dev/null || true)\n"
        "echo '---BOOTLOG---'\n"
        "BOOTLOG_FILE=''\n"
        "for cand in /data/local/tmp/pc-usb-boot.log /data/local/debian/root/.phonecluster/worker-boot.log /data/local/linux/debian13/root/.phonecluster/worker-boot.log; do\n"
        "  if [ -f \"$cand\" ]; then BOOTLOG_FILE=\"$cand\"; break; fi\n"
        "done\n"
        "if [ -n \"$BOOTLOG_FILE\" ]; then\n"
        "  echo \"BOOTLOG_MTIME=$(stat -c %Y \"$BOOTLOG_FILE\" 2>/dev/null || true)\"\n"
        "  tail -n 20 \"$BOOTLOG_FILE\" 2>/dev/null || true\n"
        "fi\n"
        "echo '---ACC---'\n"
        "if [ -f /data/adb/vr25/acc-data/config.txt ]; then echo 'ACC_INSTALLED=1'; else echo 'ACC_INSTALLED=0'; fi\n"
        "echo \"ACC_BAT_PCT=$(cat /sys/class/power_supply/battery/capacity 2>/dev/null || true)\"\n"
        "echo \"ACC_BAT_STATUS=$(cat /sys/class/power_supply/battery/status 2>/dev/null || true)\"\n"
        "echo '---RUNTIME---'\n"
        "echo \"PROBE_UID=$(id -u 2>/dev/null || true)\"\n"
        "for d in /data/local/debian /data/local/linux/debian13; do\n"
        "  if [ -f \"$d/etc/os-release\" ] && grep -qi debian \"$d/etc/os-release\" 2>/dev/null; then\n"
        "    echo \"DEBIAN_CHROOT_PATH=$d\"\n"
        "    echo 'DEBIAN_CHROOT=1'\n"
        "    OS_ID=$(sed -n 's/^ID=//p' \"$d/etc/os-release\" 2>/dev/null | tr -d '\"' | head -n 1)\n"
        "    OS_VER=$(sed -n 's/^VERSION_ID=//p' \"$d/etc/os-release\" 2>/dev/null | tr -d '\"' | head -n 1)\n"
        "    [ -n \"$OS_ID\" ] && echo \"OS_ENV=${OS_ID}${OS_VER:+-$OS_VER}\"\n"
        "    break\n"
        "  fi\n"
        "done\n"
        "_has_uid0_proc() {\n"
        "  _pat=\"$1\"\n"
        "  for _p in /proc/[0-9]*; do\n"
        "    [ -r \"$_p/status\" ] && [ -r \"$_p/cmdline\" ] || continue\n"
        "    _uid=$(awk '/^Uid:/ {print $2; exit}' \"$_p/status\" 2>/dev/null || true)\n"
        "    [ \"$_uid\" = \"0\" ] || continue\n"
        "    _cmd=$(tr '\\0' ' ' < \"$_p/cmdline\" 2>/dev/null || true)\n"
        "    printf '%s\\n' \"$_cmd\" | grep -qE \"$_pat\" && return 0\n"
        "  done\n"
        "  return 1\n"
        "}\n"
        + (
            "if _has_uid0_proc '(^|/)sshd($|[[:space:]])'; then echo 'SSHD_RUNNING=1'; else echo 'SSHD_RUNNING=0'; fi\n"
            "if _has_uid0_proc 'phonecluster_cli\\.py.*worker'; then echo 'WORKER_RUNNING=1'; else echo 'WORKER_RUNNING=0'; fi\n"
            if int(getattr(node, "tier", 1) or 1) == 2
            else "if pidof sshd >/dev/null 2>&1 || pgrep -x sshd >/dev/null 2>&1; then echo 'SSHD_RUNNING=1'; else echo 'SSHD_RUNNING=0'; fi\n"
            "if pgrep -f 'phonecluster.*worker' >/dev/null 2>&1; then echo 'WORKER_RUNNING=1'; else echo 'WORKER_RUNNING=0'; fi\n"
        )
    )
    phone_probe_out = ""
    phone_probe_err = ""
    probe_via = ""
    if clean_serial and is_android:
        try:
            r_ph = adb_run_root(clean_serial, phone_probe_script, timeout=15.0, cmd_runner=cmd_runner)
            if r_ph.returncode == 0 and r_ph.stdout:
                phone_probe_out = r_ph.stdout
                probe_via = "adb"
            else:
                phone_probe_err = (r_ph.stderr or r_ph.stdout or f"rc={r_ph.returncode}").strip()[:160]
        except (OSError, subprocess.SubprocessError) as exc:
            phone_probe_err = str(exc)

    if not phone_probe_out:
        try:
            ssh_target, ssh_port = _build_ssh_target(node)
            ssh_probe_cmd = (
                "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/system/bin:$PATH; "
                "echo '---ADDR---'; ip -4 addr show 2>/dev/null || true; "
                "echo '---RULE---'; ip rule show 2>/dev/null || true; "
                "echo '---BOOTLOG---'; "
                "BOOTLOG_FILE=''; "
                "for cand in /data/local/tmp/pc-usb-boot.log /root/.phonecluster/worker-boot.log; do "
                "if [ -f \"$cand\" ]; then BOOTLOG_FILE=\"$cand\"; break; fi; done; "
                "if [ -n \"$BOOTLOG_FILE\" ]; then "
                "echo \"BOOTLOG_MTIME=$(stat -c %Y \"$BOOTLOG_FILE\" 2>/dev/null || true)\"; "
                "tail -n 20 \"$BOOTLOG_FILE\" 2>/dev/null || true; fi; "
                "echo '---ACC---'; "
                "if [ -f /data/adb/vr25/acc-data/config.txt ]; then echo 'ACC_INSTALLED=1'; else echo 'ACC_INSTALLED=0'; fi; "
                "echo \"ACC_BAT_PCT=$(cat /sys/class/power_supply/battery/capacity 2>/dev/null || true)\"; "
                "echo \"ACC_BAT_STATUS=$(cat /sys/class/power_supply/battery/status 2>/dev/null || true)\"; "
                "echo '---RUNTIME---'; "
                "echo \"PROBE_UID=$(id -u 2>/dev/null || true)\"; "
                "if [ -f /etc/os-release ]; then "
                "OS_ID=$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '\"' | head -n 1); "
                "OS_VER=$(sed -n 's/^VERSION_ID=//p' /etc/os-release 2>/dev/null | tr -d '\"' | head -n 1); "
                "[ -n \"$OS_ID\" ] && echo \"OS_ENV=${OS_ID}${OS_VER:+-$OS_VER}\"; "
                "if grep -qi debian /etc/os-release 2>/dev/null; then echo 'DEBIAN_CHROOT=1'; fi; "
                "fi; "
                "for d in /data/local/debian /data/local/linux/debian13; do "
                "if [ -f \"$d/etc/os-release\" ] && grep -qi debian \"$d/etc/os-release\" 2>/dev/null; then "
                "echo \"DEBIAN_CHROOT_PATH=$d\"; echo 'DEBIAN_CHROOT=1'; break; fi; done; "
                + (
                    "_has_uid0_proc() { _pat=\"$1\"; for _p in /proc/[0-9]*; do "
                    "[ -r \"$_p/status\" ] && [ -r \"$_p/cmdline\" ] || continue; "
                    "_uid=$(awk '/^Uid:/ {print $2; exit}' \"$_p/status\" 2>/dev/null || true); "
                    "[ \"$_uid\" = \"0\" ] || continue; "
                    "_cmd=$(tr '\\0' ' ' < \"$_p/cmdline\" 2>/dev/null || true); "
                    "printf '%s\\n' \"$_cmd\" | grep -qE \"$_pat\" && return 0; done; return 1; }; "
                    "if _has_uid0_proc '(^|/)sshd($|[[:space:]])'; then echo 'SSHD_RUNNING=1'; else echo 'SSHD_RUNNING=0'; fi; "
                    "if _has_uid0_proc 'phonecluster_cli\\.py.*worker'; then echo 'WORKER_RUNNING=1'; else echo 'WORKER_RUNNING=0'; fi"
                    if int(getattr(node, "tier", 1) or 1) == 2
                    else "if pidof sshd >/dev/null 2>&1 || pgrep -x sshd >/dev/null 2>&1; then echo 'SSHD_RUNNING=1'; else echo 'SSHD_RUNNING=0'; fi; "
                    "if pgrep -f 'phonecluster.*worker' >/dev/null 2>&1; then echo 'WORKER_RUNNING=1'; else echo 'WORKER_RUNNING=0'; fi"
                )
            )
            r_sh = runner(
                [
                    "ssh",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=8",
                    *ssh_options(node.id, known_hosts_path(getattr(controller, "config", None))),
                    "-p",
                    str(ssh_port),
                    ssh_target,
                    ssh_probe_cmd,
                ],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            if r_sh.returncode == 0 and r_sh.stdout:
                phone_probe_out = r_sh.stdout
                probe_via = "ssh"
            elif not phone_probe_err:
                phone_probe_err = (r_sh.stderr or r_sh.stdout or f"ssh rc={r_sh.returncode}").strip()[:160]
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            if not phone_probe_err:
                phone_probe_err = str(exc)

    addr_sec = ""
    rule_sec = ""
    bootlog_sec = ""
    acc_sec = ""
    runtime_sec = ""
    if phone_probe_out:
        sec_map: dict[str, list[str]] = {"ADDR": [], "RULE": [], "BOOTLOG": [], "ACC": [], "RUNTIME": []}
        cur_sec = ""
        for ln in phone_probe_out.splitlines():
            s = ln.strip()
            if s == "---ADDR---":
                cur_sec = "ADDR"
            elif s == "---RULE---":
                cur_sec = "RULE"
            elif s == "---BOOTLOG---":
                cur_sec = "BOOTLOG"
            elif s == "---ACC---":
                cur_sec = "ACC"
            elif s == "---RUNTIME---":
                cur_sec = "RUNTIME"
            elif cur_sec:
                sec_map[cur_sec].append(ln)
        addr_sec = "\n".join(sec_map["ADDR"])
        rule_sec = "\n".join(sec_map["RULE"])
        bootlog_sec = "\n".join(sec_map["BOOTLOG"])
        acc_sec = "\n".join(sec_map["ACC"])
        runtime_sec = "\n".join(sec_map["RUNTIME"])

    runtime_kv: dict[str, str] = {}
    for ln in runtime_sec.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            runtime_kv[k.strip()] = v.strip()

    is_debian_chroot = (not is_ut) and _is_debian_chroot_context(
        node, health=health, probe_runtime=runtime_kv
    )
    probe_uid: int | None = None
    if runtime_kv.get("PROBE_UID", "").isdigit():
        probe_uid = int(runtime_kv["PROBE_UID"])
    elif isinstance(health.get("uid"), int) and not isinstance(health.get("uid"), bool):
        probe_uid = int(health["uid"])
    debian_chroot_path = runtime_kv.get("DEBIAN_CHROOT_PATH", "")
    effective_os_env = str(health.get("os_env") or runtime_kv.get("OS_ENV") or "").strip()
    effective_runtime_env = str(
        health.get("runtime_env")
        or ("debian-chroot" if is_debian_chroot else ("ubuntu-touch" if is_ut else ""))
    ).strip()
    health_services = health.get("services") if isinstance(health.get("services"), dict) else {}
    sshd_from_probe: bool | None = (
        True
        if runtime_kv.get("SSHD_RUNNING") == "1"
        else (False if runtime_kv.get("SSHD_RUNNING") == "0" else None)
    )
    sshd_from_health: bool | None = (
        True
        if (health_services.get("sshd_22") or health_services.get("sshd_8022"))
        else (False if ("sshd_22" in health_services or "sshd_8022" in health_services) else None)
    )
    if probe_via == "ssh" or sshd_from_probe is True or sshd_from_health is True:
        sshd_ok: bool | None = True
    elif sshd_from_probe is False or sshd_from_health is False:
        sshd_ok = False
    else:
        sshd_ok = None
    worker_from_probe: bool | None = (
        True
        if runtime_kv.get("WORKER_RUNNING") == "1"
        else (False if runtime_kv.get("WORKER_RUNNING") == "0" else None)
    )

    # Verify phone USB gadget interface holds <prefix>.<idx>.2/30
    has_phone_iface_ip = False
    cur_if_match = False
    for ln in addr_sec.splitlines():
        if re.match(r"^\d+:\s+(rndis0|usb0|ncm0)[@:]", ln.strip()):
            cur_if_match = True
        elif re.match(r"^\d+:\s+", ln.strip()):
            cur_if_match = False
        if cur_if_match and f"{phone_ip}/30" in ln:
            has_phone_iface_ip = True
            break
        if any(ifc in ln for ifc in ("rndis0", "usb0", "ncm0")) and f"{phone_ip}/30" in ln:
            has_phone_iface_ip = True
            break

    has_pref_5000 = any(
        ("5000:" in ln or "pref 5000" in ln) and (cluster_cidr in ln)
        for ln in rule_sec.splitlines()
    )

    bootlog_mtime: int | None = None
    bootlog_content_lines: list[str] = []
    for ln in bootlog_sec.splitlines():
        if ln.startswith("BOOTLOG_MTIME="):
            raw_mt = ln.split("=", 1)[1].strip()
            if raw_mt.isdigit():
                bootlog_mtime = int(raw_mt)
        elif ln.strip():
            bootlog_content_lines.append(ln.strip())

    bootlog_ok = True
    if is_android:
        has_entries = bool(bootlog_content_lines)
        mtime_fresh = (bootlog_mtime is None) or (bootlog_mtime >= int(reboot_epoch) - 60)
        if is_debian_chroot and probe_via == "ssh" and not has_entries:
            # Inside a Tier 2 Debian chroot over SSH, Android's /data/local/tmp/pc-usb-boot.log
            # resides outside the chroot rootfs; rely on live rndis0/usb0 /30 + pref 5000 checks.
            bootlog_ok = True
        else:
            bootlog_ok = has_entries and mtime_fresh

    layer3_ok = bool(has_phone_iface_ip and has_pref_5000 and bootlog_ok)
    l3_suffix = ""
    if is_debian_chroot:
        rt_parts: list[str] = []
        if effective_os_env:
            rt_parts.append(f"os={effective_os_env}")
        if debian_chroot_path:
            rt_parts.append(f"chroot={debian_chroot_path}")
        if probe_uid is not None:
            rt_parts.append(f"uid={probe_uid}")
        if sshd_ok is not None:
            rt_parts.append(f"sshd={'up' if sshd_ok else 'down'}")
        if bootlog_content_lines:
            rt_parts.append("fresh bootlog")
        if rt_parts:
            l3_suffix = f" ({', '.join(rt_parts)})"
    elif is_android:
        l3_suffix = " and fresh /data/local/tmp/pc-usb-boot.log"

    checks.append(
        {
            "name": "phone_usb_persistence",
            "ok": layer3_ok,
            "detail": (
                f"Phone holds {phone_ip}/30 on USB gadget with pref 5000 rule for {cluster_cidr}{l3_suffix}"
                if layer3_ok
                else (
                    f"phone_ip_ok={has_phone_iface_ip}, pref_5000_ok={has_pref_5000}, bootlog_ok={bootlog_ok}"
                    + (f" ({phone_probe_err})" if phone_probe_err and not phone_probe_out else "")
                )
            ),
        }
    )

    # Layer 4: worker_tls_telemetry (supports Termux & Tier 2 Debian chroot workers cleanly)
    has_cpu = any(health.get(k) is not None for k in ("cpu_cores", "cpu_pct", "load_1m"))
    has_ram = any(health.get(k) is not None for k in ("mem_available_mb", "mem_total_mb"))
    has_temp = health.get("temp_c") is not None
    has_bat = health.get("battery_pct") is not None
    bat_ok = has_bat or (health.get("has_battery") is False)
    ready_ok = bool(health.get("ready_for_jobs") is True)
    https_200 = bool(last_poll.get("online") and last_poll.get("status") == 200 and last_poll.get("tls_ok"))
    plain_refused = bool(last_poll.get("plain_http_refused"))
    telemetry_ok = bool(has_cpu and has_ram and has_temp and bat_ok)
    layer4_ok = bool(https_200 and ready_ok and plain_refused and telemetry_ok)
    missing_tel = [lbl for lbl, ok_flag in (("CPU", has_cpu), ("RAM", has_ram), ("TEMP", has_temp), ("BAT", bat_ok)) if not ok_flag]
    l4_meta: list[str] = [f"temp={health.get('temp_c')}C"]
    if has_bat:
        l4_meta.append(f"bat={health.get('battery_pct')}%")
    if effective_os_env:
        l4_meta.append(f"os={effective_os_env}")
    if effective_runtime_env:
        l4_meta.append(f"runtime={effective_runtime_env}")
    if probe_uid == 0 and is_debian_chroot:
        l4_meta.append("uid=0")
    if sshd_ok is True:
        l4_meta.append("sshd=ok")
    checks.append(
        {
            "name": "worker_tls_telemetry",
            "ok": layer4_ok,
            "detail": (
                f"Pinned HTTPS /health 200 OK, ready_for_jobs=True, plain HTTP refused, telemetry live "
                f"({', '.join(l4_meta)})"
                if layer4_ok
                else (
                    f"https_200={https_200}, ready_for_jobs={ready_ok}, plain_http_refused={plain_refused}, "
                    f"missing_telemetry={missing_tel or 'none'}"
                    + (f", err={last_poll.get('error')}" if last_poll.get("error") else "")
                )
            ),
        }
    )

    # Layer 5: battery_guard_survival
    acc_kv: dict[str, str] = {}
    for ln in acc_sec.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            acc_kv[k.strip()] = v.strip()

    if "acc_installed" in health:
        acc_installed = bool(health.get("acc_installed"))
    else:
        acc_installed = acc_kv.get("ACC_INSTALLED") == "1"

    bat_pct: float | None = None
    raw_bp = health.get("battery_pct")
    if isinstance(raw_bp, (int, float)) and not isinstance(raw_bp, bool):
        bat_pct = float(raw_bp)
    elif acc_kv.get("ACC_BAT_PCT", "").isdigit():
        bat_pct = float(int(acc_kv["ACC_BAT_PCT"]))

    bat_status = str(health.get("battery_status") or acc_kv.get("ACC_BAT_STATUS") or "").strip()
    if acc_installed and bat_pct is not None and bat_pct > 60:
        layer5_ok = bool(bat_status) and bat_status.upper() != "CHARGING"
        layer5_detail = (
            f"vr-25/acc active after reboot: battery at {int(bat_pct)}% (> 60%) and status is '{bat_status}' (not CHARGING)"
            if layer5_ok
            else f"vr-25/acc failed to pause charging after reboot: battery at {int(bat_pct)}% (> 60%) with status '{bat_status or 'unknown'}'"
        )
    elif acc_installed:
        layer5_ok = True
        layer5_detail = (
            f"vr-25/acc installed; battery at {int(bat_pct)}% (<= 60% pause ceiling)"
            if bat_pct is not None
            else "vr-25/acc installed; battery percentage unavailable"
        )
    else:
        layer5_ok = True
        layer5_detail = "vr-25/acc not installed on node (skipped)"

    checks.append(
        {
            "name": "battery_guard_survival",
            "ok": layer5_ok,
            "detail": layer5_detail,
        }
    )

    all_ok = bool(reboot_triggered and reconnected and all(c["ok"] for c in checks))
    if all_ok:
        rec = record_reboot_verified(clean_node_id, state_dir=state_dir)
        verified_at: float | None = rec["verified_at"]
    else:
        verified_at = get_reboot_verified_at(clean_node_id, state_dir=state_dir)

    return {
        "ok": all_ok,
        "node_id": clean_node_id,
        "reboot_triggered": reboot_triggered,
        "reboot_method": reboot_method,
        "reboot_error": reboot_error,
        "saw_disconnect": saw_disconnect,
        "reconnected": reconnected,
        "checks": checks,
        "os_env": effective_os_env,
        "runtime_env": effective_runtime_env,
        "debian_chroot_path": debian_chroot_path,
        "probe_via": probe_via,
        "probe_uid": probe_uid,
        "sshd_ok": sshd_ok,
        "worker_running": True if (https_200 and ready_ok) else worker_from_probe,
        "last_reboot_verified_at": verified_at,
        "duration_sec": round(time.monotonic() - start_mono, 2),
    }
