"""Comprehensive tests for Mode-Aware USB Hardening, IPv4/IPv6 Isolation, USBGuard & Socket-Isolated Watchdog."""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import stat
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from phonecluster import phone_details, usb_hardening
from phonecluster.cli import main as cli_main
from phonecluster.config import (
    AdbNodeConfig,
    ClusterConfig,
    GatewayConfig,
    NodeConfig,
    UsbWatchdogConfig,
    save_config,
)
from phonecluster.master import MasterController
from phonecluster.dashboard import DASHBOARD_HTML, DashboardHTTPServer
from phonecluster.doctor import run_doctor
from phonecluster.state_vault import update_operation_lock
from phonecluster.usb_hardening import (
    apply_udev_pin_artifacts,
    apply_usb_isolation,
    audit_adbkey_permissions,
    audit_udev_pinning_file,
    audit_usbguard_policy,
    collect_usb_security_audit,
    generate_phone_persist_bundle,
    generate_udev_pin_artifacts,
    generate_usb_isolation_rules,
    generate_usbguard_policy,
    inspect_sysfs_usb_devices,
    inspect_usb_isolation_status,
    inspect_usb_net_link_health,
    reconcile_phone_ip_via_wifi,
    remove_usb_isolation,
    validate_usb_pin_serial,
    validate_usb_vendor_id,
)
from phonecluster.usb_watchdog import (
    UsbFreezeWatchdog,
    generate_socket_helper_units,
    verify_uhubctl_safety,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
RECOVER_HELPER_PATH = REPO_ROOT / "scripts" / "phonecluster-usb-recover.py"


def _load_recover_helper():
    spec = importlib.util.spec_from_file_location("phonecluster_usb_recover", RECOVER_HELPER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_usb_cluster_config(
    *,
    require_auth: bool = False,
    gateway_enabled: bool = False,
    gateway_port: int = 8888,
    watchdog_enabled: bool = False,
    allow_uhubctl: bool = False,
    dual_plane: bool = False,
    subnet_prefix: str = "10.77",
) -> ClusterConfig:
    l3_node = NodeConfig(
        id="usb1",
        role="worker",
        host=f"{subnet_prefix}.1.2",
        usb_host=f"{subnet_prefix}.1.2",
        wifi_host="192.168.1.201" if dual_plane else "",
        worker_port=8765,
        ssh_port=22,
        ssh_user="phablet",
        usb_serial="SERL3001",
        usb_vendor_id="18d1",
        usb_iface="pcusb1",
        tags=["usb-hub", "usb-mode:rndis", "usb-serial:SERL3001", "usb-vid:18d1"],
        auth_token="tok-usb1-" + "a" * 24,
    )
    adb_node = NodeConfig(
        id="usb2",
        role="worker",
        host="127.0.0.1",
        worker_port=18762,
        ssh_port=18022,
        ssh_user="u0_a100",
        adb=AdbNodeConfig(serial="SERADB02", remote_worker_port=8765, remote_ssh_port=8022, mesh_base_port=25020),
        usb_serial="SERADB02",
        usb_vendor_id="2717",
        tags=["usb-hub", "usb-mode:adb", "usb-serial:SERADB02", "usb-vid:2717"],
        auth_token="tok-usb2-" + "b" * 24,
    )
    master = NodeConfig(
        id="master",
        role="master",
        host="127.0.0.1",
        worker_port=8765,
        auth_token="tok-master-" + "m" * 24,
    )
    return ClusterConfig(
        cluster_name="usb-test",
        auth_token="master-admin-" + "x" * 24,
        dashboard_require_auth=require_auth,
        gateway=GatewayConfig(enabled=gateway_enabled, port=gateway_port),
        usb_watchdog=UsbWatchdogConfig(
            enabled=watchdog_enabled,
            usb_fail_threshold=4,
            cooldown_sec=300,
            max_resets_per_hour=3,
            allow_uhubctl=allow_uhubctl,
        ),
        nodes=[master, l3_node, adb_node],
    )


def _create_fake_usb_device(
    sys_bus_usb: Path,
    bus_port: str,
    *,
    vid: str,
    pid: str,
    serial: str = "",
    speed: str = "480",
    power_control: str = "on",
    dev_class: str = "00",
    product: str = "USB Device",
    interfaces: list[tuple[str, str, str, str, str]] | None = None,
    fake_drivers_dir: Path | None = None,
) -> Path:
    """Create a realistic sysfs USB device directory with optional interfaces and driver symlinks."""
    dev_dir = sys_bus_usb / bus_port
    dev_dir.mkdir(parents=True, exist_ok=True)
    (dev_dir / "idVendor").write_text(f"{vid}\n", encoding="utf-8")
    (dev_dir / "idProduct").write_text(f"{pid}\n", encoding="utf-8")
    if serial:
        (dev_dir / "serial").write_text(f"{serial}\n", encoding="utf-8")
    (dev_dir / "speed").write_text(f"{speed}\n", encoding="utf-8")
    (dev_dir / "authorized").write_text("1\n", encoding="utf-8")
    (dev_dir / "bDeviceClass").write_text(f"{dev_class}\n", encoding="utf-8")
    (dev_dir / "product").write_text(f"{product}\n", encoding="utf-8")
    (dev_dir / "power").mkdir(exist_ok=True)
    (dev_dir / "power" / "control").write_text(f"{power_control}\n", encoding="utf-8")

    for suffix, cls, sub, proto, drv in interfaces or []:
        if_dir = dev_dir / f"{bus_port}:{suffix}"
        if_dir.mkdir(exist_ok=True)
        (if_dir / "bInterfaceClass").write_text(f"{cls}\n", encoding="utf-8")
        (if_dir / "bInterfaceSubClass").write_text(f"{sub}\n", encoding="utf-8")
        (if_dir / "bInterfaceProtocol").write_text(f"{proto}\n", encoding="utf-8")
        if drv and fake_drivers_dir is not None:
            drv_target = fake_drivers_dir / drv
            drv_target.mkdir(parents=True, exist_ok=True)
            os.symlink(drv_target, if_dir / "driver")
    return dev_dir


def _create_fake_usb_net(
    sys_net: Path,
    iface: str,
    usb_iface_dir: Path,
    *,
    operstate: str = "up",
    mac: str = "02:aa:bb:cc:dd:01",
    rx_errors: int = 0,
    tx_errors: int = 0,
    rx_dropped: int = 0,
    tx_dropped: int = 0,
) -> Path:
    net_dir = sys_net / iface
    net_dir.mkdir(parents=True, exist_ok=True)
    os.symlink(usb_iface_dir, net_dir / "device")
    (net_dir / "operstate").write_text(f"{operstate}\n", encoding="utf-8")
    (net_dir / "address").write_text(f"{mac}\n", encoding="utf-8")
    stats = net_dir / "statistics"
    stats.mkdir(exist_ok=True)
    (stats / "rx_errors").write_text(f"{rx_errors}\n", encoding="utf-8")
    (stats / "tx_errors").write_text(f"{tx_errors}\n", encoding="utf-8")
    (stats / "rx_dropped").write_text(f"{rx_dropped}\n", encoding="utf-8")
    (stats / "tx_dropped").write_text(f"{tx_dropped}\n", encoding="utf-8")
    return net_dir


class TestUdevPinningAndTelemetry(unittest.TestCase):
    def test_strict_vid_and_serial_validation_blocks_injection(self) -> None:
        self.assertEqual(validate_usb_vendor_id("18D1"), "18d1")
        self.assertEqual(validate_usb_pin_serial("SER_01:ab-2.3"), "SER_01:ab-2.3")

        for bad_vid in ("", "18d", "18d12", "18dg", '18d1", RUN+="/bin/sh', "18d1\n"):
            with self.assertRaises(ValueError):
                validate_usb_vendor_id(bad_vid)

        for bad_ser in (
            "",
            "abc",
            "-leadingdash",
            'SER123", RUN+="/bin/sh"',
            "SER 1234",
            "SER123\nACTION==add",
            "SER;id",
            "a" * 65,
        ):
            with self.assertRaises(ValueError):
                validate_usb_pin_serial(bad_ser)

    def test_sysfs_link_health_driver_tiers_and_error_spikes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sys_usb = root / "sys_usb"
            sys_net = root / "sys_net"
            drivers = root / "drivers"

            dev_ncm = _create_fake_usb_device(
                sys_usb,
                "1-1.1",
                vid="18d1",
                pid="4ee1",
                serial="SERL3001",
                speed="480",
                power_control="on",
                interfaces=[("1.0", "02", "0d", "00", "cdc_ncm")],
                fake_drivers_dir=drivers,
            )
            _create_fake_usb_net(sys_net, "pcusb1", dev_ncm / "1-1.1:1.0", rx_errors=0, tx_errors=0)

            dev_rndis = _create_fake_usb_device(
                sys_usb,
                "1-1.2",
                vid="2717",
                pid="ff80",
                serial="SERRNDIS",
                speed="480",
                power_control="auto",
                interfaces=[("1.0", "e0", "01", "03", "rndis_host")],
                fake_drivers_dir=drivers,
            )
            _create_fake_usb_net(sys_net, "usb0", dev_rndis / "1-1.2:1.0", rx_errors=25, tx_errors=2)

            # Host USB Ethernet (must be excluded from phone gadget links!)
            dev_eth = _create_fake_usb_device(
                sys_usb,
                "1-1.3",
                vid="0bda",
                pid="8153",
                serial="HOSTETH1",
                interfaces=[("1.0", "ff", "ff", "00", "r8152")],
                fake_drivers_dir=drivers,
            )
            _create_fake_usb_net(sys_net, "eth1", dev_eth / "1-1.3:1.0")

            links = inspect_usb_net_link_health(sys_net_dir=sys_net, sys_bus_usb=sys_usb)
            by_if = {l["iface"]: l for l in links}
            self.assertIn("pcusb1", by_if)
            self.assertIn("usb0", by_if)
            self.assertNotIn("eth1", by_if)

            self.assertEqual(by_if["pcusb1"]["driver"], "cdc_ncm")
            self.assertEqual(by_if["pcusb1"]["driver_tier"], "preferred")
            self.assertTrue(by_if["pcusb1"]["pinned"])
            self.assertFalse(by_if["pcusb1"]["error_spike"])

            self.assertEqual(by_if["usb0"]["driver"], "rndis_host")
            self.assertEqual(by_if["usb0"]["driver_tier"], "info_legacy")
            self.assertFalse(by_if["usb0"]["pinned"])
            self.assertTrue(by_if["usb0"]["error_spike"])

    def test_udev_75_two_separate_rules_no_percent_k_and_adb_skip(self) -> None:
        cfg = _make_usb_cluster_config(dual_plane=True, subnet_prefix="10.99")
        art = generate_udev_pin_artifacts(cfg, sys_bus_usb=Path("/nonexistent"), sys_net_dir=Path("/nonexistent"))

        self.assertEqual(art["udev_rules_path"], "/etc/udev/rules.d/75-phonecluster-usb.rules")
        self.assertEqual(art["systemd_unit_path"], "/etc/systemd/system/phonecluster-usb@.service")

        rules = art["udev_rules"]
        # NEVER %k anywhere in udev rules
        self.assertNotIn("%k", rules)
        self.assertNotIn("phonecluster-usb@%k.service", rules)

        # Rule 1 (SUBSYSTEM=="usb") for BOTH Layer-3 and ADB nodes
        self.assertIn(
            'ACTION=="add|change", SUBSYSTEM=="usb", ATTR{idVendor}=="18d1", ATTR{serial}=="SERL3001", '
            'TEST=="power/control", ATTR{power/control}="on"',
            rules,
        )
        self.assertIn(
            'ACTION=="add|change", SUBSYSTEM=="usb", ATTR{idVendor}=="2717", ATTR{serial}=="SERADB02", '
            'TEST=="power/control", ATTR{power/control}="on"',
            rules,
        )

        # Rule 2 (SUBSYSTEM=="net", SUBSYSTEMS=="usb") ONLY for Layer-3 node, with explicit pcusb1!
        self.assertIn(
            'ACTION=="add", SUBSYSTEM=="net", SUBSYSTEMS=="usb", ATTRS{idVendor}=="18d1", '
            'ATTRS{serial}=="SERL3001", NAME="pcusb1", ENV{NM_UNMANAGED}="1", '
            'TAG+="systemd", ENV{SYSTEMD_WANTS}="phonecluster-usb@pcusb1.service"',
            rules,
        )
        # ADB node MUST NOT get a pcusb* net rule
        self.assertNotIn('ATTRS{serial}=="SERADB02"', rules)

        # Ifup script honors 10.99.1.1/30 and dual-plane rp_filter=2 + disable_ipv6=1
        self.assertIn('pcusb1) HOST_CIDR="10.99.1.1/30"; RP_MODE="2" ;;', art["ifup_script"])
        self.assertIn('net.ipv6.conf.${IFACE}.disable_ipv6=1', art["ifup_script"])

        # Apply to temp directory & audit
        with tempfile.TemporaryDirectory() as td:
            p_rules = Path(td) / "75-phonecluster-usb.rules"
            p_unit = Path(td) / "phonecluster-usb@.service"
            p_ifup = Path(td) / "phonecluster-usb-ifup.sh"
            called: list[list[str]] = []

            def fake_run(argv, **kwargs):
                self.assertFalse(kwargs.get("shell", True))
                called.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, "", "")

            res = apply_udev_pin_artifacts(
                art,
                dry_run=False,
                udev_rules_path=p_rules,
                systemd_unit_path=p_unit,
                ifup_script_path=p_ifup,
                cmd_runner=fake_run,
            )
            self.assertTrue(res["applied"])
            self.assertEqual(len(called), 3)
            self.assertTrue(p_rules.is_file())
            self.assertTrue(p_unit.is_file())
            self.assertEqual(stat.S_IMODE(p_ifup.stat().st_mode), 0o755)

            audit = audit_udev_pinning_file(cfg, udev_rules_path=p_rules)
            self.assertTrue(audit["ok"])
            self.assertTrue(audit["nm_unmanaged"])
            self.assertFalse(audit["uses_bad_kernel_var"])
            self.assertEqual(audit["missing_l3_nodes"], [])

    def test_phone_persist_bundle_and_wifi_reconcile_requires_pinned_tls(self) -> None:
        cfg = _make_usb_cluster_config(dual_plane=True, subnet_prefix="10.99")
        node = cfg.get_node("usb1")
        bundle = generate_phone_persist_bundle(node)
        self.assertEqual(bundle["host_ip"], "10.99.1.1")
        self.assertEqual(bundle["phone_ip"], "10.99.1.2")
        self.assertIn('PHONE_IP="10.99.1.2"', bundle["reconciler_script"])
        self.assertIn("metric 200", bundle["reconciler_script"])
        self.assertIn("rp_filter=2", bundle["reconciler_script"])
        self.assertIn("85-phonecluster-phone-usb.rules"[:0] or "rndis0|usb0|ncm0", bundle["ubuntu_touch_udev_rule"])
        self.assertIn("/data/adb/service.d/99-phonecluster-usb.sh", bundle["tier2_magisk_script"])

        # Wi-Fi reconcile MUST refuse unpinned worker (require_tls=True, allow_plaintext=False)
        ctrl = MasterController(cfg)
        res = reconcile_phone_ip_via_wifi(ctrl, node)
        self.assertFalse(res["ok"])
        self.assertIn("Pinned TLS", res["error"])


class TestUsbIsolationFirewall(unittest.TestCase):
    def test_nftables_ipv4_ipv6_isolation_strictly_scoped_to_pcusb(self) -> None:
        cfg_no_gw = _make_usb_cluster_config(gateway_enabled=False)
        spec = generate_usb_isolation_rules(cfg_no_gw, allow_ntp=False, allow_swarm=False)
        nft = spec["nft_ruleset"]

        self.assertIn("add table inet phonecluster_usb", nft)
        self.assertIn("flush table inet phonecluster_usb", nft)
        # NEVER flush global ruleset or touch Docker/LAN tables
        nft_rules_only = "\n".join(ln for ln in nft.splitlines() if not ln.strip().startswith("#"))
        self.assertNotIn("flush ruleset", nft_rules_only)
        self.assertNotIn("eth0", nft_rules_only)
        self.assertNotIn("wlan0", nft_rules_only)
        self.assertIn('iifname != "pcusb*" return', nft)
        self.assertIn("ct state established,related accept", nft)
        self.assertIn("meta nfproto ipv6 counter drop", nft)
        self.assertIn('iifname "pcusb*" oifname "pcusb*" counter drop', nft)
        # Gateway disabled -> no port 8888 rule; NTP/DNS/MQTT/Swarm all disabled
        self.assertNotIn("tcp dport 8888", nft)
        self.assertNotIn("udp dport 123", nft)
        self.assertNotIn("udp dport 53", nft)
        self.assertNotIn("tcp dport 1883", nft)
        self.assertNotIn("2377, 7946", nft)

        # With gateway + NTP + DNS + MQTT + Discovery + Swarm enabled
        cfg_gw = _make_usb_cluster_config(gateway_enabled=True, gateway_port=8899)
        spec2 = generate_usb_isolation_rules(
            cfg_gw,
            allow_ntp=True,
            allow_dns=True,
            allow_mqtt=True,
            allow_discovery=True,
            allow_swarm=True,
        )
        nft2 = spec2["nft_ruleset"]
        self.assertIn("tcp dport 8899 accept", nft2)
        self.assertIn("udp dport 123 accept", nft2)
        self.assertIn("udp dport 53 accept", nft2)
        self.assertIn("tcp dport 53 accept", nft2)
        self.assertIn("tcp dport 1883 accept", nft2)
        self.assertIn("udp dport 8766 accept", nft2)
        self.assertIn("tcp dport { 2377, 7946 } accept", nft2)
        self.assertIn("udp dport { 4789, 7946 } accept", nft2)

    def test_remove_is_repeatable_and_reports_what_failed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = {"persist_path": Path(td) / "rules.nft", "isolation_service_path": Path(td) / "iso.service"}

            def nft(message: str):
                def run(argv, **_kwargs):
                    return subprocess.CompletedProcess(argv, 1, "", message if argv[0] == "nft" else "")
                return run

            res = remove_usb_isolation(dry_run=False, cmd_runner=nft("Error: No such file or directory"), **paths)
            self.assertEqual((res["removed"], res["backends"], res["files_removed"]), (True, [], []))
            res = remove_usb_isolation(dry_run=False, cmd_runner=nft("Operation not permitted (you must be root)"), **paths)
            self.assertFalse(res["removed"])
            self.assertIn("must be root", res["error"])
            paths["persist_path"].mkdir()  # cannot be deleted like a file
            res = remove_usb_isolation(dry_run=False, cmd_runner=nft("No such file or directory"), **paths)
            self.assertFalse(res["removed"])
            self.assertIn("rules.nft", res["error"])
            preview = remove_usb_isolation(dry_run=True, **paths)["command"]
            self.assertIn("iso.service", preview)
            self.assertIn("rules.nft", preview)

    def test_apply_remove_and_status_for_nft_and_iptables_fallback(self) -> None:
        cfg = _make_usb_cluster_config(gateway_enabled=True)
        spec = generate_usb_isolation_rules(cfg, allow_ntp=True)

        with tempfile.TemporaryDirectory() as td:
            persist = Path(td) / "usb_isolation.nft"
            seen: list[list[str]] = []

            def fake_nft(argv, **kwargs):
                seen.append(list(argv))
                if argv[:2] == ["nft", "-f"]:
                    self.assertIn("table inet phonecluster_usb", kwargs.get("input", ""))
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if argv[:2] == ["nft", "list"]:
                    return subprocess.CompletedProcess(argv, 0, spec["nft_ruleset"], "")
                return subprocess.CompletedProcess(argv, 0, "", "")

            res = apply_usb_isolation(spec, dry_run=False, persist_path=persist, prefer_nft=True, cmd_runner=fake_nft)
            self.assertTrue(res["applied"])
            self.assertEqual(res["backend"], "nftables")
            self.assertTrue(persist.is_file())

            st = inspect_usb_isolation_status(cmd_runner=fake_nft)
            self.assertTrue(st["active"])
            self.assertEqual(st["backend"], "nftables")
            self.assertTrue(st["ipv6_blocked"])
            self.assertTrue(st["lateral_blocked"])
            self.assertTrue(st["ntp_allowed"])
            self.assertTrue(st["established_ok"])

            unit = Path(td) / "phonecluster-usb-isolation.service"
            unit.write_text("[Unit]\n", encoding="utf-8")
            seen.clear()
            rem = remove_usb_isolation(dry_run=False, persist_path=persist, isolation_service_path=unit, cmd_runner=fake_nft)
            self.assertTrue(rem["removed"])
            self.assertIn(["nft", "delete", "table", "inet", "phonecluster_usb"], seen)
            # Nothing may load the rules again after a reboot or when a phone is plugged in
            self.assertEqual(seen[:2], [["systemctl", "disable", unit.name], ["systemctl", "daemon-reload"]])
            self.assertFalse(persist.exists() or unit.exists())

        # iptables + ip6tables fallback when nft is absent
        ipt_seen: list[list[str]] = []

        def fake_ipt(argv, **kwargs):
            ipt_seen.append(list(argv))
            if argv[0] == "nft":
                return subprocess.CompletedProcess(argv, 1, "", "not found")
            if argv[1] == "-C":
                return subprocess.CompletedProcess(argv, 1, "", "")
            if argv == ["iptables", "-S", "PHONECLUSTER_USB_IN"]:
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    "-A PHONECLUSTER_USB_IN -i pcusb+ -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
                    "-A PHONECLUSTER_USB_IN -i pcusb+ -p udp --dport 123 -j ACCEPT\n"
                    "-A PHONECLUSTER_USB_IN -i pcusb+ -j DROP\n",
                    "",
                )
            if argv == ["ip6tables", "-S", "PHONECLUSTER_USB6_IN"]:
                return subprocess.CompletedProcess(argv, 0, "-A PHONECLUSTER_USB6_IN -i pcusb+ -j DROP\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        res_ipt = apply_usb_isolation(spec, dry_run=False, prefer_nft=False, cmd_runner=fake_ipt)
        self.assertTrue(res_ipt["applied"])
        self.assertEqual(res_ipt["backend"], "iptables")
        self.assertTrue(any(c[0] == "ip6tables" and "-j" in c and "DROP" in c for c in ipt_seen))

        st_ipt = inspect_usb_isolation_status(cmd_runner=fake_ipt)
        self.assertTrue(st_ipt["active"])
        self.assertEqual(st_ipt["backend"], "iptables")
        self.assertTrue(st_ipt["ipv6_blocked"])
        self.assertTrue(st_ipt["ntp_allowed"])


class TestUsbGuardBadUsbPolicy(unittest.TestCase):
    def test_badusb_precedence_mode_awareness_keyboard_and_mounted_backup_drive(self) -> None:
        cfg = _make_usb_cluster_config()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sys_usb = root / "sys_usb"
            sys_block = root / "sys_block"
            drivers = root / "drivers"
            proc_mounts = root / "proc_mounts"

            # Root hub (skipped from explicit device rules because general 09:00:* covers it)
            _create_fake_usb_device(sys_usb, "usb1", vid="1d6b", pid="0002", dev_class="09", product="Linux Root Hub")
            # External powered hub
            _create_fake_usb_device(sys_usb, "1-1", vid="2109", pid="2813", dev_class="09", product="VIA Labs Hub")
            # Enrolled L3 phone & ADB phone
            _create_fake_usb_device(
                sys_usb,
                "1-1.1",
                vid="18d1",
                pid="4ee1",
                serial="SERL3001",
                interfaces=[("1.0", "02", "0d", "00", "cdc_ncm")],
                fake_drivers_dir=drivers,
            )
            _create_fake_usb_device(
                sys_usb,
                "1-1.2",
                vid="2717",
                pid="ff48",
                serial="SERADB02",
                interfaces=[("1.0", "ff", "42", "01", "usbfs")],
                fake_drivers_dir=drivers,
            )
            # Host USB Ethernet adapter
            _create_fake_usb_device(
                sys_usb,
                "1-2",
                vid="0bda",
                pid="8153",
                serial="ETH0001",
                interfaces=[("1.0", "ff", "ff", "00", "r8152")],
                fake_drivers_dir=drivers,
            )
            # Interactive USB keyboard
            _create_fake_usb_device(
                sys_usb,
                "1-3",
                vid="046d",
                pid="c31c",
                product="Logitech Keyboard K120",
                interfaces=[("1.0", "03", "01", "01", "usbhid")],
                fake_drivers_dir=drivers,
            )
            # Mounted USB backup drive
            disk_dev = _create_fake_usb_device(
                sys_usb,
                "1-4",
                vid="0781",
                pid="5583",
                serial="BACKUPDISK99",
                product="SanDisk Vault SSD",
                interfaces=[("1.0", "08", "06", "50", "usb-storage")],
                fake_drivers_dir=drivers,
            )
            scsi_leaf = disk_dev / "1-4:1.0" / "host0" / "target0:0:0" / "0:0:0:0"
            scsi_leaf.mkdir(parents=True)
            (sys_block / "sda").mkdir(parents=True)
            os.symlink(scsi_leaf, sys_block / "sda" / "device")
            proc_mounts.write_text("/dev/sda1 /mnt/vault-backup ext4 rw,relatime 0 0\n", encoding="utf-8")

            pol = generate_usbguard_policy(
                cfg,
                allow_adb=False,
                sys_bus_usb=sys_usb,
                proc_mounts=proc_mounts,
                sys_block_dir=sys_block,
            )
            conf = pol["rules_conf"]
            lines = [ln.strip() for ln in conf.splitlines() if ln.strip() and not ln.strip().startswith("#")]

            # 1. BadUSB HID + Mass Storage rejects strictly BEFORE any allow line for enrolled phones
            rej_l3 = next(i for i, ln in enumerate(lines) if ln.startswith('reject id 18d1:* serial "SERL3001"') and "03:*:*" in ln and "08:*:*" in ln)
            rej_adb = next(i for i, ln in enumerate(lines) if ln.startswith('reject id 2717:* serial "SERADB02"') and "03:*:*" in ln and "08:*:*" in ln)
            allow_l3 = next(i for i, ln in enumerate(lines) if ln.startswith('allow id 18d1:* serial "SERL3001"'))
            allow_adb = next(i for i, ln in enumerate(lines) if ln.startswith('allow id 2717:* serial "SERADB02"'))

            self.assertLess(rej_l3, allow_l3)
            self.assertLess(rej_adb, allow_adb)

            # 2. Mode-switch safety: L3 phone excludes ff:42:01 when allow_adb=False; ADB phone ALWAYS includes ff:42:01
            self.assertNotIn("ff:42:01", lines[allow_l3])
            self.assertIn("02:0d:*", lines[allow_l3])
            self.assertIn("ff:42:01", lines[allow_adb])

            # 3. Mounted backup drive preserved & itemized
            self.assertEqual(len(pol["preserved_drives"]), 1)
            self.assertEqual(pol["preserved_drives"][0]["mountpoints"], ["/mnt/vault-backup"])
            self.assertIn('allow id 0781:5583 serial "BACKUPDISK99"', conf)

            # 4. Interactive keyboard preserved with loud lockout warning
            self.assertEqual(len(pol["attached_keyboards"]), 1)
            self.assertTrue(any("CONSOLE LOCKOUT WARNING" in w for w in pol["warnings"]))

            # 5. Default reject at end
            self.assertEqual(lines[-1], "reject")

            # 6. Audit confirms precedence_ok=True, and flags inverted ordering!
            rules_file = root / "rules.conf"
            rules_file.write_text(conf, encoding="utf-8")
            fake_active = lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "active\n", "")
            aud = audit_usbguard_policy(rules_path=rules_file, cmd_runner=fake_active)
            self.assertTrue(aud["active"])
            self.assertTrue(aud["badusb_blocks_present"])
            self.assertTrue(aud["precedence_ok"])
            self.assertTrue(aud["default_reject"])

            # Inverted policy (allow before reject) must fail precedence_ok
            rules_file.write_text(f"{lines[allow_l3]}\n{lines[rej_l3]}\nreject\n", encoding="utf-8")
            aud_bad = audit_usbguard_policy(rules_path=rules_file, cmd_runner=fake_active)
            self.assertFalse(aud_bad["precedence_ok"])

            # Opt-in allow_adb=True adds ff:42:01 to Layer-3 phone
            pol_adb = generate_usbguard_policy(
                cfg,
                allow_adb=True,
                sys_bus_usb=sys_usb,
                proc_mounts=proc_mounts,
                sys_block_dir=sys_block,
            )
            l3_line = next(ln for ln in pol_adb["rules_conf"].splitlines() if ln.startswith('allow id 18d1:* serial "SERL3001"'))
            self.assertIn("ff:42:01", l3_line)


class TestUsbWatchdogAndSocketHelper(unittest.TestCase):
    def test_watchdog_defers_on_update_lock_and_detects_device_absent(self) -> None:
        cfg = _make_usb_cluster_config(watchdog_enabled=True, dual_plane=True)
        ctrl = MasterController(cfg)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            sys_usb = root / "sys_usb"
            sys_usb.mkdir()
            calls: list[dict] = []

            wd = UsbFreezeWatchdog(
                ctrl,
                state_dir=state_dir,
                sys_bus_usb=sys_usb,
                socket_call_fn=lambda sp, payload, to: (calls.append(payload) or {"ok": True}),
                wifi_reconcile_fn=lambda n: {"ok": True},
            )
            wd._manual_fail_counts["usb1"] = 5
            node = cfg.get_node("usb1")

            # 1. While update.lock is held, MUST defer immediately!
            with update_operation_lock(state_dir, "auto_update"):
                ev = wd.evaluate_node(node)
                self.assertEqual(ev["action"], "deferred_update_lock")
                self.assertEqual(calls, [])

            # 2. After lock released, if serial absent from sysfs -> device_absent (no reset!)
            ev2 = wd.evaluate_node(node)
            self.assertEqual(ev2["action"], "device_absent")
            self.assertEqual(calls, [])

            # Events persisted with 0600 permissions
            ev_path = state_dir / "usb_watchdog_events.json"
            self.assertTrue(ev_path.is_file())
            self.assertEqual(stat.S_IMODE(ev_path.stat().st_mode), 0o600)

    def test_watchdog_thresholds_cooldown_hourly_cap_and_stages(self) -> None:
        cfg = _make_usb_cluster_config(watchdog_enabled=True, allow_uhubctl=False, dual_plane=True)
        ctrl = MasterController(cfg)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            sys_usb = root / "sys_usb"
            _create_fake_usb_device(sys_usb, "1-1.1", vid="18d1", pid="4ee1", serial="SERL3001")
            _create_fake_usb_device(sys_usb, "1-1.2", vid="2717", pid="ff48", serial="SERADB02")

            clock = [1000.0]
            sock_calls: list[dict] = []
            adb_calls: list[str] = []
            wifi_calls: list[str] = []

            wd = UsbFreezeWatchdog(
                ctrl,
                state_dir=state_dir,
                sys_bus_usb=sys_usb,
                socket_call_fn=lambda sp, payload, to: (sock_calls.append(payload) or {"ok": True, "detail": "ok"}),
                adb_reconcile_fn=lambda n: (adb_calls.append(n.id) or {"ok": True, "applied": 2}),
                wifi_reconcile_fn=lambda n: (wifi_calls.append(n.id) or {"ok": True}),
                now_fn=lambda: clock[0],
            )
            l3 = cfg.get_node("usb1")
            adb = cfg.get_node("usb2")

            # Below threshold (3 < 4) -> healthy_or_below_threshold
            wd._manual_fail_counts["usb1"] = 3
            self.assertEqual(wd.evaluate_node(l3)["action"], "healthy_or_below_threshold")

            # Reach threshold -> Stage 1 (L3 link bounce + dual-plane Wi-Fi reconcile)
            wd._manual_fail_counts["usb1"] = 4
            ev1 = wd.evaluate_node(l3)
            self.assertEqual(ev1["action"], "stage1_link_bounce")
            self.assertEqual(ev1["stage"], 1)
            self.assertEqual(sock_calls[-1]["stage"], 1)
            self.assertEqual(wifi_calls, ["usb1"])

            # Immediately afterwards -> blocked by 300s cooldown!
            clock[0] += 60.0
            ev_cd = wd.evaluate_node(l3)
            self.assertEqual(ev_cd["action"], "cooldown_active")

            # After cooldown -> escalates to Stage 2 (sysfs re-enumerate)
            clock[0] += 300.0
            ev2 = wd.evaluate_node(l3)
            self.assertEqual(ev2["action"], "stage2_sysfs_reenumerate")
            self.assertEqual(sock_calls[-1]["stage"], 2)

            # After cooldown -> Stage 3 refused because allow_uhubctl=False
            clock[0] += 350.0
            ev3 = wd.evaluate_node(l3)
            self.assertEqual(ev3["action"], "stage3_uhubctl_disabled")
            self.assertFalse(ev3["ok"])

            # ADB node Stage 1 runs adb_reconcile (never socket link bounce!)
            wd._manual_fail_counts["usb2"] = 4
            ev_adb = wd.evaluate_node(adb)
            self.assertEqual(ev_adb["action"], "stage1_adb_reconcile")
            self.assertEqual(adb_calls, ["usb2"])

            # Hourly cap (max_resets_per_hour = 3) enforced on usb2
            for step in range(2):
                clock[0] += 350.0
                wd.evaluate_node(adb, stage_override=2)
            clock[0] += 350.0
            ev_cap = wd.evaluate_node(adb, stage_override=2)
            self.assertEqual(ev_cap["action"], "rate_limited_hourly")
            self.assertFalse(ev_cap["ok"])

    def test_batteryless_watchdog_keeps_power_on_and_records_refusal(self) -> None:
        cfg = _make_usb_cluster_config(watchdog_enabled=True, allow_uhubctl=True, dual_plane=True)
        node = cfg.get_node("usb1")
        node.no_battery = True
        ctrl = MasterController(cfg)
        with tempfile.TemporaryDirectory() as td, mock.patch(
            "phonecluster.usb_watchdog.verify_uhubctl_safety",
            return_value={"safe": True, "hub_location": "1-1", "port": 1},
        ) as probe:
            root = Path(td)
            _create_fake_usb_device(root / "sys", "1-1.1", vid="18d1", pid="4ee1", serial=node.usb_serial)
            clock = [1000.0]
            sent: list[int] = []
            wd = UsbFreezeWatchdog(
                ctrl, state_dir=root / "state", sys_bus_usb=root / "sys",
                socket_call_fn=lambda sp, payload, to: sent.append(payload["stage"]) or {"ok": True},
                wifi_reconcile_fn=lambda n: {"ok": True}, now_fn=lambda: clock[0],
            )
            wd._manual_fail_counts[node.id] = 4
            for stage in (1, 2):
                self.assertEqual(wd.evaluate_node(node)["stage"], stage)
                clock[0] += 350
            auto = wd.evaluate_node(node)
            forced = wd.evaluate_node(node, force=True, stage_override=3)
            for event in (auto, forced):
                self.assertFalse(event["ok"])
                self.assertEqual(event["action"], "stage3_uhubctl_refused")
                self.assertIn("no_battery", event["detail"])
            self.assertEqual(sent, [1, 2])
            self.assertEqual(len(wd._reset_history[node.id]), 2)
            probe.assert_not_called()
            timeline = phone_details.connection_details(ctrl, node.id, watchdog=wd)["timeline"]
            self.assertIn("refused", timeline[0]["text"])
            self.assertIn("without a battery", timeline[0]["detail"])

    def test_batteryless_helper_reloads_policy_and_allows_power_restoration(self) -> None:
        helper = _load_recover_helper()
        cfg = _make_usb_cluster_config(watchdog_enabled=True, allow_uhubctl=True)
        node = cfg.get_node("usb1")
        node.no_battery = True
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            save_config(cfg, cfg_path)
            dev = _create_fake_usb_device(root / "sys", "1-4.2", vid="18d1", pid="4ee1", serial=node.usb_serial)
            runner = mock.Mock(return_value=subprocess.CompletedProcess([], 0, "Hub 1-4 [ppps]", ""))

            def request(**fields):
                return helper.execute_recovery_request(
                    {"node_id": node.id, "serial": node.usb_serial, **fields},
                    config_path=cfg_path, sys_bus_usb=root / "sys", cmd_runner=runner,
                    proc_mounts=root / "no_mounts", sys_block_dir=root / "no_block", sleep_fn=lambda s: None,
                )

            # A caller cannot override cluster.json or select a second ID for the same serial.
            for fields in ({"stage": 3}, {"action": "uhubctl_off"}):
                denied = request(no_battery=False, **fields)
                self.assertFalse(denied["ok"])
                self.assertTrue(denied["power_cut_refused"])
                self.assertIn("no_battery", denied["error"])
            alias = cfg.get_node("usb2")
            alias.usb_serial = node.usb_serial
            save_config(cfg, cfg_path)
            self.assertTrue(request(node_id=alias.id, stage=3)["power_cut_refused"])
            runner.assert_not_called()

            self.assertTrue(request(stage=1)["ok"])
            self.assertTrue(request(stage=2)["ok"])
            self.assertEqual((dev / "authorized").read_text(encoding="utf-8").strip(), "1")
            self.assertTrue(request(action="uhubctl_on", hub_location="1-4", port=2)["ok"])
            self.assertEqual(runner.call_args.args[0], ["uhubctl", "-a", "on", "-l", "1-4", "-p", "2"])

    def test_helper_rechecks_policy_and_device_after_hub_probe(self) -> None:
        helper = _load_recover_helper()
        cfg = _make_usb_cluster_config(allow_uhubctl=True)
        node = cfg.get_node("usb1")
        for change, fields in (("policy", {"stage": 3}), ("device", {"action": "uhubctl_off"})):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                cfg_path = root / "cluster.json"
                node.no_battery = False
                save_config(cfg, cfg_path)
                dev = _create_fake_usb_device(root / "sys", "1-4.2", vid="18d1", pid="4ee1", serial=node.usb_serial)

                def probe(argv, **kwargs):
                    self.assertEqual(argv, ["uhubctl", "-l", "1-4"])
                    if change == "policy":
                        node.no_battery = True
                        save_config(cfg, cfg_path)
                    else:
                        (dev / "serial").write_text("OTHER001\n", encoding="utf-8")
                    return subprocess.CompletedProcess(argv, 0, "Hub 1-4 [ppps]", "")

                result = helper.execute_recovery_request(
                    {"node_id": node.id, "serial": node.usb_serial, **fields},
                    config_path=cfg_path, sys_bus_usb=root / "sys", cmd_runner=probe,
                    proc_mounts=root / "no_mounts", sys_block_dir=root / "no_block",
                )
                self.assertFalse(result["ok"])
                self.assertTrue(result["power_cut_refused"])
                self.assertIn("no_battery" if change == "policy" else "device changed", result["error"])

    def test_watchdog_reports_newer_helper_power_policy_as_refusal(self) -> None:
        cfg = _make_usb_cluster_config(watchdog_enabled=True, allow_uhubctl=True)
        node = cfg.get_node("usb1")
        with tempfile.TemporaryDirectory() as td, mock.patch(
            "phonecluster.usb_watchdog.verify_uhubctl_safety",
            return_value={"safe": True, "hub_location": "1-1", "port": 1},
        ):
            root = Path(td)
            _create_fake_usb_device(root / "sys", "1-1.1", vid="18d1", pid="4ee1", serial=node.usb_serial)
            wd = UsbFreezeWatchdog(
                MasterController(cfg), state_dir=root / "state", sys_bus_usb=root / "sys",
                socket_call_fn=lambda *args: {"ok": False, "power_cut_refused": True, "error": "no_battery=true"},
            )
            event = wd.evaluate_node(node, force=True, stage_override=3)
            self.assertEqual(event["action"], "stage3_uhubctl_refused")
            self.assertEqual(event["detail"], "no_battery=true")
            self.assertEqual(wd._reset_history[node.id], [])

    def test_uhubctl_safety_refuses_ganged_pi_ethernet_and_mounted_disks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sys_usb = root / "sys_usb"
            sys_block = root / "sys_block"
            drivers = root / "drivers"
            proc_mounts = root / "proc_mounts"
            proc_mounts.write_text("", encoding="utf-8")

            # Hub 1-1: shares Pi Ethernet (smsc95xx) + Phone A
            _create_fake_usb_device(sys_usb, "1-1.1", vid="0424", pid="ec00", interfaces=[("1.0", "ff", "00", "01", "smsc95xx")], fake_drivers_dir=drivers)
            _create_fake_usb_device(sys_usb, "1-1.2", vid="18d1", pid="4ee1", serial="PHONE_PI_ETH")

            # Hub 1-2: shares mounted USB backup SSD + Phone B
            disk = _create_fake_usb_device(sys_usb, "1-2.1", vid="0781", pid="5583", serial="DISK_SHARED", interfaces=[("1.0", "08", "06", "50", "usb-storage")], fake_drivers_dir=drivers)
            scsi = disk / "1-2.1:1.0" / "host0" / "target0:0:0" / "0:0:0:0"
            scsi.mkdir(parents=True)
            (sys_block / "sdb").mkdir(parents=True)
            os.symlink(scsi, sys_block / "sdb" / "device")
            proc_mounts.write_text("/dev/sdb1 /mnt/backup ext4 rw 0 0\n", encoding="utf-8")
            _create_fake_usb_device(sys_usb, "1-2.2", vid="18d1", pid="4ee1", serial="PHONE_DISK")

            # Hub 1-3: clean dedicated external hub + Phone C
            _create_fake_usb_device(sys_usb, "1-3.2", vid="18d1", pid="4ee1", serial="PHONE_CLEAN")

            ppps_runner = lambda argv, **kw: subprocess.CompletedProcess(
                argv, 0, "Current status for hub 1-3 [2109:2813, USB 2.10, 4 ports, ppps]\n  Port 2: 0100 power\n", ""
            )
            ganged_runner = lambda argv, **kw: subprocess.CompletedProcess(
                argv, 0, "Current status for hub 1-3 [2109:2813, USB 2.10, 4 ports, ganged]\n", ""
            )

            # (a) Hub sharing smsc95xx Ethernet -> HARD REFUSED
            r_eth = verify_uhubctl_safety("PHONE_PI_ETH", sys_bus_usb=sys_usb, proc_mounts=proc_mounts, sys_block_dir=sys_block, cmd_runner=ppps_runner)
            self.assertFalse(r_eth["safe"])
            self.assertIn("smsc95xx", r_eth["reason"])

            # (b) Hub sharing mounted USB backup disk -> HARD REFUSED
            r_disk = verify_uhubctl_safety("PHONE_DISK", sys_bus_usb=sys_usb, proc_mounts=proc_mounts, sys_block_dir=sys_block, cmd_runner=ppps_runner)
            self.assertFalse(r_disk["safe"])
            self.assertIn("/mnt/backup", r_disk["reason"])

            # (c) Ganged hub -> HARD REFUSED
            r_gang = verify_uhubctl_safety("PHONE_CLEAN", sys_bus_usb=sys_usb, proc_mounts=proc_mounts, sys_block_dir=sys_block, cmd_runner=ganged_runner)
            self.assertFalse(r_gang["safe"])
            self.assertIn("ganged", r_gang["reason"].lower())

            # (d) Isolated verified PPPS hub -> ALLOWED
            r_ok = verify_uhubctl_safety("PHONE_CLEAN", sys_bus_usb=sys_usb, proc_mounts=proc_mounts, sys_block_dir=sys_block, cmd_runner=ppps_runner)
            self.assertTrue(r_ok["safe"])
            self.assertEqual(r_ok["hub_location"], "1-3")
            self.assertEqual(r_ok["port"], 2)

    def test_socket_helper_so_peercred_cluster_revalidation_and_stages(self) -> None:
        helper = _load_recover_helper()
        cfg = _make_usb_cluster_config(allow_uhubctl=True)

        # Verify systemd unit security properties (0660, phonecluster, zero sudo)
        units = generate_socket_helper_units()
        self.assertIn("SocketMode=0660", units["socket_unit"])
        self.assertIn("SocketGroup=phonecluster", units["socket_unit"])
        self.assertNotIn("sudo", units["service_unit"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            save_config(cfg, cfg_path)
            sys_usb = root / "sys_usb"
            dev_dir = _create_fake_usb_device(sys_usb, "1-4.2", vid="18d1", pid="4ee1", serial="SERL3001")

            # 1. Real AF_UNIX socketpair SO_PEERCRED test: reject unauthorized UID/GID
            c_sock, s_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                c_sock.sendall(b'{"node_id":"usb1","serial":"SERL3001","stage":1}\n')
                c_sock.shutdown(socket.SHUT_WR)
                res_unauth = helper.handle_client_connection(
                    s_sock,
                    config_path=cfg_path,
                    allowed_uids={999999},
                    allowed_gids={999999},
                    sys_bus_usb=sys_usb,
                )
                self.assertFalse(res_unauth["ok"])
                self.assertIn("Unauthorized", res_unauth["error"])
            finally:
                c_sock.close()
                s_sock.close()

            # 2. Authorized UID via SO_PEERCRED -> rejects serial mismatch against cluster.json
            my_uid = os.getuid()
            c_sock, s_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                c_sock.sendall(b'{"node_id":"usb1","serial":"SPOOFED99","stage":1}\n')
                c_sock.shutdown(socket.SHUT_WR)
                res_spoof = helper.handle_client_connection(
                    s_sock,
                    config_path=cfg_path,
                    allowed_uids={my_uid},
                    sys_bus_usb=sys_usb,
                )
                self.assertFalse(res_spoof["ok"])
                self.assertIn("Serial mismatch", res_spoof["error"])
            finally:
                c_sock.close()
                s_sock.close()

            # 3. Authorized UID -> Stage 1 link bounce executes ip commands with shell=False
            ip_cmds: list[list[str]] = []

            def fake_ip(argv, **kwargs):
                self.assertFalse(kwargs.get("shell", True))
                ip_cmds.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, "", "")

            c_sock, s_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                c_sock.sendall(b'{"node_id":"usb1","serial":"SERL3001","iface":"pcusb1","stage":1}\n')
                c_sock.shutdown(socket.SHUT_WR)
                res_s1 = helper.handle_client_connection(
                    s_sock,
                    config_path=cfg_path,
                    allowed_uids={my_uid},
                    sys_bus_usb=sys_usb,
                    cmd_runner=fake_ip,
                )
                self.assertTrue(res_s1["ok"])
                self.assertEqual(ip_cmds[0], ["ip", "link", "set", "pcusb1", "down"])
                self.assertEqual(ip_cmds[2], ["ip", "link", "set", "pcusb1", "up"])
            finally:
                c_sock.close()
                s_sock.close()

            # 4. Stage 2 sysfs authorized toggle (writes 0 then 1 after exact serial check)
            sleeps: list[float] = []
            res_s2 = helper.execute_recovery_request(
                {"node_id": "usb1", "serial": "SERL3001", "stage": 2},
                config_path=cfg_path,
                sys_bus_usb=sys_usb,
                sleep_fn=lambda s: sleeps.append(s),
            )
            self.assertTrue(res_s2["ok"])
            self.assertEqual(sleeps, [2.0])
            self.assertEqual((dev_dir / "authorized").read_text(encoding="utf-8").strip(), "1")

            # 5. Stage 3 uhubctl cycle succeeds only when PPPS verified
            uh_cmds: list[list[str]] = []

            def fake_uhub(argv, **kwargs):
                uh_cmds.append(list(argv))
                if argv == ["uhubctl", "-l", "1-4"]:
                    return subprocess.CompletedProcess(argv, 0, "Current status for hub 1-4 [ppps]\n", "")
                return subprocess.CompletedProcess(argv, 0, "ok\n", "")

            res_s3 = helper.execute_recovery_request(
                {"node_id": "usb1", "serial": "SERL3001", "stage": 3},
                config_path=cfg_path,
                sys_bus_usb=sys_usb,
                proc_mounts=root / "no_mounts",
                sys_block_dir=root / "no_block",
                cmd_runner=fake_uhub,
            )
            self.assertTrue(res_s3["ok"])
            self.assertIn(["uhubctl", "-a", "cycle", "-d", "2", "-l", "1-4", "-p", "2"], uh_cmds)

            res_off = helper.execute_recovery_request(
                {"node_id": "usb1", "serial": "SERL3001", "action": "uhubctl_off"},
                config_path=cfg_path, sys_bus_usb=sys_usb, cmd_runner=fake_uhub,
                proc_mounts=root / "no_mounts", sys_block_dir=root / "no_block",
            )
            self.assertTrue(res_off["ok"])
            self.assertEqual(uh_cmds[-1], ["uhubctl", "-a", "off", "-l", "1-4", "-p", "2"])


class TestDoctorCliAndDashboardTab5(unittest.TestCase):
    def test_doctor_usb_audit_checks_and_rndis_not_false_critical(self) -> None:
        cfg = _make_usb_cluster_config(dual_plane=False)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            save_config(cfg, cfg_path)
            home_dir = root / "home"
            adb_dir = home_dir / ".android"
            adb_dir.mkdir(parents=True)
            adbkey = adb_dir / "adbkey"
            adbkey.write_text("PRIVATE KEY", encoding="utf-8")
            os.chmod(adbkey, 0o644)  # Too loose!

            self.assertFalse(audit_adbkey_permissions(home_dir=home_dir)["ok"])
            os.chmod(adbkey, 0o600)
            self.assertTrue(audit_adbkey_permissions(home_dir=home_dir)["ok"])
            os.chmod(adbkey, 0o644)  # Restore loose for doctor test

            fake_audit = {
                "nodes": [
                    {
                        "node_id": "usb1",
                        "mode": "rndis",
                        "serial": "SERL3001",
                        "id_vendor": "18d1",
                        "iface": "pcusb1",
                        "pinned": True,
                        "present": True,
                        "driver": "rndis_host",
                        "driver_tier": "info_legacy",
                        "speed_mbps": "480",
                        "rx_errors": 0,
                        "tx_errors": 0,
                        "rx_dropped": 0,
                        "tx_dropped": 0,
                        "error_spike": False,
                    }
                ],
                "udev": {"present": True, "ok": True, "nm_unmanaged": True, "uses_bad_kernel_var": False, "pinned_serials": ["SERL3001"], "missing_l3_nodes": []},
                "isolation": {"active": True, "backend": "nftables", "ipv6_blocked": True, "lateral_blocked": True, "ntp_allowed": False},
                "usbguard": {"active": True, "rules_present": True, "badusb_blocks_present": True, "precedence_ok": True, "rule_count": 6},
                "adbkey": audit_adbkey_permissions(home_dir=home_dir),
                "socket_helper": {"socket_path": "/run/phonecluster/usb-recover.sock", "available": True},
                "l3_with_adb_enabled": ["usb1"],
                "error_spike_nodes": [],
                "airgapped_l3_without_ntp": True,
                "unassigned_usb_links": [],
            }
            with mock.patch("phonecluster.usb_hardening.collect_usb_security_audit", return_value=fake_audit):
                rep = run_doctor(config_path=cfg_path, check_remote=False)

            by_name = {c["name"]: c for c in rep["checks"]}
            # rndis_host MUST be ok (informational badge), NOT fail!
            self.assertEqual(by_name["USB Driver & Cable Health"]["status"], "ok")
            self.assertIn("rndis_host", by_name["USB Driver & Cable Health"]["detail"])
            # Air-gapped L3 without NTP -> warn mentioning NTP and --allow-ntp hint
            self.assertEqual(by_name["USB IPv4/IPv6 Isolation"]["status"], "warn")
            self.assertIn("NTP (123/udp)", by_name["USB IPv4/IPv6 Isolation"]["detail"])
            self.assertIn("--allow-ntp", by_name["USB IPv4/IPv6 Isolation"]["fix_hint"])
            # Loose adbkey -> warn
            self.assertEqual(by_name["ADB Private Key Permissions"]["status"], "warn")
            # Layer-3 node still exposing ADB -> warn
            self.assertEqual(by_name["USB Mode-Aware ADB Posture"]["status"], "warn")

    def test_cli_usb_hub_hardening_subcommands_dry_run_json(self) -> None:
        cfg = _make_usb_cluster_config()
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            save_config(cfg, cfg_path)
            for args in (
                ["--config", str(cfg_path), "usb-hub", "pin-udev", "--dry-run", "--json"],
                ["--config", str(cfg_path), "usb-hub", "persist-phone", "usb1", "--dry-run", "--json"],
                ["--config", str(cfg_path), "usb-hub", "isolate", "--dry-run", "--allow-ntp", "--json"],
                ["--config", str(cfg_path), "usb-hub", "usbguard", "generate", "--dry-run", "--json"],
                ["--config", str(cfg_path), "usb-hub", "watchdog", "status", "--json"],
                ["--config", str(cfg_path), "usb-hub", "watchdog", "install-helper", "--dry-run", "--json"],
            ):
                with mock.patch("sys.stdout", new_callable=mock.MagicMock) as fake_out:
                    chunks: list[str] = []
                    fake_out.write.side_effect = chunks.append
                    rc = cli_main(args)
                    self.assertEqual(rc, 0, f"CLI failed for {args}")
                    parsed = json.loads("".join(chunks))
                    self.assertIsInstance(parsed, dict)

    def test_dashboard_tab5_api_auth_lockout_and_zero_innerhtml(self) -> None:
        # Static verification: the entire Tab 5 USB Hardening JS block uses ZERO innerHTML
        start = DASHBOARD_HTML.index("function _usbhEl(")
        end = DASHBOARD_HTML.index("</script>", start)
        usb_js = DASHBOARD_HTML[start:end]
        usb_js_code = "\n".join(ln for ln in usb_js.splitlines() if not ln.strip().startswith("//"))
        self.assertNotIn("innerHTML", usb_js_code)
        self.assertIn("textContent", usb_js)
        self.assertIn("createElement", usb_js)
        self.assertIn("id=\"usb-hardening-card\"", DASHBOARD_HTML)

        for req_auth in (False, True):
            with tempfile.TemporaryDirectory() as td:
                cfg = _make_usb_cluster_config(require_auth=req_auth)
                cfg_path = Path(td) / "cluster.json"
                save_config(cfg, cfg_path)
                ctrl = MasterController(cfg)
                srv = DashboardHTTPServer(
                    ("127.0.0.1", 0),
                    ctrl,
                    config_path=cfg_path,
                    enable_usb_watchdog=False,
                    enable_transport_prober=False,
                    enable_ingress=False,
                    enable_pairing_beacon=False,
                )
                port = srv.server_address[1]
                t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
                t.start()
                try:
                    base = f"http://127.0.0.1:{port}"
                    hdrs = {"Authorization": f"Bearer {cfg.auth_token}", "Content-Type": "application/json"}

                    # Read-only status & previews work with Bearer token in both modes
                    req = urllib.request.Request(f"{base}/api/usb-hardening/status", headers=hdrs)
                    with urllib.request.urlopen(req, timeout=20.0) as resp:
                        self.assertEqual(resp.status, 200)
                        body = json.loads(resp.read().decode("utf-8"))
                        self.assertEqual(body["dashboard_require_auth"], req_auth)
                        self.assertIn("audit", body)
                        self.assertIn("watchdog", body)

                    for kind in ("udev", "nft", "usbguard", "helper"):
                        req_p = urllib.request.Request(f"{base}/api/usb-hardening/preview?kind={kind}", headers=hdrs)
                        with urllib.request.urlopen(req_p, timeout=20.0) as resp:
                            self.assertEqual(resp.status, 200)
                            pbody = json.loads(resp.read().decode("utf-8"))
                            self.assertTrue(len(pbody["text"]) > 20)

                    # Mutating watchdog config: 403 when require_auth=False, 200 when require_auth=True
                    post_req = urllib.request.Request(
                        f"{base}/api/usb-hardening/watchdog/config",
                        data=json.dumps({"enabled": False, "usb_fail_threshold": 5, "cooldown_sec": 420}).encode("utf-8"),
                        headers=hdrs,
                        method="POST",
                    )
                    if not req_auth:
                        with self.assertRaises(urllib.error.HTTPError) as ctx:
                            urllib.request.urlopen(post_req, timeout=20.0)
                        self.assertEqual(ctx.exception.code, 403)
                        ctx.exception.close()
                    else:
                        with urllib.request.urlopen(post_req, timeout=20.0) as resp:
                            self.assertEqual(resp.status, 200)
                            sbody = json.loads(resp.read().decode("utf-8"))
                            self.assertTrue(sbody["saved"])
                            self.assertEqual(sbody["usb_watchdog"]["usb_fail_threshold"], 5)

                        # Cross-origin POST MUST still be blocked with 403
                        bad_origin_req = urllib.request.Request(
                            f"{base}/api/usb-hardening/watchdog/run",
                            data=b"{}",
                            headers={**hdrs, "Origin": "https://evil.example"},
                            method="POST",
                        )
                        with self.assertRaises(urllib.error.HTTPError) as ctx_csrf:
                            urllib.request.urlopen(bad_origin_req, timeout=20.0)
                        self.assertEqual(ctx_csrf.exception.code, 403)
                        ctx_csrf.exception.close()
                finally:
                    srv.shutdown()
                    srv.server_close()
                    t.join(timeout=20.0)


class UsbGuardTestWindowTests(unittest.TestCase):
    """`--test-seconds` promises that the old rules come back when the new ones cut off the keyboard."""

    def _apply(self, folder: Path, rollback_works: bool) -> "tuple[dict, list[str], Path]":
        rules = folder / "rules.conf"
        rules.write_text("allow # before\n", encoding="utf-8")
        ran: list[str] = []

        def runner(argv: list, **_kw: object) -> subprocess.CompletedProcess:
            ran.append(argv[0])
            if argv[0] == "systemd-run":
                self.assertIn("before", rules.read_text(encoding="utf-8"), "the new rules were there before the way back")
                return subprocess.CompletedProcess(argv, 0 if rollback_works else 1, "", "Unit already exists")
            return subprocess.CompletedProcess(argv, 0, "", "")

        policy = {"rules_path": str(rules), "rules_conf": "reject # new\n"}
        return usb_hardening.apply_usbguard_policy(policy, dry_run=False, test_seconds=30, cmd_runner=runner), ran, rules

    def test_the_old_rules_are_kept_for_the_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res, ran, rules = self._apply(Path(tmp), rollback_works=True)
            self.assertTrue(res["applied"] and res["rollback_scheduled"])
            self.assertEqual(ran, ["systemd-run", "systemctl"])
            self.assertIn("new", rules.read_text(encoding="utf-8"))
            self.assertIn("before", (rules.parent / ".rules.conf.phonecluster-rollback").read_text(encoding="utf-8"))

    def test_without_a_rollback_nothing_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res, ran, rules = self._apply(Path(tmp), rollback_works=False)
            self.assertFalse(res["applied"])
            self.assertIn("Nothing was changed", res["error"])
            self.assertEqual(ran, ["systemd-run"])
            self.assertIn("before", rules.read_text(encoding="utf-8"))
            self.assertFalse((rules.parent / ".rules.conf.phonecluster-rollback").exists())


if __name__ == "__main__":
    unittest.main()
