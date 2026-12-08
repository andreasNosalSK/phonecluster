"""Offline unit tests for Pi 5 USB bring-up/removal, safe ADB/root helpers,
Magisk RNDIS boot persistence, Dual-Plane routing, safe vr-25/acc auto-config,
and 5-layer hands-free reboot verification + ADB lockdown interlock.
"""

from __future__ import annotations

import base64
import json
import os
import re
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import telemetry as pc_telemetry
from phonecluster import usb_hardening as pc_usb_hardening
from phonecluster.android_helpers import (
    DEFAULT_ACC_CONFIG_PATH,
    adb_get_android_info,
    adb_has_root,
    adb_install_root_file,
    adb_list_devices,
    adb_run,
    adb_run_root,
    configure_acc_safely,
    render_magisk_usb_boot_script,
    update_acc_config_text,
    validate_android_path,
    validate_file_mode,
    validate_file_owner,
)
from phonecluster.config import AdbNodeConfig, ClusterConfig, GatewayConfig, NodeConfig
from phonecluster.master import MasterController
from phonecluster.telemetry import (
    DEBIAN_CHROOT_CANDIDATE_PATHS,
    DEFAULT_DEBIAN_CHROOT_PATH,
    detect_runtime_env,
    is_debian_chroot_installed,
)
from phonecluster.usb_hardening import (
    DEFAULT_USB_ISOLATION_PERSIST_PATH,
    DEFAULT_USB_ISOLATION_SERVICE_PATH,
    apply_udev_pin_artifacts,
    apply_usb_isolation,
    check_adb_disable_interlock,
    generate_phone_persist_bundle,
    generate_udev_pin_artifacts,
    generate_usb_isolation_rules,
    get_reboot_verified_at,
    inspect_usb_isolation_status,
    record_reboot_verified,
    remove_udev_pin,
    render_usb_isolation_systemd_unit,
    verify_node_reboot,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
USB_HUB_ROUTER_SH = REPO_ROOT / "scripts" / "07_usb_hub_router.sh"


def _make_multi_usb_config() -> ClusterConfig:
    l3_1 = NodeConfig(
        id="usb1",
        role="worker",
        host="10.77.1.2",
        usb_host="10.77.1.2",
        wifi_host="192.168.1.201",
        worker_port=8765,
        ssh_port=8022,
        ssh_user="u0_a100",
        usb_serial="SERL3001",
        usb_vendor_id="2717",
        usb_iface="pcusb1",
        tls_fingerprint="a" * 64,
        tags=["usb-hub", "usb-mode:rndis", "usb-serial:SERL3001", "usb-vid:2717"],
        auth_token="tok-usb1-" + "a" * 24,
    )
    l3_10 = NodeConfig(
        id="usb10",
        role="worker",
        host="10.77.10.2",
        usb_host="10.77.10.2",
        worker_port=8765,
        ssh_port=8022,
        ssh_user="u0_a101",
        usb_serial="SERL3010",
        usb_vendor_id="18d1",
        usb_iface="pcusb10",
        tls_fingerprint="b" * 64,
        tags=["usb-hub", "usb-mode:rndis", "usb-serial:SERL3010", "usb-vid:18d1"],
        auth_token="tok-usb10-" + "b" * 24,
    )
    ut_node = NodeConfig(
        id="ut1",
        role="worker",
        host="10.77.2.2",
        usb_host="10.77.2.2",
        worker_port=8765,
        ssh_port=22,
        ssh_user="phablet",
        usb_serial="SERUT002",
        usb_vendor_id="18d1",
        usb_iface="pcusb2",
        tls_fingerprint="c" * 64,
        tags=["usb-hub", "usb-mode:rndis", "ubuntu-touch", "usb-serial:SERUT002", "usb-vid:18d1"],
        auth_token="tok-ut1-" + "c" * 24,
    )
    adb_node = NodeConfig(
        id="usb2",
        role="worker",
        host="127.0.0.1",
        worker_port=18762,
        ssh_port=18022,
        ssh_user="u0_a102",
        adb=AdbNodeConfig(serial="SERADB02", remote_worker_port=8765, remote_ssh_port=8022, mesh_base_port=25020),
        usb_serial="SERADB02",
        usb_vendor_id="04e8",
        tags=["usb-hub", "usb-mode:adb", "usb-serial:SERADB02", "usb-vid:04e8"],
        auth_token="tok-usb2-" + "d" * 24,
    )
    master = NodeConfig(
        id="master",
        role="master",
        host="127.0.0.1",
        worker_port=8765,
        auth_token="tok-master-" + "m" * 24,
    )
    return ClusterConfig(
        cluster_name="usb-acc-test",
        auth_token="admin-" + "x" * 24,
        nodes=[master, l3_1, l3_10, ut_node, adb_node],
    )


def _create_fake_sysfs_usb_net(
    root: Path,
    *,
    bus_port: str = "1-1.1",
    vid: str = "2717",
    pid: str = "ff80",
    serial: str = "SERL3001",
    driver: str = "rndis_host",
    iface: str = "pcusb1",
) -> tuple[Path, Path]:
    sys_usb = root / "sys_usb"
    sys_net = root / "sys_net"
    drivers = root / "drivers"
    dev_dir = sys_usb / bus_port
    if_dir = dev_dir / f"{bus_port}:1.0"
    if_dir.mkdir(parents=True, exist_ok=True)
    (dev_dir / "idVendor").write_text(f"{vid}\n", encoding="utf-8")
    (dev_dir / "idProduct").write_text(f"{pid}\n", encoding="utf-8")
    (dev_dir / "serial").write_text(f"{serial}\n", encoding="utf-8")
    (dev_dir / "speed").write_text("480\n", encoding="utf-8")
    (dev_dir / "authorized").write_text("1\n", encoding="utf-8")
    (dev_dir / "bDeviceClass").write_text("00\n", encoding="utf-8")
    (dev_dir / "power").mkdir(exist_ok=True)
    (dev_dir / "power" / "control").write_text("on\n", encoding="utf-8")
    (if_dir / "bInterfaceClass").write_text("e0\n", encoding="utf-8")
    (if_dir / "bInterfaceSubClass").write_text("01\n", encoding="utf-8")
    (if_dir / "bInterfaceProtocol").write_text("03\n", encoding="utf-8")
    drv_target = drivers / driver
    drv_target.mkdir(parents=True, exist_ok=True)
    os.symlink(drv_target, if_dir / "driver")

    net_dir = sys_net / iface
    net_dir.mkdir(parents=True, exist_ok=True)
    os.symlink(if_dir, net_dir / "device")
    (net_dir / "operstate").write_text("up\n", encoding="utf-8")
    (net_dir / "address").write_text("02:aa:bb:cc:dd:01\n", encoding="utf-8")
    stats = net_dir / "statistics"
    stats.mkdir(exist_ok=True)
    for stat_name in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped"):
        (stats / stat_name).write_text("0\n", encoding="utf-8")
    return sys_usb, sys_net


class TestPi5UdevBringupRemovalAndIsolationPermissions(unittest.TestCase):
    def test_udev_add_and_move_rules_and_exact_reload_order(self) -> None:
        cfg = _make_multi_usb_config()
        art = generate_udev_pin_artifacts(cfg, sys_bus_usb=Path("/nonexistent"), sys_net_dir=Path("/nonexistent"))
        rules = art["udev_rules"]

        # Rule 1 (autosuspend off) present for both L3 and ADB
        self.assertIn(
            'ACTION=="add|change", SUBSYSTEM=="usb", ATTR{idVendor}=="2717", ATTR{serial}=="SERL3001", '
            'TEST=="power/control", ATTR{power/control}="on"',
            rules,
        )
        # Rule 2: BOTH ACTION=="add" and ACTION=="move" with --no-block systemctl start
        self.assertIn(
            'ACTION=="add", SUBSYSTEM=="net", SUBSYSTEMS=="usb", ATTRS{idVendor}=="2717", '
            'ATTRS{serial}=="SERL3001", NAME="pcusb1", ENV{NM_UNMANAGED}="1", '
            'TAG+="systemd", ENV{SYSTEMD_WANTS}="phonecluster-usb@pcusb1.service", '
            'RUN+="/usr/bin/systemctl --no-block start phonecluster-usb@pcusb1.service"',
            rules,
        )
        self.assertIn(
            'ACTION=="move", SUBSYSTEM=="net", KERNEL=="pcusb1", ENV{NM_UNMANAGED}="1", '
            'TAG+="systemd", ENV{SYSTEMD_WANTS}+="phonecluster-usb@pcusb1.service", '
            'RUN+="/usr/bin/systemctl --no-block start phonecluster-usb@pcusb1.service"',
            rules,
        )
        self.assertNotIn("%k", rules)
        self.assertNotIn('ATTRS{serial}=="SERADB02"', rules)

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
            # Exact reload order: daemon-reload FIRST, then udevadm reload-rules, then trigger net
            self.assertEqual(
                called,
                [
                    ["systemctl", "daemon-reload"],
                    ["udevadm", "control", "--reload-rules"],
                    ["udevadm", "trigger", "--subsystem-match=net"],
                ],
            )

    def test_remove_udev_pin_by_node_id_iface_dry_run_and_validation(self) -> None:
        cfg = _make_multi_usb_config()
        art = generate_udev_pin_artifacts(cfg, sys_bus_usb=Path("/nonexistent"), sys_net_dir=Path("/nonexistent"))

        for bad in ("", "../etc", "usb1;id", "usb1\n", "-usb1", "USB1", "pcusb0", "a" * 33):
            with self.assertRaises(ValueError):
                remove_udev_pin(bad)

        with tempfile.TemporaryDirectory() as td:
            p_rules = Path(td) / "75-phonecluster-usb.rules"
            p_unit = Path(td) / "phonecluster-usb@.service"
            p_ifup = Path(td) / "phonecluster-usb-ifup.sh"
            p_rules.write_text(art["udev_rules"], encoding="utf-8")
            p_unit.write_text(art["systemd_unit"], encoding="utf-8")
            p_ifup.write_text(art["ifup_script"], encoding="utf-8")

            # Dry run must not mutate files or invoke commands
            dry_calls: list[list[str]] = []
            dry_res = remove_udev_pin(
                "usb1",
                dry_run=True,
                udev_rules_path=p_rules,
                systemd_unit_path=p_unit,
                ifup_script_path=p_ifup,
                cmd_runner=lambda argv, **kw: dry_calls.append(list(argv)) or subprocess.CompletedProcess(argv, 0, "", ""),
            )
            self.assertTrue(dry_res["found"])
            self.assertFalse(dry_res["removed"])
            self.assertEqual(dry_res["matched_ifaces"], ["pcusb1"])
            self.assertEqual(dry_calls, [])
            self.assertIn("SERL3001", p_rules.read_text(encoding="utf-8"))

            # Real removal by node_id="usb1": must NOT touch usb10/pcusb10 or usb2
            cmds: list[list[str]] = []

            def fake_run(argv, **kwargs):
                self.assertFalse(kwargs.get("shell", True))
                cmds.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, "", "")

            rem = remove_udev_pin(
                "usb1",
                dry_run=False,
                udev_rules_path=p_rules,
                systemd_unit_path=p_unit,
                ifup_script_path=p_ifup,
                cmd_runner=fake_run,
            )
            self.assertTrue(rem["removed"])
            self.assertEqual(rem["matched_ifaces"], ["pcusb1"])
            self.assertEqual(
                cmds,
                [
                    ["systemctl", "stop", "phonecluster-usb@pcusb1.service"],
                    ["systemctl", "disable", "phonecluster-usb@pcusb1.service"],
                    ["systemctl", "daemon-reload"],
                    ["udevadm", "control", "--reload-rules"],
                ],
            )
            updated_rules = p_rules.read_text(encoding="utf-8")
            self.assertNotIn("SERL3001", updated_rules)
            self.assertNotIn("phonecluster-usb@pcusb1.service", updated_rules)
            self.assertIn("SERL3010", updated_rules)
            self.assertIn("phonecluster-usb@pcusb10.service", updated_rules)
            self.assertIn("SERADB02", updated_rules)

            # Verify updated ifup script still passes bash -n and keeps pcusb10
            updated_ifup = p_ifup.read_text(encoding="utf-8")
            self.assertNotIn("pcusb1)", updated_ifup)
            self.assertIn("pcusb10)", updated_ifup)
            chk = subprocess.run(["bash", "-n", str(p_ifup)], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, chk.stderr)

            # Remove by pcusb10 interface directly
            cmds.clear()
            rem10 = remove_udev_pin(
                "pcusb10",
                dry_run=False,
                udev_rules_path=p_rules,
                systemd_unit_path=p_unit,
                ifup_script_path=p_ifup,
                cmd_runner=fake_run,
            )
            self.assertTrue(rem10["removed"])
            self.assertEqual(rem10["matched_ifaces"], ["pcusb10"])
            self.assertIn(["systemctl", "stop", "phonecluster-usb@pcusb10.service"], cmds)
            self.assertNotIn("SERL3010", p_rules.read_text(encoding="utf-8"))

            # Remove ADB node (no pcusb* service stop)
            cmds.clear()
            rem_adb = remove_udev_pin(
                "usb2",
                dry_run=False,
                udev_rules_path=p_rules,
                systemd_unit_path=p_unit,
                ifup_script_path=p_ifup,
                cmd_runner=fake_run,
            )
            self.assertTrue(rem_adb["removed"])
            self.assertEqual(rem_adb["matched_ifaces"], [])
            self.assertEqual(
                cmds,
                [
                    ["systemctl", "daemon-reload"],
                    ["udevadm", "control", "--reload-rules"],
                ],
            )

            # Unknown node
            rem_missing = remove_udev_pin("nonexistent", udev_rules_path=p_rules, cmd_runner=fake_run)
            self.assertFalse(rem_missing["found"])
            self.assertFalse(rem_missing["removed"])

    def test_inspect_usb_isolation_status_permission_denied_and_config_present(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            persist = Path(td) / "usb_isolation.nft"
            persist.write_text("table inet phonecluster_usb {}\n", encoding="utf-8")

            def fake_nonroot_stderr(argv, **kwargs):
                if argv[0] == "nft":
                    return subprocess.CompletedProcess(
                        argv, 1, "", "Error: Could not process rule: Operation not permitted\n"
                    )
                return subprocess.CompletedProcess(
                    argv, 4, "", "iptables v1.8.9 (nf_tables): Permission denied (you must be root)\n"
                )

            st = inspect_usb_isolation_status(cmd_runner=fake_nonroot_stderr, persist_path=persist)
            self.assertFalse(st["active"])
            self.assertTrue(st["permission_denied"])
            self.assertTrue(st["config_present"])
            self.assertEqual(st["config_path"], str(persist))

            # PermissionError exception with missing persist file
            missing_persist = Path(td) / "missing.nft"

            def fake_perm_exc(argv, **kwargs):
                raise PermissionError("EPERM")

            st_exc = inspect_usb_isolation_status(cmd_runner=fake_perm_exc, persist_path=missing_persist)
            self.assertFalse(st_exc["active"])
            self.assertTrue(st_exc["permission_denied"])
            self.assertFalse(st_exc["config_present"])
            self.assertEqual(st_exc["config_path"], str(missing_persist))

            # Non-permission absence
            def fake_absent(argv, **kwargs):
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such file or directory\n")

            st_abs = inspect_usb_isolation_status(cmd_runner=fake_absent, persist_path=missing_persist)
            self.assertFalse(st_abs["active"])
            self.assertFalse(st_abs["permission_denied"])
            self.assertFalse(st_abs["config_present"])


class TestSafeAdbAndRootHelpers(unittest.TestCase):
    def test_strict_validators_block_injection(self) -> None:
        self.assertEqual(validate_android_path("/data/adb/service.d/99-phonecluster-usb.sh"), "/data/adb/service.d/99-phonecluster-usb.sh")
        self.assertEqual(validate_file_mode("0755"), "0755")
        self.assertEqual(validate_file_mode("644"), "644")
        self.assertEqual(validate_file_owner("0:0"), "0:0")
        self.assertEqual(validate_file_owner("u0_a123:u0_a123"), "u0_a123:u0_a123")

        for bad_path in (
            "",
            "/",
            "relative/path",
            "/data/adb/../etc/passwd",
            "/data/adb/foo'bar",
            '/data/adb/foo"bar',
            "/data/adb/foo\nbar",
            "/data/adb/foo\x00bar",
            "/data/adb/foo;id",
            "/data//adb/file",
        ):
            with self.assertRaises(ValueError):
                validate_android_path(bad_path)

        for bad_mode in ("", "75", "07555", "0888", "755;id", "0755\n"):
            with self.assertRaises(ValueError):
                validate_file_mode(bad_mode)

        for bad_owner in ("", "0", "0:", ":0", "-root:root", "0:0;id", "0:0\n"):
            with self.assertRaises(ValueError):
                validate_file_owner(bad_owner)

    def test_adb_list_devices_distinguishes_all_four_states(self) -> None:
        sample = (
            "* daemon not running; starting now at tcp:5037\n"
            "* daemon started successfully\n"
            "List of devices attached\n"
            "SER001         device usb:1-1.1 product:daisy model:Mi_A2_Lite device:daisy_sprout transport_id:1\n"
            "SER002         unauthorized usb:1-1.2 transport_id:2\n"
            "SER003         offline usb:1-1.3 transport_id:3\n"
            "SER004         no permissions (user in plugdev group; are your udev rules wrong?); see [http://developer.android.com/tools/device.html] usb:1-1.4 transport_id:4\n"
            "????????????   no permissions usb:1-1.5 transport_id:5\n"
        )

        def fake_run(argv, **kwargs):
            self.assertEqual(argv, ["adb", "devices", "-l"])
            self.assertFalse(kwargs.get("shell", True))
            return subprocess.CompletedProcess(argv, 0, sample, "")

        devs = adb_list_devices(cmd_runner=fake_run)
        by_ser = {d["serial"]: d for d in devs}
        self.assertEqual(len(devs), 5)
        self.assertEqual(by_ser["SER001"]["state"], "device")
        self.assertEqual(by_ser["SER001"]["model"], "Mi_A2_Lite")
        self.assertEqual(by_ser["SER001"]["device"], "daisy_sprout")
        self.assertEqual(by_ser["SER001"]["transport_id"], "1")

        self.assertEqual(by_ser["SER002"]["state"], "unauthorized")
        self.assertIn("Allow USB debugging", by_ser["SER002"]["detail"])

        self.assertEqual(by_ser["SER003"]["state"], "offline")
        self.assertEqual(by_ser["SER004"]["state"], "no permissions")
        self.assertEqual(by_ser["SER004"]["transport_id"], "4")
        self.assertEqual(by_ser["????????????"]["state"], "no permissions")

    def test_adb_run_and_adb_run_root_stream_via_stdin(self) -> None:
        calls: list[tuple[list[str], str | None]] = []

        def fake_run(argv, **kwargs):
            self.assertFalse(kwargs.get("shell", True))
            calls.append((list(argv), kwargs.get("input")))
            return subprocess.CompletedProcess(argv, 0, "ok\n", "")

        adb_run("SERL3001", ["shell", "true"], cmd_runner=fake_run)
        self.assertEqual(calls[-1], (["adb", "-s", "SERL3001", "shell", "true"], None))

        adb_run("SERL3001", "getprop ro.product.model", cmd_runner=fake_run)
        self.assertEqual(calls[-1], (["adb", "-s", "SERL3001", "shell", "getprop ro.product.model"], None))

        multiline = "echo 'line 1'\necho \"line 2\"\n"
        adb_run_root("SERL3001", multiline, cmd_runner=fake_run)
        # MUST stream via stdin to `su -c sh`, NEVER embed script in argv!
        self.assertEqual(calls[-1][0], ["adb", "-s", "SERL3001", "shell", "su", "-c", "sh"])
        self.assertEqual(calls[-1][1], multiline)

        with self.assertRaises(ValueError):
            adb_run_root("SER;id", "id\n", cmd_runner=fake_run)

    def test_adb_has_root_uid0_denied_and_magisk_timeout(self) -> None:
        r_ok = adb_has_root(
            "SERL3001",
            cmd_runner=lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "uid=0(root) gid=0(root)\n", ""),
        )
        self.assertTrue(r_ok["has_root"])
        self.assertEqual(r_ok["uid"], 0)
        self.assertFalse(r_ok["timed_out"])

        r_no = adb_has_root(
            "SERL3001",
            cmd_runner=lambda argv, **kw: subprocess.CompletedProcess(argv, 1, "", "su: permission denied"),
        )
        self.assertFalse(r_no["has_root"])
        self.assertFalse(r_no["timed_out"])

        def raise_to(argv, **kwargs):
            raise subprocess.TimeoutExpired(argv, 15.0)

        r_to = adb_has_root("SERL3001", cmd_runner=raise_to)
        self.assertFalse(r_to["has_root"])
        self.assertIsNone(r_to["uid"])
        self.assertTrue(r_to["timed_out"])
        self.assertIn("Magisk root prompt timed out", r_to["detail"])

    def test_adb_install_root_file_uses_cp_rm_chown_chmod_restorecon_never_mv(self) -> None:
        captured: dict[str, object] = {}
        payload = "#!/system/bin/sh\necho 'hello $WORLD' \"quoted\"\n"

        def fake_run(argv, **kwargs):
            self.assertFalse(kwargs.get("shell", True))
            captured["argv"] = list(argv)
            captured["input"] = kwargs.get("input", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        res = adb_install_root_file(
            "SERL3001",
            payload,
            "/data/adb/service.d/99-phonecluster-usb.sh",
            mode="0755",
            owner="0:0",
            cmd_runner=fake_run,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(captured["argv"], ["adb", "-s", "SERL3001", "shell", "su", "-c", "sh"])
        script = str(captured["input"])
        self.assertIn("/data/local/tmp/.pc-stage-", script)
        self.assertIn('cp "$STAGE" "$DEST"', script)
        self.assertIn('rm -f "$STAGE"', script)
        self.assertIn('chown 0:0 "$DEST"', script)
        self.assertIn('chmod 0755 "$DEST"', script)
        self.assertIn('restorecon "$DEST"', script)
        # NEVER mv /sdcard/...
        self.assertNotIn("mv ", script)
        self.assertNotIn("/sdcard/", script)

        # Verify streamed script passes POSIX `sh -n`
        chk = subprocess.run(["sh", "-n"], input=script, capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stderr)

        # Verify base64 block decodes back to exact original payload
        m = re.search(r"__PC_B64_[0-9A-F]+__'\s*\|\s*[^\n]+\n(.*?)\n__PC_B64_[0-9A-F]+__", script, re.DOTALL)
        self.assertIsNotNone(m)
        decoded = base64.b64decode("".join(m.group(1).splitlines())).decode("utf-8")
        self.assertEqual(decoded, payload)

    def test_adb_get_android_info_lineage_miui_and_nonroot_termux_fallback(self) -> None:
        def fake_lineage_root(argv, **kwargs):
            if argv[-3:] == ["su", "-c", "sh"]:
                return subprocess.CompletedProcess(argv, 0, "TERMUX_USER=u0_a185\nUSB_VID=0x2717\n", "")
            return subprocess.CompletedProcess(
                argv,
                0,
                "SDK=34\nRELEASE=14\nABI=arm64-v8a\nMODEL=Redmi_Note_9\nDEVICE=merlin\n"
                "LINEAGE=21.0-20260101-UNOFFICIAL-merlin\nMIUI=\n"
                "USB_PERSIST=rndis,adb\nUSB_CUR=rndis,adb\nUSB_SVC=rndis\nUSB_VID=\n"
                "---PKGS---\n"
                "package:com.termux uid:10185\n"
                "package:com.termux.api uid:10186\n"
                "package:com.termux.boot uid:10187\n",
                "",
            )

        info = adb_get_android_info("SERL3001", cmd_runner=fake_lineage_root)
        self.assertEqual(info["sdk_int"], 34)
        self.assertEqual(info["android_version"], "14")
        self.assertEqual(info["abi"], "arm64-v8a")
        self.assertTrue(info["is_lineage"])
        self.assertFalse(info["is_miui"])
        self.assertEqual(info["termux_user"], "u0_a185")
        self.assertEqual(info["usb_vid"], "2717")
        self.assertEqual(info["usb_functions"], "rndis")
        self.assertEqual(info["packages"], {"com.termux": True, "com.termux.api": True, "com.termux.boot": True})

        # Non-root MIUI phone fallback
        def fake_miui_nonroot(argv, **kwargs):
            if argv[-3:] == ["su", "-c", "sh"]:
                return subprocess.CompletedProcess(argv, 1, "", "su: not found")
            return subprocess.CompletedProcess(
                argv,
                0,
                "SDK=31\nRELEASE=12\nABI=arm64-v8a\nMODEL=M2003J15SC\nDEVICE=merlin\n"
                "LINEAGE=\nMIUI=V13.0.4\nUSB_PERSIST=mtp,adb\nUSB_CUR=adb\nUSB_SVC=\nUSB_VID=2717\n"
                "---PKGS---\n"
                "package:com.termux uid:10234\n",
                "",
            )

        info2 = adb_get_android_info("SERMIUI1", cmd_runner=fake_miui_nonroot)
        self.assertTrue(info2["is_miui"])
        self.assertFalse(info2["is_lineage"])
        self.assertEqual(info2["termux_user"], "u0_a234")
        self.assertEqual(info2["packages"], {"com.termux": True, "com.termux.api": False, "com.termux.boot": False})


class TestMagiskUsbBootScriptAndDualPlaneRouting(unittest.TestCase):
    def test_render_magisk_usb_boot_script_syntax_and_invariants(self) -> None:
        script = render_magisk_usb_boot_script(3, prefix="10.77", node_id="usb3")
        self.assertTrue(script.startswith("#!/system/bin/sh\n"))
        self.assertIn("export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH", script)
        self.assertIn("/system/bin/svc usb setFunctions rndis", script)
        self.assertIn("/system/bin/ip addr add 10.77.3.2/30 dev rndis0", script)
        self.assertIn("/system/bin/ip route replace 10.77.0.0/16 via 10.77.3.1 dev rndis0 src 10.77.3.2", script)
        self.assertIn("/system/bin/ip rule del to 10.77.0.0/16 2>/dev/null || true", script)
        self.assertIn("/system/bin/ip rule add to 10.77.0.0/16 lookup main pref 5000", script)
        self.assertIn("sys.boot_completed", script)
        self.assertIn("sleep 10", script)
        self.assertIn("sleep 20", script)
        self.assertIn("/data/local/tmp/pc-usb-boot.log", script)
        self.assertIn(") >/dev/null 2>&1 &", script)
        # NEVER default or 0.0.0.0/0 anywhere in rendered script
        self.assertNotIn("0.0.0.0/0", script)
        self.assertNotIn("route replace default", script)
        self.assertNotIn("route add default", script)

        # Must pass POSIX sh -n syntax check!
        chk = subprocess.run(["sh", "-n"], input=script, capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stderr)

        # generate_phone_persist_bundle reuses render_magisk_usb_boot_script cleanly
        cfg = _make_multi_usb_config()
        bundle = generate_phone_persist_bundle(cfg.get_node("usb1"))
        self.assertIn("/system/bin/ip rule add to 10.77.0.0/16 lookup main pref 5000", bundle["tier2_magisk_script"])
        chk2 = subprocess.run(["sh", "-n"], input=bundle["tier2_magisk_script"], capture_output=True, text=True)
        self.assertEqual(chk2.returncode, 0, chk2.stderr)

    def test_07_usb_hub_router_bash_syntax_and_dual_plane_strict_routing(self) -> None:
        chk = subprocess.run(["bash", "-n", str(USB_HUB_ROUTER_SH)], capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stderr)

        dry = subprocess.run(
            ["bash", str(USB_HUB_ROUTER_SH), "phone-setup", "3", "--prefix", "10.88", "--iface", "rndis0", "--dual-plane", "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(dry.returncode, 0, dry.stderr)
        out = dry.stdout
        self.assertIn("ip addr add 10.88.3.2/30 dev rndis0", out)
        self.assertIn("ip route del default dev rndis0", out)
        self.assertIn("ip route replace 10.88.0.0/16 via 10.88.3.1 dev rndis0 src 10.88.3.2 metric 200", out)
        # NEVER adds or replaces a default route on rndis0
        self.assertNotIn("ip route replace default", out)
        self.assertNotIn("ip route add default", out)
        self.assertNotIn("ip route replace 0.0.0.0/0", out)


class TestConfigureAccSafely(unittest.TestCase):
    def test_update_acc_config_text_supports_v2023_v2025_and_short_keys(self) -> None:
        v2023 = (
            "capacity=(5 60 70 75 false false)\n"
            "maxChargingCurrent=(1000)\n"
            "maxChargingVoltage=(4200)\n"
            "chargingSwitch=()\n"
            "battStatusWorkaround=true\n"
        )
        out23 = update_acc_config_text(
            v2023,
            working_switch="/proc/mtk_battery_cmd/current_cmd 0::0 0::1",
            inverted_polarity=True,
        )
        self.assertIn("capacity=(5 50 55 60 false false)", out23)
        self.assertIn("maxChargingVoltage=(3900)", out23)
        self.assertIn("maxChargingCurrent=(500)", out23)
        self.assertIn("chargingSwitch=(/proc/mtk_battery_cmd/current_cmd 0::0 0::1 --)", out23)
        self.assertIn("battStatusWorkaround=false", out23)
        self.assertIn("batt_status_workaround=false", out23)
        self.assertIn("discharge_polarity=+", out23)

        v2025 = (
            "capacity=(5 60 70 75 false false)\n"
            "mcv=4200\n"
            "mcc=1000\n"
            "charging_switch=()\n"
            "batt_status_workaround=true\n"
            "discharge_polarity=\n"
        )
        out25 = update_acc_config_text(
            v2025,
            working_switch="battery/input_suspend 0 1",
            inverted_polarity=True,
        )
        self.assertIn("capacity=(5 50 55 60 false false)", out25)
        self.assertIn("mcv=3900", out25)
        self.assertIn("mcc=500", out25)
        self.assertIn("charging_switch=(battery/input_suspend 0 1 --)", out25)
        self.assertIn("batt_status_workaround=false", out25)
        self.assertIn("discharge_polarity=+", out25)

        with self.assertRaises(ValueError):
            update_acc_config_text(v2023, working_switch="battery/input_suspend 0 1; rm -rf /")

    def test_configure_acc_safely_mediatek_polarity_fallback_restore_and_no_interactive_acc(self) -> None:
        sleeps: list[float] = []
        all_cmds: list[tuple[list[str], str]] = []
        installed_cfg: list[str] = []
        state = {"mtk_val": "0::0", "suspend_val": "0", "status": "Charging", "capacity": "72"}

        def fake_runner(argv, **kwargs):
            self.assertFalse(kwargs.get("shell", True))
            stdin_txt = str(kwargs.get("input") or "")
            all_cmds.append((list(argv), stdin_txt))
            # Hard invariant: NEVER invoke interactive `acc -t` or `acc -D restart`
            joined = " ".join(argv) + "\n" + stdin_txt
            self.assertNotIn("acc -t", joined)
            self.assertNotIn("acc -D restart", joined)

            if argv[0] == "ping":
                self.assertEqual(argv, ["ping", "-c", "1", "-W", "2", "10.77.1.2"])
                return subprocess.CompletedProcess(argv, 0, "1 packets transmitted, 1 received\n", "")

            if "CONFIG_EXISTS=" in stdin_txt:
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    "CONFIG_EXISTS=1\n"
                    "ACC_VERSION=v2023.10.16\n"
                    "BAT_STATUS=Charging\n"
                    "BAT_CURRENT=-485000\n"
                    "BAT_CAPACITY=72\n"
                    "CAND_0_EXISTS=1\n"
                    "CAND_1_EXISTS=1\n"
                    "CAND_2_EXISTS=1\n"
                    "CAND_2_MAX=5\n"
                    "---CONFIG_BEGIN---\n"
                    "capacity=(5 60 70 75 false false)\n"
                    "maxChargingVoltage=(4200)\n"
                    "maxChargingCurrent=(1000)\n"
                    "chargingSwitch=()\n"
                    "battStatusWorkaround=true\n"
                    "---CONFIG_END---\n",
                    "",
                )
            if "/proc/mtk_battery_cmd/current_cmd" in stdin_txt:
                if "0::1" in stdin_txt:
                    state["mtk_val"] = "0::1"
                    # Simulate candidate 1 NOT stopping charging
                    state["status"] = "Charging"
                elif "0::0" in stdin_txt:
                    state["mtk_val"] = "0::0"
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "/sys/class/power_supply/battery/input_suspend" in stdin_txt:
                if "printf '%s\\n' 1 >" in stdin_txt:
                    state["suspend_val"] = "1"
                    state["status"] = "Discharging"
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "STATUS=$(cat /sys/class/power_supply/battery/status" in stdin_txt:
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    f"STATUS={state['status']}\nCURRENT_NOW=120000\nCAPACITY={state['capacity']}\n",
                    "",
                )
            if DEFAULT_ACC_CONFIG_PATH in stdin_txt and "base64 -d" in stdin_txt:
                m = re.search(r"__PC_B64_[0-9A-F]+__'\s*\|\s*[^\n]+\n(.*?)\n__PC_B64_[0-9A-F]+__", stdin_txt, re.DOTALL)
                assert m is not None
                installed_cfg.append(base64.b64decode("".join(m.group(1).splitlines())).decode("utf-8"))
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        res = configure_acc_safely(
            "SERL3001",
            usb_ip="10.77.1.2",
            cmd_runner=fake_runner,
            sleep_fn=sleeps.append,
            dry_run=False,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["inverted_polarity"])
        self.assertEqual(res["working_switch"], "battery/input_suspend 0 1")
        # Candidate 1 was restored to 0::0 after failing!
        self.assertEqual(state["mtk_val"], "0::0")
        # Candidate 3 was never probed because candidate 2 succeeded
        self.assertEqual(len(res["probed_switches"]), 2)
        self.assertFalse(res["probed_switches"][0]["ok"])
        self.assertTrue(res["probed_switches"][1]["ok"])
        # Sleeps: 3s for probe 1, 3s for probe 2, 15s for accd auto-reload
        self.assertEqual(sleeps, [3, 3, 15])
        self.assertTrue(res["charging_paused_verified"])
        self.assertIn("acc -u dev", res["upgrade_hint"])
        self.assertEqual(len(installed_cfg), 1)
        self.assertIn("capacity=(5 50 55 60 false false)", installed_cfg[0])
        self.assertIn("maxChargingVoltage=(3900)", installed_cfg[0])
        self.assertIn("maxChargingCurrent=(500)", installed_cfg[0])
        self.assertIn("chargingSwitch=(battery/input_suspend 0 1 --)", installed_cfg[0])
        self.assertIn("batt_status_workaround=false", installed_cfg[0])
        self.assertIn("discharge_polarity=+", installed_cfg[0])

    def test_configure_acc_safely_adb_probe_usb_drop_and_charge_control_limit(self) -> None:
        sleeps: list[float] = []
        state = {"usb_ok": True, "status": "Charging"}

        def fake_runner(argv, **kwargs):
            stdin_txt = str(kwargs.get("input") or "")
            if argv == ["adb", "-s", "SERL3001", "shell", "true"]:
                return subprocess.CompletedProcess(argv, 0 if state["usb_ok"] else 1, "", "")
            if "CONFIG_EXISTS=" in stdin_txt:
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    "CONFIG_EXISTS=1\nACC_VERSION=v2025.5.18-dev\nBAT_STATUS=Charging\n"
                    "BAT_CURRENT=420000\nBAT_CAPACITY=65\n"
                    "CAND_0_EXISTS=0\nCAND_1_EXISTS=1\nCAND_2_EXISTS=1\nCAND_2_MAX=4\n"
                    "---CONFIG_BEGIN---\ncapacity=(5 60 70 75 false false)\n"
                    "max_charging_voltage=4200\nmax_charging_current=1000\ncharging_switch=()\n---CONFIG_END---\n",
                    "",
                )
            if "input_suspend" in stdin_txt:
                if "printf '%s\\n' 1 >" in stdin_txt:
                    # Simulate input_suspend killing USB connectivity
                    state["usb_ok"] = False
                elif "printf '%s\\n' 0 >" in stdin_txt:
                    state["usb_ok"] = True
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "charge_control_limit" in stdin_txt:
                self.assertIn("printf '%s\\n' 4 >", stdin_txt)
                state["status"] = "Not charging"
                return subprocess.CompletedProcess(argv, 0, "", "")
            if "STATUS=$(cat /sys/class/power_supply/battery/status" in stdin_txt:
                return subprocess.CompletedProcess(argv, 0, f"STATUS={state['status']}\nCURRENT_NOW=0\nCAPACITY=65\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        res = configure_acc_safely("SERL3001", cmd_runner=fake_runner, sleep_fn=sleeps.append)
        self.assertTrue(res["ok"])
        self.assertFalse(res["inverted_polarity"])
        self.assertEqual(res["working_switch"], "battery/charge_control_limit 0 battery/charge_control_limit_max")
        self.assertFalse(res["probed_switches"][0]["usb_alive"])
        self.assertTrue(res["probed_switches"][1]["ok"])
        self.assertEqual(res["upgrade_hint"], "")
        self.assertIn("max_charging_voltage=3900", res["config_preview"])
        self.assertIn("max_charging_current=500", res["config_preview"])

        # Dry-run writes nothing and sleeps zero times
        dry_sleeps: list[float] = []
        dry_res = configure_acc_safely("SERL3001", cmd_runner=fake_runner, sleep_fn=dry_sleeps.append, dry_run=True)
        self.assertTrue(dry_res["ok"])
        self.assertTrue(dry_res["dry_run"])
        self.assertEqual(dry_sleeps, [])
        self.assertEqual(dry_res["probed_switches"], [])


class TestRebootVerifierAndAdbInterlock(unittest.TestCase):
    def test_reboot_verified_persistence_0600_and_interlock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sdir = Path(td) / "state"
            self.assertIsNone(get_reboot_verified_at("usb1", state_dir=sdir))

            ok_before, msg_before = check_adb_disable_interlock("usb1", state_dir=sdir)
            self.assertFalse(ok_before)
            self.assertIn("verify-reboot usb1", msg_before)

            ok_force, msg_force = check_adb_disable_interlock("usb1", force=True, state_dir=sdir)
            self.assertTrue(ok_force)
            self.assertIn("--force", msg_force)

            rec = record_reboot_verified("usb1", state_dir=sdir, timestamp=1733600000.0)
            self.assertEqual(rec["verified_at"], 1733600000.0)
            dest = sdir / "reboot_verified.json"
            self.assertTrue(dest.is_file())
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)

            self.assertEqual(get_reboot_verified_at("usb1", state_dir=sdir), 1733600000.0)
            ok_after, msg_after = check_adb_disable_interlock("usb1", state_dir=sdir)
            self.assertTrue(ok_after)
            self.assertIn("safe to disable ADB", msg_after)

            with self.assertRaises(ValueError):
                check_adb_disable_interlock("bad;id", state_dir=sdir)

    def test_verify_node_reboot_all_5_layers_pass_and_records_timestamp(self) -> None:
        cfg = _make_multi_usb_config()
        ctrl = MasterController(cfg)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sdir = root / "state"
            sys_usb, sys_net = _create_fake_sysfs_usb_net(
                root, serial="SERL3001", driver="rndis_host", iface="pcusb1"
            )
            now_ts = time.time()
            poll_seq = [
                {"online": True, "status": 200, "tls": True, "plain_http_refused": True, "health": {"ready_for_jobs": True}},
                {"online": False, "error": "connection refused"},
                {"online": False, "error": "connection refused"},
                {
                    "online": True,
                    "status": 200,
                    "tls": True,
                    "plain_http_refused": True,
                    "health": {
                        "ready_for_jobs": True,
                        "cpu_cores": 8,
                        "load_1m": 0.4,
                        "mem_available_mb": 2048,
                        "temp_c": 31.5,
                        "battery_pct": 72,
                        "battery_status": "DISCHARGING",
                    },
                },
            ]
            poll_idx = [0]

            def fake_poll(node: NodeConfig) -> dict:
                item = poll_seq[min(poll_idx[0], len(poll_seq) - 1)]
                poll_idx[0] += 1
                return item

            seen_cmds: list[list[str]] = []

            def fake_runner(argv, **kwargs):
                self.assertFalse(kwargs.get("shell", True))
                seen_cmds.append(list(argv))
                if argv == ["adb", "-s", "SERL3001", "reboot"]:
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if argv == ["ip", "-br", "addr", "show", "dev", "pcusb1"]:
                    return subprocess.CompletedProcess(argv, 0, "pcusb1           UP             10.77.1.1/30\n", "")
                if argv[0] == "journalctl":
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        f"{now_ts + 12.5:.6f} pi5 systemd[1]: Finished phonecluster-usb@pcusb1.service - Setup.\n",
                        "",
                    )
                if argv == ["adb", "-s", "SERL3001", "shell", "su", "-c", "sh"]:
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        "---ADDR---\n"
                        "12: rndis0: <BROADCAST,MULTICAST,UP> mtu 1500\n"
                        "    inet 10.77.1.2/30 scope global rndis0\n"
                        "---RULE---\n"
                        "5000:\tfrom all to 10.77.0.0/16 lookup main\n"
                        "---BOOTLOG---\n"
                        f"BOOTLOG_MTIME={int(now_ts) + 10}\n"
                        "2026-12-07T20:01:00 [pc-usb] Pass initial: configured rndis0=10.77.1.2/30\n"
                        "---ACC---\n"
                        "ACC_INSTALLED=1\n"
                        "ACC_BAT_PCT=72\n"
                        "ACC_BAT_STATUS=Discharging\n",
                        "",
                    )
                return subprocess.CompletedProcess(argv, 0, "", "")

            sleeps: list[float] = []
            res = verify_node_reboot(
                ctrl,
                "usb1",
                timeout_sec=60.0,
                state_dir=sdir,
                cmd_runner=fake_runner,
                sleep_fn=sleeps.append,
                poll_fn=fake_poll,
                sys_bus_usb=sys_usb,
                sys_net_dir=sys_net,
            )
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["saw_disconnect"])
            self.assertTrue(res["reconnected"])
            self.assertIn(["adb", "-s", "SERL3001", "reboot"], seen_cmds)
            check_names = [c["name"] for c in res["checks"]]
            self.assertEqual(
                check_names,
                [
                    "usb_gadget_reenumerated",
                    "master_pcusb_bringup",
                    "phone_usb_persistence",
                    "worker_tls_telemetry",
                    "battery_guard_survival",
                ],
            )
            self.assertTrue(all(c["ok"] for c in res["checks"]))
            self.assertIsNotNone(res["last_reboot_verified_at"])
            self.assertIsNotNone(get_reboot_verified_at("usb1", state_dir=sdir))
            interlock_ok, _ = check_adb_disable_interlock("usb1", state_dir=sdir)
            self.assertTrue(interlock_ok)

    def test_verify_node_reboot_fails_on_acc_charging_above_60_and_never_records_timestamp(self) -> None:
        cfg = _make_multi_usb_config()
        ctrl = MasterController(cfg)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sdir = root / "state"
            sys_usb, sys_net = _create_fake_sysfs_usb_net(
                root, serial="SERL3001", driver="cdc_ncm", iface="pcusb1"
            )
            now_ts = time.time()
            polls = [
                {"online": False},
                {
                    "online": True,
                    "status": 200,
                    "tls": True,
                    "plain_http_refused": True,
                    "health": {
                        "ready_for_jobs": True,
                        "cpu_cores": 8,
                        "mem_available_mb": 2048,
                        "temp_c": 33.0,
                        "battery_pct": 78,
                        "battery_status": "CHARGING",  # MUST FAIL Layer 5!
                    },
                },
            ]
            idx_p = [0]

            def fake_poll(node):
                r = polls[min(idx_p[0], len(polls) - 1)]
                idx_p[0] += 1
                return r

            def fake_runner(argv, **kwargs):
                if argv == ["ip", "-br", "addr", "show", "dev", "pcusb1"]:
                    return subprocess.CompletedProcess(argv, 0, "pcusb1 UP 10.77.1.1/30\n", "")
                if argv[0] == "journalctl":
                    return subprocess.CompletedProcess(
                        argv, 0, f"{now_ts + 5:.6f} pi5 systemd[1]: Finished phonecluster-usb@pcusb1.service.\n", ""
                    )
                if argv[-3:] == ["su", "-c", "sh"]:
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        "---ADDR---\n12: rndis0: inet 10.77.1.2/30\n"
                        "---RULE---\n5000: from all to 10.77.0.0/16 lookup main\n"
                        f"---BOOTLOG---\nBOOTLOG_MTIME={int(now_ts) + 5}\n2026-12-07 [pc-usb] ok\n"
                        "---ACC---\nACC_INSTALLED=1\nACC_BAT_PCT=78\nACC_BAT_STATUS=Charging\n",
                        "",
                    )
                return subprocess.CompletedProcess(argv, 0, "", "")

            res = verify_node_reboot(
                ctrl,
                "usb1",
                timeout_sec=30.0,
                state_dir=sdir,
                cmd_runner=fake_runner,
                sleep_fn=lambda _: None,
                poll_fn=fake_poll,
                sys_bus_usb=sys_usb,
                sys_net_dir=sys_net,
            )
            self.assertFalse(res["ok"])
            by_name = {c["name"]: c for c in res["checks"]}
            self.assertTrue(by_name["usb_gadget_reenumerated"]["ok"])
            self.assertTrue(by_name["master_pcusb_bringup"]["ok"])
            self.assertTrue(by_name["phone_usb_persistence"]["ok"])
            self.assertTrue(by_name["worker_tls_telemetry"]["ok"])
            self.assertFalse(by_name["battery_guard_survival"]["ok"])
            self.assertIsNone(get_reboot_verified_at("usb1", state_dir=sdir))

    def test_verify_node_reboot_ubuntu_touch_uses_ssh_reboot_and_catches_stale_journal(self) -> None:
        cfg = _make_multi_usb_config()
        ctrl = MasterController(cfg)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sdir = root / "state"
            sys_usb, sys_net = _create_fake_sysfs_usb_net(
                root, serial="SERUT002", driver="cdc_ether", iface="pcusb2"
            )
            now_ts = time.time()
            ssh_reboot_seen: list[list[str]] = []
            polls = [
                {"online": False},
                {
                    "online": True,
                    "status": 200,
                    "tls": True,
                    "plain_http_refused": True,
                    "health": {
                        "ready_for_jobs": True,
                        "cpu_cores": 8,
                        "mem_available_mb": 2048,
                        "temp_c": 30.0,
                        "battery_pct": 55,
                        "battery_status": "DISCHARGING",
                    },
                },
            ]
            idx_p = [0]

            def fake_poll(node):
                r = polls[min(idx_p[0], len(polls) - 1)]
                idx_p[0] += 1
                return r

            def fake_runner(argv, **kwargs):
                if argv[0] == "ssh" and "sudo reboot || reboot" in argv[-1]:
                    ssh_reboot_seen.append(list(argv))
                    return subprocess.CompletedProcess(argv, 255, "", "Connection to 10.77.2.2 closed by remote host.\n")
                if argv[0] == "ssh":
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        "---ADDR---\n5: usb0: inet 10.77.2.2/30\n"
                        "---RULE---\n5000: from all to 10.77.0.0/16 lookup main\n"
                        "---BOOTLOG---\n---ACC---\nACC_INSTALLED=0\n",
                        "",
                    )
                if argv == ["ip", "-br", "addr", "show", "dev", "pcusb2"]:
                    return subprocess.CompletedProcess(argv, 0, "pcusb2 UP 10.77.2.1/30\n", "")
                if argv[0] == "journalctl":
                    # Stale pre-reboot timestamp -> Layer 2 MUST fail!
                    return subprocess.CompletedProcess(
                        argv, 0, f"{now_ts - 600.0:.6f} pi5 systemd[1]: Finished phonecluster-usb@pcusb2.service.\n", ""
                    )
                return subprocess.CompletedProcess(argv, 0, "", "")

            res = verify_node_reboot(
                ctrl,
                "ut1",
                timeout_sec=30.0,
                state_dir=sdir,
                cmd_runner=fake_runner,
                sleep_fn=lambda _: None,
                poll_fn=fake_poll,
                sys_bus_usb=sys_usb,
                sys_net_dir=sys_net,
            )
            self.assertEqual(len(ssh_reboot_seen), 1)
            self.assertIn("phablet@10.77.2.2", ssh_reboot_seen[0])
            self.assertFalse(res["ok"])
            by_name = {c["name"]: c for c in res["checks"]}
            self.assertFalse(by_name["master_pcusb_bringup"]["ok"])
            self.assertTrue(by_name["phone_usb_persistence"]["ok"])
            self.assertIsNone(get_reboot_verified_at("ut1", state_dir=sdir))

    def test_verify_node_reboot_fails_when_plain_http_not_refused(self) -> None:
        cfg = _make_multi_usb_config()
        ctrl = MasterController(cfg)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sdir = root / "state"
            sys_usb, sys_net = _create_fake_sysfs_usb_net(
                root, serial="SERL3001", driver="rndis_host", iface="pcusb1"
            )
            now_ts = time.time()
            polls = [
                {"online": False},
                {
                    "online": True,
                    "status": 200,
                    "tls": True,
                    "plain_http_refused": False,  # Plain HTTP accepted -> Layer 4 MUST fail!
                    "health": {
                        "ready_for_jobs": True,
                        "cpu_cores": 8,
                        "mem_available_mb": 2048,
                        "temp_c": 31.0,
                        "battery_pct": 55,
                        "battery_status": "DISCHARGING",
                    },
                },
            ]
            idx_p = [0]

            def fake_poll(node):
                r = polls[min(idx_p[0], len(polls) - 1)]
                idx_p[0] += 1
                return r

            def fake_runner(argv, **kwargs):
                if argv == ["ip", "-br", "addr", "show", "dev", "pcusb1"]:
                    return subprocess.CompletedProcess(argv, 0, "pcusb1 UP 10.77.1.1/30\n", "")
                if argv[0] == "journalctl":
                    return subprocess.CompletedProcess(
                        argv, 0, f"{now_ts + 5:.6f} pi5 systemd[1]: Finished phonecluster-usb@pcusb1.service.\n", ""
                    )
                if argv[-3:] == ["su", "-c", "sh"]:
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        "---ADDR---\n12: rndis0: inet 10.77.1.2/30\n"
                        "---RULE---\n5000: from all to 10.77.0.0/16 lookup main\n"
                        f"---BOOTLOG---\nBOOTLOG_MTIME={int(now_ts) + 5}\n2026-12-07 [pc-usb] ok\n"
                        "---ACC---\nACC_INSTALLED=0\n",
                        "",
                    )
                return subprocess.CompletedProcess(argv, 0, "", "")

            res = verify_node_reboot(
                ctrl,
                "usb1",
                timeout_sec=30.0,
                state_dir=sdir,
                cmd_runner=fake_runner,
                sleep_fn=lambda _: None,
                poll_fn=fake_poll,
                sys_bus_usb=sys_usb,
                sys_net_dir=sys_net,
            )
            self.assertFalse(res["ok"])
            by_name = {c["name"]: c for c in res["checks"]}
            self.assertFalse(by_name["worker_tls_telemetry"]["ok"])
            self.assertIsNone(get_reboot_verified_at("usb1", state_dir=sdir))

    def test_verify_node_reboot_tier2_debian13_chroot_adb_and_ssh_fallback(self) -> None:
        deb_node = NodeConfig(
            id="deb1",
            role="worker",
            host="10.77.3.2",
            usb_host="10.77.3.2",
            wifi_host="192.168.1.203",
            worker_port=8765,
            ssh_port=22,
            ssh_user="root",
            tier=2,
            usb_serial="SERDEB03",
            usb_vendor_id="2717",
            usb_iface="pcusb3",
            tls_fingerprint="e" * 64,
            tags=["usb-hub", "usb-mode:rndis", "debian-chroot", "usb-serial:SERDEB03", "usb-vid:2717"],
            auth_token="tok-deb1-" + "e" * 24,
        )
        master = NodeConfig(
            id="master",
            role="master",
            host="127.0.0.1",
            worker_port=8765,
            auth_token="tok-master-" + "m" * 24,
        )
        cfg = ClusterConfig(
            cluster_name="tier2-debian-test",
            auth_token="admin-" + "x" * 24,
            nodes=[master, deb_node],
        )
        ctrl = MasterController(cfg)

        # (a) Rooted Android + Tier 2 Debian 13 chroot (/data/local/debian) via ADB
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sdir = root / "state"
            sys_usb, sys_net = _create_fake_sysfs_usb_net(
                root, serial="SERDEB03", driver="rndis_host", iface="pcusb3"
            )
            now_ts = time.time()
            poll_seq = [
                {"online": False, "error": "rebooting"},
                {
                    "online": True,
                    "status": 200,
                    "tls": True,
                    "plain_http_refused": True,
                    "health": {
                        "ready_for_jobs": True,
                        "os_env": "debian-13",
                        "runtime_env": "debian-chroot",
                        "chroot_installed": True,
                        "tier": 2,
                        "cpu_cores": 8,
                        "load_1m": 0.25,
                        "mem_available_mb": 2200,
                        "temp_c": 30.5,
                        "battery_pct": 58,
                        "battery_status": "DISCHARGING",
                        "services": {"sshd_22": True, "sshd_8022": False},
                    },
                },
            ]
            idx_p = [0]

            def fake_poll(node: NodeConfig) -> dict:
                item = poll_seq[min(idx_p[0], len(poll_seq) - 1)]
                idx_p[0] += 1
                return item

            captured_probe_scripts: list[str] = []

            def fake_runner_adb(argv, **kwargs):
                self.assertFalse(kwargs.get("shell", True))
                if argv == ["adb", "-s", "SERDEB03", "reboot"]:
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if argv == ["ip", "-br", "addr", "show", "dev", "pcusb3"]:
                    return subprocess.CompletedProcess(argv, 0, "pcusb3 UP 10.77.3.1/30\n", "")
                if argv[0] == "journalctl":
                    return subprocess.CompletedProcess(
                        argv, 0, f"{now_ts + 8.0:.6f} pi5 systemd[1]: Finished phonecluster-usb@pcusb3.service.\n", ""
                    )
                if argv == ["adb", "-s", "SERDEB03", "shell", "su", "-c", "sh"]:
                    captured_probe_scripts.append(str(kwargs.get("input") or ""))
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        "---ADDR---\n"
                        "14: rndis0: <BROADCAST,MULTICAST,UP> mtu 1500\n"
                        "    inet 10.77.3.2/30 scope global rndis0\n"
                        "---RULE---\n"
                        "5000:\tfrom all to 10.77.0.0/16 lookup main\n"
                        "---BOOTLOG---\n"
                        f"BOOTLOG_MTIME={int(now_ts) + 8}\n"
                        "2026-12-08T08:00:10 [pc-usb] Configured rndis0=10.77.3.2/30\n"
                        "---ACC---\n"
                        "ACC_INSTALLED=1\n"
                        "ACC_BAT_PCT=58\n"
                        "ACC_BAT_STATUS=Discharging\n"
                        "---RUNTIME---\n"
                        "PROBE_UID=0\n"
                        "DEBIAN_CHROOT_PATH=/data/local/debian\n"
                        "DEBIAN_CHROOT=1\n"
                        "OS_ENV=debian-13\n"
                        "SSHD_RUNNING=1\n"
                        "WORKER_RUNNING=1\n",
                        "",
                    )
                return subprocess.CompletedProcess(argv, 0, "", "")

            res = verify_node_reboot(
                ctrl,
                "deb1",
                timeout_sec=45.0,
                state_dir=sdir,
                cmd_runner=fake_runner_adb,
                sleep_fn=lambda _: None,
                poll_fn=fake_poll,
                sys_bus_usb=sys_usb,
                sys_net_dir=sys_net,
            )
            self.assertTrue(res["ok"], res)
            self.assertTrue(all(c["ok"] for c in res["checks"]))
            self.assertEqual(res["os_env"], "debian-13")
            self.assertEqual(res["runtime_env"], "debian-chroot")
            self.assertEqual(res["debian_chroot_path"], "/data/local/debian")
            self.assertEqual(res["probe_uid"], 0)
            self.assertTrue(res["sshd_ok"])
            self.assertTrue(res["worker_running"])
            self.assertIsNotNone(get_reboot_verified_at("deb1", state_dir=sdir))

            # Streamed ADB probe script must pass POSIX sh -n
            self.assertEqual(len(captured_probe_scripts), 1)
            chk_sh = subprocess.run(["sh", "-n"], input=captured_probe_scripts[0], capture_output=True, text=True)
            self.assertEqual(chk_sh.returncode, 0, chk_sh.stderr)

        # (b) Tier 2 Debian 13 chroot via SSH fallback (ADB disabled; Android bootlog outside chroot)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sdir = root / "state"
            sys_usb, sys_net = _create_fake_sysfs_usb_net(
                root, serial="SERDEB03", driver="cdc_ncm", iface="pcusb3"
            )
            now_ts = time.time()
            poll_seq = [
                {"online": False, "error": "rebooting"},
                {
                    "online": True,
                    "status": 200,
                    "tls": True,
                    "plain_http_refused": True,
                    "health": {
                        "ready_for_jobs": True,
                        "os_env": "debian-13",
                        "runtime_env": "debian-chroot",
                        "chroot_installed": True,
                        "cpu_cores": 8,
                        "mem_available_mb": 2048,
                        "temp_c": 31.0,
                        "battery_pct": 54,
                        "battery_status": "DISCHARGING",
                        "services": {"sshd_22": True},
                    },
                },
            ]
            idx_p = [0]
            ssh_probe_cmds: list[str] = []

            def fake_poll_ssh(node: NodeConfig) -> dict:
                item = poll_seq[min(idx_p[0], len(poll_seq) - 1)]
                idx_p[0] += 1
                return item

            def fake_runner_ssh(argv, **kwargs):
                self.assertFalse(kwargs.get("shell", True))
                if argv[0] == "adb":
                    return subprocess.CompletedProcess(argv, 1, "", "error: device 'SERDEB03' not found")
                if argv[0] == "ssh" and "sudo reboot || reboot" in argv[-1]:
                    self.assertIn("root@10.77.3.2", argv)
                    return subprocess.CompletedProcess(argv, 255, "", "Connection to 10.77.3.2 closed by remote host.\n")
                if argv[0] == "ssh":
                    ssh_probe_cmds.append(argv[-1])
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        "---ADDR---\n"
                        "14: rndis0: <BROADCAST,MULTICAST,UP> mtu 1500\n"
                        "    inet 10.77.3.2/30 scope global rndis0\n"
                        "---RULE---\n"
                        "5000:\tfrom all to 10.77.0.0/16 lookup main\n"
                        "---BOOTLOG---\n"
                        "---ACC---\n"
                        "ACC_INSTALLED=0\n"
                        "ACC_BAT_PCT=54\n"
                        "ACC_BAT_STATUS=Discharging\n"
                        "---RUNTIME---\n"
                        "PROBE_UID=0\n"
                        "OS_ENV=debian-13\n"
                        "DEBIAN_CHROOT=1\n"
                        "SSHD_RUNNING=1\n"
                        "WORKER_RUNNING=1\n",
                        "",
                    )
                if argv == ["ip", "-br", "addr", "show", "dev", "pcusb3"]:
                    return subprocess.CompletedProcess(argv, 0, "pcusb3 UP 10.77.3.1/30\n", "")
                if argv[0] == "journalctl":
                    return subprocess.CompletedProcess(
                        argv, 0, f"{now_ts + 9.0:.6f} pi5 systemd[1]: Finished phonecluster-usb@pcusb3.service.\n", ""
                    )
                return subprocess.CompletedProcess(argv, 0, "", "")

            res_ssh = verify_node_reboot(
                ctrl,
                "deb1",
                timeout_sec=45.0,
                state_dir=sdir,
                cmd_runner=fake_runner_ssh,
                sleep_fn=lambda _: None,
                poll_fn=fake_poll_ssh,
                sys_bus_usb=sys_usb,
                sys_net_dir=sys_net,
            )
            self.assertTrue(res_ssh["ok"], res_ssh)
            self.assertEqual(res_ssh["probe_via"], "ssh")
            self.assertEqual(res_ssh["probe_uid"], 0)
            self.assertEqual(res_ssh["os_env"], "debian-13")
            self.assertEqual(res_ssh["runtime_env"], "debian-chroot")
            self.assertTrue(res_ssh["sshd_ok"])
            self.assertTrue(all(c["ok"] for c in res_ssh["checks"]))
            self.assertEqual(len(ssh_probe_cmds), 1)
            chk_ssh_sh = subprocess.run(["sh", "-n"], input=ssh_probe_cmds[0], capture_output=True, text=True)
            self.assertEqual(chk_ssh_sh.returncode, 0, chk_ssh_sh.stderr)


class TestUsbIsolationPersistenceAndDebianChrootDetection(unittest.TestCase):
    def test_apply_usb_isolation_persistence_systemd_unit_and_permission_error(self) -> None:
        self.assertEqual(
            DEFAULT_USB_ISOLATION_SERVICE_PATH,
            Path("/etc/systemd/system/phonecluster-usb-isolation.service"),
        )
        cfg = _make_multi_usb_config()
        cfg.gateway = GatewayConfig(enabled=True, port=8888)
        spec = generate_usb_isolation_rules(cfg, allow_ntp=True)
        self.assertIn("tcp dport 8888 accept", spec["nft_ruleset"])
        self.assertIn("udp dport 123 accept", spec["nft_ruleset"])

        # Direct systemd unit rendering + strict path validation
        default_unit = render_usb_isolation_systemd_unit()
        self.assertIn("Type=oneshot", default_unit)
        self.assertIn("RemainAfterExit=yes", default_unit)
        self.assertIn("After=network-pre.target", default_unit)
        self.assertIn("Before=network.target", default_unit)
        self.assertIn(f"ConditionPathExists={DEFAULT_USB_ISOLATION_PERSIST_PATH}", default_unit)
        self.assertIn(f"ExecStart=/usr/sbin/nft -f {DEFAULT_USB_ISOLATION_PERSIST_PATH}", default_unit)
        for bad_path in ("", "/", "relative/usb.nft", "/etc/../etc/usb.nft", "/etc/usb.nft\nExecStart=/bin/sh", "/etc/usb%i.nft"):
            with self.assertRaises(ValueError):
                render_usb_isolation_systemd_unit(Path(bad_path))

        # 1. Explicit persist_path + isolation_service_path -> persisted=True, persist_error="", unit installed & enabled
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            persist_p = root / "etc" / "phonecluster" / "usb_isolation.nft"
            service_p = root / "etc" / "systemd" / "system" / "phonecluster-usb-isolation.service"
            seen_cmds: list[list[str]] = []

            def fake_nft_ok(argv, **kwargs):
                self.assertFalse(kwargs.get("shell", True))
                seen_cmds.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, "", "")

            res = apply_usb_isolation(
                spec,
                dry_run=False,
                persist_path=persist_p,
                isolation_service_path=service_p,
                prefer_nft=True,
                cmd_runner=fake_nft_ok,
            )
            self.assertTrue(res["applied"])
            self.assertTrue(res["persisted"])
            self.assertEqual(res["persist_path"], str(persist_p))
            self.assertEqual(res["persist_error"], "")
            self.assertTrue(persist_p.is_file())
            self.assertEqual(stat.S_IMODE(persist_p.stat().st_mode), 0o644)
            self.assertIn("table inet phonecluster_usb", persist_p.read_text(encoding="utf-8"))

            self.assertTrue(res["systemd_unit_installed"])
            self.assertEqual(res["systemd_unit_path"], str(service_p))
            self.assertTrue(res["systemd_unit_enabled"])
            self.assertEqual(res["systemd_unit_error"], "")
            self.assertTrue(service_p.is_file())
            self.assertEqual(stat.S_IMODE(service_p.stat().st_mode), 0o644)
            unit_txt = service_p.read_text(encoding="utf-8")
            self.assertIn(f"ConditionPathExists={persist_p}", unit_txt)
            self.assertIn(f"ExecStart=/usr/sbin/nft -f {persist_p}", unit_txt)
            self.assertEqual(
                seen_cmds,
                [
                    ["nft", "-f", "-"],
                    ["systemctl", "daemon-reload"],
                    ["systemctl", "enable", "phonecluster-usb-isolation.service"],
                ],
            )

            # 2. Temp persist_path WITHOUT isolation_service_path does NOT touch host /etc/systemd/system
            seen_cmds.clear()
            persist_only = root / "only.nft"
            res_only = apply_usb_isolation(
                spec,
                dry_run=False,
                persist_path=persist_only,
                prefer_nft=True,
                cmd_runner=fake_nft_ok,
            )
            self.assertTrue(res_only["applied"])
            self.assertTrue(res_only["persisted"])
            self.assertEqual(res_only["persist_error"], "")
            self.assertFalse(res_only["systemd_unit_installed"])
            self.assertEqual(seen_cmds, [["nft", "-f", "-"]])

            # 3. Auto-install when persist_path == DEFAULT_USB_ISOLATION_PERSIST_PATH & unit dir writable
            auto_persist = root / "auto_etc" / "phonecluster" / "usb_isolation.nft"
            auto_sysd_dir = root / "auto_etc" / "systemd" / "system"
            auto_sysd_dir.mkdir(parents=True)
            auto_service = auto_sysd_dir / "phonecluster-usb-isolation.service"
            seen_cmds.clear()
            with (
                mock.patch.object(pc_usb_hardening, "DEFAULT_USB_ISOLATION_PERSIST_PATH", auto_persist),
                mock.patch.object(pc_usb_hardening, "DEFAULT_USB_ISOLATION_SERVICE_PATH", auto_service),
            ):
                res_auto = apply_usb_isolation(
                    spec,
                    dry_run=False,
                    persist_path=auto_persist,
                    prefer_nft=True,
                    cmd_runner=fake_nft_ok,
                )
            self.assertTrue(res_auto["applied"])
            self.assertTrue(res_auto["persisted"])
            self.assertTrue(res_auto["systemd_unit_installed"])
            self.assertTrue(auto_service.is_file())

            # 4. PermissionError on persist write -> applied=True, persisted=False, non-empty persist_error
            seen_cmds.clear()
            with mock.patch.object(
                pc_usb_hardening,
                "_atomic_write_text",
                side_effect=PermissionError("Permission denied: '/etc/phonecluster/usb_isolation.nft'"),
            ):
                res_perm = apply_usb_isolation(
                    spec,
                    dry_run=False,
                    persist_path=persist_p,
                    isolation_service_path=service_p,
                    prefer_nft=True,
                    cmd_runner=fake_nft_ok,
                )
            self.assertTrue(res_perm["applied"])
            self.assertFalse(res_perm["persisted"])
            self.assertEqual(res_perm["persist_path"], str(persist_p))
            self.assertIn("Permission denied", res_perm["persist_error"])
            self.assertFalse(res_perm["systemd_unit_installed"])
            self.assertEqual(seen_cmds, [["nft", "-f", "-"]])

    def test_telemetry_is_debian_chroot_installed_detects_both_candidate_paths(self) -> None:
        self.assertEqual(DEFAULT_DEBIAN_CHROOT_PATH, "/data/local/linux/debian13")
        self.assertEqual(
            DEBIAN_CHROOT_CANDIDATE_PATHS,
            ("/data/local/debian", "/data/local/linux/debian13"),
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cand_primary = root / "data" / "local" / "debian"
            cand_legacy = root / "data" / "local" / "linux" / "debian13"
            real_path = Path

            def _mapped_path(arg: str | Path) -> Path:
                s = str(arg)
                if s == "/data/local/debian":
                    return cand_primary
                if s == "/data/local/linux/debian13":
                    return cand_legacy
                return real_path(arg)

            with mock.patch.object(pc_telemetry, "Path", side_effect=_mapped_path):
                # Neither candidate exists yet
                self.assertFalse(is_debian_chroot_installed())
                self.assertFalse(is_debian_chroot_installed(DEFAULT_DEBIAN_CHROOT_PATH))
                self.assertEqual(detect_runtime_env(os_env="termux"), "termux")

                # 1. /data/local/debian/etc/os-release containing debian -> detected by None & DEFAULT_DEBIAN_CHROOT_PATH
                (cand_primary / "etc").mkdir(parents=True)
                (cand_primary / "etc" / "os-release").write_text(
                    'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\n',
                    encoding="utf-8",
                )
                self.assertTrue(is_debian_chroot_installed())
                self.assertTrue(is_debian_chroot_installed(None))
                self.assertTrue(is_debian_chroot_installed(DEFAULT_DEBIAN_CHROOT_PATH))
                self.assertTrue(is_debian_chroot_installed("/data/local/debian"))
                self.assertEqual(detect_runtime_env(os_env="termux"), "debian-chroot")

                # Explicit missing custom path stays False even when candidate exists
                self.assertFalse(is_debian_chroot_installed(str(root / "custom_missing")))

                # Non-debian os-release is rejected
                (cand_primary / "etc" / "os-release").write_text(
                    'NAME="Alpine Linux"\nID=alpine\n',
                    encoding="utf-8",
                )
                self.assertFalse(is_debian_chroot_installed())
                self.assertFalse(is_debian_chroot_installed("/data/local/debian"))

                # 2. /data/local/linux/debian13/etc/os-release (including relative in-chroot symlink) -> detected
                (cand_legacy / "usr" / "lib").mkdir(parents=True)
                (cand_legacy / "etc").mkdir(parents=True)
                (cand_legacy / "usr" / "lib" / "os-release").write_text(
                    'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\n',
                    encoding="utf-8",
                )
                (cand_legacy / "etc" / "os-release").symlink_to("../usr/lib/os-release")
                self.assertTrue(is_debian_chroot_installed())
                self.assertTrue(is_debian_chroot_installed(DEFAULT_DEBIAN_CHROOT_PATH))
                self.assertTrue(is_debian_chroot_installed("/data/local/linux/debian13"))

                # Escaping symlink in etc/os-release must be rejected
                esc_dir = root / "escape_debian"
                (esc_dir / "etc").mkdir(parents=True)
                outside = root / "outside_os_release"
                outside.write_text("ID=debian\n", encoding="utf-8")
                (esc_dir / "etc" / "os-release").symlink_to(outside)
                self.assertFalse(is_debian_chroot_installed(str(esc_dir)))

    def test_07_usb_hub_router_contains_add_move_pref5000_now_and_nft_reload(self) -> None:
        text = USB_HUB_ROUTER_SH.read_text(encoding="utf-8")
        self.assertIn('ACTION=="add"', text)
        self.assertIn('ACTION=="move"', text)
        self.assertIn("lookup main pref 5000", text)
        self.assertIn('"--now"', text)
        self.assertIn("/etc/phonecluster/usb_isolation.nft", text)


if __name__ == "__main__":
    unittest.main()
