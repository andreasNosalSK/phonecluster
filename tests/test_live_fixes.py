"""Unit tests for @core-fixes live operational, SBC, sync, doctor, and installer fixes."""

from __future__ import annotations

import contextlib
import io
import json
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from phonecluster.apps import AppManager
from phonecluster.config import (
    SBC_DEFAULT_THERMAL_OVERRIDE,
    ClusterConfig,
    ConfigAutoReloader,
    NodeConfig,
    SafetyConfig,
    create_default_config,
    default_ssh_for_os,
    load_config,
    save_config,
    validate_thermal_policy,
)
from phonecluster.doctor import run_doctor
from phonecluster.master import MasterController, NodeSnapshot
from phonecluster.supervisor import ServiceSupervisor
from phonecluster.telemetry import (
    BatteryInfo,
    ThermalGate,
    collect_node_health,
    detect_has_battery,
    detect_runtime_env,
    is_debian_chroot_installed,
    read_load_average,
)
from phonecluster.usbhub import plan_rndis_usb_hub
from phonecluster.wizard import run_setup_wizard
from phonecluster.worker import BatteryGuardLoop, WorkerState

sys.path.insert(0, str(Path(__file__).resolve().parent))
from project_copy import copy_project  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestLoadAvgAndTelemetry(unittest.TestCase):
    def test_read_load_average_handles_attribute_error_on_termux(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_proc = Path(tmp) / "loadavg"
            fake_proc.write_text("1.234 0.567 0.891 1/123 4567\n", encoding="utf-8")
            real_path = Path

            def _fake_path(arg: str | Path) -> Path:
                if str(arg) == "/proc/loadavg":
                    return fake_proc
                return real_path(arg)

            with (
                mock.patch("phonecluster.telemetry.os.getloadavg", side_effect=AttributeError("no getloadavg")),
                mock.patch("phonecluster.telemetry.Path", side_effect=_fake_path),
            ):
                self.assertEqual(read_load_average(), (1.23, 0.57, 0.89))

            with (
                mock.patch("phonecluster.telemetry.os.getloadavg", side_effect=OSError("blocked")),
                mock.patch("phonecluster.telemetry.Path", side_effect=_fake_path),
            ):
                self.assertEqual(read_load_average(), (1.23, 0.57, 0.89))

            missing_proc = Path(tmp) / "does-not-exist"
            with (
                mock.patch("phonecluster.telemetry.os.getloadavg", side_effect=AttributeError("missing")),
                mock.patch("phonecluster.telemetry.Path", side_effect=lambda a: missing_proc if str(a) == "/proc/loadavg" else real_path(a)),
                mock.patch("phonecluster.telemetry._kernel_load_average", return_value=None),
            ):
                self.assertEqual(read_load_average(), (0.0, 0.0, 0.0))

    def test_detect_has_battery_sysfs_termux_upower_and_sbc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ps_dir = Path(tmp) / "power_supply"
            ps_dir.mkdir()
            # Only AC mains + Bluetooth mouse battery (scope=Device) -> False (SBC / desktop)
            (ps_dir / "AC").mkdir()
            (ps_dir / "AC" / "type").write_text("Mains\n", encoding="utf-8")
            (ps_dir / "hid-mouse").mkdir()
            (ps_dir / "hid-mouse" / "type").write_text("Battery\n", encoding="utf-8")
            (ps_dir / "hid-mouse" / "scope").write_text("Device\n", encoding="utf-8")

            with (
                mock.patch("phonecluster.telemetry.read_battery_via_termux", return_value=None),
                mock.patch("phonecluster.telemetry.detect_os_environment", return_value="debian-12"),
            ):
                self.assertFalse(detect_has_battery(ps_dir))

            # Termux API battery -> True even without sysfs
            t_info = BatteryInfo(percentage=72, temperature_c=31.0, status="CHARGING", source="termux-api")
            with (
                mock.patch("phonecluster.telemetry.read_battery_via_termux", return_value=t_info),
                mock.patch("phonecluster.telemetry.detect_os_environment", return_value="termux"),
            ):
                self.assertTrue(detect_has_battery(ps_dir))

            # Ubuntu Touch UPower fallback -> True
            u_info = BatteryInfo(percentage=64, temperature_c=33.0, status="DISCHARGING", source="upower")
            with (
                mock.patch("phonecluster.telemetry.read_battery_via_termux", return_value=None),
                mock.patch("phonecluster.telemetry.detect_os_environment", return_value="ubuntu-touch-20.04"),
                mock.patch("phonecluster.telemetry.read_battery_via_upower", return_value=u_info),
            ):
                self.assertTrue(detect_has_battery(ps_dir))

            # Real sysfs system battery -> True
            (ps_dir / "BAT0").mkdir()
            (ps_dir / "BAT0" / "type").write_text("Battery\n", encoding="utf-8")
            with (
                mock.patch("phonecluster.telemetry.read_battery_via_termux", return_value=None),
                mock.patch("phonecluster.telemetry.detect_os_environment", return_value="debian-12"),
            ):
                self.assertTrue(detect_has_battery(ps_dir))

    def test_is_debian_chroot_installed_and_detect_runtime_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid = root / "debian13"
            (valid / "etc").mkdir(parents=True)
            (valid / "etc" / "debian_version").write_text("13.0\n", encoding="utf-8")
            self.assertTrue(is_debian_chroot_installed(str(valid)))

            # Symlinked chroot root must be rejected
            sym_root = root / "sym_chroot"
            sym_root.symlink_to(valid)
            self.assertFalse(is_debian_chroot_installed(str(sym_root)))

            # Empty / missing directory -> False
            empty = root / "empty"
            empty.mkdir()
            self.assertFalse(is_debian_chroot_installed(str(empty)))
            self.assertFalse(is_debian_chroot_installed(str(root / "missing")))

            # Escape symlink inside chroot -> False
            escape = root / "escape"
            (escape / "etc").mkdir(parents=True)
            outside = root / "outside_file"
            outside.write_text("13.0\n", encoding="utf-8")
            (escape / "etc" / "debian_version").symlink_to(outside)
            self.assertFalse(is_debian_chroot_installed(str(escape)))

            # Runtime env classification
            self.assertEqual(
                detect_runtime_env(os_env="ubuntu-touch-20.04", docker_runtime={"installed": True, "socket_exists": True}),
                "ubuntu-touch",
            )
            self.assertEqual(
                detect_runtime_env(os_env="termux", chroot_path=str(root / "missing")),
                "termux",
            )
            self.assertEqual(
                detect_runtime_env(os_env="termux", chroot_path=str(valid)),
                "debian-chroot",
            )
            self.assertEqual(
                detect_runtime_env(os_env="debian-12", docker_runtime={"installed": True, "socket_exists": True}),
                "linux-docker",
            )
            self.assertEqual(
                detect_runtime_env(os_env="debian-12", docker_runtime={"installed": False, "socket_exists": False}),
                "linux",
            )

    def test_collect_node_health_both_modes_include_sbc_and_runtime_fields(self) -> None:
        safety = SafetyConfig()
        gate = ThermalGate(max_temp_c=65.0, resume_temp_c=60.0)
        fake_docker_rt = {
            "installed": False,
            "docker_bin": "",
            "podman_bin": "",
            "is_snap": False,
            "socket_path": "",
            "socket_exists": False,
            "socket_accessible": False,
            "compose_available": False,
            "snap_volume_root": "",
        }
        with (
            mock.patch("phonecluster.telemetry.read_battery_info", return_value=BatteryInfo(temperature_c=48.0, source="sysfs:thermal_zone")),
            mock.patch("phonecluster.telemetry.detect_has_battery", return_value=False),
            mock.patch("phonecluster.telemetry.detect_os_environment", return_value="debian-12"),
            mock.patch("phonecluster.telemetry.detect_docker_runtime", return_value=fake_docker_rt),
            mock.patch("phonecluster.telemetry.is_debian_chroot_installed", return_value=False),
        ):
            fast = collect_node_health("node0", "master", safety, gate, safety_only=True)
            full = collect_node_health("node0", "master", safety, gate, include_processes=False, safety_only=False)

        for payload in (fast, full):
            self.assertIs(payload["has_battery"], False)
            self.assertEqual(payload["runtime_env"], "linux")
            self.assertIs(payload["chroot_installed"], False)
            self.assertIn("timestamp", payload)


class TestSbcConfigAndWorkerGuard(unittest.TestCase):
    def test_battery_guard_suppresses_charge_and_hazard_events_when_has_battery_false(self) -> None:
        health = {
            "has_battery": False,
            "runtime_env": "linux",
            "chroot_installed": False,
            "battery_pct": 95,
            "battery_status": "CHARGING",
            "battery_health": "OVER_VOLTAGE",
            "temp_c": 72.0,
            "overheated": True,
            "timestamp": 1700000000,
        }
        state = WorkerState(
            node_id="node0",
            role="master",
            auth_token="test-token-12345678",
            safety=SafetyConfig(
                max_temp_c=65.0,
                resume_temp_c=60.0,
                pause_running_at_c=70.0,
                battery_webhook_url="http://127.0.0.1/hook",
            ),
            health_provider=lambda: health,
        )
        # WorkerState.get_health preserves all 4 fields
        h = state.get_health()
        self.assertIs(h["has_battery"], False)
        self.assertEqual(h["runtime_env"], "linux")
        self.assertIs(h["chroot_installed"], False)
        self.assertEqual(h["timestamp"], 1700000000)

        guard = BatteryGuardLoop(state, threading.Event())
        with mock.patch("phonecluster.worker._post_webhook", return_value=True) as post:
            guard.check_once()
            # Cool down -> should NOT emit charge_on either
            health["overheated"] = False
            health["temp_c"] = 45.0
            health["battery_pct"] = 20
            health["battery_status"] = "DISCHARGING"
            health["battery_health"] = "GOOD"
            guard.check_once()

        events = [call.args[1]["event"] for call in post.call_args_list]
        self.assertEqual(events, ["thermal_throttle"])

    def test_validate_thermal_policy_and_create_default_config_sbc(self) -> None:
        self.assertEqual(
            SBC_DEFAULT_THERMAL_OVERRIDE,
            {"block_temp_c": 65.0, "resume_temp_c": 60.0, "pause_running_at_c": 70.0},
        )
        pol_sbc, warn_sbc = validate_thermal_policy(65.0, 60.0, 70.0, has_battery=False)
        self.assertEqual(pol_sbc, SBC_DEFAULT_THERMAL_OVERRIDE)
        self.assertEqual(warn_sbc, "")

        pol_bat, warn_bat = validate_thermal_policy(65.0, 60.0, 70.0, has_battery=True)
        self.assertEqual(pol_bat, SBC_DEFAULT_THERMAL_OVERRIDE)
        self.assertIn("Li-Po", warn_bat)

        cfg_sbc = create_default_config(
            master_host="192.168.1.10",
            worker_hosts=["192.168.1.11", "192.168.1.12"],
            master_has_battery=False,
        )
        self.assertEqual(cfg_sbc.get_node("node0").thermal_override, SBC_DEFAULT_THERMAL_OVERRIDE)
        self.assertEqual(cfg_sbc.get_node("node1").thermal_override, {})
        self.assertEqual(cfg_sbc.get_node("node2").thermal_override, {})
        self.assertEqual(
            cfg_sbc.get_node("node1").effective_thermal_policy(cfg_sbc.safety),
            {"block_temp_c": 40.0, "resume_temp_c": 37.0, "pause_running_at_c": 45.0},
        )

        # Auto-detection path when master_has_battery=None on battery-less Linux host
        with (
            mock.patch("phonecluster.telemetry.detect_os_environment", return_value="debian-12"),
            mock.patch("phonecluster.telemetry.detect_has_battery", return_value=False),
        ):
            cfg_auto = create_default_config(master_host="127.0.0.1", worker_hosts=["192.168.1.20"])
        self.assertEqual(cfg_auto.get_node("node0").thermal_override, SBC_DEFAULT_THERMAL_OVERRIDE)
        self.assertEqual(cfg_auto.get_node("node1").thermal_override, {})

        # Auto-detection on Termux master stays default {}
        with mock.patch("phonecluster.telemetry.detect_os_environment", return_value="termux"):
            cfg_tx = create_default_config(master_host="127.0.0.1", worker_hosts=[])
        self.assertEqual(cfg_tx.get_node("node0").thermal_override, {})

    def test_default_ssh_for_os(self) -> None:
        self.assertEqual(default_ssh_for_os("ubuntu-touch"), ("phablet", 22))
        self.assertEqual(default_ssh_for_os("ubuntu-touch-20.04", "ignored"), ("phablet", 22))
        self.assertEqual(default_ssh_for_os("termux"), ("", 8022))
        self.assertEqual(default_ssh_for_os("termux", "u0_a250"), ("u0_a250", 8022))
        self.assertEqual(default_ssh_for_os("android", "u0_a101"), ("u0_a101", 8022))
        self.assertEqual(default_ssh_for_os("debian-12", "pi"), ("pi", 22))
        with mock.patch.dict(os.environ, {"USER": "clusteradmin"}):
            self.assertEqual(default_ssh_for_os("linux"), ("clusteradmin", 22))

    def test_config_auto_reloader_hot_reloads_and_swallows_partial_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "cluster.json"
            cfg = create_default_config(cluster_name="initial", master_host="127.0.0.1", worker_hosts=[], master_has_battery=True)
            save_config(cfg, cfg_path)
            loaded = load_config(cfg_path)
            ctrl = MasterController(loaded)
            callbacks: list[str] = []

            reloader = ConfigAutoReloader(ctrl, cfg_path, on_reload=lambda c: callbacks.append(c.cluster_name))
            self.assertFalse(reloader.check_and_reload())
            self.assertEqual(callbacks, [])

            # Simulate corrupt partial write: must swallow without crashing or changing ctrl.config
            cfg_path.write_text("{partial json", encoding="utf-8")
            self.assertFalse(reloader.check_and_reload())
            self.assertEqual(ctrl.config.cluster_name, "initial")

            # Valid atomic replacement -> must reload and trigger callback
            updated = create_default_config(cluster_name="reloaded-v2", master_host="127.0.0.1", worker_hosts=["192.0.2.50"], master_has_battery=True)
            save_config(updated, cfg_path, expected_revision=cfg_path.read_bytes() and __import__("hashlib").sha256(cfg_path.read_bytes()).hexdigest())
            self.assertTrue(reloader.check_and_reload())
            self.assertEqual(ctrl.config.cluster_name, "reloaded-v2")
            self.assertEqual(len(ctrl.config.nodes), 2)
            self.assertEqual(callbacks, ["reloaded-v2"])

            # Subsequent poll with no changes -> False
            self.assertFalse(reloader.check_and_reload())


class TestSyncAndSshDefaults(unittest.TestCase):
    def test_sync_local_master_never_uses_ssh_and_pins_tls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            bindir = root / "bin"
            local_dir = root / "local-master"
            home.mkdir()
            bindir.mkdir()

            cfg_path = root / "cluster.json"
            cfg = create_default_config(master_host="127.0.0.1", worker_hosts=[], master_has_battery=False)
            # Ephemeral port 0 so test never collides with a real running worker
            cfg.get_node("node0").worker_port = 0
            save_config(cfg, cfg_path)

            ssh_marker = root / "ssh-called"
            for tool in ("ssh", "ssh-copy-id", "ssh-keygen"):
                stub = bindir / tool
                stub.write_text(
                    f"#!/bin/sh\necho {tool} >> {ssh_marker}\nexit 99\n",
                    encoding="utf-8",
                )
                stub.chmod(0o755)
            # Fake systemctl so systemd --user path isn't accidentally invoked against the host
            sys_stub = bindir / "systemctl"
            sys_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            sys_stub.chmod(0o755)
            # The sync script ends leftover workers by name: never let that reach a real node0 worker on this machine
            pkill_stub = bindir / "pkill"
            pkill_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            pkill_stub.chmod(0o755)

            env = {
                k: v
                for k, v in os.environ.items()
                if k not in {"PHONECLUSTER_TLS_DIR", "PHONECLUSTER_CONFIG"}
            }
            env["HOME"] = str(home)
            env["PATH"] = f"{bindir}{os.pathsep}{os.environ['PATH']}"

            # 1. --dry-run reports direct local Master handling without SSH
            dry = subprocess.run(
                [
                    "bash",
                    str(REPO_ROOT / "scripts" / "03_sync_cluster.sh"),
                    "--config",
                    str(cfg_path),
                    "--node-id",
                    "node0",
                    "--setup-keys",
                    "--dry-run",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertIn("no SSH", dry.stdout)
            self.assertFalse(ssh_marker.exists())

            # 2. Live sync of local Master pins TLS locally, restarts worker via PID file, NEVER calls ssh/ssh-copy-id
            pid_file = local_dir / "logs" / "worker-node0.pid"
            try:
                live = subprocess.run(
                    [
                        "bash",
                        str(REPO_ROOT / "scripts" / "03_sync_cluster.sh"),
                        "--config",
                        str(cfg_path),
                        "--node-id",
                        "node0",
                        "--setup-keys",
                        "--remote-dir",
                        str(local_dir),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
                self.assertFalse(ssh_marker.exists(), "Local Master sync must NEVER invoke ssh/ssh-copy-id/ssh-keygen")
                self.assertIn("Syncing local Master 'node0'", live.stdout)
                self.assertTrue(pid_file.is_file())
                reloaded = load_config(cfg_path)
                if shutil.which("openssl"):
                    self.assertEqual(len(reloaded.get_node("node0").tls_fingerprint), 64)
            finally:
                if pid_file.is_file():
                    try:
                        pid = int(pid_file.read_text(encoding="utf-8").strip())
                        os.kill(pid, signal.SIGTERM)
                    except (OSError, ValueError):
                        pass

    def test_sync_archive_excludes_state_and_detects_gnu_tar_warning_flag(self) -> None:
        sync_text = (REPO_ROOT / "scripts" / "03_sync_cluster.sh").read_text(encoding="utf-8")
        for excl in (
            "--exclude='logs'",
            "--exclude='logs/*'",
            "--exclude='.git'",
            "--exclude='.git/*'",
            "--exclude='.phonecluster'",
            "--exclude='.phonecluster/*'",
            "--exclude='config'",
            "--exclude='config/*'",
            "--exclude='__pycache__'",
            "--exclude='*.pyc'",
            "--exclude='apps/custom'",
            "--exclude='apps/custom/*'",
        ):
            self.assertIn(excl, sync_text)
        self.assertIn("--warning=no-timestamp", sync_text)
        self.assertIn("tar -xf ", sync_text)

        # Verify actual tar archive excludes runtime state directories in a mock checkout
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mock_repo = root / "repo"
            copy_project(mock_repo)
            (mock_repo / "logs").mkdir(exist_ok=True)
            (mock_repo / "logs" / "worker-node0.log").write_text("secret log\n", encoding="utf-8")
            (mock_repo / ".git").mkdir(exist_ok=True)
            (mock_repo / ".git" / "config").write_text("[core]\n", encoding="utf-8")
            (mock_repo / ".phonecluster").mkdir(exist_ok=True)
            (mock_repo / ".phonecluster" / "tls.key").write_text("PRIVATE\n", encoding="utf-8")
            (mock_repo / "config").mkdir(exist_ok=True)
            (mock_repo / "config" / "cluster.json").write_text("{}\n", encoding="utf-8")
            (mock_repo / "apps" / "custom").mkdir(parents=True, exist_ok=True)
            (mock_repo / "apps" / "custom" / "my-app.json").write_text("{}\n", encoding="utf-8")

            archive = root / "captured.tar"
            cfg_path = root / "cluster.json"
            save_config(create_default_config(master_host="192.0.2.10", worker_hosts=["192.0.2.11"], master_has_battery=True), cfg_path)
            bindir = root / "bin"
            bindir.mkdir()
            ssh_stub = bindir / "ssh"
            ssh_stub.write_text(
                f"#!{sys.executable}\n"
                "import os, pathlib, sys\n"
                "data = sys.stdin.buffer.read()\n"
                "cmd = sys.argv[-1]\n"
                "if 'tar -xf ' in cmd:\n"
                "    pathlib.Path(os.environ['PC_CAPTURED_TAR']).write_bytes(data)\n",
                encoding="utf-8",
            )
            ssh_stub.chmod(0o755)
            env = {
                **os.environ,
                "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
                "PC_CAPTURED_TAR": str(archive),
            }
            res = subprocess.run(
                ["bash", str(mock_repo / "scripts" / "03_sync_cluster.sh"), "--config", str(cfg_path), "--node-id", "node1"],
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(archive.is_file())
            with tarfile.open(archive, "r") as tf:
                names = [m.name.lstrip("./") for m in tf.getmembers()]
            for forbidden in ("logs", ".git", ".phonecluster", "config", "apps/custom"):
                self.assertFalse(
                    any(n == forbidden or n.startswith(forbidden + "/") for n in names),
                    f"Forbidden path '{forbidden}' leaked into sync archive",
                )

    def test_usbhub_and_wizard_do_not_hardcode_phablet_for_termux(self) -> None:
        plan_tx = plan_rndis_usb_hub(
            [{"iface": "usb0", "mac": "02:aa:00:00:00:01", "driver": "rndis_host", "os_env": "termux", "ssh_user": "u0_a250"}]
        )
        self.assertEqual(plan_tx["nodes"][0]["ssh_user"], "u0_a250")
        self.assertEqual(plan_tx["nodes"][0]["ssh_port"], 8022)

        plan_android = plan_rndis_usb_hub(
            [{"iface": "usb0", "mac": "02:aa:00:00:00:01", "driver": "rndis_host"}],
            os_env="android",
        )
        self.assertEqual(plan_android["nodes"][0]["ssh_user"], "")
        self.assertEqual(plan_android["nodes"][0]["ssh_port"], 8022)

        # Backward compatibility when os_env is omitted
        plan_default = plan_rndis_usb_hub(
            [{"iface": "usb0", "mac": "02:aa:00:00:00:01", "driver": "rndis_host"}]
        )
        self.assertEqual(plan_default["nodes"][0]["ssh_user"], "phablet")
        self.assertEqual(plan_default["nodes"][0]["ssh_port"], 22)

        # Wizard on Termux with RNDIS and blank ssh_user must NOT write 'phablet' or port 22
        fake_topo_rndis = {
            "adb_installed": False,
            "adb_devices": [],
            "adb_ready_count": 0,
            "usb_net_interfaces": [
                {"iface": "usb0", "mac": "02:aa:00:00:00:01", "driver": "rndis_host", "operstate": "up", "ipv4_cidrs": []},
            ],
            "usb_net_count": 1,
            "subnet_collisions": [],
            "ipv4_forwarding_enabled": True,
            "recommended_mode": "rndis",
            "notes": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            cfg_p = Path(tmp) / "termux_rndis.json"
            answers = iter(["tx-hub", "10.77.1.1", "", "8022", "10.77", "40", ""])
            with (
                mock.patch("phonecluster.wizard.detect_os_environment", return_value="termux"),
                mock.patch("phonecluster.wizard.detect_usb_hub_topology", return_value=fake_topo_rndis),
                mock.patch.dict(os.environ, {"USER": ""}),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = run_setup_wizard(cfg_p, input_fn=lambda _p: next(answers), transport="usb-rndis")
            self.assertEqual(rc, 0)
            cfg = load_config(cfg_p)
            u1 = cfg.get_node("usb1")
            self.assertEqual(u1.ssh_port, 8022)
            self.assertEqual(u1.ssh_user, "")


class TestDoctorAndContainerAuditFixes(unittest.TestCase):
    def test_supervisor_labels_managed_containers_and_distinguishes_external(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = WorkerState(
                node_id="node0",
                role="master",
                auth_token="tok-1234567890abcdef",
                safety=SafetyConfig(),
                supervisor_dir=root / "sup",
                home_dir=root,
            )
            sup = ServiceSupervisor(
                state,
                state_dir=root / "sup",
                docker_data_root=root / "docker-data",
                load_persisted=False,
            )
            seen_cmds: list[list[str]] = []

            def fake_deploy_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess:
                seen_cmds.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, stdout="abc123def456\n", stderr="")

            sup._cmd_runner = fake_deploy_run
            manifest = {
                "name": "demo-web",
                "type": "app",
                "category": "it",
                "mode": "service",
                "description": "Demo",
                "requirements": {"min_ram_mb": 64, "min_tier": 3},
                "ports": [{"internal": 8080, "expose": 8080, "proto": "tcp"}],
                "adapters": {
                    "tier3_docker": {
                        "image": "nginx:1.27-alpine",
                        "command": [],
                        "env": {},
                        "mounts": [],
                        "no_new_privileges": True,
                        "pids_limit": 128,
                    }
                },
            }
            with mock.patch("phonecluster.supervisor.find_executable", return_value="/usr/bin/docker"):
                code, dep_res = sup.deploy_service({**manifest, "adapter": "tier3_docker"})
            self.assertEqual(code, 200, dep_res)
            run_cmd = next(c for c in seen_cmds if len(c) >= 2 and c[1] == "run")
            label_vals = [run_cmd[i + 1] for i, tok in enumerate(run_cmd) if tok == "--label"]
            self.assertIn("phonecluster.managed=true", label_vals)

            # Audit distinguishes managed vs external containers
            inspect_map = {
                "pc-app-demo-web": json.dumps([
                    {
                        "Name": "/pc-app-demo-web",
                        "Config": {"Labels": {"phonecluster.managed": "true"}},
                        "HostConfig": {
                            "Privileged": False,
                            "SecurityOpt": ["no-new-privileges:true"],
                            "Memory": 128 * 1024 * 1024,
                            "PidsLimit": 128,
                        },
                    }
                ]),
                "host-portainer": json.dumps([
                    {
                        "Name": "/host-portainer",
                        "Config": {"Labels": {}},
                        "HostConfig": {
                            "Privileged": False,
                            "SecurityOpt": [],
                            "Memory": 0,
                            "PidsLimit": 0,
                        },
                    }
                ]),
            }

            def fake_audit_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess:
                if argv[1] == "ps":
                    return subprocess.CompletedProcess(argv, 0, stdout="pc-app-demo-web\nhost-portainer\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout=inspect_map[str(argv[-1])], stderr="")

            sup._cmd_runner = fake_audit_run
            with mock.patch("phonecluster.supervisor.find_executable", return_value="/usr/bin/docker"):
                audit = sup.audit_containers()
            self.assertEqual(audit["containers_checked"], 2)
            self.assertEqual(audit["flagged_count"], 1)
            self.assertEqual(audit["managed_flagged_count"], 0)
            self.assertEqual(audit["external_count"], 1)
            self.assertEqual(audit["external_containers"], ["host-portainer"])
            by_name = {c["name"]: c for c in audit["containers"]}
            self.assertTrue(by_name["pc-app-demo-web"]["managed_by_phonecluster"])
            self.assertFalse(by_name["host-portainer"]["managed_by_phonecluster"])

    def test_apps_audit_containers_cross_checks_apps_state_and_aggregates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "cluster.json"
            cfg = create_default_config(master_host="127.0.0.1", worker_hosts=[], master_has_battery=True)
            save_config(cfg, cfg_path)
            loaded = load_config(cfg_path)
            (Path(tmp) / "apps_state.json").write_text(
                json.dumps({"apps": {"tracked-app": {"node_id": "node0", "adapter": "tier3_docker"}}}),
                encoding="utf-8",
            )
            ctrl = MasterController(loaded)
            mgr = AppManager(ctrl)
            worker_reply = {
                "node_id": "node0",
                "containers_checked": 3,
                "flagged_count": 2,
                "containers": [
                    {"name": "pc-app-tracked-app", "container": "pc-app-tracked-app", "managed_by_phonecluster": False, "issues": ["missing memory limit"]},
                    {"name": "external-plex", "container": "external-plex", "managed_by_phonecluster": False, "issues": ["missing pids_limit"]},
                    {"name": "legacy-worker-app", "container": "legacy-worker-app", "issues": []},
                ],
            }
            with mock.patch.object(mgr, "_worker_request", return_value=(200, worker_reply)):
                res = mgr.audit_containers(config_path=cfg_path)
            self.assertEqual(res["containers_checked"], 3)
            self.assertEqual(res["flagged_count"], 2)
            self.assertEqual(res["managed_flagged_count"], 1)
            self.assertEqual(res["external_count"], 1)
            self.assertEqual(res["external_containers"], ["node0:external-plex"])
            by_c = {c["name"]: c for c in res["nodes"][0]["containers"]}
            self.assertTrue(by_c["pc-app-tracked-app"]["managed_by_phonecluster"])
            self.assertFalse(by_c["external-plex"]["managed_by_phonecluster"])
            self.assertTrue(by_c["legacy-worker-app"]["managed_by_phonecluster"])

    def test_doctor_fixes_nonroot_nft_external_containers_clock_skew_tier_mismatch_sbc_and_safety_hints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "cluster.json"
            pi_master = NodeConfig(
                id="node0",
                host="127.0.0.1",
                role="master",
                tls_fingerprint="a" * 64,
                thermal_override=dict(SBC_DEFAULT_THERMAL_OVERRIDE),
            )
            phone1 = NodeConfig(
                id="usb1",
                host="10.77.1.2",
                role="worker",
                tier=2,
                auth_token="w1-tok-1234567890abcdef",
                tls_fingerprint="b" * 64,
                tags=["worker", "usb-hub", "usb-mode:rndis"],
                usb_serial="SERPHONE01",
                usb_vendor_id="18d1",
                usb_iface="pcusb1",
            )
            cfg = ClusterConfig(
                cluster_name="live-fixes",
                auth_token="admin-tok-1234567890abcdef",
                nodes=[pi_master, phone1],
            )
            save_config(cfg, cfg_path)

            now = time.time()
            snaps = [
                # Battery-less Pi 5 at 48C (below 65C override, above 40C phone default)
                NodeSnapshot(
                    node=pi_master,
                    online=True,
                    latency_ms=1.0,
                    health={
                        "ready_for_jobs": True,
                        "has_battery": False,
                        "runtime_env": "linux-docker",
                        "chroot_installed": False,
                        "temp_c": 48.0,
                        "overheated": False,
                        "battery_pct": 100,
                        "battery_status": "CHARGING",
                        "battery_health": "OVER_VOLTAGE",
                        "timestamp": int(now),
                    },
                ),
                # Rooted Termux phone configured as tier=2 without Debian chroot, plus 90s clock skew
                NodeSnapshot(
                    node=phone1,
                    online=True,
                    latency_ms=3.0,
                    health={
                        "ready_for_jobs": True,
                        "has_battery": True,
                        "os_env": "termux",
                        "runtime_env": "termux",
                        "chroot_installed": False,
                        "temp_c": 35.0,
                        "overheated": False,
                        "battery_pct": 52,
                        "battery_status": "CHARGING",
                        "battery_health": "GOOD",
                        "timestamp": int(now - 90),
                    },
                ),
            ]

            fake_usb_audit = {
                "nodes": [],
                "udev": {"present": True, "ok": True, "uses_bad_kernel_var": False, "pinned_serials": ["SERPHONE01"], "missing_l3_nodes": []},
                "isolation": {
                    "active": False,
                    "backend": "nftables",
                    "table": "phonecluster_usb",
                    "ipv6_blocked": False,
                    "permission_denied": True,
                    "config_present": True,
                },
                "usbguard": {"active": False, "precedence_ok": False, "rule_count": 0},
                "adbkey": {"present": False, "ok": True},
                "l3_with_adb_enabled": ["usb1"],
                "error_spike_nodes": [],
                "airgapped_l3_without_ntp": False,
            }

            fake_container_audit = {
                "containers_checked": 2,
                "flagged_count": 1,
                "managed_flagged_count": 0,
                "external_count": 1,
                "external_containers": ["node0:host-portainer"],
                "nodes": [
                    {
                        "node_id": "node0",
                        "online": True,
                        "containers": [
                            {"name": "pc-app-beszel", "container": "pc-app-beszel", "managed_by_phonecluster": True, "issues": []},
                            {"name": "host-portainer", "container": "host-portainer", "managed_by_phonecluster": False, "issues": ["missing memory limit"]},
                        ],
                    }
                ],
            }

            with (
                mock.patch("phonecluster.doctor.MasterController.poll_health", return_value=snaps),
                mock.patch("phonecluster.doctor.detect_usb_hub_topology", return_value={"adb_installed": True, "adb_devices": [], "adb_ready_count": 0, "usb_net_count": 1, "ipv4_forwarding_enabled": True, "subnet_collisions": []}),
                mock.patch("phonecluster.usb_hardening.collect_usb_security_audit", return_value=fake_usb_audit),
                mock.patch("phonecluster.apps.AppManager.audit_containers", return_value=fake_container_audit),
            ):
                rep = run_doctor(cfg_path, check_remote=True)

            by_name = {c["name"]: c for c in rep["checks"]}
            self.assertIn("info", rep["summary"])
            self.assertGreaterEqual(rep["summary"]["info"], 2)

            # 1. Non-root nftables -> info (NOT warn)
            self.assertEqual(by_name["USB IPv4/IPv6 Isolation"]["status"], "info")
            self.assertIn("root required to inspect live nftables", by_name["USB IPv4/IPv6 Isolation"]["detail"])

            # 2. External host containers -> info, managed containers -> ok
            self.assertEqual(by_name["Container Security Hardening"]["status"], "ok")
            self.assertEqual(by_name["External Host Containers"]["status"], "info")
            self.assertIn("host-portainer", by_name["External Host Containers"]["detail"])

            # 3. Clock skew -> warn recommending --allow-ntp
            self.assertEqual(by_name["Cluster Clock Skew"]["status"], "warn")
            self.assertIn("usb1", by_name["Cluster Clock Skew"]["detail"])
            self.assertIn("pc usb-hub isolate --apply --allow-ntp", by_name["Cluster Clock Skew"]["fix_hint"])

            # 4. Tier vs. Runtime Mismatch -> warn recommending pc onboard --upgrade-tier2
            self.assertEqual(by_name["Tier vs. Runtime Mismatch"]["status"], "warn")
            self.assertIn("usb1", by_name["Tier vs. Runtime Mismatch"]["detail"])
            self.assertIn("pc onboard --upgrade-tier2 usb1", by_name["Tier vs. Runtime Mismatch"]["fix_hint"])

            # 5. USBGuard & ADB safety warnings mention verify-reboot and --test-seconds 60
            for chk_name in ("USBGuard BadUSB Policy", "USB Mode-Aware ADB Posture"):
                self.assertIn("pc usb-hub verify-reboot <node>", by_name[chk_name]["fix_hint"])
                self.assertIn("--test-seconds 60", by_name[chk_name]["fix_hint"])

            # 6. Battery-less Pi 5 at 48C does NOT trip Thermal Safety or Battery Safety/PMIC
            self.assertEqual(by_name["Thermal Safety"]["status"], "ok")
            self.assertEqual(by_name["24/7 Battery Safety"]["status"], "ok")
            self.assertNotIn("Battery Hardware Health (PMIC)", by_name)

            # 7. Verify info checks alone do NOT degrade overall from "ok"
            snaps[1].health["timestamp"] = int(now)
            snaps[1].health["chroot_installed"] = True
            fake_usb_audit["usbguard"] = {"active": True, "precedence_ok": True, "rule_count": 4}
            fake_usb_audit["l3_with_adb_enabled"] = []
            with (
                mock.patch("phonecluster.doctor.MasterController.poll_health", return_value=snaps),
                mock.patch("phonecluster.doctor.detect_usb_hub_topology", return_value={"adb_installed": True, "adb_devices": [], "adb_ready_count": 0, "usb_net_count": 1, "ipv4_forwarding_enabled": True, "subnet_collisions": []}),
                mock.patch("phonecluster.usb_hardening.collect_usb_security_audit", return_value=fake_usb_audit),
                mock.patch("phonecluster.apps.AppManager.audit_containers", return_value=fake_container_audit),
                mock.patch("phonecluster.doctor._read_listening_tcp_map", return_value={22: True}),
                mock.patch("phonecluster.doctor._local_tls_check", return_value=__import__("phonecluster.doctor", fromlist=["CheckResult"]).CheckResult("Worker TLS Certificate", "ok", "ok")),
                mock.patch("phonecluster.doctor._master_storage_check", return_value=__import__("phonecluster.doctor", fromlist=["CheckResult"]).CheckResult("Master Storage & MicroSD Wear Guard", "ok", "ok")),
                mock.patch("phonecluster.doctor._master_worker_boot_check", return_value=None),  # looks at this computer's services
                mock.patch("phonecluster.doctor._master_copy_checks", return_value=[]),  # this cluster stores no copies
                mock.patch("phonecluster.doctor._release_check", return_value=__import__("phonecluster.doctor", fromlist=["CheckResult"]).CheckResult("PhoneCluster Release", "ok", "ok")),
                mock.patch("phonecluster.doctor.detect_capabilities", return_value={"tools": {"python3": True}, "services": {}, "docker_runtime": {"installed": False}}),
            ):
                os.chmod(cfg_path, 0o600)
                rep_clean = run_doctor(cfg_path, check_remote=True)
            self.assertEqual(rep_clean["summary"]["warn"], 0, rep_clean["checks"])
            self.assertEqual(rep_clean["summary"]["fail"], 0, rep_clean["checks"])
            self.assertGreaterEqual(rep_clean["summary"]["info"], 2)
            self.assertEqual(rep_clean["overall"], "ok")


class TestInstallShMasterProtection(unittest.TestCase):
    def _make_checkout(self, root: Path, *, with_master_cfg: bool) -> Path:
        checkout = root / "phonecluster"
        copy_project(checkout)
        if with_master_cfg:
            cfg = create_default_config(master_host="127.0.0.1", worker_hosts=["192.0.2.20"], master_has_battery=True)
            save_config(cfg, checkout / "config" / "cluster.json")
        return checkout

    def test_host_banner_and_non_interactive_master_overwrite_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            checkout = self._make_checkout(root, with_master_cfg=True)
            cfg_file = checkout / "config" / "cluster.json"
            before = cfg_file.read_bytes()

            env = {
                k: v
                for k, v in os.environ.items()
                if k not in {"PHONECLUSTER_CONFIRM_OVERWRITE_MASTER", "TERMUX_VERSION", "PREFIX", "UBUNTU_TOUCH", "LOMIRI_SESSION"}
            }
            env["HOME"] = str(home)

            # 1. Refuses --worker --non-interactive on an existing Master
            blocked = subprocess.run(
                ["bash", str(checkout / "install.sh"), "--worker", "--non-interactive"],
                env=env,
                capture_output=True,
                text=True,
                start_new_session=True,
                timeout=180,
            )
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn("Detected Role: master", blocked.stdout)
            self.assertIn("Host:", blocked.stdout)
            self.assertIn("PHONECLUSTER_CONFIRM_OVERWRITE_MASTER=1", blocked.stderr)
            self.assertEqual(cfg_file.read_bytes(), before)

            # 2. Allows --worker --non-interactive ONLY with explicit PHONECLUSTER_CONFIRM_OVERWRITE_MASTER=1
            allowed = subprocess.run(
                ["bash", str(checkout / "install.sh"), "--worker", "--node-id", "node9", "--non-interactive"],
                env={**env, "PHONECLUSTER_CONFIRM_OVERWRITE_MASTER": "1"},
                capture_output=True,
                text=True,
                start_new_session=True,
                timeout=180,
            )
            self.assertEqual(allowed.returncode, 0, allowed.stdout + allowed.stderr)
            self.assertIn("Detected Role: master", allowed.stdout)
            self.assertIn("PhoneCluster Installed!", allowed.stdout)

    def test_interactive_pty_requires_exact_overwrite_master_phrase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            checkout = self._make_checkout(root, with_master_cfg=True)
            env = {
                k: v
                for k, v in os.environ.items()
                if k not in {"PHONECLUSTER_CONFIRM_OVERWRITE_MASTER", "TERMUX_VERSION", "PREFIX", "UBUNTU_TOUCH", "LOMIRI_SESSION"}
            }
            env["HOME"] = str(home)

            def _run_pty(args: list[str], send_lines: list[str]) -> tuple[int, str]:
                master_fd, slave_fd = pty.openpty()
                proc = subprocess.Popen(
                    ["bash", str(checkout / "install.sh"), *args],
                    stdin=slave_fd,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    env=env,
                    start_new_session=True,
                    close_fds=True,
                )
                os.close(slave_fd)
                out = bytearray()
                pending = list(send_lines)
                deadline = time.monotonic() + 60.0
                try:
                    while time.monotonic() < deadline:
                        r, _, _ = select.select([master_fd], [], [], 0.1)
                        if r:
                            try:
                                chunk = os.read(master_fd, 4096)
                                if not chunk:
                                    break
                                out.extend(chunk)
                            except OSError:
                                break
                        decoded = out.decode("utf-8", errors="replace")
                        if pending and (
                            "OVERWRITE MASTER" in decoded
                            or "Choose [1/2/3]" in decoded
                            or "Enter Worker node ID" in decoded
                        ):
                            nxt = pending.pop(0)
                            os.write(master_fd, (nxt + "\n").encode("utf-8"))
                            time.sleep(0.15)
                        if proc.poll() is not None and not r:
                            break
                    proc.wait(timeout=60)
                finally:
                    os.close(master_fd)
                return proc.returncode, out.decode("utf-8", errors="replace")

            rc_abort, out_abort = _run_pty(["--worker", "--node-id", "node9"], ["wrong phrase"])
            self.assertNotEqual(rc_abort, 0, out_abort)
            self.assertIn("OVERWRITE MASTER", out_abort)
            self.assertIn("Aborted", out_abort)

            # Interactive menu choice 2 (Worker) on an existing Master must also require OVERWRITE MASTER
            rc_choice2, out_choice2 = _run_pty([], ["2", "nope"])
            self.assertNotEqual(rc_choice2, 0, out_choice2)
            self.assertIn("OVERWRITE MASTER", out_choice2)
            self.assertIn("Aborted", out_choice2)

            rc_ok, out_ok = _run_pty(["--worker", "--node-id", "node9"], ["OVERWRITE MASTER"])
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertIn("PhoneCluster Installed!", out_ok)


class TestPhase2CliAndDashboardIntegration(unittest.TestCase):
    def test_cli_aliases_tls_apply_node_remove_onboard_and_adb_interlock(self) -> None:
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock
        from phonecluster.cli import build_parser, main as cli_main
        from phonecluster.config import ClusterConfig, NodeConfig, save_config

        parser = build_parser()
        ns_run = parser.parse_args(["run", "--node", "usb1", "uname -a && nproc"])
        self.assertEqual(ns_run.target, "usb1")
        self.assertEqual(ns_run.command, ["uname -a && nproc"])
        ns_sync = parser.parse_args(["sync", "--node", "usb1", "--target", "usb2", "--dry-run"])
        self.assertEqual(ns_sync.node_id, ["usb1", "usb2"])
        ns_th = parser.parse_args(["thermal", "set", "--target", "node0", "--block", "65"])
        self.assertEqual(ns_th.node, "node0")
        ns_tls = parser.parse_args(["tls", "require", "on", "--apply"])
        self.assertTrue(ns_tls.apply)

        token = "phase2-cli-test-token-0123456789"
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="phase2-lab",
                auth_token=token,
                nodes=[
                    NodeConfig(
                        id="node0",
                        host="127.0.0.1",
                        role="master",
                        worker_port=8765,
                        auth_token=token,
                        tls_fingerprint="a" * 64,
                        tags=["master", "sbc"],
                    ),
                    NodeConfig(
                        id="usb1",
                        host="10.77.1.2",
                        usb_host="10.77.1.2",
                        role="worker",
                        worker_port=8765,
                        auth_token="worker-token-0123456789abcdef",
                        tls_fingerprint="b" * 64,
                        usb_serial="SERUSB0001",
                        usb_iface="pcusb1",
                        tags=["worker", "usb-hub", "usb-mode:rndis"],
                    ),
                ],
            )
            save_config(cfg, cfg_path)

            # 1. `pc thermal set --target node0 --block 65 --resume 60 --pause-running 70` suppresses Li-Po warning on SBC
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([
                    "--config", str(cfg_path), "thermal", "set",
                    "--target", "node0", "--block", "65", "--resume", "60", "--pause-running", "70",
                    "--no-push", "--json",
                ])
            self.assertEqual(rc, 0)
            th_out = json.loads(buf.getvalue())
            self.assertEqual(th_out["warning"], "")
            self.assertEqual(th_out["policy"]["block_temp_c"], 65.0)

            # 2. `pc tls require on` without --apply prints explicit pc push-config reminder; --apply invokes push_config_to_all
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_no_apply = cli_main(["--config", str(cfg_path), "tls", "require", "on"])
            self.assertEqual(rc_no_apply, 0)
            self.assertIn("pc push-config", buf.getvalue())

            buf = io.StringIO()
            with mock.patch(
                "phonecluster.master.MasterController.push_config_to_all",
                return_value={"ok_count": 2, "persisted_count": 2, "total": 2, "results": []},
            ) as m_push:
                with redirect_stdout(buf):
                    rc_apply = cli_main(["--config", str(cfg_path), "tls", "require", "on", "--apply"])
            self.assertEqual(rc_apply, 0)
            self.assertTrue(m_push.called)
            self.assertIn("2/2", buf.getvalue())

            # 3. `pc node remove usb1 --purge-udev --dry-run --json` works cleanly without modifying cluster.json
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_rm = cli_main(["--config", str(cfg_path), "node", "remove", "usb1", "--purge-udev", "--dry-run", "--json"])
            self.assertEqual(rc_rm, 0)
            rm_out = json.loads(buf.getvalue())
            self.assertTrue(rm_out["ok"])
            self.assertTrue(rm_out["dry_run"])

            # 4. `pc usb-hub disable-adb usb1` blocked by reboot-verification interlock unless --force
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            with mock.patch("phonecluster.usb_hardening.get_reboot_verified_at", return_value=None):
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    rc_blk = cli_main(["--config", str(cfg_path), "usb-hub", "disable-adb", "usb1", "--json"])
            self.assertEqual(rc_blk, 1)
            self.assertTrue(json.loads(buf_out.getvalue())["blocked_by_interlock"])

            buf_out = io.StringIO()
            with mock.patch("phonecluster.usb_hardening.get_reboot_verified_at", return_value=None):
                with redirect_stdout(buf_out):
                    rc_frc = cli_main(["--config", str(cfg_path), "usb-hub", "disable-adb", "usb1", "--force", "--dry-run", "--json"])
            self.assertEqual(rc_frc, 0)
            self.assertTrue(json.loads(buf_out.getvalue())["dry_run"])

            # 5. `pc onboard usb --dry-run --non-interactive --json` dispatches cleanly
            buf = io.StringIO()
            with mock.patch("phonecluster.onboard.run_onboard", return_value={"ok": True, "dry_run": True, "mode": "usb", "node_id": "usb2"}) as m_onb:
                with redirect_stdout(buf):
                    rc_onb = cli_main(["--config", str(cfg_path), "onboard", "usb", "--dry-run", "--non-interactive", "--json"])
            self.assertEqual(rc_onb, 0)
            self.assertTrue(m_onb.called)
            self.assertEqual(json.loads(buf.getvalue())["node_id"], "usb2")

    def test_dashboard_auto_reloads_config_on_disk_change_without_manual_click(self) -> None:
        import threading
        import urllib.error
        import urllib.request
        from phonecluster.config import ClusterConfig, NodeConfig, load_config, save_config
        from phonecluster.dashboard import DashboardHTTPServer
        from phonecluster.master import MasterController

        token = "dash-autoreload-token-0123456789"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def _get_json(port: int, path: str) -> tuple[int, dict[str, object]]:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}{path}",
                headers={"Authorization": f"Bearer {token}"},
                method="GET",
            )
            try:
                with opener.open(req, timeout=20.0) as resp:
                    return int(resp.status), json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                with exc:
                    return int(exc.code), json.loads(exc.read().decode("utf-8") or "{}")

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="auto-reload-lab",
                auth_token=token,
                dashboard_require_auth=True,
                nodes=[
                    NodeConfig(id="node0", host="127.0.0.1", role="master", worker_port=19871, auth_token=token),
                ],
            )
            save_config(cfg, cfg_path)
            ctrl = MasterController(cfg)
            srv = DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl,
                config_path=cfg_path,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
                enable_alerts=False,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                code1, s1 = _get_json(port, "/api/settings")
                self.assertEqual(code1, 200)
                self.assertEqual(s1["max_temp_c"], 40.0)

                # Simulate an external CLI update to cluster.json (e.g. `pc thermal set` + `pc onboard`)
                updated_cfg = load_config(cfg_path)
                updated_cfg.safety.max_temp_c = 43.0
                updated_cfg.nodes.append(
                    NodeConfig(id="usb1", host="10.77.1.2", role="worker", worker_port=8765, auth_token="tok-usb1-0123456789abcdef")
                )
                save_config(updated_cfg, cfg_path)

                # Very next GET immediately reflects the new config WITHOUT calling /api/config/reload!
                code2, s2 = _get_json(port, "/api/settings")
                self.assertEqual(code2, 200)
                self.assertEqual(s2["max_temp_c"], 43.0)
                self.assertEqual([n.id for n in ctrl.config.nodes], ["node0", "usb1"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_verifier_regressions_default_master_thermal_node_remove_apps_audit_and_disable_adb(self) -> None:
        import io
        import subprocess
        from contextlib import redirect_stderr, redirect_stdout
        from phonecluster.cli import main as cli_main
        from phonecluster.config import ClusterConfig, NodeConfig, save_config

        token = "verifier-reg-token-0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "cluster.json"
            # Default Master WITHOUT `"sbc"` tag (matches create_default_config default tags)
            cfg = ClusterConfig(
                cluster_name="verifier-reg-lab",
                auth_token=token,
                nodes=[
                    NodeConfig(
                        id="node0",
                        host="127.0.0.1",
                        role="master",
                        worker_port=8765,
                        auth_token=token,
                        tls_fingerprint="a" * 64,
                        tags=["master", "ufs", "5g"],
                    ),
                    NodeConfig(
                        id="usb1",
                        host="10.77.1.2",
                        usb_host="10.77.1.2",
                        role="worker",
                        worker_port=8765,
                        auth_token="worker-token-9876543210abcdef",
                        tls_fingerprint="b" * 64,
                        usb_serial="SERUSBREG1",
                        usb_iface="pcusb1",
                        tags=["worker", "usb-hub", "usb-mode:rndis"],
                    ),
                ],
            )
            save_config(cfg, cfg_path)

            # 1. `pc thermal set --node node0` on a default Master WITHOUT `"sbc"` tag must NOT raise NameError
            buf = io.StringIO()
            with mock.patch("phonecluster.telemetry.detect_has_battery", return_value=False):
                with redirect_stdout(buf):
                    rc_th = cli_main([
                        "--config", str(cfg_path), "thermal", "set",
                        "--node", "node0", "--block", "65", "--resume", "60", "--pause-running", "70",
                        "--no-push", "--json",
                    ])
            self.assertEqual(rc_th, 0)
            th_data = json.loads(buf.getvalue())
            self.assertEqual(th_data["warning"], "")
            self.assertEqual(th_data["policy"]["block_temp_c"], 65.0)

            # 2. `pc node remove usb1 --purge-udev` non-JSON output prints udev cleanup + reload errors
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            fake_remove = {
                "ok": True,
                "dry_run": False,
                "node_id": "usb1",
                "removed": True,
                "purge_udev": True,
                "udev_result": {
                    "found": True,
                    "removed": True,
                    "matched_ifaces": ["pcusb1"],
                    "reload_errors": ["udevadm reload denied"],
                },
                "warnings": [],
            }
            with mock.patch("phonecluster.onboard.remove_cluster_node", return_value=fake_remove):
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    rc_rm = cli_main(["--config", str(cfg_path), "node", "remove", "usb1", "--purge-udev"])
            self.assertEqual(rc_rm, 0)
            self.assertIn("Cleaned up udev pin & systemd unit for 'usb1' (pcusb1)", out_buf.getvalue())
            self.assertIn("udevadm reload denied", err_buf.getvalue())

            # 3. `pc apps audit` labels unmanaged containers EXTERNAL and exits 0 when managed_flagged_count == 0
            fake_audit = {
                "containers_checked": 2,
                "flagged_count": 1,
                "managed_flagged_count": 0,
                "external_count": 1,
                "nodes": [
                    {
                        "node_id": "node0",
                        "containers": [
                            {"name": "pihole", "status": "Up", "hardened": True, "managed_by_phonecluster": True, "issues": []},
                            {"name": "my-ext-app", "status": "Up", "hardened": False, "managed_by_phonecluster": False, "issues": ["missing security opt"]},
                        ],
                    }
                ],
            }
            out_buf = io.StringIO()
            with mock.patch("phonecluster.apps.AppManager.audit_containers", return_value=fake_audit) as m_aud:
                with redirect_stdout(out_buf):
                    rc_aud = cli_main(["--config", str(cfg_path), "apps", "audit"])
            self.assertEqual(rc_aud, 0)
            self.assertIn("config_path", m_aud.call_args.kwargs)
            self.assertIn("EXTERNAL", out_buf.getvalue())
            self.assertIn("0 managed flagged, 1 external", out_buf.getvalue())

            # 4. `pc usb-hub disable-adb usb1 --force` handles adbd disconnect SubprocessError cleanly
            out_buf = io.StringIO()
            with mock.patch("phonecluster.android_helpers.adb_run_root", side_effect=subprocess.TimeoutExpired(["adb"], 10)), \
                 mock.patch("phonecluster.android_helpers.adb_list_devices", return_value=[]):
                with redirect_stdout(out_buf):
                    rc_adb = cli_main(["--config", str(cfg_path), "usb-hub", "disable-adb", "usb1", "--force", "--json"])
            self.assertEqual(rc_adb, 0)
            self.assertTrue(json.loads(out_buf.getvalue())["ok"])


if __name__ == "__main__":
    unittest.main()
