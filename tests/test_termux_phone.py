"""What differs on an Android phone in Termux, found with the real Termux userland (tests/e2e_termux.py)."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import attention, doctor, telemetry, worker
from phonecluster.config import ClusterConfig, NodeConfig, save_config
from phonecluster.master import NodeSnapshot

REPO = Path(__file__).resolve().parents[1]
# What the worker reports when Android hides /sys/class/power_supply and the Termux:API app is missing.
BLIND = {"os_env": "termux", "has_battery": True, "battery_pct": None, "temp_c": None}


def _command(folder: Path, name: str, body: str) -> None:
    path = folder / name
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(0o755)


class BatteryWithoutReadings(unittest.TestCase):
    def test_a_phone_that_cannot_read_its_battery_still_has_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(telemetry, "read_battery_via_termux", return_value=None) as asked, \
                mock.patch.object(telemetry, "detect_os_environment", return_value="termux"):
            self.assertTrue(telemetry.detect_has_battery(Path(tmp)))
            asked.assert_not_called()  # it takes 4 s when nobody answers, and the reading was already tried

    def test_the_owner_hears_about_it(self) -> None:
        def ids(**node) -> list[str]:
            row = {"id": "pixel", "online": True, "health": BLIND, **node}
            return [i["id"] for i in attention.collect(login_required=True, now=1.8e9, nodes=[row])]

        self.assertEqual(ids(), ["node-blind:pixel"])
        self.assertEqual(ids(health={**BLIND, "battery_pct": 55}), [])
        self.assertEqual(ids(health={**BLIND, "has_battery": False}, no_battery=True), [])
        self.assertEqual(ids(health={**BLIND, "telemetry_stale": True}), [], "the first reading is still on its way")
        self.assertEqual(ids(health={**BLIND, "os_env": "debian-13", "has_battery": False}), [])

    def test_doctor_does_not_call_an_unread_battery_safe(self) -> None:
        cfg = ClusterConfig("t", "local-test-token-0123456789", [NodeConfig(id="pixel", host="192.0.2.1")])
        with tempfile.TemporaryDirectory() as tmp:
            save_config(cfg, Path(tmp, "cluster.json"))
            with mock.patch.object(doctor.MasterController, "poll_health", return_value=[
                        NodeSnapshot(node=cfg.nodes[0], online=True, health=dict(BLIND))]), \
                    mock.patch.object(doctor.AppManager, "audit_containers", return_value={}), \
                    mock.patch.object(doctor, "_adb_enrollment_check", return_value=None), \
                    mock.patch.object(doctor, "_release_check", return_value=doctor.CheckResult("Release", "ok", "")):
                checks = {c["name"]: c for c in doctor.run_doctor(Path(tmp, "cluster.json"))["checks"]}
        self.assertEqual(checks["Battery and Temperature Readings"]["status"], "warn")
        self.assertIn("Termux:API", checks["Battery and Temperature Readings"]["fix_hint"])
        self.assertNotIn("24/7 Battery Safety", checks)


class ScriptsAfterAReboot(unittest.TestCase):
    """Termux:Boot starts the worker without the login shell, and so without Termux's library for /bin/sh."""

    def _env_after(self, *, prefix: str = "com.termux/usr", loads: bool = True, **env: str) -> str | None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, prefix)
            (root / "lib").mkdir(parents=True)
            (root / "lib" / "libtermux-exec-ld-preload.so").touch()
            clean = {k: v for k, v in os.environ.items() if k != "LD_PRELOAD"}
            done = subprocess.CompletedProcess([], 0 if loads else 1)
            with mock.patch.dict(os.environ, {**clean, "PREFIX": str(root), **env}, clear=True), \
                    mock.patch.object(worker.subprocess, "run", return_value=done):
                worker._use_termux_exec()
                got = os.environ.get("LD_PRELOAD")
            return got and got.replace(str(root), "$PREFIX")

    def test_the_worker_loads_it_itself(self) -> None:
        self.assertEqual(self._env_after(), "$PREFIX/lib/libtermux-exec-ld-preload.so")

    def test_not_where_it_is_wrong(self) -> None:
        self.assertEqual(self._env_after(LD_PRELOAD="mine.so"), "mine.so")
        self.assertIsNone(self._env_after(loads=False), "a phone that cannot load it could start nothing any more")
        self.assertIsNone(self._env_after(prefix="usr"), "not Termux")


class SetupScript(unittest.TestCase):
    def test_after_a_join_the_master_can_connect_at_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools = root / "bin"
            tools.mkdir()
            _command(tools, "sshd", f"echo started >> '{root}/sshd.log'")
            _command(tools, "pgrep", f"test -e '{root}/sshd.log'")
            for name in ("termux-wake-lock", "termux-battery-status"):
                _command(tools, name, "exit 0")
            env = {**os.environ, "HOME": str(root), "PREFIX": "/data/data/com.termux/files/usr",
                   "PATH": f"{tools}:{os.environ['PATH']}"}
            cmd = ["bash", str(REPO / "scripts/02_termux_node_setup.sh"), "--boot-only", "--node-id", "node1",
                   "--repo-dir", str(root / "phonecluster")]
            for _ in range(2):  # the second time it runs already
                res = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
                self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual((root / "sshd.log").read_text(), "started\n")


if __name__ == "__main__":
    unittest.main()
