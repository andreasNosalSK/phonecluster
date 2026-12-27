"""Commands that only show settings and saved state: same answers as the full Master, without loading it."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from phonecluster import cli
from phonecluster.config import ClusterConfig, NodeConfig, load_config, save_config
from phonecluster.master import MasterController
from phonecluster.ups_guard import STATE_FILENAME as UPS_STATE

COMMANDS = (
    ["alerts", "status"], ["alerts", "history"], ["ups", "status"], ["charge-loop", "status"], ["wan-failover", "status"],
    ["sensors", "status"], ["cron", "list"], ["backup", "status"],
)
REPO = Path(cli.__file__).resolve().parent.parent


class TestSavedStateCommands(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.cfg_path = self.home / "config" / "cluster.json"
        self.cfg_path.parent.mkdir()
        env = mock.patch.dict(os.environ, {"HOME": str(self.home), "PHONECLUSTER_NO_BOOT_SETUP": "1"})
        env.start()
        self.addCleanup(env.stop)
        now = int(time.time())
        nodes = [NodeConfig("m", "127.0.0.1", role="master"), NodeConfig("a", "127.0.0.1", worker_port=1)]
        cfg = ClusterConfig("t", "x" * 40, nodes)
        cfg.ups_guard = {"enabled": True, "critical_apps": ["mosquitto"]}
        cfg.charge_loop = {"enabled": True, "low_pct": 40, "high_pct": 70}
        cfg.wan_failover = {"enabled": True, "sim_node_id": "a"}
        cfg.backups = {"enabled": True}
        cfg.alerts.ntfy_url = "https://ntfy.example.com/pc-topic"
        save_config(cfg, self.cfg_path)
        # Saved state of each kind, written by the parts themselves
        ctrl = MasterController(load_config(self.cfg_path))
        ctrl.cron.add_job({"job_id": "nightly", "schedule": "5 3 * * *", "kind": "command", "command": "true", "builtin_name": ""},
                          allow_arbitrary_command=True, source="cli")
        (self.home / ".phonecluster").mkdir(exist_ok=True)
        ctrl.alerts.state_dir.mkdir(exist_ok=True)
        with mock.patch.object(ctrl.alerts, "_opener"):
            ctrl.config.alerts.ntfy_url = ""
            ctrl.alerts.send_test_alert(message="hello")
        (self.cfg_path.parent / UPS_STATE).write_text(
            json.dumps({"state": "blackout", "outages": [{"started_at": now - 900, "ended_at": now - 300, "min_battery_pct": 55}]}))
        (self.cfg_path.parent / "apps_state.json").write_text(json.dumps({"mosquitto": {"node_id": "a", "profile": "mosquitto"}}))

    def _out(self, argv: list[str]) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out), mock.patch("time.time", return_value=self.now):
            rc = cli.main(["-c", str(self.cfg_path), *argv])
        return rc, out.getvalue()

    def test_output_is_the_same_as_with_the_full_master(self) -> None:
        self.now = time.time()
        shown = {}
        for argv in COMMANDS:
            for extra in ([], ["--json"]):
                light = self._out([*argv, *extra])
                with mock.patch.object(cli, "_controller", side_effect=lambda cfg, saved_state_only: MasterController(cfg)):
                    self.assertEqual(light, self._out([*argv, *extra]), argv)
                shown[" ".join([*argv, *extra])] = light[1]
        self.assertIn("nightly", shown["cron list"])
        self.assertIn("hello", shown["alerts history --json"])
        self.assertIn("mosquitto", shown["backup status"])
        self.assertIn("POWER CUT", shown["ups status"])

    def test_the_master_is_not_loaded(self) -> None:
        code = (
            "import json, sys\nfrom phonecluster import cli\n"
            "for argv in json.loads(sys.argv[2]):\n"
            "    assert cli.main(['-c', sys.argv[1], *argv]) == 0, argv\n"
            "print(json.dumps([m for m in ('phonecluster.master', 'phonecluster.transport') if m in sys.modules]))\n"
        )
        res = subprocess.run([sys.executable, "-c", code, str(self.cfg_path), json.dumps(COMMANDS)],
                             capture_output=True, text=True, cwd=REPO, timeout=180)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout.splitlines()[-1]), [])

    def test_an_unlisted_part_is_an_error_not_a_silent_gap(self) -> None:
        with self.assertRaises(AttributeError):
            cli._SavedStateController(load_config(self.cfg_path)).poll_health()
