"""The Master's clock can jump by hours: a Pi has no clock battery and gets the time from the network after its start."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from phonecluster.battery_guard import BatteryHealthGuard
from phonecluster.config import ClusterConfig, NodeConfig
from phonecluster.master import MasterController
from phonecluster.usb_watchdog import UsbFreezeWatchdog
from test_usb_hardening import _create_fake_usb_device, _make_usb_cluster_config

FULL = {"battery_pct": 100, "battery_status": "FULL", "battery_health": "GOOD", "temp_c": 30.0,
        "battery_details": {"voltage_mv": 4310, "temp_c": 30.0, "status": "FULL", "health": "GOOD"}}


class ClockJumpTests(unittest.TestCase):
    def setUp(self):
        self.wall = 1_800_000_000.0
        patcher = mock.patch("time.time", side_effect=lambda: self.wall)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_jump_does_not_look_like_days_on_the_charger(self):
        cfg = ClusterConfig(cluster_name="c", auth_token="local-test-token-0123456789",
                            nodes=[NodeConfig(id="w1", host="127.0.0.1")])
        cfg.safety.battery_webhook_url = "http://127.0.0.1:9/plug"
        ctrl, posts = MasterController(cfg), []
        ctrl.alerts = None
        guard = BatteryHealthGuard(ctrl, webhook_post_fn=lambda _url, body: posts.append(body) or True)
        snap = SimpleNamespace(online=True, node=cfg.nodes[0], health=FULL)
        guard.process_snapshots([snap])
        self.wall += 3 * 86400
        self.assertEqual(guard.process_snapshots([snap])["w1"]["risk_level"], "ok")
        self.assertEqual(posts, [])

    def test_the_charger_is_switched_off_soon_after_the_master_started(self):
        cfg = ClusterConfig(cluster_name="c", auth_token="local-test-token-0123456789",
                            nodes=[NodeConfig(id="w1", host="127.0.0.1")])
        cfg.safety.battery_webhook_url = "http://127.0.0.1:9/plug"
        ctrl, posts = MasterController(cfg), []
        ctrl.alerts = None
        with mock.patch("time.monotonic", return_value=5.0):
            guard = BatteryHealthGuard(ctrl, webhook_post_fn=lambda _url, body: posts.append(body) or True)
            guard.process_snapshots([SimpleNamespace(online=True, node=cfg.nodes[0], health={**FULL, "battery_health": "OVERHEAT",
                                     "battery_details": {**FULL["battery_details"], "health": "OVERHEAT"}})])
        self.assertEqual([p["event"] for p in posts], ["charge_off"])
        self.assertEqual(posts[0]["timestamp"], int(self.wall))

    def test_a_clock_set_back_does_not_stop_usb_resets(self):
        cfg = _make_usb_cluster_config(watchdog_enabled=True, dual_plane=True)
        node = cfg.get_node("usb1")
        with tempfile.TemporaryDirectory() as tmp:
            root, tick = Path(tmp), [1000.0]
            _create_fake_usb_device(root / "sys", "1-1.1", vid="18d1", pid="4ee1", serial=node.usb_serial)
            with mock.patch("time.monotonic", side_effect=lambda: tick[0]):
                wd = UsbFreezeWatchdog(MasterController(cfg), state_dir=root / "state", sys_bus_usb=root / "sys",
                                       socket_call_fn=lambda *_: {"ok": True}, wifi_reconcile_fn=lambda _n: {"ok": True})
                wd._manual_fail_counts[node.id] = 4  # it no longer answers
                self.assertNotEqual(wd.evaluate_node(node, stage_override=2).get("action"), "cooldown_active")
                self.assertEqual(wd.evaluate_node(node, stage_override=2).get("action"), "cooldown_active")
                self.wall -= 86400
                tick[0] += 400
                self.assertNotEqual(wd.evaluate_node(node, stage_override=2).get("action"), "cooldown_active")


if __name__ == "__main__":
    unittest.main()
