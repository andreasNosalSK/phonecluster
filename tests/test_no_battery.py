"""Phones that run without a battery (removed; powered by a regulator or dummy battery)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import attention
from phonecluster.battery_guard import BatteryHealthGuard, set_no_battery
from phonecluster.config import ClusterConfig, NodeConfig, SafetyConfig, load_config, save_config
from phonecluster.setup_checklist import battery_protection
from phonecluster.worker import BatteryGuardLoop, WorkerState

TOKEN = "local-test-token-0123456789"
# What a dummy-battery board often looks like to Android: a "battery" in odd states.
DUMMY = {"has_battery": True, "battery_pct": 0, "battery_status": "DISCHARGING", "battery_health": "DEAD",
         "temp_c": 30.0, "overheated": False}


def _cfg(**node_kw) -> ClusterConfig:
    return ClusterConfig(cluster_name="t", auth_token=TOKEN, nodes=[
        NodeConfig(id="pi", host="127.0.0.1", role="master"),
        NodeConfig(id="pixel", host="192.168.1.20", role="worker", **node_kw)])


class TestConfig(unittest.TestCase):
    def test_saved_and_loaded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cluster.json"
            save_config(_cfg(no_battery=True), path)
            self.assertTrue(load_config(path).get_node("pixel").no_battery)
            raw = json.loads(path.read_text(encoding="utf-8"))
            raw["nodes"][1]["no_battery"] = "yes"
            path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(path)


class TestMasterGuard(unittest.TestCase):
    def test_no_alerts_for_a_phone_without_a_battery(self) -> None:
        guard = BatteryHealthGuard(SimpleNamespace())
        bad = guard.evaluate_node_health("pixel", dict(DUMMY), now=1000)
        self.assertEqual(bad["risk_level"], "critical", "a real battery reporting DEAD at 0% is critical")
        ok = guard.evaluate_node_health("pixel", {**DUMMY, "has_battery": False, "no_battery": True}, now=1000)
        self.assertEqual((ok["risk_level"], ok["findings"], ok["no_battery"]), ("ok", [], True))


class TestChargeLoop(unittest.TestCase):
    def _loop(self, node):
        from phonecluster.charge_loop import ChargeLoopConfig, ChargeLoopController

        calls = []
        ctrl = SimpleNamespace(config=ClusterConfig(cluster_name="t", auth_token=TOKEN, nodes=[node]),
                               config_lock=threading.RLock(), transport=SimpleNamespace(set_override=lambda *a, **k: None),
                               alerts=None)
        cfg = ChargeLoopConfig(enabled=True, node_plugs={"pixel": {"type": "shelly_gen1", "url": "http://192.168.1.51",
                                                                    "channel": 0}})
        loop = ChargeLoopController(ctrl, cfg, http_request_fn=lambda *a: (calls.append(a), (True, 200, "ok"))[1])
        return loop, calls

    def test_power_is_never_switched_off(self) -> None:
        node = NodeConfig(id="pixel", host="192.168.1.20", no_battery=True)
        loop, calls = self._loop(node)
        snap = SimpleNamespace(node=node, online=True, health={"battery_pct": 100, "battery_status": "FULL",
                                                                "has_battery": False, "no_battery": True})
        res = loop.tick([snap], now=1000)
        self.assertEqual((res["actions"], calls), ([], []))
        with self.assertRaises(ValueError) as ctx:
            loop.set_manual_power("pixel", False)
        self.assertIn("without a battery", str(ctx.exception))


class TestWorker(unittest.TestCase):
    def test_health_and_local_guard(self) -> None:
        health = dict(DUMMY, battery_pct=100, battery_status="FULL", battery_health="GOOD")
        state = WorkerState(node_id="pixel", role="worker", auth_token="t",
                            safety=SafetyConfig(battery_webhook_url="http://127.0.0.1/hook"),
                            health_provider=lambda: health, no_battery=True)
        self.assertEqual((state.get_health()["has_battery"], state.get_health()["no_battery"]), (False, True))
        guard = BatteryGuardLoop(state, threading.Event())
        with mock.patch("phonecluster.worker._post_webhook", return_value=True) as post:
            guard.check_once()
        self.assertEqual([c.args[1]["event"] for c in post.call_args_list], [],
                         "no charge_off at 100%: that would cut the phone's only power")

    def test_live_push_sets_and_saves_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cluster.json"
            save_config(_cfg(), path)
            state = WorkerState(node_id="pixel", role="worker", auth_token=TOKEN, safety=SafetyConfig(),
                                health_provider=lambda: dict(DUMMY), config_path=path)
            code, out = state.apply_live_config({"target_node_id": "pixel", "no_battery": True})
            self.assertEqual((int(code), out["no_battery"]), (200, True), out)
            self.assertTrue(state.no_battery)
            self.assertTrue(load_config(path).get_node("pixel").no_battery)
            code, _ = state.apply_live_config({"no_battery": "yes"})
            self.assertEqual(int(code), 400)


class TestSetterAndViews(unittest.TestCase):
    def test_set_no_battery_saves_pushes_and_rolls_back(self) -> None:
        cfg = _cfg()
        pushed = []
        ctrl = SimpleNamespace(config=cfg, config_lock=threading.RLock(),
                               push_config_to_node=lambda n: (pushed.append((n.id, n.no_battery)), {"ok": True})[1])
        res = set_no_battery(ctrl, "pixel", True, save_config_fn=lambda: None)
        self.assertEqual((res["no_battery"], res["changed"], pushed), (True, True, [("pixel", True)]))

        def failing():
            raise OSError("disk full")

        with self.assertRaises(OSError):
            set_no_battery(ctrl, "pixel", False, save_config_fn=failing)
        self.assertTrue(cfg.get_node("pixel").no_battery, "rolled back after a failed save")

    def test_attention_and_checklist(self) -> None:
        risky = {"id": "pixel", "online": True, "battery_guard": {"risk_level": "critical", "findings": [
            {"severity": "critical", "message": "Battery charging over-temperature on pixel"}]}}
        items = attention.collect(login_required=True, nodes=[risky], now=0)
        self.assertEqual([(i["id"], i["severity"]) for i in items], [("battery:pixel", "bad")])
        self.assertEqual(attention.collect(login_required=True, nodes=[{**risky, "no_battery": True}], now=0), [])
        self.assertEqual(battery_protection(_cfg())["unprotected"], ["pixel"])
        self.assertEqual(battery_protection(_cfg(no_battery=True))["unprotected"], [])
        cfg = _cfg()
        cfg.charge_loop = {"enabled": True, "node_plugs": {"pixel": {}}}
        self.assertEqual(battery_protection(cfg)["unprotected"], [], "kept at 45-60% by a smart plug")


class TestCliAndApi(unittest.TestCase):
    def test_cli(self) -> None:
        from phonecluster.cli import main

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"HOME": tmp}):
            path = Path(tmp) / "cluster.json"
            save_config(_cfg(), path)
            out = io.StringIO()
            with redirect_stdout(out), mock.patch("phonecluster.master.MasterController.push_config_to_node",
                                                  return_value={"ok": False, "error": "offline"}):
                self.assertEqual(main(["--config", str(path), "node", "no-battery", "pixel", "on"]), 0)
            self.assertTrue(load_config(path).get_node("pixel").no_battery)
            self.assertIn("next pc push-config", out.getvalue())
            out = io.StringIO()
            with redirect_stdout(out):
                main(["--config", str(path), "node", "no-battery", "pixel"])
            self.assertIn("runs without a battery", out.getvalue())

    def test_api(self) -> None:
        import urllib.error
        import urllib.request

        from phonecluster.dashboard import DashboardHTTPServer
        from phonecluster.master import MasterController

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"HOME": tmp}):
            path = Path(tmp) / "cluster.json"
            save_config(_cfg(), path)
            ctrl = MasterController(load_config(path))
            srv = DashboardHTTPServer(("127.0.0.1", 0), ctrl, config_path=path, enable_usb_watchdog=False,
                                      enable_transport_prober=False, enable_ingress=False, enable_alerts=False)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def post(body):
                r = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/api/nodes/no-battery",
                                           data=json.dumps(body).encode(), method="POST",
                                           headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
                try:
                    with opener.open(r, timeout=10) as resp:
                        return resp.status, json.loads(resp.read())
                except urllib.error.HTTPError as exc:
                    with exc:
                        return exc.code, json.loads(exc.read() or b"{}")

            try:
                self.assertEqual(post({"node_id": "pixel", "no_battery": True})[0], 403)
                ctrl.config.dashboard_require_auth = True
                with mock.patch.object(ctrl, "push_config_to_node", return_value={"ok": True}):
                    code, out = post({"node_id": "pixel", "no_battery": True})
                self.assertEqual((code, out["no_battery"]), (200, True), out)
                self.assertTrue(load_config(path).get_node("pixel").no_battery)
                self.assertEqual(post({"node_id": "pixel", "no_battery": "yes"})[0], 400)
                self.assertEqual(post({"node_id": "ghost", "no_battery": True})[0], 404)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
