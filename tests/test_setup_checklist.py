"""The "Get set up" checklist on the dashboard's Overview."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import setup_checklist as sc
from phonecluster.config import AlertsConfig, ClusterConfig, NodeConfig, load_config, save_config
from phonecluster.dashboard import DASHBOARD_HTML

TOKEN = "local-test-token-0123456789"


def _ctrl(cfg, deployed=None, backups_on=False):
    return SimpleNamespace(
        config=cfg, config_lock=threading.RLock(),
        app_backups=SimpleNamespace(deployed_apps=lambda: deployed or {},
                                    policy=lambda: SimpleNamespace(enabled=backups_on)))


def _cfg(**kw):
    return ClusterConfig(cluster_name="t", auth_token=TOKEN, nodes=[NodeConfig(id="pi", host="127.0.0.1", role="master")], **kw)


def done(steps):
    return {s["id"]: s["done"] for s in steps}


class TestBuild(unittest.TestCase):
    def test_a_new_cluster_has_everything_to_do_in_order(self) -> None:
        steps = sc.build(_ctrl(_cfg()), login_required=False, remote_mode=lambda: "")
        self.assertEqual([s["id"] for s in steps],
                         ["login", "phone", "batteries", "app", "backups", "alerts", "remote", "phone-app"])
        self.assertFalse(any(s["done"] for s in steps))
        by_id = {s["id"]: s for s in steps}
        self.assertEqual(by_id["backups"]["action"], "backups-on")
        self.assertEqual(by_id["login"]["command"], "pc dashboard-login on")

    def test_steps_tick_off_from_real_state(self) -> None:
        cfg = _cfg(dashboard_require_auth=True, alerts=AlertsConfig(enabled=True, ntfy_url="https://ntfy.sh/my-cluster"))
        cfg.nodes.append(NodeConfig(id="pixel", host="192.168.1.20", role="worker", no_battery=True))
        steps = sc.build(_ctrl(cfg, deployed={"jellyfin": {"node_id": "pixel"}}, backups_on=True),
                         login_required=True, remote_mode=lambda: "tailscale")
        self.assertEqual(done(steps), {"login": True, "phone": True, "batteries": True, "app": True, "backups": True,
                                       "alerts": True, "remote": True, "phone-app": False})
        by_id = {s["id"]: s for s in steps}
        self.assertEqual(by_id["backups"]["action"], "", "no Turn on button once backups are on")
        self.assertIn("1 phone in", by_id["phone"]["detail"])
        self.assertIn("1 app running", by_id["app"]["detail"])

    def test_alerts_need_a_channel_and_enabled(self) -> None:
        self.assertFalse(sc.alerts_configured(_cfg(alerts=AlertsConfig(enabled=True))))
        self.assertFalse(sc.alerts_configured(_cfg(alerts=AlertsConfig(enabled=False, ntfy_url="https://ntfy.sh/x"))))
        self.assertTrue(sc.alerts_configured(_cfg(alerts=AlertsConfig(enabled=True, telegram_bot_token="123456:abc_DEF-ghi",
                                                                      telegram_chat_id="1"))))

    def test_a_failing_source_counts_as_not_done(self) -> None:
        def boom():
            raise RuntimeError("x")

        ctrl = SimpleNamespace(config=_cfg(), app_backups=SimpleNamespace(deployed_apps=boom, policy=boom))
        steps = sc.build(ctrl, login_required=True, remote_mode=boom)
        self.assertEqual(done(steps)["app"], False)
        self.assertEqual(done(steps)["remote"], False)

    def test_turn_on_backups_keeps_other_settings_and_rolls_back(self) -> None:
        cfg = _cfg(backups={"retention": 5})
        ctrl = _ctrl(cfg)
        self.assertTrue(sc.turn_on_backups(ctrl, lambda rb: True))
        self.assertEqual(cfg.backups, {"retention": 5, "enabled": True})
        cfg.backups = {"retention": 5}

        def failing_save(rollback):
            rollback()
            return False

        self.assertFalse(sc.turn_on_backups(ctrl, failing_save))
        self.assertEqual(cfg.backups, {"retention": 5})


class TestDashboard(unittest.TestCase):
    def test_page_has_the_card(self) -> None:
        for needle in ('id="setup-card"', "loadSetupChecklist(", "/api/setup/backups-on", "pc_setup_hidden",
                       "showSetupChecklist()", "_phoneAppInstalled()"):
            self.assertIn(needle, DASHBOARD_HTML, needle)

    def test_api_and_turning_on_backups(self) -> None:
        import urllib.error
        import urllib.request

        from phonecluster.dashboard import DashboardHTTPServer
        from phonecluster.master import MasterController

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"HOME": tmp}):
            cfg_path = Path(tmp) / "cluster.json"
            save_config(_cfg(), cfg_path)
            ctrl = MasterController(load_config(cfg_path))
            srv = DashboardHTTPServer(("127.0.0.1", 0), ctrl, config_path=cfg_path, enable_usb_watchdog=False,
                                      enable_transport_prober=False, enable_ingress=False, enable_alerts=False)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{srv.server_address[1]}"

            def req(path, body=None, token=TOKEN):
                data = json.dumps(body).encode() if body is not None else None
                headers = {"Authorization": f"Bearer {token}"}
                if data is not None:
                    headers["Content-Type"] = "application/json"
                r = urllib.request.Request(base + path, data=data, headers=headers,
                                           method="POST" if data is not None else "GET")
                try:
                    with opener.open(r, timeout=10) as resp:
                        return resp.status, json.loads(resp.read() or b"{}")
                except urllib.error.HTTPError as exc:
                    with exc:
                        return exc.code, json.loads(exc.read() or b"{}")

            try:
                self.assertEqual(req("/api/setup-checklist", token="wrong-token-wrong-token")[0], 401)
                code, body = req("/api/setup-checklist")
                self.assertEqual(code, 200)
                self.assertEqual(done(body["steps"])["backups"], False)
                code, out = req("/api/setup/backups-on", {})
                self.assertEqual(code, 403, "changing settings needs dashboard login")
                ctrl.config.dashboard_require_auth = True
                code, out = req("/api/setup/backups-on", {})
                self.assertEqual(code, 200, out)
                self.assertTrue(load_config(cfg_path).backups.get("enabled"), "saved to cluster.json")
                code, body = req("/api/setup-checklist")
                self.assertEqual(done(body["steps"]), {**done(body["steps"]), "login": True, "backups": True})
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
