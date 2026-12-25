"""The "Needs attention" list: one place for every problem the owner should act on."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import attention

NOW = 1_800_000_000.0


def ids(items):
    return [i["id"] for i in items]


class TestCollect(unittest.TestCase):
    def test_nothing_to_report(self) -> None:
        self.assertEqual(attention.collect(login_required=True, now=NOW), [])
        self.assertEqual(attention.summary_line([]), "")

    def test_login_off_is_a_warning_and_a_problem_once_remote_access_is_on(self) -> None:
        items = attention.collect(login_required=False, now=NOW)
        self.assertEqual((items[0]["id"], items[0]["severity"], items[0]["command"]),
                         ("login-off", "warn", "pc dashboard-login on"))
        items = attention.collect(login_required=False, remote={"tailscale": {"installed": True, "running": True}}, now=NOW)
        self.assertEqual(items[0]["severity"], "bad")
        self.assertIn("Remote access is set up", items[0]["detail"])

    def test_phones(self) -> None:
        items = attention.collect(login_required=True, now=NOW, nodes=[
            {"id": "pixel", "online": False}, {"id": "redmi", "online": True, "health": {"overheated": True}},
            {"id": "ok", "online": True, "health": {"overheated": False}}])
        self.assertEqual(ids(items), ["node-offline:pixel", "node-hot:redmi"])
        self.assertEqual(items[0]["severity"], "bad")

    def test_unhealthy_worker_and_unconfirmed_placement_never_suggest_a_restore(self) -> None:
        items = attention.collect(login_required=True, now=NOW,
                                  nodes=[{"id": "w1", "online": False, "health_unhealthy": True}],
                                  failover={"pending": [{"app": "db", "from_node": "w1", "uncertain_target": "w2"}]})
        by_id = {i["id"]: i for i in items}
        self.assertIn("still be running", by_id["node-health:w1"]["detail"])
        self.assertEqual(by_id["failover:db"]["command"], "pc failover reconcile db")
        self.assertEqual(by_id["failover:db"]["action"], "check-copies:db")

    def test_failover_waiting_for_a_restore(self) -> None:
        items = attention.collect(login_required=True, now=NOW, failover={"pending": [
            {"app": "vaultwarden", "from_node": "pixel", "since": NOW - 7200, "suggested_node": "redmi",
             "backup_snapshot_id": "s1"},
            {"app": "nextcloud", "from_node": "pixel", "since": NOW - 60, "suggested_node": "", "backup_snapshot_id": ""}]})
        by_id = {i["id"]: i for i in items}
        self.assertEqual(by_id["failover:vaultwarden"]["command"], "pc failover restore vaultwarden --to redmi")
        self.assertIn("2 h ago", by_id["failover:vaultwarden"]["detail"])
        self.assertIn("no backup", by_id["failover:nextcloud"]["detail"])
        self.assertEqual(by_id["failover:nextcloud"]["command"], "pc failover restore nextcloud --to <phone>")

    def test_backups(self) -> None:
        rows = [
            {"app": "a", "deployed": True, "health": "failing", "last_error": "disk full", "last_verify_ok": None},
            {"app": "b", "deployed": True, "health": "failing", "last_verify_ok": False, "last_verify_error": "bad sqlite"},
            {"app": "c", "deployed": True, "health": "stale", "last_success_at": NOW - 3 * 86400},
            {"app": "d", "deployed": True, "health": "retrying", "last_error": "timeout"},
            {"app": "e", "deployed": True, "health": "ok"},
            {"app": "f", "deployed": False, "health": "failing"},  # removed apps don't nag
            {"app": "g", "deployed": True, "health": "pending"},
        ]
        items = attention.collect(login_required=True, now=NOW, backups={"apps": rows, "policy_error": ""})
        by_id = {i["id"]: i for i in items}
        self.assertEqual(sorted(by_id), ["backup:a", "backup:b", "backup:c", "backup:d"])
        self.assertEqual(by_id["backup:a"]["detail"], "disk full")
        self.assertIn("failed its check", by_id["backup:b"]["title"])
        self.assertIn("3 days ago", by_id["backup:c"]["detail"])
        self.assertEqual(by_id["backup:c"]["severity"], "warn")
        self.assertEqual(by_id["backup:a"]["command"], "pc backup run a")
        self.assertEqual(ids(items)[:2], ["backup:a", "backup:b"], "problems come before warnings")

    def test_radios(self) -> None:
        view = {"service": {"running": False}, "bridges": [
            {"name": "zigbee", "device": "/dev/serial/by-id/x", "plugged_now": False, "status": {}},
            {"name": "zwave", "plugged_now": True, "status": {}}]}
        self.assertEqual(ids(attention.collect(login_required=True, radios=view, now=NOW)),
                         ["radio:zigbee", "radios-service"])
        view = {"service": {"running": True}, "bridges": [
            {"name": "zigbee", "plugged_now": False, "status": {"state": "serving", "plugged": True}},
            {"name": "zwave", "plugged_now": True, "status": {"state": "cannot open", "plugged": True, "error": "busy"}}]}
        items = attention.collect(login_required=True, radios=view, now=NOW)
        self.assertEqual(ids(items), ["radio:zwave"], "while the service runs, its own view of the stick wins")

    def test_remote_access(self) -> None:
        remote = {"wireguard": {"endpoint": "192.168.1.10:51820", "endpoint_private": True, "interface": "pcwg0"},
                  "service": {"running": False},
                  "tailscale": {"installed": True, "running": False, "funnel": ["pi.ts.net:443"]}}
        items = attention.collect(login_required=True, remote=remote, now=NOW)
        self.assertEqual(ids(items), ["funnel:pi.ts.net:443", "remote-endpoint", "remote-service", "tailscale-down"])
        self.assertEqual(items[0]["command"], "sudo tailscale funnel reset")
        remote["service"] = {"running": True, "interface_up": False}
        self.assertIn("remote-down", ids(attention.collect(login_required=True, remote=remote, now=NOW)))

    def test_summary_line(self) -> None:
        items = attention.collect(login_required=False, nodes=[{"id": "a", "online": False}, {"id": "b", "online": False}],
                                  now=NOW)
        self.assertEqual(attention.summary_line(items), "2 problems, 1 warning")


class TestGather(unittest.TestCase):
    def test_a_broken_source_is_left_out(self) -> None:
        def broken(*_a, **_k):
            raise RuntimeError("boom")

        ctrl = SimpleNamespace(config=SimpleNamespace(dashboard_require_auth=False),
                               app_backups=SimpleNamespace(status=broken),
                               failover=SimpleNamespace(status=lambda **_k: {"pending": [{"app": "x", "from_node": "p"}]}))
        items = attention.gather(ctrl, nodes=[{"id": "p", "online": False}], radios_view=broken, remote_view=broken)
        self.assertEqual(ids(items), ["failover:x", "node-offline:p", "login-off"])


class TestDashboardAndTop(unittest.TestCase):
    TOKEN = "local-test-token-0123456789"

    def test_api_needs_login_and_lists_items(self) -> None:
        import urllib.error
        import urllib.request

        from phonecluster.config import ClusterConfig, NodeConfig, load_config, save_config
        from phonecluster.dashboard import DashboardHTTPServer
        from phonecluster.master import MasterController

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"HOME": tmp}):
            cfg_path = Path(tmp) / "cluster.json"
            save_config(ClusterConfig(cluster_name="at", auth_token=self.TOKEN,
                                      nodes=[NodeConfig(id="pi", host="127.0.0.1", role="master")]), cfg_path)
            ctrl = MasterController(load_config(cfg_path))
            srv = DashboardHTTPServer(("127.0.0.1", 0), ctrl, config_path=cfg_path, enable_usb_watchdog=False,
                                      enable_transport_prober=False, enable_ingress=False, enable_alerts=False)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            try:
                srv.latest_live = {"summary": {"nodes": [{"id": "pi", "role": "master", "online": True},
                                                         {"id": "pixel", "role": "worker", "online": False}]}}
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                url = f"http://127.0.0.1:{srv.server_address[1]}/api/attention"

                def get(token: str) -> tuple[int, dict]:
                    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
                    try:
                        with opener.open(req, timeout=10) as resp:
                            return resp.status, json.loads(resp.read())
                    except urllib.error.HTTPError as exc:
                        with exc:
                            return exc.code, {}

                self.assertEqual(get("wrong-token-wrong-token")[0], 401)
                code, body = get(self.TOKEN)
                self.assertEqual(code, 200)
                self.assertEqual(ids(body["items"]), ["node-offline:pixel", "login-off"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_pc_top_shows_the_count_in_its_bottom_border(self) -> None:
        from phonecluster import btop

        ui = btop.UIState()
        ctrl = SimpleNamespace(config=SimpleNamespace(dashboard_require_auth=True))
        with mock.patch.object(attention, "gather", return_value=[{"id": "x", "severity": "bad"}]):
            btop.refresh_attention(ui, ctrl, {"nodes": []})
        self.assertEqual((ui.attention, ui.attention_bad), ("1 problem", True))
        with mock.patch.object(btop, "radio_summary", return_value=""):
            cv = btop.render_screen(btop.TopModel(), ui, 120, 40)
        bottom = "".join(cv._chars[-1])
        self.assertIn("1 problem: dashboard → Overview", bottom)
        self.assertEqual(cv._styles[-1][bottom.index("1 problem")], "bad")


if __name__ == "__main__":
    unittest.main()
