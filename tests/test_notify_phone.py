"""Notify my phone: alerts on the lock screen through a private ntfy topic."""

from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from phonecluster import notify_phone as npm
from phonecluster.config import AlertsConfig, ClusterConfig, NodeConfig, load_config, save_config
from phonecluster.dashboard import DASHBOARD_HTML

TOKEN = "local-test-token-0123456789"


def _cfg(**alerts) -> ClusterConfig:
    return ClusterConfig(cluster_name="t", auth_token=TOKEN, nodes=[NodeConfig(id="pi", host="127.0.0.1", role="master")],
                         alerts=AlertsConfig(**alerts))


class TestTopics(unittest.TestCase):
    def test_topics_are_private_and_unique(self) -> None:
        topics = {npm.new_topic() for _ in range(200)}
        self.assertEqual(len(topics), 200)
        for t in topics:
            self.assertRegex(t, r"^pc-[a-z0-9]{24}$")

    def test_server_must_be_plain_https(self) -> None:
        self.assertEqual(npm.normalize_server(None), "https://ntfy.sh")
        self.assertEqual(npm.normalize_server("https://ntfy.example.org/"), "https://ntfy.example.org")
        for bad in ("http://ntfy.sh", "https://ntfy.sh/topic", "ftp://x", "https://user:pw@ntfy.sh", "https://ntfy.sh?x=1"):
            with self.assertRaises(ValueError, msg=bad):
                npm.normalize_server(bad)

    def test_plan_keeps_the_topic_unless_asked_or_the_server_changes(self) -> None:
        cfg = _cfg()
        first = npm.plan(cfg)
        self.assertTrue(first.startswith("https://ntfy.sh/pc-"))
        cfg.alerts = npm.apply(cfg, first)
        self.assertEqual(npm.plan(cfg), first, "re-running keeps phones subscribed")
        self.assertNotEqual(npm.plan(cfg, new=True), first)
        self.assertTrue(npm.plan(cfg, server="https://ntfy.example.org").startswith("https://ntfy.example.org/pc-"))

    def test_apply_turns_alerts_on_and_keeps_other_channels(self) -> None:
        cfg = _cfg(enabled=False, discord_webhook_url="https://discord.com/api/webhooks/1/x", min_severity="critical",
                   ntfy_url="https://ntfy.example.org/old", ntfy_token="tk_secret")
        new = npm.apply(cfg, "https://ntfy.sh/pc-abc")
        self.assertTrue(new.enabled)
        self.assertEqual(new.discord_webhook_url, "https://discord.com/api/webhooks/1/x")
        self.assertEqual(new.min_severity, "critical")
        self.assertEqual(new.ntfy_token, "", "a token for another server is not sent to the new one")
        same = npm.apply(cfg, "https://ntfy.example.org/pc-new")
        self.assertEqual(same.ntfy_token, "tk_secret")

    def test_status_and_test_result(self) -> None:
        st = npm.status(_cfg(enabled=True, ntfy_url="https://ntfy.sh/pc-abc", telegram_bot_token="123456:abc_DEF-ghi",
                             telegram_chat_id="1"))
        self.assertEqual((st["configured"], st["server"], st["ours"], st["other_channels"]),
                         (True, "https://ntfy.sh", True, ["Telegram"]))
        self.assertFalse(npm.status(_cfg(enabled=False, ntfy_url="https://ntfy.sh/pc-abc"))["configured"])
        ok = {"dispatched": True, "record": {"channels": {"ntfy": {"ok": True, "detail": "HTTP 200"}}}}
        self.assertEqual(npm.test_delivered(ok), (True, "HTTP 200"))
        self.assertEqual(npm.test_delivered({"dispatched": False, "reason": "queue_full"}), (False, "queue_full"))
        self.assertEqual(npm.test_delivered({"dispatched": True, "record": {"channels": {}}}), (False, "not configured"))


class TestCli(unittest.TestCase):
    def test_pc_alerts_phone(self) -> None:
        from phonecluster.cli import main

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"HOME": tmp}):
            cfg_path = Path(tmp) / "cluster.json"
            save_config(_cfg(), cfg_path)
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--config", str(cfg_path), "alerts", "phone"])
            self.assertEqual(code, 0, out.getvalue())
            saved = load_config(cfg_path).alerts
            self.assertTrue(saved.enabled)
            self.assertIn(saved.ntfy_url, out.getvalue())
            self.assertIn("▀", out.getvalue(), "prints a QR code")
            out = io.StringIO()
            with redirect_stdout(out):
                main(["--config", str(cfg_path), "alerts", "phone"])
            self.assertEqual(load_config(cfg_path).alerts.ntfy_url, saved.ntfy_url)


class TestDashboard(unittest.TestCase):
    def test_page_has_the_card(self) -> None:
        for needle in ('id="notify-card"', "/api/notify-phone/setup", "/api/notify-phone/test", "loadNotifyCard()",
                       "st.action === 'notify-phone'"):
            self.assertIn(needle, DASHBOARD_HTML, needle)

    def test_api(self) -> None:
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
                self.assertEqual(req("/api/notify-phone", token="wrong-token-wrong-token")[0], 401)
                code, view = req("/api/notify-phone")
                self.assertEqual((code, view["configured"], view["can_change"]), (200, False, False))
                self.assertEqual(req("/api/notify-phone/setup", {})[0], 403)
                ctrl.config.dashboard_require_auth = True
                with mock.patch.object(ctrl.alerts, "start"):
                    code, view = req("/api/notify-phone/setup", {})
                self.assertEqual(code, 200, view)
                self.assertTrue(view["configured"])
                self.assertTrue(view["topic_url"].startswith("https://ntfy.sh/pc-"))
                self.assertTrue(view["qr_svg"].startswith("<svg"))
                self.assertEqual(load_config(cfg_path).alerts.ntfy_url, view["topic_url"])
                self.assertEqual(req("/api/notify-phone/setup", {"server": "http://evil"})[0], 400)
                sent = {"dispatched": True, "record": {"channels": {"ntfy": {"ok": True, "detail": "HTTP 200"}}}}
                with mock.patch.object(ctrl.alerts, "send_test_alert", return_value=sent):
                    code, out = req("/api/notify-phone/test", {})
                self.assertEqual((code, out["ok"]), (200, True))
                code, body = req("/api/setup-checklist")
                self.assertTrue({s["id"]: s["done"] for s in body["steps"]}["alerts"])
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
