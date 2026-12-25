"""Who can get into the dashboard, who can keep its owner out, and what a stranger can make it write or hold."""
from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from phonecluster import dashboard
from phonecluster.auth import _connect_validated_webhook_socket, _is_webhook_redirect_target_unsafe, is_webhook_target_unsafe, verify_token
from phonecluster.config import ClusterConfig, NodeConfig, load_config, save_config
from phonecluster.master import MasterController

TOKEN = "login-limits-token-0123456789"
NEW_TOKEN = "login-limits-token-after-rotation"


class DashboardLoginTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "cluster.json"
        save_config(ClusterConfig(cluster_name="limits", auth_token=TOKEN, dashboard_require_auth=True,
                                  nodes=[NodeConfig(id="m", host="127.0.0.1", role="master", worker_port=1)]), self.path)
        self.server = dashboard.DashboardHTTPServer(
            ("127.0.0.1", 0), MasterController(load_config(self.path)), config_path=self.path,
            enable_pairing_beacon=False, enable_usb_watchdog=False, enable_transport_prober=False,
            enable_ingress=False, enable_alerts=False,
        )
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def ask(self, path: str = "/api/auth/verify", token: str = TOKEN, method: str = "GET", source: str = "127.0.0.1",
            **fields: object) -> int:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10.0, source_address=(source, 0))
        self.addCleanup(conn.close)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        body = None
        if method == "POST":
            body, headers["Content-Type"] = json.dumps(fields), "application/json"
        conn.request(method, path, body, headers)
        return conn.getresponse().status

    def test_a_token_with_other_characters_is_a_wrong_token(self) -> None:
        self.assertFalse(verify_token({"Authorization": "Bearer \u00e9"}, TOKEN))
        with self.assertNoLogs("phonecluster.dashboard", "ERROR") if hasattr(self, "assertNoLogs") else self.subTest():
            for _ in range(10):
                self.assertEqual(self.ask(token="\u00e9"), 401)
        self.assertEqual(self.ask(token="\u00e9"), 429)  # it counts as a guess like any other

    def test_requests_without_a_token_do_not_lock_the_owner_out(self) -> None:
        # What <img src="http://192.168.1.5:8080/api/auth/verify"> on any web page does: over plain HTTP a browser
        # sends neither Origin nor Sec-Fetch-Site with it, and it comes from the owner's own address.
        for _ in range(10):
            self.assertEqual(self.ask(token=""), 401)
        self.assertEqual(self.ask(token=""), 429)
        self.assertEqual(self.ask(), 200)

    def test_wrong_tokens_still_block_the_right_one(self) -> None:
        for _ in range(10):
            self.assertEqual(self.ask(token="wrong"), 401)
        self.assertEqual(self.ask(), 429)

    def test_a_replaced_token_ends_at_once_for_changes_too(self) -> None:
        change = "/api/gateway/logs/clear"
        self.assertEqual(self.ask(change, method="POST"), 200)
        saved = json.loads(self.path.read_text(encoding="utf-8"))
        self.path.write_text(json.dumps({**saved, "auth_token": NEW_TOKEN}), encoding="utf-8")
        self.assertEqual(self.ask(change, method="POST"), 401)
        self.assertEqual(self.ask(change, token=NEW_TOKEN, method="POST"), 200)

    def test_a_replaced_token_ends_open_log_streams(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20.0)
        self.addCleanup(conn.close)
        conn.request("GET", "/api/logs/stream", headers={"Authorization": f"Bearer {TOKEN}"})
        stream = conn.getresponse()
        self.assertEqual(stream.status, 200)
        self.assertEqual(stream.readline(), b": connected\n")
        saved = json.loads(self.path.read_text(encoding="utf-8"))
        self.path.write_text(json.dumps({**saved, "auth_token": NEW_TOKEN}), encoding="utf-8")
        self.assertEqual(self.ask(token=NEW_TOKEN), 200)
        for line in stream:  # until the dashboard ends the stream
            self.assertNotIn(b"heartbeat", line)
        self.assertEqual(self.server.sse_limiter.active_count, 0)

    def test_input_that_cannot_be_used_is_refused_without_an_internal_error(self) -> None:
        for host in ("homeassistant..lan", "a" * 70 + ".lan"):
            url = f"http://{host}:8123/hook"
            self.assertTrue(is_webhook_target_unsafe(url))
            self.assertTrue(_is_webhook_redirect_target_unsafe("http://127.0.0.1/", url))
            with self.assertRaises(OSError):
                _connect_validated_webhook_socket(host, 8123, 1.0)
            self.assertEqual(self.ask("/api/settings", method="POST", battery_webhook_url=url), 400)
            self.assertEqual(self.ask("/api/services/probe", method="POST", host=host, port=80), 403)
        for path in ("/api/apps/import-compose", "/api/apps/split-compose"):
            self.assertEqual(self.ask(path, method="POST", compose="\ud800"), 400)
        self.assertEqual(self.ask("/api/gateway/logs/clear", method="POST", note="\U0001f600"), 200)


if __name__ == "__main__":
    unittest.main()
