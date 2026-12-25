"""Who can get into the dashboard, who can keep its owner out, and what a stranger can make it write or hold."""
from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from phonecluster import dashboard
from phonecluster.auth import verify_token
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

    def ask(self, path: str = "/api/auth/verify", token: str = TOKEN, method: str = "GET", source: str = "127.0.0.1") -> int:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10.0, source_address=(source, 0))
        self.addCleanup(conn.close)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        body = None
        if method == "POST":
            body, headers["Content-Type"] = json.dumps({}), "application/json"
        conn.request(method, path, body, headers)
        return conn.getresponse().status

    def test_a_token_with_other_characters_is_a_wrong_token(self) -> None:
        self.assertFalse(verify_token({"Authorization": "Bearer \u00e9"}, TOKEN))
        with self.assertNoLogs("phonecluster.dashboard", "ERROR") if hasattr(self, "assertNoLogs") else self.subTest():
            for _ in range(10):
                self.assertEqual(self.ask(token="\u00e9"), 401)
        self.assertEqual(self.ask(token="\u00e9"), 429)  # it counts as a guess like any other


if __name__ == "__main__":
    unittest.main()
