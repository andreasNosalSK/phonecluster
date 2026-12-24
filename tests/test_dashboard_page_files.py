"""How the dashboard page and its files are served, so that a browser can keep them between visits."""

from __future__ import annotations

import http.client
import tempfile
import threading
import unittest
from pathlib import Path

from phonecluster.config import ClusterConfig, NodeConfig, save_config
from phonecluster.dashboard import DashboardHTTPServer
from phonecluster.master import MasterController

TOKEN = "page-files-test-token-1234567890"


class PageServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(td.cleanup)
        cfg = ClusterConfig(cluster_name="files", auth_token=TOKEN,
                            nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master", auth_token=TOKEN)])
        cfg_path = Path(td.name) / "cluster.json"
        save_config(cfg, cfg_path)
        cls.server = DashboardHTTPServer(
            ("127.0.0.1", 0), MasterController(cfg), config_path=cfg_path, enable_pairing_beacon=False,
            enable_usb_watchdog=False, enable_transport_prober=False, enable_ingress=False, enable_alerts=False,
        )
        cls.addClassCleanup(cls.server.server_close)
        threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        cls.addClassCleanup(cls.server.shutdown)

    def ask(self, path: str, method: str = "GET", **headers: str) -> tuple[http.client.HTTPResponse, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        self.addCleanup(conn.close)
        conn.request(method, path, headers={k.replace("_", "-"): v for k, v in headers.items()})
        resp = conn.getresponse()
        return resp, resp.read()


class TestKeptByTheBrowser(PageServer):
    def test_page_etag_is_sent_in_a_way_chromium_uses(self) -> None:
        """Chromium never sends If-None-Match for an answer it got as HTTP/1.0."""
        first, _body = self.ask("/", Accept_Encoding="gzip")
        self.assertEqual((first.status, first.version, first.getheader("Connection")), (200, 11, "close"))
        again, body = self.ask("/", Accept_Encoding="gzip", If_None_Match=first.getheader("ETag"))
        self.assertEqual((again.status, again.version, body), (304, 11, b""))
        self.assertEqual(again.getheader("ETag"), first.getheader("ETag"))

    def test_only_icons_are_kept_for_a_day(self) -> None:
        for path in ("/pwa/icon.svg", "/pwa/icon-192.png"):
            self.assertEqual(self.ask(path)[0].getheader("Cache-Control"), "public, max-age=86400", path)
        for path in ("/pwa/sw.js", "/pwa/manifest.json", "/pwa/offline.html"):
            self.assertEqual(self.ask(path)[0].getheader("Cache-Control"), "no-store", path)


if __name__ == "__main__":
    unittest.main()
