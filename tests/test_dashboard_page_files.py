"""How the dashboard page and its files are served, so that a browser can keep them between visits."""

from __future__ import annotations

import gzip
import http.client
import re
import tempfile
import threading
import unittest
from pathlib import Path

from phonecluster import dashboard
from phonecluster.config import ClusterConfig, NodeConfig, save_config
from phonecluster.dashboard import DASHBOARD_HTML, _DASHBOARD_UTF8, DashboardHTTPServer, _split_dashboard_page
from phonecluster.master import MasterController
from phonecluster.pwa_assets import MOBILE_PWA_CSS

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

    def test_script_is_a_file_that_is_kept_until_an_update(self) -> None:
        page = self.ask("/")[1].decode("utf-8")
        path = re.search(r'<script defer src="([^"]+)" onerror="scriptMissing\(\)"></script>', page)[1]
        resp, body = self.ask(path, Accept_Encoding="gzip")
        self.assertEqual((resp.status, resp.version, resp.getheader("Content-Encoding")), (200, 11, "gzip"))
        self.assertEqual(resp.getheader("Cache-Control"), "public, max-age=31536000, immutable")
        self.assertTrue(resp.getheader("Content-Type").startswith("application/javascript"))
        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
        self.assertIn(b"function refreshLive(", gzip.decompress(body))
        self.assertEqual(self.ask(path)[1], gzip.decompress(body))
        head, nothing = self.ask(path, "HEAD", Accept_Encoding="gzip")
        self.assertEqual((head.status, head.getheader("Content-Length"), nothing), (200, str(len(body)), b""))
        self.assertEqual(self.ask(path, Host="evil.example.com")[0].status, 403)

    def test_a_script_from_before_an_update_is_not_found(self) -> None:
        """The page then loads itself again (scriptMissing), so this answer must not be kept."""
        for method in ("GET", "HEAD"):
            resp, _body = self.ask(f"/pwa/app-{'0' * 24}.js", method)
            self.assertEqual((resp.status, resp.getheader("Cache-Control")), (404, "no-store"))


class TestSplitPage(unittest.TestCase):
    def test_nothing_of_the_page_is_lost(self) -> None:
        files = _split_dashboard_page(_DASHBOARD_UTF8)
        (page_path, (_type, page)), (script_path, (_type, script)) = files.items()
        self.assertEqual(page_path, "/")
        text = page.decode("utf-8")
        tag = f'<script defer src="{script_path}" onerror="scriptMissing()"></script>\n'
        self.assertEqual(text.count(tag), 1)
        text = text.replace(tag, "").replace(f"<style>\n{MOBILE_PWA_CSS}</style>\n",
                                             '<link rel="stylesheet" href="/pwa/mobile.css" />\n')
        big = f"<script>\n{script.decode('utf-8')}</script>\n"
        self.assertEqual(len(text) + len(big), len(DASHBOARD_HTML))
        self.assertEqual(DASHBOARD_HTML.replace(big, ""), text)

    def test_text_form_is_the_same_page_and_is_not_kept(self) -> None:
        self.assertEqual(DASHBOARD_HTML.encode("utf-8"), _DASHBOARD_UTF8)
        self.assertNotIn("DASHBOARD_HTML", vars(dashboard), "4 bytes per character: 2.8 MB")
        with self.assertRaises(AttributeError):
            dashboard.no_such_name  # noqa: B018

    def test_page_waits_for_no_other_file(self) -> None:
        page = _split_dashboard_page(_DASHBOARD_UTF8)["/"][1].decode("utf-8")
        self.assertNotIn('rel="stylesheet"', page)
        self.assertLess(page.index("overflow-x: hidden;"), page.index("--font-size: 16px"), "same order of styles")
        self.assertEqual(re.findall(r"<script[^>]*src=", page), ["<script defer src="])
        self.assertIn("function scriptMissing()", page)

    def test_a_changed_script_gets_a_new_name(self) -> None:
        old = list(_split_dashboard_page(_DASHBOARD_UTF8))
        new = list(_split_dashboard_page(_DASHBOARD_UTF8.replace(b"let pollMs = 3000;", b"let pollMs = 4000;")))
        self.assertNotEqual(old[1], new[1])

    def test_a_page_that_cannot_be_split_is_an_error(self) -> None:
        for broken in (_DASHBOARD_UTF8.replace(b"\n<script>\n", b"\n<script>"), _DASHBOARD_UTF8.replace(b"</title>", b"")):
            with self.assertRaises(RuntimeError):
                _split_dashboard_page(broken)


if __name__ == "__main__":
    unittest.main()
