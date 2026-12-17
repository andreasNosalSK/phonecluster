"""The dashboard as a phone app: install flow, offline page, home-screen shortcuts and the attention badge."""

from __future__ import annotations

import json
import unittest

from phonecluster.dashboard import DASHBOARD_HTML
from phonecluster.pwa_assets import (
    PWA_OFFLINE_PATH,
    PWA_ROUTES,
    PWA_SHORTCUTS,
    SERVICE_WORKER_JS,
    build_web_manifest,
    get_pwa_asset,
)


class TestManifestAndWorker(unittest.TestCase):
    def test_shortcuts_open_existing_tabs(self) -> None:
        data = json.loads(build_web_manifest("Lab"))
        urls = [s["url"] for s in data["shortcuts"]]
        self.assertEqual(urls, [f"/?tab={tab}" for _l, tab, _d in PWA_SHORTCUTS])
        for _label, tab, _desc in PWA_SHORTCUTS:
            self.assertIn(f'id="panel-{tab}"', DASHBOARD_HTML, tab)
        for s in data["shortcuts"]:
            self.assertIsNotNone(get_pwa_asset(s["icons"][0]["src"]))

    def test_offline_page_is_served_cached_and_static(self) -> None:
        self.assertIn(PWA_OFFLINE_PATH, PWA_ROUTES)
        body, ctype, _h = get_pwa_asset(PWA_OFFLINE_PATH)
        self.assertTrue(ctype.startswith("text/html"))
        html = body.decode()
        self.assertIn("Can't reach the Master", html)
        self.assertIn('href="/"', html)
        self.assertNotIn("<script", html, "works under any CSP, with no JavaScript")
        sw = SERVICE_WORKER_JS.decode()
        self.assertIn("'/pwa/offline.html'", sw)
        self.assertIn("req.mode === 'navigate'", sw)
        self.assertIn("fetch(req).catch(", sw, "the dashboard is fetched fresh; the offline page is only a fallback")

    def test_worker_still_never_caches_api_or_auth(self) -> None:
        sw = SERVICE_WORKER_JS.decode()
        for needle in ("path.indexOf('/api/') === 0", "req.headers.has('Authorization')", "req.method !== 'GET'"):
            self.assertIn(needle, sw)


class TestDashboardPage(unittest.TestCase):
    def test_install_card_and_header_button(self) -> None:
        for needle in ('id="app-install-card"', 'id="btn-header-install"', "beforeinstallprompt", "appinstalled",
                       "ev.preventDefault()", "Add to Home Screen", "pc remote setup tailscale",
                       "(display-mode: standalone)"):
            self.assertIn(needle, DASHBOARD_HTML, needle)

    def test_tab_deep_link_and_badge(self) -> None:
        self.assertIn("params.get('tab')", DASHBOARD_HTML)
        self.assertIn("history.replaceState", DASHBOARD_HTML)
        self.assertIn("navigator.setAppBadge(n)", DASHBOARD_HTML)
        self.assertIn("setAppBadgeCount(items.filter(i => i.severity === 'bad').length)", DASHBOARD_HTML)


if __name__ == "__main__":
    unittest.main()
