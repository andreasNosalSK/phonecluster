"""Dashboard search (Ctrl+K) and the per-phone page."""

from __future__ import annotations

import re
import unittest

from phonecluster.dashboard import DASHBOARD_HTML


def _function_body(name: str) -> str:
    start = DASHBOARD_HTML.index(f"function {name}(")
    nxt = re.search(r"\n(?:async )?function [A-Za-z_]", DASHBOARD_HTML[start + 10:])
    return DASHBOARD_HTML[start:start + 10 + (nxt.start() if nxt else len(DASHBOARD_HTML))]


class TestSearch(unittest.TestCase):
    def test_dialog_and_entry_points(self) -> None:
        for needle in ('id="search-modal"', 'id="search-input"', 'role="listbox"', 'id="btn-search"',
                       "(e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 'k' || e.key === 'K')",
                       "<td>Search apps, phones, settings and tabs</td>"):
            self.assertIn(needle, DASHBOARD_HTML, needle)

    def test_index_covers_tabs_sections_phones_and_apps(self) -> None:
        body = _function_body("_buildSearchIndex")
        for kind in ("'Tab'", "'Section'", "'Phone'", "'App'", "'Install'"):
            self.assertIn(f"kind: {kind}", body, kind)
        self.assertIn("openPhonePage(", body)
        self.assertIn("openAppDetail(", body)

    def test_keyboard_navigation(self) -> None:
        for key in ("'ArrowDown'", "'ArrowUp'", "'Enter'", "'Escape'"):
            self.assertIn(f"e.key === {key}", _function_body("wireSearch") if "function wireSearch" in DASHBOARD_HTML
                          else DASHBOARD_HTML, key)
        self.assertIn("aria-activedescendant", DASHBOARD_HTML)

    def test_results_are_built_without_html_injection(self) -> None:
        body = _function_body("renderSearchResults")
        self.assertNotIn("innerHTML", body, "labels come from app and phone names: text nodes only")


class TestPhonePage(unittest.TestCase):
    def test_dialog_and_entry_points(self) -> None:
        self.assertIn('id="phone-modal"', DASHBOARD_HTML)
        self.assertIn('data-action="page" onclick="openPhonePage(', DASHBOARD_HTML, "button on each phone card")
        self.assertIn("pg.onclick = () => openPhonePage(nodeMatch[1])", DASHBOARD_HTML, "from Needs attention")
        self.assertIn("if (_phonePageId && !_phoneBusy && !document.getElementById('phone-modal')?.hidden) renderPhonePage();",
                      DASHBOARD_HTML, "stays live while open")

    def test_page_contents_and_actions(self) -> None:
        body = _function_body("renderPhonePage")
        for needle in ("'Temperature'", "'Battery'", "'Memory'", "Apps on this phone", "friendlyNodeError(",
                       "toggleNodeCordon(n.id, true)", "drainNodeApps(n.id)", "openNodeTerminal(n.id)",
                       "pushSingleNodePolicy(n.id)", "hasHistory"):
            self.assertIn(needle, body, needle)
        self.assertNotIn("innerHTML", body, "phone names and notes are shown as text; charts are parsed SVG")


if __name__ == "__main__":
    unittest.main()


class TestSimplerScreens(unittest.TestCase):
    """The older Network and Phones screens: plain titles, everyday things first, specialist tools folded away."""

    def _panel(self, name: str) -> str:
        start = DASHBOARD_HTML.index(f'<section id="panel-{name}"')
        return DASHBOARD_HTML[start:DASHBOARD_HTML.index("</section>", start)]

    def test_network_screen(self) -> None:
        net = self._panel("network")
        self.assertLess(net.index('id="remote-card"'), net.index("Network &amp; security"), "remote access first")
        adv = net[net.index('id="net-advanced"'):]
        for title in ("Internet filter for phones", "AdGuard Home", "Firewall rules", "USB hub networking",
                      "automatic failover", "USB hub health"):
            self.assertIn(title, adv)
        self.assertNotIn("<details class=\"card adv-group\" id=\"net-advanced\" open", net, "closed by default")
        for jargon in ("Attack Surface", "Command Center", "1-Click Security Profile", "SSRF Private-IP"):
            self.assertNotIn(jargon, net)
        for kept_id in ('id="gw-enabled"', 'id="btn-prof-lockdown"', 'id="net-nodes-table"', 'id="usbh-events-table"'):
            self.assertIn(kept_id, net, "the page's code still finds every element")

    def test_phones_screen(self) -> None:
        setup = self._panel("setup")
        self.assertIn("<h2 style=\"margin:0;\">Add a phone</h2>", setup)
        for cmd in ("pc adb setup", "pc ssh-setup user@&lt;phone-ip&gt;", "pc onboard usb --mode tier2-debian"):
            self.assertIn(cmd, setup)
        self.assertIn("openNotifyCard()", setup)
        adv = setup[setup.index('id="setup-advanced"'):]
        for card in ('id="ops-tls-storage-card"', "Power, UPS and phone guards", "Secrets, scheduled jobs"):
            self.assertIn(card, adv)
        self.assertIn(">Phones &amp; alerts</button>", DASHBOARD_HTML)

    def test_search_opens_folded_sections(self) -> None:
        body = _function_body("_flashElement")
        self.assertIn("d.tagName === 'DETAILS'", body)
