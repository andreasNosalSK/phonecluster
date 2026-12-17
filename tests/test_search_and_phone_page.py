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
