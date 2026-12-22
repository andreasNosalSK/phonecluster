"""Shelf view, app home screen, backlight and per-phone network history."""
import re
import unittest

from phonecluster.dashboard import DASHBOARD_HTML
from phonecluster.master import MetricsHistory


def _contrast(a, b):
    def lum(c):
        parts = [int(c[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, bl = (p / 12.92 if p <= 0.03928 else ((p + 0.055) / 1.055) ** 2.4 for p in parts)
        return 0.2126 * r + 0.7152 * g + 0.0722 * bl

    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


class TestNodeNetworkHistory(unittest.TestCase):
    def _last(self, health, online=True):
        hist = MetricsHistory()
        hist.record({"timestamp": 1, "nodes": [{"id": "a", "online": online, "health": health}]})
        return hist.snapshot()["nodes"]["a"][-1]

    def test_traffic_is_recorded_per_phone(self):
        point = self._last({"net_rx_kbps": 12.5, "net_tx_kbps": 3})
        self.assertEqual((point["net_rx_kbps"], point["net_tx_kbps"]), (12.5, 3.0))

    def test_missing_or_offline_is_a_gap_not_zero(self):
        for point in (self._last({}), self._last({"net_rx_kbps": 9}, online=False)):
            self.assertIsNone(point["net_rx_kbps"])
            self.assertIsNone(point["net_tx_kbps"])


class TestBacklights(unittest.TestCase):
    def test_every_backlight_is_readable_in_both_themes(self):
        rules = re.findall(r'\[data-theme="(dark|light)"\]\[data-lcd="(\w+)"\] \{([^}]*)\}', DASHBOARD_HTML)
        self.assertEqual(len(rules), 6)
        for theme, name, body in rules:
            colours = dict(re.findall(r"--([\w-]+): (#[0-9a-f]{6})", body))
            with self.subTest(theme=theme, name=name):
                self.assertGreaterEqual(_contrast(colours["lcd"], colours["lcd-ink"]), 7)
                if "lcd-warm" in colours:
                    self.assertGreaterEqual(_contrast(colours["lcd-warm"], colours["lcd-ink"]), 4.5)
                if "accent-fill" in colours:
                    self.assertGreaterEqual(_contrast(colours["accent-fill"], colours["accent-fg"]), 7)

    def test_each_choice_except_the_default_has_its_colours(self):
        listed = re.findall(r"\['(\w+)', '\w+', '#", DASHBOARD_HTML.split("const BACKLIGHTS = ", 1)[1].split(";", 1)[0])
        self.assertEqual(listed[0], "lime")
        for name in listed[1:]:
            self.assertEqual(DASHBOARD_HTML.count(f'[data-lcd="{name}"]'), 2, name)


if __name__ == "__main__":
    unittest.main()
