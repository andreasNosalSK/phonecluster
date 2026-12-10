"""Dashboard review pass: home-screen install (manifest + icons), contrast, phone layout and clearer states."""

from __future__ import annotations

import json
import re
import struct
import unittest
import zlib

from phonecluster.dashboard import DASHBOARD_HTML
from phonecluster.pwa_assets import (
    PWA_PNG_ICONS,
    SERVICE_WORKER_JS,
    build_pwa_head_tags,
    build_web_manifest,
    get_pwa_asset,
    render_icon_png,
)


def _png_info(raw: bytes) -> tuple[int, int, int]:
    """(width, height, colour type) of a PNG, after checking its signature and chunk CRCs."""
    assert raw[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
    pos, info = 8, None
    while pos < len(raw):
        (length,) = struct.unpack(">I", raw[pos:pos + 4])
        tag = raw[pos + 4:pos + 8]
        data = raw[pos + 8:pos + 8 + length]
        (crc,) = struct.unpack(">I", raw[pos + 8 + length:pos + 12 + length])
        assert crc == zlib.crc32(tag + data) & 0xFFFFFFFF, f"bad CRC in {tag!r}"
        if tag == b"IHDR":
            w, h, _depth, ctype = struct.unpack(">IIBB", data[:10])
            info = (w, h, ctype)
        pos += 12 + length
    assert info is not None
    return info


def _luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    vals = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    vals = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in vals]
    return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2]


def _contrast(a: str, b: str) -> float:
    la, lb = _luminance(a), _luminance(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def _theme_vars(selector: str) -> dict[str, str]:
    block = DASHBOARD_HTML.split(selector + " {", 1)[1].split("\n  }", 1)[0]
    return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\s*;", block))


class TestHomeScreenInstall(unittest.TestCase):
    def test_manifest_has_png_and_maskable_icons(self) -> None:
        data = json.loads(build_web_manifest("Lab"))
        self.assertEqual(data["display"], "standalone")
        self.assertEqual(data["start_url"], "/")
        self.assertEqual(data["id"], "/")
        self.assertEqual(data["theme_color"], "#0f1012")
        icons = {(i["src"], i["sizes"], i["purpose"]) for i in data["icons"]}
        self.assertIn(("/pwa/icon-192.png", "192x192", "any"), icons)
        self.assertIn(("/pwa/icon-512.png", "512x512", "any"), icons)
        self.assertIn(("/pwa/icon-maskable-512.png", "512x512", "maskable"), icons)
        for src, _sizes, _purpose in icons:
            self.assertIsNotNone(get_pwa_asset(src), src)

    def test_png_icons_are_valid_and_sized(self) -> None:
        for path, (size, _shape) in PWA_PNG_ICONS.items():
            res = get_pwa_asset(path)
            self.assertIsNotNone(res, path)
            body, ctype, headers = res  # type: ignore[misc]
            self.assertEqual(ctype, "image/png")
            self.assertIn("max-age", headers.get("Cache-Control", ""))
            self.assertEqual(_png_info(body), (size, size, 6), path)

    def test_rounded_icon_has_transparent_corners_and_square_ones_do_not(self) -> None:
        def corner_alpha(raw: bytes, size: int) -> int:
            idat = b"".join(
                raw[m.start() + 4:m.start() + 4 + struct.unpack(">I", raw[m.start() - 4:m.start()])[0]]
                for m in re.finditer(b"IDAT", raw)
            )
            pixels = zlib.decompress(idat)
            return pixels[1 + 3]  # row 0 filter byte, then RGBA of pixel (0, 0)

        self.assertEqual(corner_alpha(render_icon_png(64, "rounded"), 64), 0)
        self.assertEqual(corner_alpha(render_icon_png(64, "square"), 64), 255)
        self.assertEqual(corner_alpha(render_icon_png(64, "maskable"), 64), 255)

    def test_dashboard_head_has_install_tags(self) -> None:
        head = DASHBOARD_HTML.split("<style>", 1)[0]
        for needle in ('rel="manifest" href="/pwa/manifest.json"', 'rel="apple-touch-icon" href="/pwa/apple-touch-icon.png"',
                       'name="apple-mobile-web-app-capable" content="yes"', 'name="mobile-web-app-capable" content="yes"',
                       "viewport-fit=cover", 'href="/pwa/icon-192.png"'):
            self.assertIn(needle, head)
        self.assertIn("/pwa/apple-touch-icon.png", build_pwa_head_tags())

    def test_service_worker_caches_icons_only_and_new_cache_version(self) -> None:
        sw = SERVICE_WORKER_JS.decode("utf-8")
        for path in PWA_PNG_ICONS:
            self.assertIn("'" + path + "'", sw)
        self.assertIn("phonecluster-pwa-static-v2", sw)
        self.assertNotIn("'/'", sw.split("STATIC_ASSETS = [", 1)[1].split("];", 1)[0])  # the page itself is never cached


class TestDashboardReviewPass(unittest.TestCase):
    def test_white_text_buttons_meet_contrast(self) -> None:
        for selector in (":root", '[data-theme="light"]'):
            v = _theme_vars(selector)
            self.assertGreaterEqual(_contrast(v["accent-fill"], v["accent-fg"]), 4.5, selector)
        light = _theme_vars('[data-theme="light"]')
        for name in ("ok", "warn", "bad"):
            self.assertGreaterEqual(_contrast(light[name], "#ffffff"), 4.5, name)
        self.assertIn("button.primary { background: var(--accent-fill", DASHBOARD_HTML)

    def test_offline_phone_has_plain_reason(self) -> None:
        self.assertIn("function friendlyNodeError(", DASHBOARD_HTML)
        self.assertNotIn("'<p class=\"hint\">Unreachable: '", DASHBOARD_HTML)
        self.assertIn("Can\\'t reach this phone.", DASHBOARD_HTML)

    def test_battery_banner_is_short_and_dismissable(self) -> None:
        self.assertNotIn("24/7 Battery Safety Alert", DASHBOARD_HTML)
        for needle in ("function dismissBatteryBanner(", "function openBatterySettings(", "pc_bat_dismissed"):
            self.assertIn(needle, DASHBOARD_HTML)

    def test_deployed_apps_stack_on_phones_and_link_ports(self) -> None:
        self.assertIn('class="svc-table"', DASHBOARD_HTML)
        self.assertIn('data-label="Status"', DASHBOARD_HTML)
        self.assertIn(".svc-table thead { display: none; }", DASHBOARD_HTML)
        self.assertIn("rel=\"noopener noreferrer\"", DASHBOARD_HTML.split("const portsHtml", 1)[1][:800])

    def test_logins_render_as_copy_rows_and_preview_flags_unplaceable(self) -> None:
        creds_fn = DASHBOARD_HTML.split("async function viewAppCredentials(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("showDeployLogins(name, list, { title: false })", creds_fn)
        self.assertIn('id="app-logins-list"', DASHBOARD_HTML)
        self.assertIn("no phone can run it right now", DASHBOARD_HTML)
        self.assertIn("place-warn", DASHBOARD_HTML)

    def test_main_tabs_close_advanced_tools(self) -> None:
        for tab in ("overview", "apps", "deploy", "logs", "settings"):
            self.assertIn("onclick=\"selectTab('%s', { fromUser: true })\"" % tab, DASHBOARD_HTML)
        self.assertIn("else if (opts && opts.fromUser) toggleAdvancedTabs(false);", DASHBOARD_HTML)


if __name__ == "__main__":
    unittest.main()
