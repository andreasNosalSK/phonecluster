"""Catalog categories: every profile filed by what it is for, no catch-all, old names still work."""

from __future__ import annotations

import contextlib
import io
import json
import re
import unittest
from collections import Counter
from pathlib import Path

from phonecluster import cli
from phonecluster.app_browser import CATEGORY_LABELS, category_summary, filter_profiles
from phonecluster.apps import VALID_APP_CATEGORIES, AppCatalog, validate_profile
from phonecluster.categories import (
    CATEGORIES,
    CATEGORY_IDS,
    DEFAULT_CATEGORY,
    LEGACY_CATEGORIES,
    categories_for_ui,
    legacy_hint,
    normalize_category,
)
from phonecluster.compose_import import convert_compose_service
from phonecluster.dashboard import DASHBOARD_HTML
from phonecluster.homepage_sync import render_homepage_services_yaml

APPS = Path(__file__).resolve().parent.parent / "apps"

# A few profiles per category: what each one is meant to hold.
PLACEMENTS = {
    "media": ["jellyfin", "navidrome", "sonarr", "photoprism", "kdenlive", "pinchflat"],
    "files": ["syncthing", "nextcloud", "samba-share", "duplicati", "kopia", "picoshare"],
    "notes": ["trilium", "wikijs", "memos-notes", "freshrss", "linkding-bookmarks", "kiwix-offline-wiki"],
    "office": ["libreoffice", "paperless-ngx", "stirling-pdf", "drawio", "nocodb", "webtop-desktop"],
    "home": ["mealie", "actual-budget", "donetick", "magicmirror", "radicale", "household-life-stack"],
    "smarthome": ["homeassistant", "zigbee2mqtt", "mosquitto", "esphome-builder", "wyoming-whisper", "homestack"],
    "network": ["adguard-home", "unbound-dns", "step-ca", "vaultwarden", "pocket-id", "caddy-local-https"],
    "monitoring": ["uptime-kuma", "prometheus", "grafana", "healthchecks", "ntfy-alerts", "smokeping"],
    "dev": ["code-server", "devops-forgejo", "docker-registry", "registry-ui", "swagger-editor", "it-tools"],
    "databases": ["postgres-db", "mariadb-db", "redis-cache", "rabbitmq", "pgadmin", "db-student-stack"],
    "ai": ["ollama", "open-webui", "qdrant", "searxng", "libretranslate", "local-ai-rag-stack"],
    "gaming": ["minecraft-paper", "steam-valheim", "factorio", "mumble-server", "scribble-rs", "game-night-stack"],
    "retro": ["retroarch", "pcsx2", "dolphin", "emulatorjs", "scummvm", "mame"],
    "printfarm": ["printfarm-hub", "orcaslicer", "spoolman", "freecad-web", "blender", "unified-printfarm-stack"],
    "engineering": ["vhdl-fpga-lab", "kicad", "ros2-foxglove-edge", "cfd-openfoam-mpi", "spice-circuit-lab", "cpu-compute-worker"],
}


def _raw_profiles() -> dict[str, dict]:
    return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(APPS.glob("*.json"))}


class TaxonomyTests(unittest.TestCase):
    def test_one_list_everywhere(self):
        self.assertEqual(VALID_APP_CATEGORIES, CATEGORY_IDS)
        self.assertEqual(len(set(CATEGORY_IDS)), len(CATEGORY_IDS))
        for c in CATEGORIES:
            self.assertRegex(c.id, r"^[a-z]+$")
            self.assertTrue(c.label and c.short and c.icon and c.about, c.id)
            self.assertEqual(CATEGORY_LABELS[c.id], c.label)
        self.assertEqual(CATEGORY_IDS[-1], DEFAULT_CATEGORY)
        self.assertNotIn("custom", CATEGORY_IDS)  # the dashboard's "Custom" filter is about origin, not purpose

    def test_old_names_map_to_their_new_home(self):
        for old, new in LEGACY_CATEGORIES.items():
            self.assertNotIn(old, CATEGORY_IDS)
            self.assertIn(new, CATEGORY_IDS)
            self.assertEqual(normalize_category(old.upper()), new)
            self.assertTrue(legacy_hint(old))
        self.assertEqual(normalize_category(""), DEFAULT_CATEGORY)
        self.assertEqual(normalize_category(None), DEFAULT_CATEGORY)
        self.assertIsNone(normalize_category("no-such-category"))
        self.assertEqual(legacy_hint("media"), "")


class CatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = _raw_profiles()
        cls.counts = Counter(p["category"] for p in cls.raw.values())

    def test_every_bundled_profile_is_filed_by_purpose(self):
        for name, prof in self.raw.items():
            with self.subTest(name):
                self.assertIn(prof["category"], CATEGORY_IDS, "use a current category name in the file")
                self.assertNotEqual(prof["category"], DEFAULT_CATEGORY, "bundled profiles never need 'other'")
                tags = prof.get("tags") or []
                self.assertFalse({"homelab", "it"} & set(tags), "catch-all tags say nothing; use what the app does")

    def test_no_catch_all_and_no_tiny_categories(self):
        total = sum(self.counts.values())
        for cat in CATEGORY_IDS:
            if cat == DEFAULT_CATEGORY:
                continue
            with self.subTest(cat):
                self.assertGreaterEqual(self.counts[cat], 5, "too small to be worth a filter button")
                self.assertLessEqual(self.counts[cat], total // 4, "a category this big is turning into a catch-all")

    def test_representative_placements(self):
        for cat, names in PLACEMENTS.items():
            for name in names:
                with self.subTest(name):
                    self.assertEqual(self.raw[name]["category"], cat)

    def test_former_engineering_areas_stay_findable_as_tags(self):
        catalog = AppCatalog().list_profiles()
        for old in ("embedded", "mechatronics", "electrical", "materials", "compute"):
            with self.subTest(old):
                tagged = {p["name"] for p in filter_profiles(catalog, tag=old)}
                self.assertTrue(tagged, old)
        self.assertIn("ros2-foxglove-edge", {p["name"] for p in filter_profiles(catalog, tag="mechatronics")})

    def test_summary_follows_display_order(self):
        cats = [c["category"] for c in category_summary(AppCatalog().list_profiles())]
        self.assertEqual(cats, [c for c in CATEGORY_IDS if self.counts[c]])


class OldNamesKeepWorkingTests(unittest.TestCase):
    def test_custom_profiles_with_old_names_still_load(self):
        base = {"name": "my-thing", "type": "app", "description": "x", "preferred_tiers": [1],
                "adapters": {"tier1_termux": {"start_cmd": "python3 -m http.server 8000"}}}
        self.assertEqual(validate_profile({**base, "category": "embedded"})["category"], "engineering")
        self.assertEqual(validate_profile({**base, "category": "homelab"})["category"], DEFAULT_CATEGORY)
        self.assertEqual(validate_profile({k: v for k, v in base.items()})["category"], DEFAULT_CATEGORY)
        with self.assertRaisesRegex(ValueError, "must be one of"):
            validate_profile({**base, "category": "no-such-category"})

    def test_old_filters_and_compose_import(self):
        catalog = AppCatalog()
        self.assertEqual({p["category"] for p in catalog.list_profiles(category="mechatronics")}, {"engineering"})
        compose = {"services": {"web": {"image": "nginx:1.27.3", "ports": ["8080:80"]}}}
        self.assertEqual(convert_compose_service(compose, category="it")["profile"]["category"], DEFAULT_CATEGORY)
        self.assertEqual(convert_compose_service(compose)["profile"]["category"], DEFAULT_CATEGORY)

    def test_cli_explains_an_old_name(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["apps", "list", "--category", "materials"])
        self.assertEqual(code, 0)
        self.assertIn("now part of 'engineering'", err.getvalue())
        self.assertIn("materials-lammps-mpi", out.getvalue())

    def test_homepage_groups_by_the_current_category(self):
        state = {"apps": {"jellyfin": {"app": "jellyfin", "node_id": "n1", "tier": 3, "category": "homelab",
                                       "ports": [{"proto": "tcp", "internal": 8096, "expose": 8097}]}}}
        out = render_homepage_services_yaml(state, master_host="10.0.0.2")
        self.assertIn("Media & Creative", out)
        self.assertNotIn("Homelab", out)


class DashboardTests(unittest.TestCase):
    def test_buttons_choices_and_script_come_from_the_list(self):
        pills = DASHBOARD_HTML.split('id="apps-category-pills"', 1)[1].split("</div>", 1)[0]
        self.assertEqual(re.findall(r'data-cat="([a-z]+)"', pills), ["all", *CATEGORY_IDS, "custom"])
        choices = DASHBOARD_HTML.split('id="compose-category"', 1)[1].split("</select>", 1)[0]
        self.assertEqual(re.findall(r'<option value="([a-z]+)"', choices), list(CATEGORY_IDS))
        self.assertIn(f'<option value="{DEFAULT_CATEGORY}" selected>', choices)
        data = DASHBOARD_HTML.split("const APP_CATEGORIES = ", 1)[1].split(";\n", 1)[0]
        self.assertEqual(json.loads(data), categories_for_ui())
        for marker in ("<!--APP_CATEGORY_PILLS-->", "<!--APP_CATEGORY_OPTIONS-->", "/*APP_CATEGORIES_JSON*/"):
            self.assertNotIn(marker, DASHBOARD_HTML)
        for old in ("homelab", "mechatronics", "it"):
            self.assertNotIn(f"setAppCategory('{old}')", DASHBOARD_HTML)


if __name__ == "__main__":
    unittest.main()
