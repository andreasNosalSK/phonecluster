"""Offline-safe regression tests for Wave 3 productivity, knowledge & LAN utility app profiles."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from phonecluster.apps import (
    VALID_APP_CATEGORIES,
    AppCatalog,
    analyze_profile_security,
    validate_profile,
)
from phonecluster.scaffold import RESERVED_CORE_PORTS
from phonecluster.state_vault import is_code_only_relpath
from phonecluster.storage_guard import check_app_image_digests

REPO_ROOT = Path(__file__).resolve().parent.parent
APPS_DIR = REPO_ROOT / "apps"
OBSIDIAN_INIT_SCRIPT = REPO_ROOT / "scripts" / "apps" / "obsidian_livesync_init.sh"

RFC1918_ALLOW_FROM = ["127.0.0.1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

NEW_APPS: dict[str, dict] = {
    "searxng": {"port": 8084, "category": "ai", "tiers": [3]},
    "vikunja": {"port": 3456, "category": "homelab", "tiers": [3, 2]},
    "kavita": {"port": 5000, "category": "homelab", "tiers": [3]},
    "radicale": {"port": 5232, "category": "homelab", "tiers": [3, 2]},
    "miniflux": {"port": 8088, "category": "homelab", "tiers": [3, 2]},
    "actual-budget": {"port": 5006, "category": "homelab", "tiers": [3]},
    "mealie": {"port": 9925, "category": "homelab", "tiers": [3]},
    "audiobookshelf": {"port": 13378, "category": "homelab", "tiers": [3]},
    "obsidian-livesync": {"port": 5984, "category": "homelab", "tiers": [3]},
    "nocodb": {"port": 8089, "category": "it", "tiers": [3]},
    "changedetection": {"port": 5005, "category": "homelab", "tiers": [3]},
    "pairdrop": {"port": 3014, "category": "homelab", "tiers": [3]},
    "excalidraw": {"port": 5010, "category": "it", "tiers": [3]},
}

LOGINLESS_LAN_APPS = ("searxng", "changedetection", "pairdrop", "excalidraw")
NON_BROWSER_SYNC_APPS = {
    "radicale": ("RADICALE_PASSWORD", "{{secret:radicale}}"),
    "obsidian-livesync": ("COUCHDB_PASSWORD", "{{secret:obsidian-livesync}}"),
}


def _load_raw(name: str) -> dict:
    return json.loads((APPS_DIR / f"{name}.json").read_text(encoding="utf-8"))


class TestWave3ProductivityProfiles(unittest.TestCase):
    def test_all_13_profiles_pass_validation_security_and_hardening(self) -> None:
        catalog = AppCatalog()
        for name, spec in NEW_APPS.items():
            with self.subTest(app=name):
                path = APPS_DIR / f"{name}.json"
                self.assertTrue(path.is_file(), f"Missing manifest {path}")
                self.assertTrue(is_code_only_relpath(f"apps/{name}.json"))
                raw_text = path.read_text(encoding="utf-8")
                self.assertNotRegex(raw_text, r"curl\b[^\"'\n]*\|\s*(?:ba)?sh\b")
                self.assertNotRegex(raw_text, r"curl\b[^\"'\n]*\|\s*tar\b")
                self.assertNotIn("docker.sock", raw_text.lower())

                raw = json.loads(raw_text)
                self.assertLessEqual(len(raw.get("hardware_notes", "")), 300)
                self.assertLessEqual(len(raw.get("description", "")), 300)
                self.assertIn(raw.get("category"), VALID_APP_CATEGORIES)
                self.assertEqual(raw.get("category"), spec["category"])
                self.assertEqual(raw.get("arches"), ["arm64", "amd64"])

                clean = validate_profile(raw)
                sec = analyze_profile_security(raw)
                self.assertTrue(sec["valid"], sec.get("errors"))
                self.assertEqual(clean["preferred_tiers"], spec["tiers"])
                self.assertEqual([p["expose"] for p in clean["ports"]], [spec["port"]])
                self.assertEqual(catalog.get_profile(name)["name"], name)

                dk = clean["adapters"]["tier3_docker"]
                self.assertEqual(dk["cap_drop"], ["ALL"])
                self.assertTrue(dk["no_new_privileges"])
                for mount in dk["mounts"]:
                    self.assertFalse(mount["subpath"].startswith("/"))

                t2 = clean["adapters"].get("tier2_debian")
                if t2 and t2.get("start_cmd"):
                    for port in clean["ports"]:
                        if port["expose"] and port["expose"] != port["internal"]:
                            self.assertIn(str(port["expose"]), t2["start_cmd"])

    def test_all_13_profiles_pass_strict_image_digest_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_apps = Path(td)
            for name in NEW_APPS:
                (tmp_apps / f"{name}.json").write_text(
                    (APPS_DIR / f"{name}.json").read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
            rep = check_app_image_digests(tmp_apps, strict=True)
            self.assertEqual(rep["exit_code"], 0, rep)
            self.assertEqual(rep["total_images"], len(NEW_APPS))
            self.assertEqual(rep["mutable_latest"], 0)
            self.assertEqual(rep["floating_tag"], 0)
            self.assertEqual(rep["untagged"], 0)

    def test_loginless_utilities_enforce_rfc1918_allow_from_and_cluster_login(self) -> None:
        for name in LOGINLESS_LAN_APPS:
            with self.subTest(app=name):
                clean = validate_profile(_load_raw(name))
                self.assertTrue(clean["require_cluster_login"])
                self.assertEqual(clean["ports"][0].get("allow_from"), RFC1918_ALLOW_FROM)

    def test_non_browser_sync_apps_disable_cluster_login_and_fail_closed(self) -> None:
        for name, (env_key, secret_ref) in NON_BROWSER_SYNC_APPS.items():
            with self.subTest(app=name):
                clean = validate_profile(_load_raw(name))
                self.assertFalse(clean["require_cluster_login"])
                self.assertEqual(clean["env_defaults"].get(env_key), secret_ref)

    def test_app_specific_invariants(self) -> None:
        searxng = validate_profile(_load_raw("searxng"))
        self.assertEqual(searxng["env_defaults"]["SEARXNG_SECRET"], "{{secret:searxng}}")
        self.assertEqual(searxng["env_defaults"]["SEARXNG_LIMITER"], "false")
        self.assertIn("open-webui", searxng["hardware_notes"])
        self.assertIn({"subpath": "etc-searxng", "container": "/etc/searxng"}, searxng["adapters"]["tier3_docker"]["mounts"])

        vikunja = validate_profile(_load_raw("vikunja"))
        self.assertEqual(vikunja["env_defaults"]["VIKUNJA_SERVICE_JWTSECRET"], "{{secret:vikunja-jwt}}")
        self.assertEqual(vikunja["env_defaults"]["VIKUNJA_DATABASE_TYPE"], "sqlite")
        self.assertEqual(vikunja["env_defaults"]["VIKUNJA_SERVICE_ENABLEREGISTRATION"], "false")
        self.assertIn("3456", vikunja["adapters"]["tier2_debian"]["start_cmd"])

        radicale = validate_profile(_load_raw("radicale"))
        self.assertEqual(radicale["adapters"]["tier2_debian"]["apt"], ["radicale", "apache2-utils"])
        self.assertIn("5232", radicale["adapters"]["tier2_debian"]["start_cmd"])

        miniflux = validate_profile(_load_raw("miniflux"))
        self.assertEqual(miniflux["depends_on_health"], ["postgres-db"])
        self.assertEqual(miniflux["env_defaults"]["ADMIN_PASSWORD"], "{{secret:miniflux}}")
        self.assertIn("postgres-db", miniflux["hardware_notes"])
        self.assertIn("8088", miniflux["adapters"]["tier2_debian"]["start_cmd"])

        actual = validate_profile(_load_raw("actual-budget"))
        self.assertIn("HTTPS", actual["hardware_notes"])
        self.assertIn("WebCrypto", actual["hardware_notes"])
        self.assertIn("SharedArrayBuffer", actual["hardware_notes"])

        mealie = validate_profile(_load_raw("mealie"))
        self.assertGreaterEqual(mealie["min_ram_mb"], 384)
        self.assertEqual(mealie["env_defaults"]["ALLOW_SIGNUP"], "false")
        self.assertEqual(mealie["env_defaults"]["DB_ENGINE"], "sqlite")

        nocodb = validate_profile(_load_raw("nocodb"))
        self.assertGreaterEqual(nocodb["min_ram_mb"], 512)
        self.assertEqual(nocodb["depends_on_health"], ["postgres-db"])
        self.assertEqual(nocodb["env_defaults"]["NC_AUTH_JWT_SECRET"], "{{secret:nocodb-jwt}}")
        self.assertIn("postgres-db", nocodb["hardware_notes"])

        obs = validate_profile(_load_raw("obsidian-livesync"))
        self.assertEqual(obs["env_defaults"]["COUCHDB_USER"], "phonecluster")
        self.assertEqual(obs["env_defaults"]["COUCHDB_PASSWORD"], "{{secret:obsidian-livesync}}")
        self.assertEqual(obs["adapters"]["tier3_docker"]["install_script"], "scripts/apps/obsidian_livesync_init.sh")
        self.assertEqual(obs["adapters"]["tier3_docker"]["mounts"][0], {"subpath": "launcher", "container": "/opt/phonecluster"})

    def test_zero_exposed_port_collisions_across_full_catalog(self) -> None:
        seen: dict[tuple[str, int], str] = {}
        for path in sorted(APPS_DIR.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            clean = validate_profile(raw)
            if clean["type"] != "app":
                continue
            for port in clean["ports"]:
                ex = int(port.get("expose") or port["internal"])
                self.assertNotIn(ex, RESERVED_CORE_PORTS, f"{path.name} uses reserved port {ex}")
                key = (port["proto"], ex)
                self.assertNotIn(key, seen, f"Port collision {key} between {seen.get(key)} and {path.name}")
                seen[key] = clean["name"]


class TestObsidianLivesyncInitScript(unittest.TestCase):
    def test_script_is_posix_executable_and_safe(self) -> None:
        self.assertTrue(OBSIDIAN_INIT_SCRIPT.is_file())
        self.assertTrue(is_code_only_relpath("scripts/apps/obsidian_livesync_init.sh"))
        mode = stat.S_IMODE(OBSIDIAN_INIT_SCRIPT.stat().st_mode)
        self.assertEqual(mode & 0o755, 0o755)
        self.assertEqual(mode & 0o022, 0)

        src = OBSIDIAN_INIT_SCRIPT.read_text(encoding="utf-8")
        self.assertTrue(src.startswith("#!/bin/sh\n"))
        self.assertNotRegex(src, r"curl\b[^\n]*\|\s*(?:ba)?sh\b")
        self.assertNotRegex(src, r"curl\b[^\n]*\|\s*tar\b")
        self.assertNotIn("[[", src)

        chk = subprocess.run(["sh", "-n", str(OBSIDIAN_INIT_SCRIPT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(chk.returncode, 0, chk.stderr)

    def test_write_only_generates_single_node_and_obsidian_cors_ini(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            local_d = Path(td) / "local.d"
            res = subprocess.run(
                [str(OBSIDIAN_INIT_SCRIPT), "--write-only", str(local_d)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            ini_file = local_d / "obsidian-livesync.ini"
            self.assertTrue(ini_file.is_file())
            ini_text = ini_file.read_text(encoding="utf-8")
            self.assertIn("[couchdb]", ini_text)
            self.assertIn("single_node = true", ini_text)
            self.assertIn("[chttpd]", ini_text)
            self.assertIn("enable_cors = true", ini_text)
            self.assertIn("[cors]", ini_text)
            self.assertIn("app://obsidian.md,capacitor://localhost,http://localhost", ini_text)
            self.assertIn("GET, PUT, POST, HEAD, DELETE", ini_text)

    def test_start_refuses_missing_or_unresolved_password(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for bad_pw in ("", "{{secret:obsidian-livesync}}"):
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "COUCHDB_PASSWORD": bad_pw}
                res = subprocess.run(
                    [str(OBSIDIAN_INIT_SCRIPT), "start", td, "true"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(res.returncode, 1, bad_pw)
                self.assertIn("COUCHDB_PASSWORD", res.stderr)


if __name__ == "__main__":
    unittest.main()
