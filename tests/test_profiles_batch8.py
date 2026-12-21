"""The eighth December batch: Jotty notes, the ArangoDB database and eight templates."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

APPS = Path(__file__).resolve().parents[1] / "apps"
LAN = ["127.0.0.1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

# app -> (category, env keys that must be generated secrets; empty: protected by the cluster login)
NEW_APPS: dict[str, tuple[str, tuple[str, ...]]] = {
    "jotty": ("notes", ()),
    "arangodb": ("databases", ("ARANGODB_DEFAULT_ROOT_PASSWORD",)),
}
NEW_STACKS = {
    "sso-gate-stack": ("network", ["lldap", "pocket-id", "tinyauth"]),
    "dev-toolbox-stack": ("dev", ["it-tools", "cyberchef-offline", "omni-tools", "kroki"]),
    "study-desk-stack": ("notes", ["kiwix-offline-wiki", "trilium", "libretranslate", "languagetool"]),
    "video-archive-stack": ("media", ["pinchflat", "metube", "jellyfin"]),
    "sensor-dashboard-stack": ("smarthome", ["mosquitto", "nodered-plc-lab", "influxdb", "grafana"]),
    "status-page-stack": ("monitoring", ["gatus", "healthchecks", "ntfy-alerts"]),
    "home-cameras-stack": ("smarthome", ["mediamtx-cam-hub", "homeassistant", "ntfy-alerts"]),
    "nosql-lab-stack": ("databases", ["mongodb", "mongo-express", "arangodb", "memgraph"]),
}


def _raw(name: str) -> dict:
    return json.loads((APPS / f"{name}.json").read_text(encoding="utf-8"))


class TestNewApps(unittest.TestCase):
    def test_valid_hardened_and_pinned(self) -> None:
        for name, (category, secret_keys) in NEW_APPS.items():
            with self.subTest(name):
                raw = _raw(name)
                self.assertEqual(raw["category"], category)
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                prof = validate_profile(raw)
                self.assertTrue(analyze_profile_security(raw)["valid"])
                self.assertEqual(prof["arches"], ["arm64", "amd64"])
                dk = prof["adapters"]["tier3_docker"]
                self.assertRegex(dk["image"].rsplit(":", 1)[1], r"^v?\d+(\.\d+)+$")
                self.assertTrue(dk["no_new_privileges"])
                self.assertEqual(dk["cap_drop"], ["ALL"])
                self.assertFalse(dk.get("cap_add"))
                self.assertTrue(dk["run_as_worker_user"])
                for p in prof["ports"]:
                    self.assertEqual(p["allow_from"], LAN)
                env = prof["env_defaults"]
                for key in secret_keys:
                    self.assertTrue(SECRET_REF_RE.fullmatch(env[key]), f"{name}.{key} must be generated")
                for key, value in env.items():
                    if any(w in key.upper() for w in ("PASS", "SECRET", "TOKEN", "_KEY")):
                        self.assertTrue(SECRET_REF_RE.fullmatch(value), f"{name}.{key} looks like a secret")

    def test_jotty_setup_page_stays_behind_the_cluster_login(self) -> None:
        # The first visitor creates the admin account, so nobody else may reach the page before that
        raw = _raw("jotty")
        self.assertIs(raw["require_cluster_login"], True)
        self.assertIn("cluster login", raw["hardware_notes"])

    def test_jotty_keeps_its_cache_and_skips_the_github_update_check(self) -> None:
        raw = _raw("jotty")
        mounts = {m["container"] for m in raw["adapters"]["tier3_docker"]["mounts"]}
        self.assertEqual(mounts, {"/app/data", "/app/config", "/app/.next/cache"})
        self.assertEqual(raw["env_defaults"]["STOP_CHECK_UPDATES"], "yes")  # the cluster's updater bumps the pin

    def test_arangodb_sets_root_password_without_the_image_init_step(self) -> None:
        # The image's init step starts a second server on a relative "arangod" folder in "/", which the worker user
        # cannot create; arangod sets root's password from ARANGODB_DEFAULT_ROOT_PASSWORD on its own instead.
        env = _raw("arangodb")["env_defaults"]
        self.assertEqual(env["SKIP_DATABASE_INIT"], "1")
        self.assertNotIn("ARANGO_ROOT_PASSWORD", env)  # only read by the skipped init step
        self.assertTrue(SECRET_REF_RE.fullmatch(env["ARANGODB_DEFAULT_ROOT_PASSWORD"]))

    def test_arangodb_is_sized_to_its_limits(self) -> None:
        raw = _raw("arangodb")
        env = raw["env_defaults"]
        mem = env["ARANGODB_OVERRIDE_DETECTED_TOTAL_MEMORY"]
        self.assertRegex(mem, r"^\d+G$")
        self.assertLessEqual(int(mem[:-1]) * 1000, raw["max_ram_mb"])
        self.assertEqual(int(env["ARANGODB_OVERRIDE_DETECTED_NUMBER_OF_CORES"]), int(raw["max_cpus"]))

    def test_every_new_app_has_container_checks(self) -> None:
        import tests.container_apps as ca

        for name in NEW_APPS:
            self.assertIn(name, ca.SPECS)
            self.assertIsNotNone(ca.SPECS[name].check, name)


class TestTemplates(unittest.TestCase):
    def test_new_templates(self) -> None:
        cat = AppCatalog()
        for name, (category, members) in NEW_STACKS.items():
            with self.subTest(name):
                raw = _raw(name)
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                self.assertTrue(analyze_profile_security(raw)["valid"])
                stack = cat.get_profile(name)
                self.assertEqual(stack["category"], category)
                self.assertEqual([s["app"] for s in stack["services"]], members)
                for member in members:
                    cat.get_profile(member)

    def test_nosql_lab_admin_ui_reaches_the_database(self) -> None:
        # Mongo Express finds MongoDB by its .cluster name and shares its generated password
        env = _raw("mongo-express")["env_defaults"]
        mongodb = _raw("mongodb")
        self.assertEqual(env["ME_CONFIG_MONGODB_SERVER"], "mongodb.cluster")
        self.assertEqual(int(env["ME_CONFIG_MONGODB_PORT"]), mongodb["ports"][0]["expose"])
        self.assertEqual(env["ME_CONFIG_MONGODB_ADMINPASSWORD"], "{{secret:mongodb}}")

    def test_study_desk_says_kiwix_needs_a_zim_file(self) -> None:
        self.assertIn(".zim", _raw("study-desk-stack")["hardware_notes"])


if __name__ == "__main__":
    unittest.main()
