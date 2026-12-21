"""The fifth December batch: 7 apps and 3 stacks (databases, notes, home, media, smart home, retro, office)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

APPS = Path(__file__).resolve().parents[1] / "apps"

# app -> (category, env keys that must be generated secrets; empty: the admin is made on first visit, or no login)
NEW_APPS: dict[str, tuple[str, tuple[str, ...]]] = {
    "mongo-express": ("databases", ("ME_CONFIG_BASICAUTH_PASSWORD", "ME_CONFIG_MONGODB_ADMINPASSWORD",
                                    "ME_CONFIG_SITE_COOKIESECRET", "ME_CONFIG_SITE_SESSIONSECRET")),
    "otterwiki": ("notes", ()),
    "traccar": ("home", ()),
    "lyrion-music-server": ("media", ()),
    "evcc": ("smarthome", ()),
    "romm": ("retro", ("DB_PASSWD", "ROMM_AUTH_SECRET_KEY")),
    "bentopdf": ("office", ()),
}
NEW_STACKS = {
    "mongodb-admin-stack": ("databases", ["mongodb", "mongo-express"]),
    "retro-library-stack": ("retro", ["mariadb-db", "romm"]),
    "smart-home-radios-stack": ("smarthome", ["mosquitto", "zigbee2mqtt", "zwave-js-ui"]),
}
# Root images whose start scripts switch users themselves keep the LinuxServer list (as the browser apps do)
LSIO_KEPT = {"CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "SETGID", "SETUID"}
KEEPS_CAPS = {"lyrion-music-server": LSIO_KEPT, "romm": LSIO_KEPT}
IMAGE_USER = {"bentopdf"}  # stateless: runs as the image's own unprivileged nginx user
ALL_CAPS = {"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE",
            "NET_RAW", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}
LAN = ["127.0.0.1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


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
                dk = prof["adapters"]["tier3_docker"]
                tag = dk["image"].rsplit(":", 1)[1]
                self.assertRegex(tag, r"^v?\d+(\.\d+)+(-[a-z0-9]+)*$", "an exact release the updater can follow")
                self.assertTrue(dk["no_new_privileges"])
                self.assertFalse(dk.get("cap_add"))
                kept = set() if dk["cap_drop"] == ["ALL"] else ALL_CAPS - set(dk["cap_drop"])
                self.assertEqual(kept, KEEPS_CAPS.get(name, set()))
                if name not in KEEPS_CAPS and name not in IMAGE_USER:
                    self.assertTrue(dk["run_as_worker_user"])
                for p in prof["ports"]:
                    self.assertEqual(p["allow_from"], LAN)
                env = prof["env_defaults"]
                for key in secret_keys:
                    self.assertTrue(SECRET_REF_RE.fullmatch(env[key]), f"{name}.{key} must be generated")
                for key, value in env.items():
                    if any(w in key.upper() for w in ("PASS", "SECRET", "TOKEN", "_KEY")):
                        self.assertTrue(SECRET_REF_RE.fullmatch(value), f"{name}.{key} looks like a secret")

    def test_open_apps_say_how_they_are_protected(self) -> None:
        for name, (_cat, secret_keys) in NEW_APPS.items():
            raw = _raw(name)
            if not secret_keys or raw.get("require_cluster_login"):
                with self.subTest(name):
                    notes = raw["hardware_notes"].lower()
                    self.assertTrue(any(w in notes for w in ("first visit", "first account", "password", "no login")), notes)

    def test_arches(self) -> None:
        for name in NEW_APPS:
            self.assertEqual(validate_profile(_raw(name))["arches"], ["arm64", "amd64"], name)

    def test_apps_share_their_database_login(self) -> None:
        mongo, express = _raw("mongodb")["env_defaults"], _raw("mongo-express")["env_defaults"]
        self.assertEqual(express["ME_CONFIG_MONGODB_ADMINUSERNAME"], mongo["MONGO_INITDB_ROOT_USERNAME"])
        self.assertEqual(express["ME_CONFIG_MONGODB_ADMINPASSWORD"], mongo["MONGO_INITDB_ROOT_PASSWORD"])
        self.assertEqual(express["ME_CONFIG_MONGODB_PORT"], str(_raw("mongodb")["ports"][0]["expose"]))
        maria, romm = _raw("mariadb-db")["env_defaults"], _raw("romm")["env_defaults"]
        self.assertEqual((romm["DB_USER"], romm["DB_PASSWD"], romm["DB_NAME"]),
                         (maria["MARIADB_USER"], maria["MARIADB_PASSWORD"], maria["MARIADB_DATABASE"]))

    def test_otterwiki_is_closed_until_the_admin_approves(self) -> None:
        env = _raw("otterwiki")["env_defaults"]
        for key in ("READ_ACCESS", "WRITE_ACCESS", "ATTACHMENT_ACCESS"):
            self.assertEqual(env[key], "APPROVED", key)
        self.assertEqual(env["AUTO_APPROVAL"], "False")

    def test_lyrion_players_find_its_web_port(self) -> None:
        raw = _raw("lyrion-music-server")
        web = next(p for p in raw["ports"] if p["internal"] == int(raw["env_defaults"]["HTTP_PORT"]))
        self.assertEqual(web["internal"], web["expose"], "players stream from the port the server reports")
        self.assertEqual({(p["proto"], p["expose"]) for p in raw["ports"] if p["internal"] == 3483},
                         {("tcp", 3483), ("udp", 3483)})
        music = next(m for m in raw["adapters"]["tier3_docker"]["mounts"] if m["container"] == "/music")
        self.assertTrue(music.get("read_only"))

    def test_stacks(self) -> None:
        cat = AppCatalog()
        for name, (category, members) in NEW_STACKS.items():
            with self.subTest(name):
                stack = cat.get_profile(name)
                self.assertEqual(stack["category"], category)
                self.assertEqual([s["app"] for s in stack["services"]], members)
                for m in members:
                    cat.get_profile(m)
                self.assertLessEqual(len(_raw(name)["hardware_notes"]), 240)

    def test_every_new_app_has_container_checks(self) -> None:
        import tests.container_apps as ca

        for name in NEW_APPS:
            self.assertIn(name, ca.SPECS)
            self.assertIsNotNone(ca.SPECS[name].check, name)
        self.assertEqual(ca.SPECS["mongo-express"].needs, "mongodb")
        self.assertEqual(ca.SPECS["romm"].needs, "mariadb-db")


if __name__ == "__main__":
    unittest.main()
