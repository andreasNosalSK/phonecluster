"""Fourth December batch: 24 new hardened app profiles (22 ARM64+AMD64 + 2 SteamCMD) and 6 stacks."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

APPS = Path(__file__).resolve().parents[1] / "apps"

# app -> env keys that must be generated secrets (empty: no login by design, or setup happens on first visit)
NEW_APPS: dict[str, tuple[str, ...]] = {
    "valkey": ("VALKEY_PASSWORD",),
    "memcached": (),
    "alertmanager": (),
    "blackbox-exporter": (),
    "pushgateway": (),
    "gatus": (),
    "verdaccio": (),
    "pypiserver": (),
    "kroki": (),
    "etcd": (),
    "seaweedfs": (),
    "kopia": ("KOPIA_PASSWORD", "KOPIA_SERVER_PASSWORD"),
    "gokapi": (),
    "convertx": ("JWT_SECRET",),
    "omni-tools": (),
    "bazarr": (),
    "pdfding": ("SECRET_KEY",),
    "lubelogger": (),
    "hedgedoc": ("CMD_SESSION_SECRET",),
    "typesense": ("TYPESENSE_API_KEY",),
    "weaviate": ("AUTHENTICATION_APIKEY_ALLOWED_KEYS",),
    "mqttx-web": (),
    "steam-tf2": (),
    "steam-l4d2": (),
}

NEW_STACKS = {
    "prometheus-alerting-stack": ["prometheus", "alertmanager", "blackbox-exporter", "pushgateway", "grafana"],
    "dev-registries-stack": ["docker-registry", "verdaccio", "pypiserver", "seaweedfs"],
    "ai-search-stack": ["ollama", "typesense", "weaviate", "open-webui"],
    "maker-iot-stack": ["mosquitto", "mqttx-web", "nodered-plc-lab", "esphome-builder"],
    "file-tools-stack": ["convertx", "omni-tools", "gokapi", "pdfding"],
    "homelab-backup-stack": ["kopia", "seaweedfs", "syncthing"],
}

# Root images that must manage their own processes/ports: exact minimal capabilities each keeps
KEEPS_CAPS: dict[str, set[str]] = {
    "bazarr": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"},
    "omni-tools": {"DAC_OVERRIDE", "CHOWN", "SETUID", "SETGID", "NET_BIND_SERVICE"},
}
ALL_CAPS = {
    "AUDIT_WRITE",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "MKNOD",
    "NET_BIND_SERVICE",
    "NET_RAW",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
}


def _raw(name: str) -> dict:
    return json.loads((APPS / f"{name}.json").read_text(encoding="utf-8"))


class TestExtraProfiles(unittest.TestCase):
    def test_valid_hardened_and_pinned(self) -> None:
        for name, secret_keys in NEW_APPS.items():
            with self.subTest(name):
                raw = _raw(name)
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                prof = validate_profile(raw)
                self.assertTrue(analyze_profile_security(raw)["valid"])
                dk = prof["adapters"]["tier3_docker"]
                ref = dk["image"].split("@sha256:", 1)[1] if "@sha256:" in dk["image"] else dk["image"].rsplit(":", 1)[1]
                self.assertRegex(ref, r"\d")
                self.assertNotIn(ref, {"latest", "stable"})
                self.assertTrue(dk["no_new_privileges"])
                self.assertFalse(dk.get("cap_add"), f"{name} should drop unneeded caps instead of cap_add")
                kept = set() if dk["cap_drop"] == ["ALL"] else ALL_CAPS - set(dk["cap_drop"])
                self.assertEqual(kept, KEEPS_CAPS.get(name, set()))
                if name not in KEEPS_CAPS:
                    self.assertTrue(dk.get("run_as_worker_user"), f"{name} should run_as_worker_user")
                for m in dk["mounts"]:
                    self.assertNotIn("host", m)
                env = prof["env_defaults"]
                for key in secret_keys:
                    self.assertTrue(SECRET_REF_RE.fullmatch(env[key]), f"{name}.{key} must be generated")
                for key, value in env.items():
                    if key.endswith(("_PATH", "_ENABLED", "_USERS", "_USERNAME")):
                        continue
                    if any(w in key for w in ("PASS", "SECRET", "TOKEN", "API_KEY", "APIKEY", "_KEY")):
                        self.assertTrue(SECRET_REF_RE.fullmatch(value), f"{name}.{key} looks like a secret")

    def test_arches_and_steamcmd_guards(self) -> None:
        for name in NEW_APPS:
            arches = validate_profile(_raw(name))["arches"]
            if name.startswith("steam-"):
                self.assertEqual(arches, ["amd64"], "SteamCMD game servers are x86-only")
                self.assertEqual(
                    _raw(name)["adapters"]["tier3_docker"]["install_script"],
                    "scripts/apps/steamcmd_server.sh",
                )
                self.assertNotIn("password", _raw(name)["env_defaults"]["STEAM_SERVER_ARGS"].lower())
            else:
                self.assertIn("arm64", arches, name)
                self.assertIn("amd64", arches, name)

    def test_open_apps_document_protection(self) -> None:
        for name, secret_keys in NEW_APPS.items():
            if not secret_keys:
                with self.subTest(name):
                    notes = _raw(name)["hardware_notes"].lower()
                    self.assertTrue(
                        any(
                            w in notes
                            for w in (
                                "allow-from",
                                "first visit",
                                "first visitor",
                                "public",
                                "sign-in",
                                "password",
                                "setup wizard",
                                "setup page",
                                "no login and no data",
                                "claims",
                                "lan only",
                            )
                        ),
                        notes,
                    )

    def test_published_ports_are_globally_unique(self) -> None:
        seen: dict[tuple[str, int], str] = {}
        reserved = {8080, 8765, 8766, 8767, 8888, 9443}
        for path in sorted(APPS.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw.get("type") == "stack":
                continue
            for p in raw.get("ports") or []:
                expose = int(p.get("expose") or p["internal"])
                key = (p.get("proto", "tcp"), expose)
                self.assertNotIn(key, seen, f"{raw['name']} {key} also used by {seen.get(key)}")
                if raw["name"] in NEW_APPS:
                    self.assertNotIn(expose, reserved, f"{raw['name']} uses reserved port {expose}")
                seen[key] = raw["name"]

    def test_stacks(self) -> None:
        cat = AppCatalog()
        for name, members in NEW_STACKS.items():
            with self.subTest(name):
                stack = cat.get_profile(name)
                self.assertEqual([s["app"] for s in stack["services"]], members)
                for m in members:
                    cat.get_profile(m)
                self.assertLessEqual(len(_raw(name)["hardware_notes"]), 240)

    def test_every_new_app_has_container_checks(self) -> None:
        import tests.container_apps as ca

        for name in NEW_APPS:
            self.assertIn(name, ca.SPECS)
            self.assertIsNotNone(ca.SPECS[name].check, name)


GAMING_APPS: dict[str, tuple[str, ...]] = {
    "steam-cs2": (),
    "steam-black-mesa": (),
    "steam-dst": (),
    "steam-scp-sl": (),
    "steam-project-zomboid": (),
    "steam-7dtd": (),
    "steam-necesse": (),
    "steam-css": (),
    "steam-hl2dm": (),
    "steam-nmrih": (),
    "minecraft-purpur": ("RCON_PASSWORD",),
    "mc-router": (),
    "emulatorjs": (),
    "rcon-web": ("RWA_PASSWORD",),
    "teeworlds": ("TW_RCON_PASSWORD",),
    "teamspeak": (),
}

GAMING_STACKS = {
    "source-lan-party-stack": ["steam-cs2", "steam-tf2", "steam-gmod", "steam-black-mesa", "mumble-server"],
    "coop-survival-stack": ["steam-dst", "steam-valheim", "steam-project-zomboid", "steam-necesse", "mumble-server"],
    "zombie-coop-stack": ["steam-l4d2", "steam-7dtd", "steam-nmrih", "mumble-server"],
    "retro-party-stack": ["emulatorjs", "terraria-tshock", "openttd", "mumble-server"],
}

GAMING_AMD64_ONLY = {
    "rcon-web",
    "teeworlds",
    "teamspeak",
} | {k for k in GAMING_APPS if k.startswith("steam-")}

GAMING_KEEPS_CAPS: dict[str, set[str]] = {
    "emulatorjs": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL", "NET_BIND_SERVICE"},
}


class TestGamingFavoritesPack(unittest.TestCase):
    def test_valid_hardened_pinned_and_arches(self) -> None:
        for name, secret_keys in GAMING_APPS.items():
            with self.subTest(name):
                raw = _raw(name)
                self.assertEqual(raw["category"], "gaming")
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                prof = validate_profile(raw)
                self.assertTrue(analyze_profile_security(raw)["valid"])
                dk = prof["adapters"]["tier3_docker"]
                ref = dk["image"].split("@sha256:", 1)[1] if "@sha256:" in dk["image"] else dk["image"].rsplit(":", 1)[1]
                self.assertRegex(ref, r"\d")
                self.assertNotIn(ref, {"latest", "stable"})
                self.assertTrue(dk["no_new_privileges"])
                self.assertFalse(dk.get("cap_add"))
                kept = set() if dk["cap_drop"] == ["ALL"] else ALL_CAPS - set(dk["cap_drop"])
                self.assertEqual(kept, GAMING_KEEPS_CAPS.get(name, set()))
                if name not in GAMING_KEEPS_CAPS:
                    self.assertTrue(dk.get("run_as_worker_user"), name)
                for m in dk["mounts"]:
                    self.assertNotIn("host", m)
                env = prof["env_defaults"]
                for key in secret_keys:
                    self.assertTrue(SECRET_REF_RE.fullmatch(env[key]), f"{name}.{key} must be generated")
                for key, value in env.items():
                    if key.endswith(("_PATH", "_ENABLED", "_USERS", "_USERNAME")):
                        continue
                    if any(w in key for w in ("PASS", "SECRET", "TOKEN", "API_KEY", "APIKEY", "_KEY")):
                        self.assertTrue(SECRET_REF_RE.fullmatch(value), f"{name}.{key} looks like a secret")
                arches = prof["arches"]
                if name in GAMING_AMD64_ONLY:
                    self.assertEqual(arches, ["amd64"], name)
                else:
                    self.assertIn("arm64", arches, name)
                    self.assertIn("amd64", arches, name)
                if name.startswith("steam-"):
                    self.assertEqual(dk["install_script"], "scripts/apps/steamcmd_server.sh")
                    self.assertRegex(env["STEAM_APP_ID"], r"^\d{1,10}$")
                    self.assertRegex(env["STEAM_SERVER_BIN"], r"^[A-Za-z0-9._/-]+$")
                    self.assertFalse(env["STEAM_SERVER_BIN"].startswith("/"))
                    self.assertNotIn("..", env["STEAM_SERVER_BIN"])
                    self.assertNotIn("password", env["STEAM_SERVER_ARGS"].lower())
                    for bad_ch in (";", "&", "|", "`", "$", "<", ">", "\\"):
                        self.assertNotIn(bad_ch, env["STEAM_SERVER_ARGS"])

    def test_gaming_stacks_and_container_specs(self) -> None:
        import tests.container_apps as ca

        cat = AppCatalog()
        for name, members in GAMING_STACKS.items():
            with self.subTest(name):
                stack = cat.get_profile(name)
                self.assertEqual([s["app"] for s in stack["services"]], members)
                for m in members:
                    cat.get_profile(m)
                self.assertLessEqual(len(_raw(name)["hardware_notes"]), 240)
        for name in GAMING_APPS:
            self.assertIn(name, ca.SPECS)
            self.assertIsNotNone(ca.SPECS[name].check, name)


if __name__ == "__main__":
    unittest.main()
