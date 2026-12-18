"""Modded Minecraft, Mindustry and OpenTTD profiles and the game-night stack."""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

REPO = Path(__file__).resolve().parents[1]
APPS = REPO / "apps"
MINECRAFT = ("minecraft-fabric", "minecraft-neoforge", "minecraft-modrinth-pack")
GAMES = MINECRAFT + ("mindustry", "openttd")


def _raw(name: str) -> dict:
    return json.loads((APPS / f"{name}.json").read_text(encoding="utf-8"))


class TestGameProfiles(unittest.TestCase):
    def test_hardened_pinned_and_valid(self) -> None:
        for name in GAMES:
            with self.subTest(name):
                raw = _raw(name)
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                clean = validate_profile(raw)
                self.assertEqual(clean["category"], "gaming")
                self.assertIn("arm64", clean["arches"])
                self.assertTrue(analyze_profile_security(raw)["valid"])
                dk = clean["adapters"]["tier3_docker"]
                self.assertEqual(dk["cap_drop"], ["ALL"])
                self.assertTrue(dk["no_new_privileges"])
                self.assertTrue(dk["run_as_worker_user"])  # the worker owns the data folder; no root, no chown
                tag = dk["image"].rsplit(":", 1)[1]
                self.assertNotIn(tag, {"latest", "stable", "java21"})
                self.assertRegex(tag, r"\d")
                for m in dk["mounts"]:
                    self.assertNotIn("host", m)

    def test_minecraft_eula_memory_and_generated_rcon(self) -> None:
        image = None
        for name in MINECRAFT:
            with self.subTest(name):
                prof = validate_profile(_raw(name))
                env = prof["env_defaults"]
                self.assertEqual(env["EULA"], "TRUE")
                # heap follows the container's memory cap (max_ram_mb), never a fixed -Xmx
                self.assertEqual(env["MEMORY"], "")
                self.assertIn("-XX:MaxRAMPercentage=75", env["JVM_XX_OPTS"])
                self.assertEqual(env["ENABLE_RCON"], "true")
                self.assertTrue(SECRET_REF_RE.fullmatch(env["RCON_PASSWORD"]), env["RCON_PASSWORD"])
                self.assertEqual(env["RCON_PASSWORD"], "{{secret:%s-rcon}}" % name)
                # RCON is not published: only the game port is
                self.assertEqual([p["internal"] for p in prof["ports"]], [25565])
                image = image or prof["adapters"]["tier3_docker"]["image"]
                self.assertEqual(prof["adapters"]["tier3_docker"]["image"], image)  # one pinned itzg image
        self.assertTrue(image.startswith("itzg/minecraft-server:"))
        types = {n: validate_profile(_raw(n))["adapters"]["tier3_docker"]["env"]["TYPE"] for n in MINECRAFT}
        self.assertEqual(types, {"minecraft-fabric": "FABRIC", "minecraft-neoforge": "NEOFORGE", "minecraft-modrinth-pack": "MODRINTH"})
        self.assertIn("MODRINTH_MODPACK", _raw("minecraft-modrinth-pack")["env_defaults"])

    def test_ram_notes_are_honest(self) -> None:
        fabric, neo = validate_profile(_raw("minecraft-fabric")), validate_profile(_raw("minecraft-neoforge"))
        self.assertLessEqual(fabric["max_ram_mb"], 4096)
        self.assertGreater(neo["min_ram_mb"], fabric["min_ram_mb"])
        self.assertIn("6-8 GB", fabric["hardware_notes"])
        self.assertIn("12 GB", neo["hardware_notes"])
        self.assertIn("Forge packs do not", _raw("minecraft-modrinth-pack")["hardware_notes"])

    def test_ports_do_not_collide_with_the_catalog(self) -> None:
        seen: dict[tuple[str, int], str] = {}
        for path in sorted(APPS.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw.get("type") == "stack":
                continue
            for p in raw.get("ports") or []:
                key = (p.get("proto", "tcp"), p.get("expose") or p.get("internal"))
                if raw["name"] in GAMES:
                    self.assertNotIn(key, seen, f"{raw['name']} {key} also used by {seen.get(key)}")
                seen.setdefault(key, raw["name"])

    def test_game_night_stack(self) -> None:
        cat = AppCatalog()
        stack = cat.get_profile("game-night-stack")
        self.assertEqual([s["app"] for s in stack["services"]], ["minecraft-fabric", "mindustry", "openttd"])
        for svc in stack["services"]:
            cat.get_profile(svc["app"])
        self.assertLessEqual(len(_raw("game-night-stack")["hardware_notes"]), 240)

    def test_container_checks_cover_every_game(self) -> None:
        import tests.container_apps as ca

        for name in GAMES:
            self.assertIn(name, ca.SPECS)


class TestMindustryLauncher(unittest.TestCase):
    SCRIPT = REPO / "scripts" / "apps" / "mindustry_start.sh"

    def test_profile_pins_the_same_release_and_checksum(self) -> None:
        env = _raw("mindustry")["env_defaults"]
        text = self.SCRIPT.read_text(encoding="utf-8")
        self.assertIn(f'VERSION="${{MINDUSTRY_VERSION:-{env["MINDUSTRY_VERSION"]}}}"', text)
        self.assertIn(f'SHA256="${{MINDUSTRY_SHA256:-{env["MINDUSTRY_SHA256"]}}}"', text)
        self.assertIn("sha256sum -c", text)
        self.assertIn("--proto '=https'", text)
        self.assertEqual(_raw("mindustry")["adapters"]["tier3_docker"]["image"].split(":")[0], "eclipse-temurin")

    def test_refuses_bad_version_or_checksum_before_any_download(self) -> None:
        cases = {"MINDUSTRY_VERSION": "v1;rm -rf /", "MINDUSTRY_SHA256": "abc"}
        for key, value in cases.items():
            with self.subTest(key):
                res = subprocess.run(["sh", str(self.SCRIPT)], env={"PATH": "/usr/bin:/bin", key: value, "MINDUSTRY_DATA": "/nonexistent"},
                                     capture_output=True, text=True, timeout=30)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(key, res.stderr)


if __name__ == "__main__":
    unittest.main()


class TestEmulators(unittest.TestCase):
    EMULATORS = ("rpcs3", "pcsx2", "dolphin", "ppsspp", "duckstation", "retroarch", "xemu", "melonds", "azahar",
                 "flycast", "mame", "scummvm")

    def test_gamepads_are_on_and_logins_generated(self) -> None:
        import json
        from pathlib import Path

        from phonecluster.apps import validate_profile

        apps = Path(__file__).resolve().parent.parent / "apps"
        for name in self.EMULATORS:
            with self.subTest(name):
                prof = validate_profile(json.loads((apps / f"{name}.json").read_text(encoding="utf-8")))
                env = prof["env_defaults"]
                self.assertNotIn("NO_GAMEPAD", env, "an emulator without controllers is no use")
                self.assertEqual(env["PASSWORD"], "{{secret:%s}}" % name)
                self.assertTrue(prof["thermal_pausable"])
                self.assertEqual(prof["category"], "gaming")
