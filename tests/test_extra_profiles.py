"""Fourth December batch: 24 new hardened app profiles (22 ARM64+AMD64 + 2 SteamCMD) and 6 stacks."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

REPO = Path(__file__).resolve().parents[1]
APPS = REPO / "apps"
WINE_LAUNCHER = REPO / "scripts" / "apps" / "steamcmd_wine_server.sh"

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
    "prometheus-alerting-stack": ["alertmanager", "prometheus", "blackbox-exporter", "pushgateway", "grafana"],
    "dev-registries-stack": ["docker-registry", "verdaccio", "pypiserver", "seaweedfs"],
    "ai-search-stack": ["ollama", "typesense", "weaviate", "open-webui"],
    "maker-iot-stack": ["mosquitto", "mqttx-web", "nodered-plc-lab", "esphome-builder"],
    "file-tools-stack": ["convertx", "omni-tools", "gokapi", "pdfding"],
    "homelab-backup-stack": ["kopia", "seaweedfs", "syncthing"],
}

# Root images that must manage their own processes/ports: exact minimal capabilities each keeps
KEEPS_CAPS: dict[str, set[str]] = {
    "bazarr": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"},
    "hedgedoc": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"},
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
    "steam-project-zomboid": ("ZOMBOID_ADMIN_PASSWORD",),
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
                self.assertEqual(raw["category"], "retro" if name == "emulatorjs" else "gaming")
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


WINE_AND_COOP_APPS: dict[str, tuple[str, ...]] = {
    "steam-the-forest": ("FOREST_SERVER_PASSWORD", "FOREST_ADMIN_PASSWORD"),
    "steam-sons-of-the-forest": ("SOTF_SERVER_PASSWORD",),
    "steam-v-rising": (),
    "steam-enshrouded": (),
    "steam-sven-coop": (),
    "steam-kf2": (),
    "crafty-controller": (),
}

WINE_AND_COOP_STACKS = {
    "forest-survival-stack": ["steam-the-forest", "steam-sons-of-the-forest", "mumble-server"],
    "minecraft-hub-stack": ["crafty-controller", "minecraft-purpur", "mc-router", "rcon-web"],
}

WINE_APPS = {"steam-the-forest", "steam-sons-of-the-forest", "steam-v-rising", "steam-enshrouded"}
WINE_KEEPS_CAPS: dict[str, set[str]] = {
    "crafty-controller": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID"},
}


class TestWineGamingAndCraftyPack(unittest.TestCase):
    def test_valid_hardened_pinned_and_arches(self) -> None:
        for name, secret_keys in WINE_AND_COOP_APPS.items():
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
                self.assertEqual(kept, WINE_KEEPS_CAPS.get(name, set()))
                if name not in WINE_KEEPS_CAPS:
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
                if name == "crafty-controller":
                    self.assertIn("arm64", prof["arches"])
                    self.assertIn("amd64", prof["arches"])
                else:
                    self.assertEqual(prof["arches"], ["amd64"], name)
                    expected_script = (
                        "scripts/apps/steamcmd_wine_server.sh" if name in WINE_APPS else "scripts/apps/steamcmd_server.sh"
                    )
                    self.assertEqual(dk["install_script"], expected_script)
                    self.assertNotIn("password", env["STEAM_SERVER_ARGS"].lower())
                    if name in WINE_APPS:
                        self.assertTrue(env["STEAM_SERVER_BIN"].lower().endswith(".exe"))
                        self.assertIn("/tmp", dk.get("tmpfs") or [])

    def test_stacks_and_container_specs(self) -> None:
        import tests.container_apps as ca

        cat = AppCatalog()
        for name, members in WINE_AND_COOP_STACKS.items():
            with self.subTest(name):
                stack = cat.get_profile(name)
                self.assertEqual([s["app"] for s in stack["services"]], members)
                for m in members:
                    cat.get_profile(m)
                self.assertLessEqual(len(_raw(name)["hardware_notes"]), 240)
        for name in WINE_AND_COOP_APPS:
            self.assertIn(name, ca.SPECS)
            self.assertIsNotNone(ca.SPECS[name].check, name)


class TestSteamcmdWineLauncher(unittest.TestCase):
    def _run(self, **env: str) -> subprocess.CompletedProcess[str]:
        base = {
            "PATH": "/usr/bin:/bin",
            "STEAM_DATA": "/nonexistent",
            "STEAM_APP_ID": "556450",
            "STEAM_SERVER_BIN": "TheForestDedicatedServer.exe",
            "STEAM_SERVER_ARGS": "-batchmode -nographics -nosteamclient",
        }
        return subprocess.run(["sh", str(WINE_LAUNCHER)], env={**base, **env}, capture_output=True, text=True, timeout=180)

    def test_script_pins_checksum_and_uses_windows_wine_xvfb(self) -> None:
        env = _raw("steam-the-forest")["env_defaults"]
        text = WINE_LAUNCHER.read_text(encoding="utf-8")
        self.assertIn(f'SHA256="${{STEAMCMD_SHA256:-{env["STEAMCMD_SHA256"]}}}"', text)
        self.assertIn("sha256sum -c", text)
        self.assertIn("--proto '=https'", text)
        self.assertIn("+@sSteamCmdForcePlatformType windows", text)
        self.assertIn("+login anonymous", text)
        self.assertIn("xvfb-run", text)
        self.assertIn("wine", text)

    def test_refuses_bad_input_before_any_download(self) -> None:
        cases = {
            "STEAM_APP_ID": ("556450;id", "STEAM_APP_ID"),
            "STEAM_SERVER_BIN": ("not_a_windows_binary", ".exe"),
            "STEAM_SERVER_ARGS": ("-batchmode $(id)", "STEAM_SERVER_ARGS"),
            "STEAMCMD_SHA256": ("abc", "STEAMCMD_SHA256"),
            "STEAM_WINE_BOOTSTRAP": ("evil", "STEAM_WINE_BOOTSTRAP"),
        }
        for key, (value, needle) in cases.items():
            with self.subTest(key):
                res = self._run(**{key: value})
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(needle, res.stderr)

    def test_refuses_traversal_and_password_in_args(self) -> None:
        r1 = self._run(STEAM_SERVER_BIN="../../evil.exe")
        self.assertNotEqual(r1.returncode, 0)
        self.assertIn("STEAM_SERVER_BIN", r1.stderr)
        r2 = self._run(STEAM_SERVER_ARGS="-batchmode -serverpassword hunter2")
        self.assertNotEqual(r2.returncode, 0)
        self.assertIn("password", r2.stderr)

    def test_bootstraps_forest_and_sotf_configs_with_0600_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "bin"
            fake_bin.mkdir()
            # Stub tools so the script runs through bootstrap & stops right at fake wine exec
            for tool in ("curl", "tar", "wine", "xvfb-run"):
                stub = fake_bin / tool
                if tool == "xvfb-run":
                    stub.write_text("#!/bin/sh\necho STUB_XVFB_OK\nexit 0\n", encoding="utf-8")
                else:
                    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(stub, 0o755)

            # 1. The Forest bootstrap
            data_f = Path(td) / "forest"
            (data_f / "steamcmd").mkdir(parents=True)
            (data_f / "steamcmd" / "steamcmd.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(data_f / "steamcmd" / "steamcmd.sh", 0o755)
            (data_f / "server").mkdir(parents=True)
            (data_f / "server" / "TheForestDedicatedServer.exe").write_text("MZ", encoding="utf-8")

            res_f = self._run(
                PATH=f"{fake_bin}:/usr/bin:/bin",
                STEAM_DATA=str(data_f),
                STEAM_UPDATE="0",
                STEAM_WINE_BOOTSTRAP="the-forest",
                FOREST_SERVER_PASSWORD="deadbeef0123456789abcdef01234567",
                FOREST_ADMIN_PASSWORD="cafebabe0123456789abcdef01234567",
            )
            self.assertEqual(res_f.returncode, 0, res_f.stderr)
            self.assertIn("STUB_XVFB_OK", res_f.stdout)
            cfg_f = data_f / "config" / "config.cfg"
            self.assertTrue(cfg_f.is_file())
            self.assertEqual(stat.S_IMODE(cfg_f.stat().st_mode), 0o600)
            txt_f = cfg_f.read_text(encoding="utf-8")
            self.assertIn("serverSteamPort 8769", txt_f)
            self.assertIn("serverGamePort 27017", txt_f)
            self.assertIn("serverQueryPort 27018", txt_f)
            self.assertIn("serverPassword deadbeef0123456789abcdef01234567", txt_f)
            self.assertIn("serverPasswordAdmin cafebabe0123456789abcdef01234567", txt_f)

            # Operator edits must never be overwritten on restart
            cfg_f.write_text("serverName CustomOperatorName\n", encoding="utf-8")
            res_f2 = self._run(
                PATH=f"{fake_bin}:/usr/bin:/bin",
                STEAM_DATA=str(data_f),
                STEAM_UPDATE="0",
                STEAM_WINE_BOOTSTRAP="the-forest",
                FOREST_SERVER_PASSWORD="otherpassword",
            )
            self.assertEqual(res_f2.returncode, 0, res_f2.stderr)
            self.assertEqual(cfg_f.read_text(encoding="utf-8"), "serverName CustomOperatorName\n")

            # 2. Sons of the Forest bootstrap
            data_s = Path(td) / "sotf"
            (data_s / "steamcmd").mkdir(parents=True)
            (data_s / "steamcmd" / "steamcmd.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(data_s / "steamcmd" / "steamcmd.sh", 0o755)
            (data_s / "server").mkdir(parents=True)
            (data_s / "server" / "SonsOfTheForestDS.exe").write_text("MZ", encoding="utf-8")

            res_s = self._run(
                PATH=f"{fake_bin}:/usr/bin:/bin",
                STEAM_DATA=str(data_s),
                STEAM_APP_ID="2465200",
                STEAM_SERVER_BIN="SonsOfTheForestDS.exe",
                STEAM_SERVER_ARGS="-userdatapath Z:/data/userdata",
                STEAM_UPDATE="0",
                STEAM_WINE_BOOTSTRAP="sons-of-the-forest",
                SOTF_SERVER_PASSWORD="aabbccdd0123456789abcdef01234567",
            )
            self.assertEqual(res_s.returncode, 0, res_s.stderr)
            cfg_s = data_s / "userdata" / "dedicatedserver.cfg"
            self.assertTrue(cfg_s.is_file())
            self.assertEqual(stat.S_IMODE(cfg_s.stat().st_mode), 0o600)
            parsed_s = json.loads(cfg_s.read_text(encoding="utf-8"))
            self.assertEqual(parsed_s["GamePort"], 8770)
            self.assertEqual(parsed_s["QueryPort"], 27019)
            self.assertEqual(parsed_s["BlobSyncPort"], 9700)
            self.assertEqual(parsed_s["Password"], "aabbccdd0123456789abcdef01234567")
            self.assertTrue(parsed_s["LanOnly"])


if __name__ == "__main__":
    unittest.main()
