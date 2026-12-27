"""The second December batch: 12 apps (with a SteamCMD game server) and 2 stacks."""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

REPO = Path(__file__).resolve().parents[1]
APPS = REPO / "apps"
STEAMCMD = REPO / "scripts" / "apps" / "steamcmd_server.sh"

# app -> env keys that must be generated secrets (empty: no login by design, or the login is made on first visit)
NEW_APPS: dict[str, tuple[str, ...]] = {
    "n8n": ("N8N_ENCRYPTION_KEY",),
    "trilium": (),
    "drawio": (),
    "languagetool": (),
    "photoprism": ("PHOTOPRISM_ADMIN_PASSWORD",),
    "matrix-conduit": ("CONDUIT_REGISTRATION_TOKEN",),
    "sonarr": ("SONARR__AUTH__APIKEY",),
    "radarr": ("RADARR__AUTH__APIKEY",),
    "lidarr": ("LIDARR__AUTH__APIKEY",),
    "prowlarr": ("PROWLARR__AUTH__APIKEY",),
    "factorio": (),
    "steam-valheim": (),
}
NEW_STACKS = {
    "media-automation-stack": ["transmission", "prowlarr", "sonarr", "radarr"],
    "writing-desk-stack": ["trilium", "languagetool", "drawio"],
}
ARR = ("sonarr", "radarr", "lidarr", "prowlarr")
# Images whose init must start as root (LinuxServer's and PhotoPrism's s6, Factorio's entrypoint editing its
# own config.ini): the same capabilities as transmission, every other one dropped
ROOT_APPS = ARR + ("photoprism", "factorio")
ARR_CAPS = {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"}
ALL_CAPS = {"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE",
            "NET_RAW", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}


def _raw(name: str) -> dict:
    return json.loads((APPS / f"{name}.json").read_text(encoding="utf-8"))


class TestNewApps(unittest.TestCase):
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
                kept = set() if dk["cap_drop"] == ["ALL"] else ALL_CAPS - set(dk["cap_drop"])
                self.assertEqual(kept, ARR_CAPS if name in ROOT_APPS else set())
                if name not in ROOT_APPS:
                    self.assertTrue(dk["run_as_worker_user"])
                for m in dk["mounts"]:
                    self.assertNotIn("host", m)
                env = prof["env_defaults"]
                for key in secret_keys:
                    self.assertTrue(SECRET_REF_RE.fullmatch(env[key]), f"{name}.{key} must be generated")
                for key, value in env.items():
                    if any(w in key for w in ("PASS", "SECRET", "TOKEN", "APIKEY", "_KEY")):
                        self.assertTrue(SECRET_REF_RE.fullmatch(value), f"{name}.{key} looks like a secret")

    def test_arm64_everywhere_except_steam(self) -> None:
        for name in NEW_APPS:
            arches = validate_profile(_raw(name))["arches"]
            if name.startswith("steam-"):
                self.assertEqual(arches, ["amd64"], "SteamCMD and Steam game servers are x86-only")
            else:
                self.assertIn("arm64", arches, name)

    def test_open_apps_say_how_they_are_protected(self) -> None:
        for name, secret_keys in NEW_APPS.items():
            notes = _raw(name)["hardware_notes"].lower()
            if not secret_keys or name in ARR or name == "n8n":
                with self.subTest(name):
                    self.assertTrue(any(w in notes for w in ("login", "allow-from", "first visit", "first visitor",
                                                             "password", "lan")), notes)

    def test_published_ports_are_unique(self) -> None:
        seen: dict[tuple[str, int], str] = {}
        for path in sorted(APPS.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw.get("type") == "stack":
                continue
            for p in raw.get("ports") or []:
                key = (p.get("proto", "tcp"), int(p.get("expose") or p["internal"]))
                if raw["name"] in NEW_APPS:
                    self.assertNotIn(key, seen, f"{raw['name']} {key} also used by {seen.get(key)}")
                seen.setdefault(key, raw["name"])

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


class TestSteamcmdLauncher(unittest.TestCase):
    def _run(self, **env: str) -> subprocess.CompletedProcess[str]:
        base = {"PATH": "/usr/bin:/bin", "STEAM_DATA": "/nonexistent", "STEAM_APP_ID": "896660",
                "STEAM_SERVER_BIN": "valheim_server.x86_64", "STEAM_SERVER_ARGS": "-port 2456"}
        return subprocess.run(["sh", str(STEAMCMD)], env={**base, **env}, capture_output=True, text=True, timeout=180)

    def test_profile_pins_the_bootstrap_checksum(self) -> None:
        env = _raw("steam-valheim")["env_defaults"]
        text = STEAMCMD.read_text(encoding="utf-8")
        self.assertIn(f'SHA256="${{STEAMCMD_SHA256:-{env["STEAMCMD_SHA256"]}}}"', text)
        self.assertIn("sha256sum -c", text)
        self.assertIn("--proto '=https'", text)
        self.assertIn("+login anonymous", text)
        self.assertEqual(_raw("steam-valheim")["adapters"]["tier3_docker"]["install_script"], "scripts/apps/steamcmd_server.sh")

    def test_refuses_bad_input_before_any_download(self) -> None:
        cases = {
            "STEAM_APP_ID": ("896660;id", "STEAM_APP_ID"),
            "STEAM_SERVER_BIN": ("../../bin/sh", "STEAM_SERVER_BIN"),
            "STEAM_SERVER_ARGS": ("-port 2456 $(id)", "STEAM_SERVER_ARGS"),
            "STEAMCMD_SHA256": ("abc", "STEAMCMD_SHA256"),
        }
        for key, (value, needle) in cases.items():
            with self.subTest(key):
                res = self._run(**{key: value})
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(needle, res.stderr)

    def test_refuses_a_password_on_the_command_line(self) -> None:
        res = self._run(STEAM_SERVER_ARGS="-name x -password hunter22")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("password", res.stderr)


if __name__ == "__main__":
    unittest.main()
