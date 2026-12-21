"""The sixth December batch: 7 apps and 3 stacks (local AI voice, graph and SQL labs, network, media)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

APPS = Path(__file__).resolve().parents[1] / "apps"

# app -> (category, env keys that must be generated secrets; empty: no login by design)
NEW_APPS: dict[str, tuple[str, tuple[str, ...]]] = {
    "hollama": ("ai", ()),
    "kokoro-tts": ("ai", ()),
    "memgraph": ("databases", ("MEMGRAPH_PASSWORD",)),
    "memgraph-lab": ("databases", ()),
    "cloudbeaver": ("databases", ("CB_ADMIN_PASSWORD",)),
    "speedtest-tracker": ("network", ("APP_KEY", "ADMIN_PASSWORD")),
    "mazanoke": ("media", ("PASSWORD",)),
}
NEW_STACKS = {
    "voice-chat-stack": ("ai", ["llama-server", "open-webui", "kokoro-tts"]),
    "graph-lab-stack": ("databases", ["memgraph", "memgraph-lab"]),
    "sql-lab-stack": ("databases", ["postgres-db", "mariadb-db", "cloudbeaver"]),
}
# Speedtest Tracker's nginx listens on 80 inside its LinuxServer image (like smokeping); Mazanoke's root nginx
# binds 80 and switches users (like swagger-editor). Everything else drops every capability and runs as the
# worker user.
KEEPS_CAPS = {"speedtest-tracker": {"CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "SETGID", "SETUID", "NET_BIND_SERVICE"}}
CAP_ADD = {"mazanoke": {"NET_BIND_SERVICE", "CHOWN", "SETUID", "SETGID"}}
IMAGE_USER = {"speedtest-tracker", "mazanoke"}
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
                self.assertRegex(dk["image"].rsplit(":", 1)[1], r"^v?\d+(\.\d+)+(-[a-z0-9]+)*$")
                self.assertTrue(dk["no_new_privileges"])
                self.assertEqual(set(dk.get("cap_add") or []), CAP_ADD.get(name, set()))
                kept = set() if dk["cap_drop"] == ["ALL"] else ALL_CAPS - set(dk["cap_drop"])
                self.assertEqual(kept, KEEPS_CAPS.get(name, set()))
                if name not in IMAGE_USER:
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
            if not secret_keys:
                with self.subTest(name):
                    notes = _raw(name)["hardware_notes"].lower()
                    self.assertTrue(any(w in notes for w in ("no login", "cluster login", "lan only")), notes)

    def test_arches(self) -> None:
        for name in NEW_APPS:
            self.assertEqual(validate_profile(_raw(name))["arches"], ["arm64", "amd64"], name)

    def test_hollama_stays_on_its_own_release_line(self) -> None:
        # Its registry also holds 1.0.x images of a different app by the same author: never pin those.
        self.assertTrue(_raw("hollama")["adapters"]["tier3_docker"]["image"].split(":")[-1].startswith("0."))

    def test_kokoro_never_downloads_at_start(self) -> None:
        self.assertEqual(_raw("kokoro-tts")["env_defaults"]["DOWNLOAD_MODEL"], "false")

    def test_wiring_matches_the_ports(self) -> None:
        kokoro_port = _raw("kokoro-tts")["ports"][0]["expose"]
        webui = next(s for s in _raw("voice-chat-stack")["services"] if s["app"] == "open-webui")["env"]
        self.assertEqual(webui["AUDIO_TTS_OPENAI_API_BASE_URL"], f"http://kokoro-tts.cluster:{kokoro_port}/v1")
        self.assertEqual(webui["AUDIO_TTS_ENGINE"], "openai")
        lab = _raw("memgraph-lab")["env_defaults"]
        self.assertEqual(int(lab["QUICK_CONNECT_MG_PORT"]), _raw("memgraph")["ports"][0]["expose"])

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


if __name__ == "__main__":
    unittest.main()
