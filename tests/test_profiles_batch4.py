"""The fourth December batch: 8 apps and 2 stacks for the thinner categories (home, smart home, databases, emulators)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

APPS = Path(__file__).resolve().parents[1] / "apps"

# app -> (category, env keys that must be generated secrets; empty: the admin is made on first visit)
NEW_APPS: dict[str, tuple[str, tuple[str, ...]]] = {
    "kitchenowl": ("home", ("JWT_SECRET_KEY",)),
    "backrest": ("files", ()),
    "victorialogs": ("monitoring", ("VL_httpAuth_password",)),
    "mongodb": ("databases", ("MONGO_INITDB_ROOT_PASSWORD",)),
    "semaphore": ("dev", ("SEMAPHORE_ADMIN_PASSWORD",)),
    "opengist": ("dev", ()),
    "zwave-js-ui": ("smarthome", ("SESSION_SECRET",)),
    "dosbox-staging": ("retro", ("PASSWORD",)),
}
NEW_STACKS = {
    "backup-center-stack": ("files", ["restic-rest-server", "backrest"]),
    "victoria-observability-stack": ("monitoring", ["victoria-metrics", "victorialogs", "grafana"]),
}
# Every app drops all capabilities except the LinuxServer browser desktop, which keeps what its init needs
# (the same list as the other LinuxServer browser apps, e.g. scummvm).
KEEPS_CAPS = {"dosbox-staging": {"CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "SETGID", "SETUID"}}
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
                self.assertRegex(tag, r"^v?\d+(\.\d+)+(-ls\d+)?$", "an exact release the updater can follow")
                self.assertTrue(dk["no_new_privileges"])
                self.assertFalse(dk.get("cap_add"))
                kept = set() if dk["cap_drop"] == ["ALL"] else ALL_CAPS - set(dk["cap_drop"])
                self.assertEqual(kept, KEEPS_CAPS.get(name, set()))
                if name not in KEEPS_CAPS:
                    self.assertTrue(dk["run_as_worker_user"])
                for m in dk["mounts"]:
                    self.assertNotIn("host", m)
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
                    self.assertTrue(any(w in notes for w in ("first visit", "first account", "login", "sign-ups")), notes)

    def test_arches(self) -> None:
        for name in NEW_APPS:
            arches = validate_profile(_raw(name))["arches"]
            self.assertEqual(arches, ["amd64"] if name == "dosbox-staging" else ["arm64", "amd64"], name)

    def test_published_ports_are_unique(self) -> None:
        seen: dict[tuple[str, int], str] = {}
        for path in sorted(APPS.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            for p in raw.get("ports") or [] if raw.get("type") != "stack" else []:
                key = (p.get("proto", "tcp"), int(p.get("expose") or p["internal"]))
                self.assertNotIn(key, seen, f"{raw['name']} {key} also used by {seen.get(key)}")
                seen[key] = raw["name"]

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

    def test_victorialogs_reads_its_login_from_the_environment(self) -> None:
        dk = _raw("victorialogs")["adapters"]["tier3_docker"]
        self.assertIn("-envflag.enable", dk["command"])
        self.assertIn("-envflag.prefix=VL_", dk["command"])
        self.assertFalse(any("password" in arg.lower() for arg in dk["command"]), "keep the password out of argv")


if __name__ == "__main__":
    unittest.main()
