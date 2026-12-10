"""The December app batch: 13 apps and 3 stacks follow the catalog's security conventions."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

APPS = Path(__file__).resolve().parents[1] / "apps"

# app -> env keys that must be generated secrets (empty: the app has no login by design)
NEW_APPS: dict[str, tuple[str, ...]] = {
    "gotify": ("GOTIFY_DEFAULTUSER_PASS",),
    "microbin": ("MICROBIN_BASIC_AUTH_PASSWORD", "MICROBIN_ADMIN_PASSWORD"),
    "privatebin": (),
    "lldap": ("LLDAP_LDAP_USER_PASS", "LLDAP_JWT_SECRET", "LLDAP_KEY_SEED"),
    "mariadb-db": ("MARIADB_ROOT_PASSWORD", "MARIADB_PASSWORD"),
    "transmission": ("PASS",),
    "nextcloud": ("NEXTCLOUD_ADMIN_PASSWORD",),
    "mumble-server": ("MUMBLE_SUPERUSER_PASSWORD", "MUMBLE_CONFIG_SERVERPASSWORD"),
    "influxdb": ("DOCKER_INFLUXDB_INIT_PASSWORD", "DOCKER_INFLUXDB_INIT_ADMIN_TOKEN"),
    "meilisearch": ("MEILI_MASTER_KEY",),
    "qdrant": ("QDRANT__SERVICE__API_KEY",),
    "loki": (),
    "ollama": (),
}
NEW_STACKS = {
    "local-ai-rag-stack": ["ollama", "qdrant", "open-webui"],
    "metrics-logs-stack": ["influxdb", "loki", "grafana"],
    "team-comms-stack": ["mumble-server", "gotify", "microbin"],
}
# Root images that must manage their own files: the capabilities each keeps (docs/SECURITY.md).
KEEPS_CAPS = {
    "transmission": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"},
    "nextcloud": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL", "NET_BIND_SERVICE"},
}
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
                self.assertIn("arm64", prof["arches"])
                dk = prof["adapters"]["tier3_docker"]
                tag = dk["image"].rsplit(":", 1)[1]
                self.assertRegex(tag, r"\d")
                self.assertNotIn(tag, {"latest", "stable"})
                self.assertTrue(dk["no_new_privileges"])
                kept = set() if dk["cap_drop"] == ["ALL"] else ALL_CAPS - set(dk["cap_drop"])
                self.assertEqual(kept, KEEPS_CAPS.get(name, set()))
                if name not in KEEPS_CAPS:
                    self.assertTrue(dk["run_as_worker_user"], "no root and no chown: the worker owns the data folder")
                for m in dk["mounts"]:
                    self.assertNotIn("host", m)
                env = prof["env_defaults"]
                for key in secret_keys:
                    self.assertTrue(SECRET_REF_RE.fullmatch(env[key]), f"{name}.{key} must be generated")
                for key, value in env.items():
                    if any(w in key for w in ("PASS", "SECRET", "TOKEN", "_KEY", "KEY_SEED")):
                        self.assertTrue(SECRET_REF_RE.fullmatch(value), f"{name}.{key} looks like a secret")

    def test_no_login_apps_say_so(self) -> None:
        for name, secret_keys in NEW_APPS.items():
            if not secret_keys:
                with self.subTest(name):
                    notes = _raw(name)["hardware_notes"].lower()
                    self.assertTrue("login" in notes or "allow-from" in notes, notes)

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


if __name__ == "__main__":
    unittest.main()
