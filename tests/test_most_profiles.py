"""The third December batch: 33 apps (four more SteamCMD game servers) and 7 stacks."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

APPS = Path(__file__).resolve().parents[1] / "apps"

# app -> env keys that must be generated secrets (empty: no login by design, or the admin is made on first visit)
NEW_APPS: dict[str, tuple[str, ...]] = {
    "komga": (),
    "whoogle": ("WHOOGLE_PASS",),
    "rss-bridge": (),
    "gotenberg": ("GOTENBERG_API_BASIC_AUTH_PASSWORD",),
    "tika": (),
    "rabbitmq": ("RABBITMQ_DEFAULT_PASS",),
    "pgadmin": ("PGADMIN_DEFAULT_PASSWORD",),
    "surrealdb": ("SURREAL_PASS",),
    "clickhouse": ("CLICKHOUSE_PASSWORD",),
    "flatnotes": ("FLATNOTES_PASSWORD", "FLATNOTES_SECRET_KEY"),
    "metube": (),
    "readeck": (),
    "static-site": (),
    "jellyseerr": (),
    "apprise-api": (),
    "shlink": ("INITIAL_API_KEY",),
    "minecraft-bedrock": (),
    "steam-barotrauma": (),
    "steam-palworld": ("PALWORLD_ADMIN_PASSWORD",),
    "wikijs": (),
    "whoami": (),
    "go-httpbin": (),
    "mailpit": (),
    "libretranslate": (),
    "docker-registry": (),
    "sftpgo": ("SFTPGO_DEFAULT_ADMIN_PASSWORD",),
    "chromadb": (),
    "litellm": ("LITELLM_MASTER_KEY",),
    "flowise": (),
    "technitium-dns": ("DNS_SERVER_ADMIN_PASSWORD",),
    "nats": (),
    "steam-satisfactory": ("SATISFACTORY_ADMIN_PASSWORD",),
    "steam-gmod": (),
}
NEW_STACKS = {
    "backend-dev-stack": ["postgres-db", "redis-cache", "rabbitmq", "pgadmin"],
    "document-tools-stack": ["stirling-pdf", "gotenberg", "tika"],
    "private-web-stack": ["whoogle", "rss-bridge", "freshrss"],
    "media-requests-stack": ["jellyfin", "jellyseerr", "sonarr", "radarr"],
    "llm-gateway-stack": ["ollama", "litellm", "chromadb", "flowise"],
    "dev-sandbox-stack": ["mailpit", "docker-registry", "go-httpbin", "whoami"],
    "language-tools-stack": ["libretranslate", "languagetool"],
}
# Root images that must manage their own processes: the capabilities each keeps (docs/SECURITY.md)
KEEPS_CAPS = {
    "rss-bridge": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL", "NET_BIND_SERVICE"},
    # DNS on port 53 needs root plus NET_BIND_SERVICE (as AdGuard Home); DAC_OVERRIDE writes the worker's folder
    "technitium-dns": {"DAC_OVERRIDE", "NET_BIND_SERVICE"},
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
                dk = prof["adapters"]["tier3_docker"]
                ref = dk["image"].split("@sha256:", 1)[1] if "@sha256:" in dk["image"] else dk["image"].rsplit(":", 1)[1]
                self.assertRegex(ref, r"\d")
                self.assertNotIn(ref, {"latest", "stable"})
                self.assertTrue(dk["no_new_privileges"])
                kept = set() if dk["cap_drop"] == ["ALL"] else ALL_CAPS - set(dk["cap_drop"])
                self.assertEqual(kept, KEEPS_CAPS.get(name, set()))
                if name not in KEEPS_CAPS:
                    self.assertTrue(dk["run_as_worker_user"])
                for m in dk["mounts"]:
                    self.assertNotIn("host", m)
                env = prof["env_defaults"]
                for key in secret_keys:
                    self.assertTrue(SECRET_REF_RE.fullmatch(env[key]), f"{name}.{key} must be generated")
                for key, value in env.items():
                    if key.endswith("_PATH"):
                        continue  # a folder for secrets, not a secret
                    if any(w in key for w in ("PASS", "SECRET", "TOKEN", "API_KEY", "_KEY")):
                        self.assertTrue(SECRET_REF_RE.fullmatch(value), f"{name}.{key} looks like a secret")

    def test_arches(self) -> None:
        for name in NEW_APPS:
            arches = validate_profile(_raw(name))["arches"]
            if name.startswith("steam-"):
                self.assertEqual(arches, ["amd64"], "SteamCMD game servers are x86-only")
                self.assertEqual(_raw(name)["adapters"]["tier3_docker"]["install_script"], "scripts/apps/steamcmd_server.sh")
                self.assertNotIn("password", _raw(name)["env_defaults"]["STEAM_SERVER_ARGS"].lower())
            else:
                self.assertIn("arm64", arches, name)

    def test_open_apps_say_how_they_are_protected(self) -> None:
        for name, secret_keys in NEW_APPS.items():
            if not secret_keys:
                with self.subTest(name):
                    notes = _raw(name)["hardware_notes"].lower()
                    self.assertTrue(any(w in notes for w in ("allow-from", "first visit", "first visitor", "public",
                                                             "sign-in", "password", "setup wizard", "setup page",
                                                             "no login and no data", "claims")), notes)

    def test_published_ports_are_unique(self) -> None:
        seen: dict[tuple[str, int], str] = {}
        for path in sorted(APPS.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw.get("type") == "stack":
                continue
            for p in raw.get("ports") or []:
                key = (p.get("proto", "tcp"), int(p.get("expose") or p["internal"]))
                self.assertNotIn(key, seen, f"{raw['name']} {key} also used by {seen.get(key)}")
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


class TestSkKeyFormat(unittest.TestCase):
    def test_litellm_master_key_gets_the_sk_prefix(self) -> None:
        from phonecluster.appsecrets import derive_app_secret, derive_secret_value

        ref = SECRET_REF_RE.fullmatch(_raw("litellm")["env_defaults"]["LITELLM_MASTER_KEY"]).group(1)
        self.assertEqual(ref, "litellm:sk-key")
        key = "k" * 32
        self.assertEqual(derive_secret_value(key, ref), "sk-" + derive_app_secret(key, "litellm"))
        self.assertIsNone(SECRET_REF_RE.fullmatch("{{secret:litellm:unknown-format}}"))
        self.assertEqual(derive_secret_value(key, "openobserve:strong"), "Pc1-" + derive_app_secret(key, "openobserve"))


if __name__ == "__main__":
    unittest.main()
