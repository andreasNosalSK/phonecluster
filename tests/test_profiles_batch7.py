"""The seventh December batch: three browser apps and ten templates, plus a catalog-wide check on template notes."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import SECRET_REF_RE

APPS = Path(__file__).resolve().parents[1] / "apps"

# browser app -> arches (LinuxServer images; Krita and Audacity are published for amd64 only)
BROWSER_APPS = {"calibre": ["arm64", "amd64"], "krita": ["amd64"], "audacity": ["amd64"]}
LSIO_DROP = ["AUDIT_WRITE", "FSETID", "MKNOD", "NET_BIND_SERVICE", "NET_RAW", "SETFCAP", "SETPCAP", "SYS_CHROOT"]
NEW_STACKS = {
    "network-health-stack": ("network", ["adguard-home", "unbound-dns", "smokeping", "speedtest-tracker"]),
    "git-ci-stack": ("dev", ["devops-forgejo", "docker-registry", "registry-ui"]),
    "automation-hub-stack": ("dev", ["n8n", "mosquitto", "ntfy-alerts", "changedetection"]),
    "music-house-stack": ("media", ["navidrome", "lyrion-music-server", "audiobookshelf"]),
    "books-stack": ("media", ["calibre", "kavita"]),
    "photo-studio-stack": ("media", ["photoprism", "darktable", "mazanoke"]),
    "home-start-stack": ("monitoring", ["homepage-portal", "uptime-kuma", "ntfy-alerts"]),
    "family-planner-stack": ("home", ["kitchenowl", "radicale", "vikunja"]),
    "solar-energy-stack": ("smarthome", ["evcc", "influxdb", "grafana"]),
    "creative-studio-stack": ("media", ["krita", "audacity", "kdenlive"]),
}


def _raw(name: str) -> dict:
    return json.loads((APPS / f"{name}.json").read_text(encoding="utf-8"))


class TestBrowserApps(unittest.TestCase):
    def test_same_shape_as_the_other_browser_apps(self) -> None:
        for name, arches in BROWSER_APPS.items():
            with self.subTest(name):
                raw = _raw(name)
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                prof = validate_profile(raw)
                self.assertTrue(analyze_profile_security(raw)["valid"])
                self.assertEqual(prof["category"], "media")
                self.assertEqual(prof["arches"], arches)
                dk = prof["adapters"]["tier3_docker"]
                self.assertRegex(dk["image"], r"^lscr\.io/linuxserver/[a-z]+:v?\d+(\.\d+)+-ls\d+$")
                self.assertEqual(dk["cap_drop"], LSIO_DROP)
                self.assertFalse(dk.get("cap_add"))
                self.assertTrue(dk["no_new_privileges"])
                env = prof["env_defaults"]
                self.assertEqual(env["PASSWORD"], "{{secret:%s}}" % name)
                self.assertTrue(SECRET_REF_RE.fullmatch(env["PASSWORD"]))
                self.assertEqual(env["SELKIES_ENABLE_BASIC_AUTH"], "true")
                self.assertEqual({p["internal"] for p in prof["ports"]}, {3000, 3001})
                if arches == ["amd64"]:
                    self.assertIn("PC workers", raw["hardware_notes"] + raw["description"])

    def test_calibre_listens_where_its_ports_say(self) -> None:
        # Its image's own env moves the desktop to 8080/8181; the profile keeps 3000/3001 like the other browser apps
        env = _raw("calibre")["env_defaults"]
        self.assertEqual((env["CUSTOM_PORT"], env["CUSTOM_HTTPS_PORT"]), ("3000", "3001"))

    def test_every_new_app_has_container_checks(self) -> None:
        import tests.container_apps as ca

        for name in BROWSER_APPS:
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

    def test_git_ci_points_the_registry_ui_at_the_registry(self) -> None:
        ui = next(s for s in _raw("git-ci-stack")["services"] if s["app"] == "registry-ui")["env"]
        port = _raw("docker-registry")["ports"][0]["expose"]
        self.assertEqual(ui["NGINX_PROXY_PASS_URL"], f"http://docker-registry.cluster:{port}")

    def test_ports_in_notes_belong_to_the_template(self) -> None:
        """Every port a template's notes name is one its apps actually use (catalog-wide)."""
        profiles = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in APPS.glob("*.json")}
        for name, raw in sorted(profiles.items()):
            if raw.get("type") != "stack":
                continue
            with self.subTest(name):
                ports: set[int] = set()
                for svc in raw["services"]:
                    for p in profiles[svc["app"]].get("ports") or []:
                        ports.update({int(p.get("expose") or p["internal"]), int(p["internal"])})
                    ports.update(int(v) for v in (svc.get("env") or {}).values() if str(v).isdigit())
                text = raw["hardware_notes"] + " " + raw.get("description", "")
                mentioned = {int(x) for x in re.findall(r"(?<![\d.])(\d{4,5})(?![\d.]| ?[MG]B)", text)}
                self.assertEqual(mentioned - ports, set(), "notes name a port none of its apps use")


if __name__ == "__main__":
    unittest.main()
