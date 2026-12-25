"""Templates made for several phones, and addresses that work from another device."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from phonecluster.apps import analyze_profile_security, validate_profile
from phonecluster.service_refs import service_refs

APPS = Path(__file__).resolve().parents[1] / "apps"
ALL = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(APPS.glob("*.json"))}
SPREAD = {n: d for n, d in ALL.items() if d.get("spread")}
# Apps that start with a login everybody knows, and how the notes call them
PUBLIC_LOGIN = {
    "babybuddy": "Baby Buddy", "calibre-web": "Calibre-Web", "grocy": "Grocy", "kanboard": "Kanboard",
    "mealie": "Mealie", "pigallery2": "PiGallery", "shiori": "Shiori", "wiki-go": "Wiki-Go",
}


class SpreadTemplates(unittest.TestCase):
    def test_there_are_300_and_they_are_valid(self) -> None:
        self.assertGreaterEqual(len(SPREAD), 300)
        for name, raw in SPREAD.items():
            with self.subTest(name):
                self.assertTrue(analyze_profile_security(raw)["valid"])
                self.assertTrue(validate_profile(raw)["spread"])
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                self.assertLessEqual(len(raw["description"]), 80)
                members = [s["app"] for s in raw["services"]]
                self.assertEqual(raw["tags"], [*members, "stack"])
                self.assertEqual(len(set(members)), len(members))

    def test_every_app_runs_on_a_phone(self) -> None:
        for name, raw in SPREAD.items():
            for app in (ALL[s["app"]] for s in raw["services"]):
                with self.subTest(name, app=app["name"]):
                    self.assertTrue({"arm64", "any"} & set(app.get("arches") or [app["arch"]]))
                    self.assertIn("tier3_docker", app["adapters"])
                    self.assertLessEqual(app["min_ram_mb"], 1024)

    def test_they_also_fit_on_fewer_phones(self) -> None:
        for name, raw in SPREAD.items():
            ports = [(p["proto"], p["expose"]) for s in raw["services"] for p in ALL[s["app"]]["ports"]]
            with self.subTest(name):
                self.assertEqual(len(set(ports)), len(ports), "two apps want the same port")

    def test_addresses_point_at_apps_that_start_earlier(self) -> None:
        for name, raw in SPREAD.items():
            earlier: set[str] = set()
            for step in raw["services"]:
                with self.subTest(name, app=step["app"]):
                    self.assertLessEqual(service_refs(step["env"]), earlier)
                    # `.cluster` names need a DNS server, so a template with both apps fills in the address
                    wanted = {m for v in (ALL[step["app"]].get("env_defaults") or {}).values()
                              for m in re.findall(r"([a-z0-9-]+)\.cluster", str(v))} & earlier
                    self.assertLessEqual(wanted, service_refs(step["env"]))
                earlier.add(step["app"])

    def test_public_logins_are_mentioned(self) -> None:
        for name, raw in SPREAD.items():
            for app in {s["app"] for s in raw["services"]} & set(PUBLIC_LOGIN):
                with self.subTest(name, app=app):
                    self.assertIn(PUBLIC_LOGIN[app].lower(), raw["hardware_notes"].lower().replace("pigallery 2", "pigallery"))
                    self.assertRegex(raw["hardware_notes"], r"login|admin / |shiori / gopher|account")


class AddressTests(unittest.TestCase):
    def test_no_app_tells_a_browser_to_go_to_localhost(self) -> None:
        for name, raw in ALL.items():
            for key, value in (raw.get("env_defaults") or {}).items():
                with self.subTest(name, key=key):
                    service_refs({key: value})
                    if re.search(r"(?i)(url|domain|origin|site_root)$", key) and name not in ("forgejo-runner", "registry-ui"):  # only used inside the container
                        self.assertNotRegex(str(value), r"^(https?://)?(localhost|127\.0\.0\.1)\b")

    def test_addresses_have_the_port_people_open(self) -> None:
        seen = 0
        for name, raw in ALL.items():
            for value in (raw.get("env_defaults") or {}).values():
                for port in re.findall(r"\{\{master:host\}\}:(\d+)", str(value)):
                    seen += 1
                    owner = ALL["kafka"] if name == "kafka-ui" else raw  # the only app that opens another one's address
                    self.assertIn(int(port), [p["expose"] for p in owner["ports"]], name)
        self.assertGreaterEqual(seen, 8)

    def test_miniflux_comes_with_its_database(self) -> None:
        self.assertEqual(ALL["miniflux"]["env_defaults"]["PGPASSWORD"], ALL["postgres-db"]["env_defaults"]["POSTGRES_PASSWORD"])
        for name, raw in ALL.items():
            if raw["type"] == "stack" and any(s["app"] == "miniflux" for s in raw["services"]):
                self.assertIn("postgres-db", [s["app"] for s in raw["services"]], name)


if __name__ == "__main__":
    unittest.main()
