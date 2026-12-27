"""Every container profile keeps the standard of the newest ones: a fixed image version, few Linux rights,
a process limit. A profile that needs an exception is named here with its reason."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from phonecluster.pin_updates import parse_image_reference, parse_version

APPS = Path(__file__).resolve().parent.parent / "apps"

# Rights no profile needs. Everything else a profile keeps is a choice that its container check proves.
NEVER_NEEDED = {"AUDIT_WRITE", "MKNOD", "NET_RAW", "SETFCAP", "SETPCAP", "SYS_CHROOT"}
KEEPS = {
    "devops-forgejo": ({"SYS_CHROOT"}, "its SSH server locks each login into an empty folder"),
    "homeassistant": ({"NET_RAW"}, "the ping and DHCP integrations"),
    "smokeping": ({"NET_RAW"}, "it measures with ping"),
    "uptime-kuma": ({"NET_RAW"}, "ping monitors"),
}

# Tags that move on purpose, or that name a version in a way the weekly check cannot read.
LOOSE_TAGS = {
    "python:3.12-slim": "one shared base for the project's own scripts, which bring no packages of their own",
    "ros:jazzy-ros-base": "a ROS distribution is one supported line and has no numbered tags",
    "lscr.io/linuxserver/rpcs3": "upstream publishes no versions, the tag names one build by its commit",
    "pawelmalak/flame": "the fixed version sits behind the word multiarch",
    "plantuml/plantuml-server": "the fixed version sits behind the name of the web server",
}
# Upstream numbers its releases with two parts, so 6.8 is a release and not a line of releases.
TWO_PARTS = {"domoticz/domoticz", "dpage/pgadmin4", "erikvl87/languagetool", "ghcr.io/prymitive/karma",
             "chrislusf/seaweedfs", "postgres", "redditopenttd/openttd", "typesense/typesense"}


# Open to the whole network without a login of its own, and without a sentence about it in the notes.
SAYS_NOTHING = {
    "adminer-ui": "it asks for the login of the database",
    "caddy-local-https": "a door to other apps, which have their own login",
}
ABOUT_ACCESS = re.compile(r"log[ -]?in|sign[ -]?in|sign[ -]?up|password|account|admin|anyone|anybody|everyone|whoever|allow-from"
                          r"|first visit|LAN/private|token|api key|pairing", re.I)


def loose_tag(image: str) -> str:
    """Why this image can change without a change to the profile ("" when it cannot)."""
    ref = parse_image_reference(image)
    name = image.split("@")[0]
    repository = name.rsplit(":", 1)[0] if ":" in name.rsplit("/", 1)[-1] else name
    if ref.digest or name in LOOSE_TAGS or repository in LOOSE_TAGS:
        return ""
    version = parse_version(ref.tag) if ref.tag else None
    if version is None:
        return "names no version"
    fixed = re.search(r"-ls\d+$|^20\d\d-\d\d-\d\d", ref.tag)  # a LinuxServer build or a date
    if fixed or version.precision >= 3 or max(version.nums + version.suffix_nums) >= 10000:
        return ""  # or a full version, or a build number
    if version.precision == 2 and repository in TWO_PARTS:
        return ""
    return "names a line of versions, not one version"


def container_profiles() -> dict:
    found = {}
    for path in sorted(APPS.glob("*.json")):
        docker = (json.loads(path.read_text(encoding="utf-8")).get("adapters") or {}).get("tier3_docker")
        if docker:
            found[path.stem] = docker
    return found


class TestCatalogStandard(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.profiles = container_profiles()

    def test_the_catalog_was_read(self) -> None:
        self.assertGreater(len(self.profiles), 300)

    def test_every_image_names_one_version(self) -> None:
        loose = {name: f"{docker['image']} {loose_tag(docker['image'])}" for name, docker in self.profiles.items()
                 if loose_tag(docker["image"])}
        self.assertEqual(loose, {})

    def test_loose_tags_are_recognised(self) -> None:
        for image in ("grafana/grafana", "grafana/grafana:latest", "postgres:16-alpine", "redis:7", "web:stable"):
            with self.subTest(image):
                self.assertNotEqual(loose_tag(image), "")
        for image in ("postgres:16.16-alpine", "web:1.2.3", "web:2026-12-22", "ghcr.io/a/b:server-b13728",
                      "web@sha256:" + "a" * 64):
            with self.subTest(image):
                self.assertEqual(loose_tag(image), "")

    def test_rights_nobody_needs_are_dropped(self) -> None:
        for name, docker in self.profiles.items():
            dropped = set(docker.get("cap_drop") or [])
            kept = set() if "ALL" in dropped else NEVER_NEEDED - dropped
            with self.subTest(name):
                self.assertEqual(kept, KEEPS.get(name, (set(), ""))[0],
                                 "use cap_drop ALL, or name the right and its reason in KEEPS")
                self.assertIs(docker.get("no_new_privileges"), True)

    def test_every_app_has_a_process_limit(self) -> None:
        self.assertEqual([name for name, docker in self.profiles.items() if not docker.get("pids_limit")], [])

    def test_an_open_app_says_so(self) -> None:
        """No generated secret, no address limit: the notes must tell who can use the app."""
        silent = []
        for path in sorted(APPS.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            ports = [port for port in raw.get("ports") or [] if port.get("expose")]
            if path.stem not in self.profiles or not ports or all(port.get("allow_from") for port in ports):
                continue
            env = {**(raw.get("env_defaults") or {}), **(self.profiles[path.stem].get("env") or {})}
            if "{{secret:" in json.dumps(env) or raw.get("require_cluster_login"):
                continue
            if not ABOUT_ACCESS.search(raw.get("hardware_notes") or ""):
                silent.append(path.stem)
        self.assertEqual(silent, sorted(SAYS_NOTHING))

    def test_exceptions_are_still_used(self) -> None:
        self.assertEqual(sorted(set(KEEPS) - set(self.profiles)), [])
        images = [docker["image"] for docker in self.profiles.values()]
        for prefix in [*LOOSE_TAGS, *TWO_PARTS]:
            with self.subTest(prefix):
                self.assertTrue(any(image == prefix or image.startswith(prefix + ":") for image in images))


if __name__ == "__main__":
    unittest.main()
