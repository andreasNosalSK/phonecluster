"""Tests for Wave 3 infrastructure/auth/utility profiles and Homepage auto-sync."""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
import unittest
from pathlib import Path

from phonecluster.apps import (
    VALID_APP_CATEGORIES,
    AppCatalog,
    analyze_profile_security,
    validate_profile,
)
from phonecluster.homepage_sync import render_homepage_services_yaml, sync_homepage_services
from phonecluster.storage_guard import check_app_image_digests

REPO_ROOT = Path(__file__).resolve().parent.parent
APPS_DIR = REPO_ROOT / "apps"

INFRA_PROFILES: tuple[str, ...] = (
    "unbound-dns",
    "victoria-metrics",
    "restic-rest-server",
    "pocketbase",
    "homepage-portal",
    "pocket-id",
    "tinyauth",
    "woodpecker-agent",
    "esphome-builder",
    "openscad-render-farm",
    "it-tools",
    "netalertx",
)

RESERVED_CORE_PORTS = frozenset({8080, 8443, 8765, 8766, 8767, 8888, 9443})
LAN_ALLOW_FROM = ["127.0.0.1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


def _load_raw(name: str) -> dict:
    return json.loads((APPS_DIR / f"{name}.json").read_text(encoding="utf-8"))


class TestInfraProfilesSchemaAndSecurity(unittest.TestCase):
    def test_all_twelve_profiles_validate_and_pass_security_review(self) -> None:
        cat = AppCatalog(apps_dir=APPS_DIR)
        for name in INFRA_PROFILES:
            with self.subTest(profile=name):
                path = APPS_DIR / f"{name}.json"
                self.assertTrue(path.is_file(), f"Missing manifest {path}")
                raw_text = path.read_text(encoding="utf-8")
                self.assertNotRegex(raw_text, r"curl\b[^\"'\n]*\|\s*(?:ba)?sh\b")
                self.assertNotRegex(raw_text, r"curl\b[^\"'\n]*\|\s*tar\b")
                self.assertNotIn("docker.sock", raw_text)

                raw = json.loads(raw_text)
                self.assertLessEqual(len(raw.get("hardware_notes", "")), 300)
                self.assertLessEqual(len(raw.get("description", "")), 300)

                clean = validate_profile(raw)
                self.assertEqual(clean["name"], name)
                self.assertIn(clean["category"], VALID_APP_CATEGORIES)
                self.assertEqual(clean["arches"], ["arm64", "amd64"])
                self.assertIsNotNone(clean["max_cpus"])

                sec = analyze_profile_security(raw)
                self.assertTrue(sec["valid"], f"{name} failed security review: {sec['errors']}")

                loaded = cat.get_profile(name)
                self.assertEqual(loaded["name"], name)

                if "tier3_docker" in clean["adapters"]:
                    dk = clean["adapters"]["tier3_docker"]
                    # Every capability dropped, except DAC_OVERRIDE for root images that write the worker-owned
                    # data folder (docs/SECURITY.md, "Known limitations").
                    all_caps = {"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
                                "NET_BIND_SERVICE", "NET_RAW", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}
                    kept = set() if dk["cap_drop"] == ["ALL"] else all_caps - set(dk["cap_drop"])
                    self.assertLessEqual(kept, {"DAC_OVERRIDE"}, name)
                    self.assertTrue(dk["no_new_privileges"])
                    self.assertFalse(dk.get("privileged", False))
                    for m in dk.get("mounts", []):
                        self.assertIn("subpath", m)
                        self.assertNotIn("host", m)

                t2_cmd = (clean["adapters"].get("tier2_debian") or {}).get("start_cmd") or ""
                if t2_cmd:
                    for p in clean["ports"]:
                        if p.get("expose") and p["expose"] != p["internal"]:
                            self.assertIn(str(p["expose"]), t2_cmd)

    def test_all_tier3_images_are_pinned_in_offline_digest_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_apps = Path(td)
            for name in INFRA_PROFILES:
                (tmp_apps / f"{name}.json").write_text(
                    (APPS_DIR / f"{name}.json").read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
            report = check_app_image_digests(tmp_apps, strict=True)
            self.assertEqual(report["parse_errors"], [])
            self.assertEqual(report["exit_code"], 0, report)
            self.assertEqual(report["mutable_latest"], 0)
            self.assertEqual(report["untagged"], 0)
            self.assertEqual(report["floating_tag"], 0)
            self.assertEqual(report["total_images"], 10)
            for finding in report["findings"]:
                self.assertIn(finding["classification"], {"pinned_version", "pinned_digest"}, finding)

    def test_zero_port_collisions_across_entire_catalog(self) -> None:
        seen: dict[tuple[str, int], str] = {}
        for path in sorted(APPS_DIR.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            clean = validate_profile(raw)
            self.assertEqual(clean["name"], path.stem)
            if clean["type"] != "app":
                continue
            for p in clean["ports"]:
                ex = int(p.get("expose") or p["internal"])
                if clean["name"] in INFRA_PROFILES:
                    self.assertNotIn(ex, RESERVED_CORE_PORTS, f"{path.name} uses reserved port {ex}")
                else:
                    self.assertNotIn(ex, RESERVED_CORE_PORTS - {8443}, f"{path.name} uses reserved port {ex}")
                key = (p["proto"], ex)
                self.assertNotIn(
                    key,
                    seen,
                    f"Port collision {key} between {seen.get(key)} and {path.name}",
                )
                seen[key] = clean["name"]


class TestIndividualInfraProfileContracts(unittest.TestCase):
    def test_unbound_dns_uses_5335_without_port_53_or_net_bind_service(self) -> None:
        p = validate_profile(_load_raw("unbound-dns"))
        self.assertEqual(p["preferred_tiers"], [3, 2])
        self.assertEqual(p["category"], "network")
        ports = {(x["proto"], x["internal"], x["expose"]) for x in p["ports"]}
        self.assertEqual(ports, {("tcp", 5335, 5335), ("udp", 5335, 5335)})
        dk = p["adapters"]["tier3_docker"]
        self.assertNotIn("NET_BIND_SERVICE", dk.get("cap_add", []))
        self.assertIn("unbound", p["adapters"]["tier2_debian"]["apt"])

    def test_loginless_browser_tools_require_lan_allow_from_and_cluster_login(self) -> None:
        expected_ports = {
            "victoria-metrics": (8428, 8428),
            "homepage-portal": (3000, 3010),
            "it-tools": (80, 8083),
        }
        for name, (internal_p, expose_p) in expected_ports.items():
            p = validate_profile(_load_raw(name))
            self.assertTrue(p["require_cluster_login"], name)
            self.assertEqual(len(p["ports"]), 1, name)
            ps = p["ports"][0]
            self.assertEqual((ps["internal"], ps["expose"]), (internal_p, expose_p), name)
            self.assertEqual(ps["allow_from"], LAN_ALLOW_FROM, name)

        vm = validate_profile(_load_raw("victoria-metrics"))
        self.assertEqual(vm["env_defaults"]["VM_HTTP_AUTH_USERNAME"], "phonecluster")
        self.assertEqual(vm["env_defaults"]["VM_HTTP_AUTH_PASSWORD"], "{{secret:victoria-metrics}}")

    def test_restic_pocketbase_and_woodpecker_secrets_and_ports(self) -> None:
        restic = validate_profile(_load_raw("restic-rest-server"))
        self.assertFalse(restic["require_cluster_login"])
        self.assertEqual(restic["ports"][0]["expose"], 8000)
        self.assertEqual(restic["env_defaults"]["OPTIONS"], "--private-repos")
        self.assertEqual(restic["env_defaults"]["RESTIC_REST_PASSWORD"], "{{secret:restic-rest-server}}")

        pb = validate_profile(_load_raw("pocketbase"))
        self.assertEqual((pb["ports"][0]["internal"], pb["ports"][0]["expose"]), (8090, 8091))
        self.assertIn("8091", pb["adapters"]["tier2_debian"]["start_cmd"])
        self.assertEqual(pb["env_defaults"]["PB_ADMIN_PASSWORD"], "{{secret:pocketbase}}")

        wp = validate_profile(_load_raw("woodpecker-agent"))
        self.assertEqual(wp["ports"], [])
        self.assertTrue(wp["thermal_pausable"])
        self.assertEqual(wp["env_defaults"]["WOODPECKER_AGENT_SECRET"], "{{secret:woodpecker-agent}}")

    def test_tinyauth_strict_v5_env_schema(self) -> None:
        ta = validate_profile(_load_raw("tinyauth"))
        self.assertEqual(ta["ports"][0]["expose"], 3012)
        env = ta["env_defaults"]
        for req_key in (
            "TINYAUTH_APPURL",
            "LOGIN_USERNAME",
            "TINYAUTH_SERVER_PORT",
            "TINYAUTH_AUTH_SECURECOOKIE",
            "TINYAUTH_DATABASE_PATH",
        ):
            self.assertIn(req_key, env)
        for legacy_key in ("APP_URL", "USERS", "PORT", "SECURE_COOKIE"):
            self.assertNotIn(legacy_key, env)
        self.assertEqual(env["TINYAUTH_SERVER_PORT"], "3012")
        # A secret is only filled in when it is the whole value, and Tinyauth wants a password hash:
        # the start command builds TINYAUTH_AUTH_USERS from the generated login.
        self.assertEqual(env["LOGIN_PASSWORD"], "{{secret:tinyauth}}")
        self.assertIn("TINYAUTH_AUTH_USERS", " ".join(ta["adapters"]["tier3_docker"]["command"]))

    def test_pocket_id_v2_and_webauthn_https_note(self) -> None:
        pid = validate_profile(_load_raw("pocket-id"))
        self.assertEqual(pid["ports"][0]["expose"], 1411)
        self.assertEqual(pid["env_defaults"]["APP_URL"], "https://pocket-id.home.arpa:9443")
        self.assertEqual(pid["env_defaults"]["TRUST_PROXY"], "true")
        self.assertEqual(pid["env_defaults"]["ENCRYPTION_KEY"], "{{secret:pocket-id-enc}}")
        notes = pid["hardware_notes"].lower()
        self.assertIn("webauthn", notes)
        self.assertIn("https", notes)
        self.assertIn(":v2.", pid["adapters"]["tier3_docker"]["image"])

    def test_esphome_openscad_and_netalertx_special_constraints(self) -> None:
        esp = validate_profile(_load_raw("esphome-builder"))
        self.assertEqual(esp["category"], "smarthome")
        self.assertTrue(esp["thermal_pausable"])
        self.assertEqual(esp["ports"][0]["expose"], 6052)
        # ESPHome only honours ESPHOME_USERNAME / ESPHOME_PASSWORD (plain USERNAME / PASSWORD left it open)
        self.assertEqual(esp["env_defaults"]["ESPHOME_PASSWORD"], "{{secret:esphome-builder}}")
        self.assertNotIn("PASSWORD", esp["env_defaults"])

        osc = validate_profile(_load_raw("openscad-render-farm"))
        self.assertEqual(osc["mode"], "toolchain")
        self.assertEqual(osc["category"], "printfarm")
        self.assertEqual(osc["preferred_tiers"], [2])
        self.assertEqual(osc["ports"], [])
        self.assertTrue(osc["thermal_pausable"])
        self.assertIn("openscad", osc["adapters"]["tier2_debian"]["apt"])
        self.assertIn("gcode-slicer-farm", osc["hardware_notes"])

        nax = validate_profile(_load_raw("netalertx"))
        self.assertEqual(nax["preferred_tiers"], [2])
        self.assertEqual(sorted(nax["adapters"].keys()), ["tier2_debian"])
        self.assertTrue(nax["opt_in"])
        self.assertTrue(nax["require_cluster_login"])
        self.assertEqual(nax["ports"], [{"proto": "tcp", "internal": 20211, "expose": 20211}])
        self.assertEqual(nax["env_defaults"]["NETALERTX_PASSWORD"], "{{secret:netalertx}}")
        self.assertIn("arp-scan", nax["adapters"]["tier2_debian"]["apt"])
        self.assertIn("nmap", nax["adapters"]["tier2_debian"]["apt"])


class TestHomepageSyncHelper(unittest.TestCase):
    def test_render_prefers_https_hostname_falls_back_to_master_and_never_leaks_secrets(self) -> None:
        apps_state = {
            "schema_version": 1,
            "apps": {
                "pocket-id": {
                    "app": "pocket-id",
                    "node_id": "node1",
                    "tier": 3,
                    "adapter": "tier3_docker",
                    "ports": [{"proto": "tcp", "internal": 1411, "expose": 1411}],
                    "env": {
                        "ENCRYPTION_KEY": "TOP-SECRET-KEY-DO-NOT-EXPORT",
                        "ADMIN_PASS": "hunter2-secret",
                    },
                },
                "it-tools": {
                    "app": "it-tools",
                    "node_id": "node2",
                    "tier": 3,
                    "adapter": "tier3_docker",
                    "ports": [{"proto": "tcp", "internal": 80, "expose": 8083}],
                    "env": {"SECRET_TOKEN": "should-never-appear"},
                },
                "netalertx": {
                    "app": "netalertx",
                    "node_id": "node3",
                    "tier": 2,
                    "adapter": "tier2_debian",
                    "ports": [{"proto": "tcp", "internal": 20211, "expose": 20211}],
                    "env": {"NETALERTX_PASSWORD": "nax-secret-value"},
                },
            },
        }
        hostname_routes = [
            {
                "hostname": "pocket-id.home.arpa",
                "app_name": "pocket-id",
                "target_host": "192.168.1.201",
                "target_port": 1411,
                "enabled": True,
            }
        ]
        ingress_routes = [
            {
                "listen_port": 18083,
                "target_node": "node2",
                "target_port": 8083,
                "proto": "tcp",
                "app_name": "it-tools",
                "enabled": True,
            }
        ]
        yaml_out = render_homepage_services_yaml(
            apps_state,
            ingress_routes=ingress_routes,
            hostname_routes=hostname_routes,
            cluster_domain="home.arpa",
            https_port=9443,
            master_host="192.168.1.10",
        )
        self.assertIn("https://pocket-id.home.arpa:9443", yaml_out)
        self.assertIn("http://192.168.1.10:18083", yaml_out)
        self.assertIn("http://192.168.1.10:20211", yaml_out)
        for secret_val in (
            "TOP-SECRET-KEY-DO-NOT-EXPORT",
            "hunter2-secret",
            "should-never-appear",
            "nax-secret-value",
            "ENCRYPTION_KEY",
            "NETALERTX_PASSWORD",
        ):
            self.assertNotIn(secret_val, yaml_out)

    def test_sync_homepage_services_atomic_0600_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "config"
            hp_dir = root / "homepage_cfg"
            cfg_dir.mkdir()
            hp_dir.mkdir()

            (cfg_dir / "apps_state.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "apps": {
                            "victoria-metrics": {
                                "app": "victoria-metrics",
                                "node_id": "node1",
                                "tier": 3,
                                "ports": [{"proto": "tcp", "internal": 8428, "expose": 8428}],
                                "env": {"VM_HTTP_AUTH_PASSWORD": "super-secret-vm-pass"},
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            (cfg_dir / "cluster.json").write_text(
                json.dumps(
                    {
                        "cluster_domain": "home.arpa",
                        "hostname_https_port": 9443,
                        "hostname_routes": [
                            {
                                "hostname": "metrics.home.arpa",
                                "app_name": "victoria-metrics",
                                "target_host": "127.0.0.1",
                                "target_port": 8428,
                                "enabled": True,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            res = sync_homepage_services(cfg_dir, hp_dir, apps_dir=APPS_DIR)
            dest = Path(res["path"])
            self.assertTrue(dest.is_file())
            self.assertEqual(res["service_count"], 1)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
            content = dest.read_text(encoding="utf-8")
            self.assertIn("https://metrics.home.arpa:9443", content)
            self.assertNotIn("super-secret-vm-pass", content)

            # Refuse symlinked services.yaml
            dest.unlink()
            victim = root / "victim.txt"
            victim.write_text("do-not-clobber", encoding="utf-8")
            dest.symlink_to(victim)
            with self.assertRaises(ValueError):
                sync_homepage_services(cfg_dir, hp_dir, apps_dir=APPS_DIR)
            self.assertEqual(victim.read_text(encoding="utf-8"), "do-not-clobber")


if __name__ == "__main__":
    unittest.main()
