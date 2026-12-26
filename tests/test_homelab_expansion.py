"""Homelab catalog expansion: 12 verified ARM64 homelab apps and 3 curated stacks."""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

from phonecluster.app_browser import build_app_info, filter_profiles, summarize_profile
from phonecluster.categories import CATEGORY_IDS, DEFAULT_CATEGORY
from phonecluster.apps import (
    AppCatalog,
    analyze_profile_security,
    validate_profile,
)
from phonecluster.appsecrets import (
    SECRET_REF_RE,
    describe_app_credentials,
    resolve_secret_refs,
)
from phonecluster.scaffold import RESERVED_CORE_PORTS
from phonecluster.storage_guard import check_app_image_digests

REPO = Path(__file__).resolve().parents[1]
APPS = REPO / "apps"

# app -> env keys that must use generated {{secret:...}} placeholders
NEW_APPS: dict[str, tuple[str, ...]] = {
    "wallos": (),
    "donetick": ("DT_JWT_SECRET",),
    "grist": ("GRIST_SESSION_SECRET",),
    "karakeep": ("NEXTAUTH_SECRET",),
    "silverbullet": (),
    "copyparty": ("COPYPARTY_ADMIN_PASSWORD",),
    "owncast": ("OWNCAST_ADMIN_PASSWORD", "OWNCAST_STREAM_KEY"),
    "owntracks-recorder": (),
    "myspeed": (),
    "wakapi": ("WAKAPI_PASSWORD_SALT",),
    "paperless-ngx": ("PAPERLESS_SECRET_KEY", "PAPERLESS_ADMIN_PASSWORD", "VALKEY_PASSWORD"),
    "yamtrack": ("SECRET", "VALKEY_PASSWORD"),
}

NEW_STACKS: dict[str, list[str]] = {
    "household-life-stack": ["wallos", "donetick", "mealie", "homebox"],
    "second-brain-vault-stack": ["karakeep", "silverbullet", "copyparty"],
    "paperless-archive-stack": ["valkey", "paperless-ngx"],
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
ROOT_INIT_CAPS = {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"}
PORT80_INIT_CAPS = ROOT_INIT_CAPS | {"NET_BIND_SERVICE"}

KEEPS_CAPS: dict[str, set[str]] = {
    "wallos": PORT80_INIT_CAPS,
    "grist": ROOT_INIT_CAPS,
    "karakeep": ROOT_INIT_CAPS,
    "myspeed": {"DAC_OVERRIDE"},
    "paperless-ngx": ROOT_INIT_CAPS,
    "yamtrack": ROOT_INIT_CAPS,
}

LAN_ALLOW_FROM = ["127.0.0.1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


def _raw(name: str) -> dict:
    return json.loads((APPS / f"{name}.json").read_text(encoding="utf-8"))


class TestHomelabExpansion(unittest.TestCase):
    def test_valid_hardened_and_pinned(self) -> None:
        for name, secret_keys in NEW_APPS.items():
            with self.subTest(name):
                raw = _raw(name)
                # Filed by what it is for; catalog-wide placement is pinned in test_categories.
                self.assertIn(raw["category"], set(CATEGORY_IDS) - {DEFAULT_CATEGORY})
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                prof = validate_profile(raw)
                sec = analyze_profile_security(raw)
                self.assertTrue(sec["valid"], sec.get("errors"))

                dk = prof["adapters"]["tier3_docker"]
                image = dk["image"]
                ref = image.split("@sha256:", 1)[1] if "@sha256:" in image else image.rsplit(":", 1)[1]
                self.assertRegex(ref, r"\d")
                self.assertNotIn(ref, {"latest", "stable"})

                self.assertEqual(prof["arches"], ["arm64", "amd64"])
                self.assertTrue(dk["no_new_privileges"])
                self.assertGreaterEqual(int(dk["pids_limit"]), 64)
                self.assertLessEqual(int(dk["pids_limit"]), 512)

                kept = set() if dk["cap_drop"] == ["ALL"] else ALL_CAPS - set(dk["cap_drop"])
                self.assertEqual(kept, KEEPS_CAPS.get(name, set()))
                if name not in KEEPS_CAPS:
                    self.assertTrue(dk["run_as_worker_user"], f"{name} should run as worker user")

                for mount in dk["mounts"]:
                    self.assertNotIn("host", mount)
                    self.assertTrue(mount.get("subpath"))
                    self.assertTrue(str(mount.get("container", "")).startswith("/"))

                env = prof["env_defaults"]
                for key in secret_keys:
                    self.assertTrue(SECRET_REF_RE.fullmatch(env[key]), f"{name}.{key} must be generated")
                for key, value in env.items():
                    if any(w in key for w in ("PASS", "SECRET", "TOKEN", "API_KEY", "_KEY", "SALT")):
                        self.assertTrue(SECRET_REF_RE.fullmatch(value), f"{name}.{key} looks like a secret")

        audit = check_app_image_digests(APPS, strict=True)
        self.assertEqual(audit["parse_errors"], [])
        by_app = {f["app"]: f for f in audit["findings"]}
        for name in NEW_APPS:
            self.assertIn(name, by_app)
            self.assertIn(by_app[name]["classification"], {"pinned_version", "pinned_digest"}, by_app[name])

    def test_access_protection_and_lan_guards(self) -> None:
        for name, secret_keys in NEW_APPS.items():
            raw = _raw(name)
            notes = raw["hardware_notes"].lower()
            if not secret_keys or name in {"donetick", "grist", "karakeep", "wakapi", "yamtrack"}:
                with self.subTest(name):
                    self.assertTrue(
                        any(w in notes for w in ("login", "allow_from", "allow-from", "first visit", "first visitor", "password", "lan")),
                        notes,
                    )

        for name in ("grist", "owntracks-recorder", "myspeed"):
            raw = _raw(name)
            self.assertEqual(raw["ports"][0].get("allow_from"), LAN_ALLOW_FROM, name)
        for name in ("grist", "owntracks-recorder"):
            self.assertTrue(_raw(name).get("require_cluster_login"), name)

    def test_owntracks_preserves_builtin_config_files(self) -> None:
        raw = _raw("owntracks-recorder")
        mounts = raw["adapters"]["tier3_docker"]["mounts"]
        targets = {m["container"] for m in mounts}
        self.assertEqual(targets, {"/store"})
        self.assertEqual(raw["env_defaults"]["OTR_PORT"], "0")
        self.assertEqual(raw["env_defaults"]["OTR_HTTPHOST"], "0.0.0.0")

    def test_published_ports_unique_and_non_core(self) -> None:
        seen: dict[tuple[str, int], str] = {}
        for path in sorted(APPS.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw.get("type") == "stack":
                continue
            for port in raw.get("ports") or []:
                proto = str(port.get("proto", "tcp")).lower()
                expose = int(port.get("expose") or port["internal"])
                key = (proto, expose)
                if raw["name"] in NEW_APPS:
                    self.assertNotIn(expose, RESERVED_CORE_PORTS, f"{raw['name']} conflicts with core port {expose}")
                    self.assertNotIn(key, seen, f"{raw['name']} {key} also used by {seen.get(key)}")
                seen.setdefault(key, raw["name"])

    def test_fail_closed_entrypoint_wrappers(self) -> None:
        cases = (
            ("copyparty", "COPYPARTY_ADMIN_PASSWORD", "{{secret:copyparty-admin}}", "/z/cpp.sh"),
            ("paperless-ngx", "VALKEY_PASSWORD", "{{secret:valkey}}", "exec /init"),
            ("yamtrack", "VALKEY_PASSWORD", "{{secret:valkey}}", "exec /entrypoint.sh"),
        )
        for name, env_key, placeholder, expected_exec in cases:
            with self.subTest(name):
                dk = _raw(name)["adapters"]["tier3_docker"]
                cmd = dk["command"]
                self.assertEqual(cmd[0], "-c")
                script = cmd[1]
                self.assertIn(expected_exec, script)

                syntax = subprocess.run(["sh", "-n", "-c", script], capture_output=True, text=True, timeout=180)
                self.assertEqual(syntax.returncode, 0, syntax.stderr)

                for bad_value in ("", placeholder):
                    res = subprocess.run(
                        ["sh", "-c", script],
                        env={"PATH": "/usr/bin:/bin", env_key: bad_value},
                        capture_output=True,
                        text=True,
                        timeout=180,
                    )
                    self.assertNotEqual(res.returncode, 0, f"{name} accepted bad {env_key}={bad_value!r}")
                    self.assertIn(env_key, res.stderr)

        self.assertIn("rwmda,", _raw("copyparty")["adapters"]["tier3_docker"]["command"][1])

    def test_shared_valkey_secret_and_credentials_description(self) -> None:
        test_key = "a" * 64
        cat = AppCatalog()
        valkey_env, _ = resolve_secret_refs("valkey", cat.get_profile("valkey")["env_defaults"], lambda: test_key)
        paperless_env, _ = resolve_secret_refs(
            "paperless-ngx", cat.get_profile("paperless-ngx")["env_defaults"], lambda: test_key
        )
        yamtrack_env, _ = resolve_secret_refs(
            "yamtrack", cat.get_profile("yamtrack")["env_defaults"], lambda: test_key
        )
        self.assertEqual(paperless_env["VALKEY_PASSWORD"], valkey_env["VALKEY_PASSWORD"])
        self.assertEqual(yamtrack_env["VALKEY_PASSWORD"], valkey_env["VALKEY_PASSWORD"])

        for name, secret_keys in NEW_APPS.items():
            creds = describe_app_credentials(cat.get_profile(name), test_key)
            for key in secret_keys:
                self.assertIn(key, creds, f"{name} missing {key} in describe_app_credentials")
                self.assertEqual(len(creds[key]), 32)
        self.assertEqual(describe_app_credentials(cat.get_profile("copyparty"), test_key)["COPYPARTY_ADMIN_USER"], "admin")
        self.assertEqual(describe_app_credentials(cat.get_profile("paperless-ngx"), test_key)["PAPERLESS_ADMIN_USER"], "admin")

    def test_stacks_and_catalog_browser_integration(self) -> None:
        cat = AppCatalog()
        all_profiles = cat.list_profiles()
        by_name = {p["name"]: p for p in all_profiles}
        for name in set(NEW_APPS) | set(NEW_STACKS):
            in_category = filter_profiles(all_profiles, category=by_name[name]["category"])
            self.assertIn(name, {p["name"] for p in in_category})

        for stack_name, members in NEW_STACKS.items():
            with self.subTest(stack_name):
                raw = _raw(stack_name)
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                self.assertTrue(analyze_profile_security(raw)["valid"])
                stack = cat.get_profile(stack_name)
                self.assertEqual([s["app"] for s in stack["services"]], members)
                for member in members:
                    cat.get_profile(member)
                summary = summarize_profile(stack, get_profile=cat.get_profile)
                self.assertEqual(summary["kind"], "stack")
                self.assertIn("arm64", summary["arches"])
                if stack_name != "household-life-stack":
                    self.assertEqual(summary["arches"], ["arm64", "amd64"])
                self.assertGreater(summary["total_min_ram_mb"], 0)
                info = build_app_info(stack, get_profile=cat.get_profile)
                self.assertEqual(info["name"], stack_name)
                self.assertEqual(len(info["services"]), len(members))

        self.assertTrue(_raw("household-life-stack")["description"].startswith("START HERE:"))


if __name__ == "__main__":
    unittest.main()
