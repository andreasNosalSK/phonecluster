"""Unmocked regression tests for Hybrid Tier 2/3 Profile upgrades, 11 new ARM64 profiles,
verified SHA-256 Tier 2 installers, and the `phonecluster.scaffold` custom profile generator.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from phonecluster.apps import (
    VALID_APP_CATEGORIES,
    AppCatalog,
    analyze_profile_security,
    validate_profile,
)
from phonecluster.scaffold import (
    RESERVED_CORE_PORTS,
    collect_used_ports,
    scaffold_custom_profile,
    select_free_port,
)
from phonecluster.state_vault import is_code_only_relpath

REPO_ROOT = Path(__file__).resolve().parent.parent
APPS_DIR = REPO_ROOT / "apps"
SCRIPTS_APPS_DIR = REPO_ROOT / "scripts" / "apps"

UPGRADED_HYBRID_APPS = ("vaultwarden", "syncthing", "beszel-hub", "ntfy-alerts")

# Linux capabilities Docker grants by default; profiles drop all of them except what each image needs.
DEFAULT_DOCKER_CAPS = frozenset({
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE",
    "NET_RAW", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
})
# Verified in real containers (rootful-Docker ownership, worker uid != container uids): images that run as
# root need DAC_OVERRIDE to write their data folder, which belongs to the worker's user, and with every
# capability dropped they never start; AdGuard Home also binds :53. Images with their own non-root user
# keep nothing.
KEPT_CAPS: dict[str, frozenset[str]] = {
    "wyoming-piper": frozenset({"DAC_OVERRIDE"}),
    "wyoming-whisper": frozenset({"DAC_OVERRIDE"}),
    "wyoming-openwakeword": frozenset({"DAC_OVERRIDE"}),
    "adguard-home": frozenset({"DAC_OVERRIDE", "NET_BIND_SERVICE"}),
    "zigbee2mqtt": frozenset({"DAC_OVERRIDE"}),
    "forgejo-runner": frozenset(),
    "homebox": frozenset({"DAC_OVERRIDE"}),
    "filebrowser": frozenset({"DAC_OVERRIDE"}),
    "navidrome": frozenset({"DAC_OVERRIDE"}),
    "kiwix-offline-wiki": frozenset(),
}

NEW_SINGLE_APPS: dict[str, dict] = {
    "wyoming-piper": {
        "image": "rhasspy/wyoming-piper:2.5.5",
        "ports": [("tcp", 10200, 10200)],
        "thermal_pausable": False,
        "tier2": False,
    },
    "wyoming-whisper": {
        "image": "rhasspy/wyoming-whisper:2.4.0",
        "ports": [("tcp", 10300, 10300)],
        "thermal_pausable": True,
        "tier2": False,
    },
    "wyoming-openwakeword": {
        "image": "rhasspy/wyoming-openwakeword:1.10.0",
        "ports": [("tcp", 10400, 10400)],
        "thermal_pausable": False,
        "tier2": False,
    },
    "adguard-home": {
        "image": "adguard/adguardhome:v0.107.55",
        "ports": [("udp", 53, 5354), ("tcp", 53, 5354), ("tcp", 3000, 3053)],
        "thermal_pausable": False,
        "tier2": True,
    },
    "zigbee2mqtt": {
        "image": "koenkk/zigbee2mqtt:2.14.4",
        "ports": [("tcp", 8080, 8098)],
        "thermal_pausable": False,
        "tier2": True,
    },
    "forgejo-runner": {
        "image": "code.forgejo.org/forgejo/runner:5.0.4",
        "ports": [],
        "thermal_pausable": True,
        "tier2": True,
    },
    "homebox": {
        "image": "ghcr.io/sysadminsmedia/homebox:0.27.1",
        "ports": [("tcp", 7745, 7745)],
        "thermal_pausable": False,
        "tier2": False,
    },
    "filebrowser": {
        "image": "filebrowser/filebrowser:v2.31.2",
        "ports": [("tcp", 8080, 8086)],
        "thermal_pausable": False,
        "tier2": True,
    },
    "navidrome": {
        "image": "deluan/navidrome:0.53.3",
        "ports": [("tcp", 4533, 4533)],
        "thermal_pausable": False,
        "tier2": True,
    },
    "kiwix-offline-wiki": {
        "image": "ghcr.io/kiwix/kiwix-serve:3.7.0",
        "ports": [("tcp", 8080, 8087)],
        "thermal_pausable": False,
        "tier2": True,
    },
}

NEW_INSTALL_SCRIPTS = (
    "install_vaultwarden.sh",
    "install_ntfy.sh",
    "install_adguard.sh",
    "install_zigbee2mqtt.sh",
    "install_forgejo_runner.sh",
    "install_filebrowser.sh",
    "install_navidrome.sh",
)


def _load_raw(name: str) -> dict:
    return json.loads((APPS_DIR / f"{name}.json").read_text(encoding="utf-8"))


class TestHybridProfileUpgrades(unittest.TestCase):
    def test_four_upgraded_profiles_have_valid_tier3_and_tier2_adapters(self) -> None:
        catalog = AppCatalog()
        for name in UPGRADED_HYBRID_APPS:
            with self.subTest(app=name):
                raw = _load_raw(name)
                clean = validate_profile(raw)
                sec = analyze_profile_security(raw)
                self.assertTrue(sec["valid"], sec.get("errors"))
                self.assertIn("tier3_docker", clean["adapters"])
                self.assertIn("tier2_debian", clean["adapters"])
                self.assertEqual(clean["preferred_tiers"], [3, 2])
                t2 = clean["adapters"]["tier2_debian"]
                self.assertTrue(t2.get("start_cmd"))
                self.assertTrue(str(t2.get("workdir", "")).startswith("/srv/phonecluster/"))
                if t2.get("install_script"):
                    rel = t2["install_script"]
                    self.assertTrue((REPO_ROOT / rel).is_file(), f"Missing {rel}")
                    self.assertTrue(is_code_only_relpath(rel), f"{rel} not in code allowlist")
                self.assertEqual(catalog.get_profile(name)["name"], name)

        # Verify credentials & security defaults preserved
        vw = _load_raw("vaultwarden")
        self.assertEqual(vw["env_defaults"]["SIGNUPS_ALLOWED"], "false")
        self.assertEqual(vw["env_defaults"]["ADMIN_TOKEN"], "{{secret:vaultwarden-admin}}")
        self.assertIn("ADMIN_TOKEN", vw["adapters"]["tier2_debian"]["start_cmd"])

        st = _load_raw("syncthing")
        self.assertIn("syncthing", st["adapters"]["tier2_debian"]["apt"])
        self.assertEqual(st["adapters"]["tier2_debian"]["install_script"], "scripts/apps/syncthing_start.sh")

        bz = _load_raw("beszel-hub")
        self.assertEqual(bz["adapters"]["tier2_debian"]["install_script"], "scripts/apps/install_beszel.sh")

        nt = _load_raw("ntfy-alerts")
        self.assertEqual(nt["env_defaults"]["NTFY_AUTH_DEFAULT_ACCESS"], "deny-all")
        self.assertEqual(nt["adapters"]["tier2_debian"]["install_script"], "scripts/apps/install_ntfy.sh")
        self.assertIn("install_ntfy.sh start", nt["adapters"]["tier2_debian"]["start_cmd"])

    def test_vaultwarden_tier2_start_cmd_refuses_missing_admin_token(self) -> None:
        vw = validate_profile(_load_raw("vaultwarden"))
        start_cmd = vw["adapters"]["tier2_debian"]["start_cmd"]
        for bad_tok in ("", "{{secret:vaultwarden-admin}}"):
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "ADMIN_TOKEN": bad_tok}
            res = subprocess.run(["sh", "-c", start_cmd], env=env, capture_output=True, text=True, timeout=180)
            self.assertEqual(res.returncode, 1, (bad_tok, res.stdout, res.stderr))
            self.assertIn("ADMIN_TOKEN", res.stderr)

    def test_ntfy_tier2_launcher_enforces_deny_all_and_accounts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            app_dir = root / "ntfy-app"
            app_dir.mkdir()
            log_file = root / "ntfy.log"
            fake_ntfy = app_dir / "ntfy"
            fake_ntfy.write_text(
                "#!/bin/sh\n"
                f'if [ "$1 $2" = "user hash" ]; then read -r a; read -r b; [ "$a" = "$b" ] || exit 3; '
                f'echo "\\$2a\\$10\\$fakehash${{#a}}"; exit 0; fi\n'
                f'echo "SERVE $* DEFAULT=$NTFY_AUTH_DEFAULT_ACCESS USERS=$NTFY_AUTH_USERS ACCESS=$NTFY_AUTH_ACCESS '
                f'TOKENS=$NTFY_AUTH_TOKENS ADMINPW=${{NTFY_ADMIN_PASSWORD:-unset}}" >> "{log_file}"\n',
                encoding="utf-8",
            )
            fake_ntfy.chmod(0o755)
            token = "tk_" + "a1b2c3d4e5" * 2 + "f6g7h8i9j"
            topic = "alerts_topic_01"
            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "APP_DIR": str(app_dir),
                "NTFY_AUTH_FILE": str(root / "user.db"),
                "NTFY_CACHE_FILE": str(root / "cache.db"),
                "NTFY_ADMIN_USER": "phonecluster",
                "NTFY_ADMIN_PASSWORD": "p" * 32,
                "NTFY_ALERTS_TOKEN": token,
                "ALERTS_TOPIC": topic,
            }
            script = SCRIPTS_APPS_DIR / "install_ntfy.sh"
            ok = subprocess.run(
                ["sh", str(script), "start", "--listen-http", ":80"],
                env=base_env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            logged = log_file.read_text(encoding="utf-8")
            self.assertIn("DEFAULT=deny-all", logged)
            self.assertIn(f"ACCESS=phonecluster-alerts:{topic}:wo", logged)
            self.assertIn(f"TOKENS=phonecluster-alerts:{token}:phonecluster-alerts", logged)
            self.assertIn("ADMINPW=unset", logged)
            self.assertNotIn("p" * 32, logged)

            # Fail closed without admin password
            bad = subprocess.run(
                ["sh", str(script), "start"],
                env={**base_env, "NTFY_ADMIN_PASSWORD": "{{secret:ntfy-alerts-admin}}"},
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(bad.returncode, 1)


class TestNewArm64ProfilesAndStack(unittest.TestCase):
    def test_all_11_new_manifests_validate_and_pass_security_invariants(self) -> None:
        catalog = AppCatalog()
        for name, spec in NEW_SINGLE_APPS.items():
            with self.subTest(app=name):
                raw = _load_raw(name)
                clean = validate_profile(raw)
                sec = analyze_profile_security(raw)
                self.assertTrue(sec["valid"], sec.get("errors"))
                self.assertEqual(clean["name"], name)
                self.assertIn(clean["category"], VALID_APP_CATEGORIES)
                self.assertIsNotNone(clean["max_cpus"])
                self.assertLessEqual(len(raw.get("hardware_notes", "")), 240)
                self.assertEqual(clean["thermal_pausable"], spec["thermal_pausable"])

                # Exact port specifications
                actual_ports = [(p["proto"], p["internal"], p["expose"]) for p in clean["ports"]]
                self.assertEqual(actual_ports, spec["ports"])

                # Hardened Tier 3 Docker adapter checks
                dk = clean["adapters"]["tier3_docker"]
                self.assertEqual(dk["image"], spec["image"])
                self.assertFalse(dk["image"].endswith(":latest"), f"{name} must use a pinned image tag")
                self.assertIn(":", dk["image"], f"{name} image must include a pinned version tag")
                if KEPT_CAPS[name]:
                    self.assertEqual(DEFAULT_DOCKER_CAPS - set(dk["cap_drop"]), KEPT_CAPS[name])
                else:
                    self.assertEqual(dk["cap_drop"], ["ALL"])
                self.assertEqual(dk.get("cap_add") or [], [])
                self.assertTrue(dk["no_new_privileges"])
                self.assertIsNotNone(dk.get("pids_limit"))
                self.assertGreaterEqual(int(dk["pids_limit"]), 64)

                # Zero forbidden Docker privileges/mounts/devices on Tier 3
                dk_json = json.dumps(dk)
                self.assertNotIn("privileged", dk_json)
                self.assertNotIn("docker.sock", dk_json)
                self.assertNotIn("/dev/net/tun", dk_json)
                self.assertNotIn("/dev/ttyUSB", dk_json)
                for m in dk.get("mounts") or []:
                    self.assertFalse(str(m["subpath"]).startswith("/"))
                    self.assertNotIn("..", str(m["subpath"]))

                # Optional Tier 2 Debian adapter checks
                if spec["tier2"]:
                    self.assertIn("tier2_debian", clean["adapters"])
                    self.assertEqual(clean["preferred_tiers"], [3, 2])
                    t2 = clean["adapters"]["tier2_debian"]
                    self.assertTrue(t2.get("start_cmd"))
                    if t2.get("install_script"):
                        rel = t2["install_script"]
                        self.assertTrue((REPO_ROOT / rel).is_file(), f"Missing {rel}")
                        self.assertTrue(is_code_only_relpath(rel))
                else:
                    self.assertEqual(clean["preferred_tiers"], [3])

                # Catalog lookup works
                self.assertEqual(catalog.get_profile(name)["name"], name)

    def test_wyoming_voice_stack_resolves_all_three_members(self) -> None:
        raw = _load_raw("wyoming-voice-stack")
        clean = validate_profile(raw)
        sec = analyze_profile_security(raw)
        self.assertTrue(sec["valid"], sec.get("errors"))
        self.assertEqual(clean["type"], "stack")
        self.assertEqual(
            [s["app"] for s in clean["services"]],
            ["wyoming-piper", "wyoming-whisper", "wyoming-openwakeword"],
        )
        catalog = AppCatalog()
        for step in clean["services"]:
            member = catalog.get_profile(step["app"])
            self.assertEqual(member["type"], "app")

    def test_adguard_home_zigbee2mqtt_forgejo_and_kiwix_specifics(self) -> None:
        ag = validate_profile(_load_raw("adguard-home"))
        self.assertNotIn("NET_BIND_SERVICE", ag["adapters"]["tier3_docker"]["cap_drop"])
        self.assertIn("5354", ag["hardware_notes"])
        self.assertEqual(ag["env_defaults"]["ADGUARD_ADMIN_PASSWORD"], "{{secret:adguard-home}}")

        z2m = validate_profile(_load_raw("zigbee2mqtt"))
        self.assertTrue(z2m["env_defaults"]["ZIGBEE2MQTT_CONFIG_SERIAL_PORT"].startswith("tcp://"))
        self.assertEqual(z2m["env_defaults"]["ZIGBEE2MQTT_CONFIG_MQTT_PASSWORD"], "{{secret:mqtt}}")
        self.assertEqual(z2m["env_defaults"]["ZIGBEE2MQTT_CONFIG_FRONTEND_AUTH_TOKEN"], "{{secret:zigbee2mqtt}}")
        self.assertEqual(z2m["env_defaults"]["Z2M_ONBOARD_NO_SERVER"], "1")
        self.assertNotIn("/dev/ttyUSB", json.dumps(z2m["adapters"]["tier3_docker"]))

        fg = validate_profile(_load_raw("forgejo-runner"))
        self.assertEqual(fg["ports"], [])
        self.assertTrue(fg["thermal_pausable"])

        kw = validate_profile(_load_raw("kiwix-offline-wiki"))
        self.assertIn("kiwix-tools", kw["adapters"]["tier2_debian"]["apt"])
        self.assertIn("kiwix_start.sh", kw["adapters"]["tier2_debian"]["start_cmd"])
        self.assertIn("kiwix-serve --port", (REPO_ROOT / "scripts" / "apps" / "kiwix_start.sh").read_text(encoding="utf-8"))

        nv = validate_profile(_load_raw("navidrome"))
        music_mount = next(m for m in nv["adapters"]["tier3_docker"]["mounts"] if m["container"] == "/music")
        self.assertTrue(music_mount.get("read_only"))

    def test_zero_port_collisions_and_zero_unverified_pipes_across_entire_catalog(self) -> None:
        seen: dict[tuple[str, int], str] = {}
        for path in sorted(APPS_DIR.glob("*.json")):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"curl\b[^\"'\n]*\|\s*(?:ba)?sh\b", f"Unverified curl|sh in {path.name}")
            self.assertNotRegex(text, r"curl\b[^\"'\n]*\|\s*tar\b", f"Unverified curl|tar in {path.name}")
            raw = json.loads(text)
            clean = validate_profile(raw)
            self.assertLessEqual(len(raw.get("hardware_notes", "")), 300, path.name)
            if clean["type"] != "app":
                continue
            for p in clean["ports"]:
                ex = int(p.get("expose") or p["internal"])
                self.assertNotIn(ex, RESERVED_CORE_PORTS, f"{path.name} uses reserved core port {ex}")
                key = (p["proto"], ex)
                self.assertNotIn(key, seen, f"Port collision {key} between {seen.get(key)} and {path.name}")
                seen[key] = clean["name"]

        # wg-easy intentionally skipped (no /dev/net/tun in Snap Docker)
        self.assertFalse((APPS_DIR / "wg-easy.json").exists())


class TestTier2InstallScriptsIntegrity(unittest.TestCase):
    def test_all_new_install_scripts_syntax_allowlist_and_sha256_checks(self) -> None:
        for script_name in NEW_INSTALL_SCRIPTS:
            path = SCRIPTS_APPS_DIR / script_name
            with self.subTest(script=script_name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                self.assertTrue(is_code_only_relpath(f"scripts/apps/{script_name}"))
                mode = stat.S_IMODE(path.stat().st_mode)
                self.assertTrue(bool(mode & 0o100), f"{script_name} must be executable")
                chk = subprocess.run(["sh", "-n", str(path)], capture_output=True, text=True, timeout=180)
                self.assertEqual(chk.returncode, 0, chk.stderr)
                src = path.read_text(encoding="utf-8")
                self.assertIn("sha256sum -c", src)
                self.assertNotRegex(src, r"curl\b[^\n]*\|\s*(?:ba)?sh\b")
                self.assertNotRegex(src, r"curl\b[^\n]*\|\s*tar\b")

    def test_install_scripts_verify_sha256_and_reject_tampered_downloads(self) -> None:
        """Unmocked execution against local tarballs + real sha256sum + real tar."""
        cases = [
            ("install_adguard.sh", "AdGuardHome_linux_arm64.tar.gz", "AdGuardHome/AdGuardHome", "AdGuardHome", "ADGUARD_SHA256"),
            ("install_filebrowser.sh", "linux-arm64-filebrowser.tar.gz", "filebrowser", "filebrowser", "FILEBROWSER_SHA256"),
            ("install_navidrome.sh", "navidrome_0.53.3_linux_arm64.tar.gz", "navidrome", "navidrome", "NAVIDROME_SHA256"),
            ("install_ntfy.sh", "ntfy_2.14.0_linux_arm64.tar.gz", "ntfy_2.14.0_linux_arm64/ntfy", "ntfy", "NTFY_SHA256"),
            ("install_forgejo_runner.sh", "forgejo-runner-5.0.4-linux-arm64", None, "forgejo-runner", "FORGEJO_RUNNER_SHA256"),
        ]
        for script_name, asset_name, tar_member, out_bin, sha_env in cases:
            with self.subTest(script=script_name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                srv_dir = root / "assets"
                srv_dir.mkdir()
                asset_path = srv_dir / asset_name
                if tar_member is not None:
                    src_payload = root / "bin_payload"
                    src_payload.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
                    src_payload.chmod(0o755)
                    with tarfile.open(asset_path, "w:gz") as tf:
                        tf.add(src_payload, arcname=tar_member)
                else:
                    asset_path.write_text("#!/bin/sh\necho runner-ok\n", encoding="utf-8")

                good_sha = hashlib.sha256(asset_path.read_bytes()).hexdigest()
                bad_sha = ("0" if good_sha[0] != "0" else "1") + good_sha[1:]

                fake_bin = root / "bin"
                fake_bin.mkdir()
                # Local curl helper serving files from srv_dir without network access
                fake_curl = fake_bin / "curl"
                fake_curl.write_text(
                    "#!/bin/sh\n"
                    "set -eu\n"
                    "OUT=''\n"
                    "URL=''\n"
                    'while [ "$#" -gt 0 ]; do\n'
                    '  case "$1" in\n'
                    '    -o) OUT="$2"; shift 2 ;;\n'
                    '    -*) shift ;;\n'
                    '    *) URL="$1"; shift ;;\n'
                    '  esac\n'
                    "done\n"
                    'BASE="${URL##*/}"\n'
                    f'cp "{srv_dir}/${{BASE}}" "$OUT"\n',
                    encoding="utf-8",
                )
                fake_curl.chmod(0o755)

                app_dir = root / "app"
                base_env = {
                    "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "APP_DIR": str(app_dir),
                    "TMPDIR": str(root),
                }

                # 1. Tampered/mismatched SHA-256 MUST fail closed and NOT install the binary
                res_bad = subprocess.run(
                    ["sh", str(SCRIPTS_APPS_DIR / script_name)],
                    env={**base_env, sha_env: bad_sha},
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                self.assertNotEqual(res_bad.returncode, 0, f"{script_name} accepted mismatched SHA-256!")
                self.assertFalse((app_dir / out_bin).exists())

                # 2. Valid SHA-256 succeeds and installs executable binary
                res_ok = subprocess.run(
                    ["sh", str(SCRIPTS_APPS_DIR / script_name)],
                    env={**base_env, sha_env: good_sha},
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                self.assertEqual(res_ok.returncode, 0, res_ok.stderr + res_ok.stdout)
                self.assertTrue((app_dir / out_bin).is_file())
                self.assertTrue(os.access(app_dir / out_bin, os.X_OK))


class TestCustomProfileScaffolder(unittest.TestCase):
    def test_used_ports_follow_every_change_of_the_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            shop, wiki = Path(tmp) / "shop.json", Path(tmp) / "custom" / "wiki.json"
            wiki.parent.mkdir()
            shop.write_text(json.dumps({"name": "shop", "ports": [{"internal": 80, "expose": 18301}, {"internal": 18302}, {"expose": True}]}))
            wiki.write_text(json.dumps({"name": "wiki", "ports": [{"expose": 18303}]}))
            ours = lambda **kw: collect_used_ports(tmp, **kw) - RESERVED_CORE_PORTS  # noqa: E731
            self.assertEqual(ours(), {18301, 18302, 18303})
            self.assertEqual(ours(exclude_app="shop"), {18303})
            wiki.write_text(json.dumps({"name": "wiki", "ports": [{"expose": 18304}]}))
            self.assertEqual(ours(), {18301, 18302, 18304}, "a changed file counts at once")
            shop.unlink()
            wiki.write_text("{broken")
            self.assertEqual(ours(), set())

    def test_collect_used_ports_and_select_free_port(self) -> None:
        used = collect_used_ports(APPS_DIR)
        self.assertTrue(RESERVED_CORE_PORTS.issubset(used))
        # Spot-check both existing and new catalog ports
        for expected in (8222, 8094, 8098, 8086, 8087, 4533, 7745, 5354, 3053, 10200, 10300, 10400):
            self.assertIn(expected, used)

        free_port = select_free_port(APPS_DIR)
        self.assertNotIn(free_port, used)
        self.assertTrue(8100 <= free_port <= 8999)

        # Rejects reserved core ports and colliding catalog ports
        for blocked in (8080, 8765, 8766, 8767, 8888, 8222, 8098, 8086):
            with self.assertRaises(ValueError, msg=f"Should reject port {blocked}"):
                select_free_port(APPS_DIR, preferred_port=blocked)

    def test_scaffold_custom_profile_writes_hardened_manifest_and_enforces_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            apps_dir = Path(td) / "apps"
            apps_dir.mkdir()
            # Seed one built-in profile occupying port 8100
            (apps_dir / "existing-svc.json").write_text(
                json.dumps(
                    {
                        "name": "existing-svc",
                        "type": "app",
                        "category": "homelab",
                        "max_cpus": 1.0,
                        "ports": [{"proto": "tcp", "internal": 8080, "expose": 8100}],
                        "adapters": {"tier3_docker": {"image": "nginx:1.27-alpine"}},
                    }
                ),
                encoding="utf-8",
            )

            # 1. Auto-picks 8101 (skipping colliding 8100), injects hardening & writes atomically
            res = scaffold_custom_profile(
                "my-sensor-ui",
                image="ghcr.io/example/sensor-ui:1.2.3",
                apps_dir=apps_dir,
                internal_port=8080,
                category="homelab",
                description="Custom sensor dashboard",
                env_defaults={"TZ": "UTC"},
                tier2_exec="/usr/local/bin/sensor-ui --port 8080",
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["port"], 8101)
            out_path = Path(res["path"])
            self.assertTrue(out_path.is_file())
            self.assertEqual(out_path, (apps_dir / "custom" / "my-sensor-ui.json").resolve())
            self.assertEqual(list((apps_dir / "custom").glob("*.tmp")), [])
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)

            prof = res["profile"]
            dk = prof["adapters"]["tier3_docker"]
            self.assertEqual(dk["cap_drop"], ["ALL"])
            self.assertTrue(dk["no_new_privileges"])
            self.assertEqual(dk["pids_limit"], 256)
            self.assertEqual(dk["mounts"], [{"subpath": "data", "container": "/data"}])
            self.assertIn("tier2_debian", prof["adapters"])
            self.assertEqual(prof["preferred_tiers"], [3, 2])
            self.assertTrue(res["security"]["valid"])

            # Loads cleanly through AppCatalog
            cat = AppCatalog(apps_dir=apps_dir)
            loaded = cat.get_profile("my-sensor-ui")
            self.assertEqual(loaded["source"], "custom")
            self.assertEqual(loaded["ports"][0]["expose"], 8101)

            # 2. Next auto-scaffold skips BOTH 8100 (builtin) and 8101 (custom)!
            res2 = scaffold_custom_profile(
                "second-app",
                image="ghcr.io/example/second:2.0.0",
                apps_dir=apps_dir,
                write=False,
            )
            self.assertEqual(res2["port"], 8102)
            self.assertFalse(Path(res2["path"]).exists())

            # 3. Refuses overwrite unless overwrite=True
            with self.assertRaises(FileExistsError):
                scaffold_custom_profile("my-sensor-ui", image="ghcr.io/example/sensor-ui:1.2.4", apps_dir=apps_dir)

            # Overwrite=True can reuse its own port 8101
            res_ov = scaffold_custom_profile(
                "my-sensor-ui",
                image="ghcr.io/example/sensor-ui:1.2.4",
                apps_dir=apps_dir,
                expose_port=8101,
                overwrite=True,
            )
            self.assertEqual(res_ov["profile"]["adapters"]["tier3_docker"]["image"], "ghcr.io/example/sensor-ui:1.2.4")

            # 4. Rejects reserved core ports, colliding ports, unsafe mounts, and symlink targets
            for bad_port in (8080, 8765, 8100, 8101):
                with self.assertRaises(ValueError):
                    scaffold_custom_profile(
                        "bad-port-app",
                        image="alpine:3.20",
                        apps_dir=apps_dir,
                        expose_port=bad_port,
                    )

            with self.assertRaises(ValueError):
                scaffold_custom_profile(
                    "bad-mount-app",
                    image="alpine:3.20",
                    apps_dir=apps_dir,
                    mounts=[{"subpath": "sock", "container": "/var/run/docker.sock"}],
                )

            sym_target = Path(td) / "outside.json"
            sym_target.write_text("{}", encoding="utf-8")
            (apps_dir / "custom" / "sym-app.json").symlink_to(sym_target)
            with self.assertRaises(ValueError):
                scaffold_custom_profile(
                    "sym-app",
                    image="alpine:3.20",
                    apps_dir=apps_dir,
                    overwrite=True,
                )


if __name__ == "__main__":
    unittest.main()
