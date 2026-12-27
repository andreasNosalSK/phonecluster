"""Regression tests for the December review of the auto-update, USB hardening and ops-pack work.

Covers: the root USB recovery helper only importing root-owned code, safe paths in generated root
units and hooks, generated admin logins for Vaultwarden / Linkding / Node-RED, and that the new
helper files ship in the .deb, code-only sync and wheel.
"""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from phonecluster.apps import validate_profile
from phonecluster.appsecrets import derive_app_secret, describe_app_credentials
from phonecluster.state_vault import collect_code_only_files, is_code_only_relpath
from phonecluster.usb_watchdog import generate_socket_helper_units

REPO_ROOT = Path(__file__).resolve().parent.parent
APPS_DIR = REPO_ROOT / "apps"
SCRIPTS_DIR = REPO_ROOT / "scripts"
KEY = "r" * 64


def _load_recover_helper():
    spec = importlib.util.spec_from_file_location(
        "phonecluster_usb_recover_review", SCRIPTS_DIR / "phonecluster-usb-recover.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _profile(name: str) -> dict:
    return validate_profile(json.loads((APPS_DIR / f"{name}.json").read_text(encoding="utf-8")))


class TestRootUsbHelperImportsOnlyRootOwnedCode(unittest.TestCase):
    def setUp(self) -> None:
        self.helper = _load_recover_helper()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "install"
        pkg = self.root / "phonecluster"
        pkg.mkdir(parents=True)
        for name in ("__init__.py", "config.py"):
            (pkg / name).write_text("# fixture\n", encoding="utf-8")
            (pkg / name).chmod(0o644)
        pkg.chmod(0o755)
        self.root.chmod(0o755)

    def test_package_root_comes_from_argv_or_the_install_default(self) -> None:
        self.assertEqual(self.helper.package_root_from_argv(["--package-root", "/srv/pc"]), Path("/srv/pc"))
        self.assertEqual(self.helper.package_root_from_argv(["--config", "x", "--package-root=/srv/pc2"]), Path("/srv/pc2"))
        fallback = self.helper.package_root_from_argv(["--config", "x"])
        self.assertIn(fallback, {Path("/opt/phonecluster"), REPO_ROOT})

    def test_tree_owned_by_another_user_is_refused_for_root(self) -> None:
        # Fixture files belong to the test user, so a root-run helper must refuse them.
        with self.assertRaises(RuntimeError) as ctx:
            self.helper.assert_root_owned_tree(self.root, owner_uid=0 if os.getuid() != 0 else 1)
        self.assertIn("must be owned by uid", str(ctx.exception))

    def _fake_stat(self, overrides: dict[str, tuple[int, int]]):
        """Pretend everything is root-owned 0755/0644 except paths in `overrides` ({path: (mode, uid)})."""

        def _stat(path: str) -> os.stat_result:
            if path in overrides:
                mode, uid = overrides[path]
            else:
                mode, uid = ((stat.S_IFDIR | 0o755) if os.path.isdir(path) else (stat.S_IFREG | 0o644)), 0
            return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))

        return _stat

    def test_root_owned_tree_is_accepted_and_any_writable_or_foreign_entry_refused(self) -> None:
        root = self.root.resolve()
        pyc_dir = root / "phonecluster" / "__pycache__"
        pyc_dir.mkdir()
        pyc = pyc_dir / "config.cpython-312.pyc"
        pyc.write_bytes(b"\0")
        self.assertEqual(self.helper.assert_root_owned_tree(root, stat_fn=self._fake_stat({})), root)
        cases = {
            "group-writable source": {str(root / "phonecluster" / "config.py"): (stat.S_IFREG | 0o664, 0)},
            "user-owned bytecode": {str(pyc): (stat.S_IFREG | 0o644, 1000)},
            "world-writable ancestor": {str(root.parent): (stat.S_IFDIR | 0o777, 0)},
            "symlinked package dir": {str(root / "phonecluster"): (stat.S_IFLNK | 0o777, 0)},
        }
        for label, overrides in cases.items():
            with self.subTest(label), self.assertRaises(RuntimeError):
                self.helper.assert_root_owned_tree(root, stat_fn=self._fake_stat(overrides))

    def test_missing_package_is_refused(self) -> None:
        with self.assertRaises(RuntimeError):
            self.helper.assert_root_owned_tree(Path(self.tmp.name) / "empty", owner_uid=os.getuid())

    def test_generated_units_pin_a_root_owned_install_and_isolated_python(self) -> None:
        units = generate_socket_helper_units(config_path="/home/pi/phonecluster/config/cluster.json")
        exec_start = next(line for line in units["service_unit"].splitlines() if line.startswith("ExecStart="))
        self.assertIn("/usr/bin/python3 -I /opt/phonecluster/scripts/phonecluster-usb-recover.py", exec_start)
        self.assertIn("--package-root /opt/phonecluster", exec_start)
        self.assertEqual(units["package_root"], "/opt/phonecluster")
        for bad in ("relative/cluster.json", "/home/pi/my cluster.json", "/tmp/x';rm -rf /;'", "/opt/../etc/x"):
            with self.assertRaises(ValueError, msg=bad):
                generate_socket_helper_units(config_path=bad)
        with self.assertRaises(ValueError):
            generate_socket_helper_units(package_root="/opt/phone cluster")

    def test_helper_and_package_ship_in_the_root_owned_deb_payload(self) -> None:
        files = collect_code_only_files(REPO_ROOT)
        self.assertIn("scripts/phonecluster-usb-recover.py", files)
        self.assertIn("phonecluster/usb_watchdog.py", files)
        self.assertFalse(is_code_only_relpath("scripts/other-tool.py"))


class TestRootInstallScriptsValidatePaths(unittest.TestCase):
    def _run(self, script: str, *args: str) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k != "PHONECLUSTER_CONFIG"}
        return subprocess.run(
            ["bash", str(SCRIPTS_DIR / script), *args], env=env, capture_output=True, text=True, timeout=180
        )

    def test_apt_hook_rejects_paths_that_could_break_out_of_the_root_hook(self) -> None:
        for bad in ("relative/repo", "/srv/pc'; touch /tmp/pwned; '", "/srv/my repo", "/srv/$(id)"):
            res = self._run("install_apt_hook.sh", "--user-account", "pi", "--repo-dir", bad, "--dry-run")
            self.assertEqual(res.returncode, 2, (bad, res.stdout))
            self.assertIn("absolute path", res.stderr)
        ok = self._run("install_apt_hook.sh", "--user-account", "pi", "--repo-dir", "/srv/phonecluster", "--dry-run")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("PC_REPO='/srv/phonecluster'", ok.stdout)

    def test_autoupdate_timer_rejects_unsafe_unit_paths(self) -> None:
        for flag, bad in (("--config", "config/cluster.json"), ("--backup-dir", "/mnt/usb backup"), ("--repo-dir", "/srv/%h/pc")):
            res = self._run("install_autoupdate_timer.sh", "--system", "--user-account", "pi", flag, bad, "--dry-run")
            self.assertEqual(res.returncode, 2, (flag, bad, res.stdout))
            self.assertIn("absolute path", res.stderr)
        ok = self._run(
            "install_autoupdate_timer.sh", "--system", "--user-account", "pi",
            "--config", "/srv/phonecluster/config/cluster.json", "--dry-run",
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("--config /srv/phonecluster/config/cluster.json", ok.stdout)


class TestGeneratedAdminLogins(unittest.TestCase):
    def test_vaultwarden_gets_an_admin_token_to_invite_the_first_user(self) -> None:
        prof = _profile("vaultwarden")
        self.assertEqual(prof["env_defaults"]["SIGNUPS_ALLOWED"], "false")
        self.assertEqual(describe_app_credentials(prof, KEY), {"ADMIN_TOKEN": derive_app_secret(KEY, "vaultwarden-admin")})

    def test_linkding_creates_a_generated_superuser(self) -> None:
        creds = describe_app_credentials(_profile("linkding-bookmarks"), KEY)
        self.assertEqual(
            creds,
            {"LD_SUPERUSER_NAME": "phonecluster", "LD_SUPERUSER_PASSWORD": derive_app_secret(KEY, "linkding-bookmarks")},
        )

    def test_nodered_editor_is_locked_by_a_managed_settings_file(self) -> None:
        prof = _profile("nodered-plc-lab")
        creds = describe_app_credentials(prof, KEY)
        self.assertEqual(creds["NODE_RED_PASSWORD"], derive_app_secret(KEY, "nodered-plc-lab"))
        self.assertEqual(creds["NODE_RED_USERNAME"], "phonecluster")
        docker = prof["adapters"]["tier3_docker"]
        self.assertEqual(docker["install_script"], "scripts/apps/nodered_settings.js")
        self.assertEqual(docker["command"], ["--settings", "/data/nodered_settings.js"])
        tier2 = prof["adapters"]["tier2_debian"]
        self.assertEqual(tier2["install_script"], "scripts/apps/nodered_settings.js")
        self.assertIn("--settings /srv/phonecluster/nodered-plc-lab/nodered_settings.js", tier2["start_cmd"])
        src = (SCRIPTS_DIR / "apps" / "nodered_settings.js").read_text(encoding="utf-8")
        for needle in ('type: "credentials"', "process.env.NODE_RED_PASSWORD", "timingSafeEqual", 'flowFile: "flows.json"'):
            self.assertIn(needle, src)

    def test_nodered_settings_ship_everywhere_the_app_can_be_deployed_from(self) -> None:
        self.assertIn("scripts/apps/nodered_settings.js", collect_code_only_files(REPO_ROOT))
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('"scripts/apps/*.js"', pyproject)


if __name__ == "__main__":
    unittest.main()
