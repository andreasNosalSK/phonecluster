"""`pc adb setup` asks a phone several things in one adb call; each answer must still be read on its own."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))

from test_adb_setup import FakePhones  # noqa: E402

from phonecluster import adb_setup  # noqa: E402
from phonecluster.android_helpers import adb_steps_script, parse_adb_steps  # noqa: E402
from phonecluster.onboard import apply_android_adb_hardening  # noqa: E402


def _sh(script: str, path: str = "") -> subprocess.CompletedProcess:
    env = {**os.environ, "PATH": f"{path}:{os.environ['PATH']}"} if path else None
    return subprocess.run(["sh", "-c", script], capture_output=True, text=True, stdin=subprocess.DEVNULL, env=env, timeout=180)


class StepsInOneCallTest(unittest.TestCase):
    def test_every_command_runs_and_reports_its_own_exit_code(self) -> None:
        cmds = ["echo first", "sh -c 'echo broken >&2; exit 3'", "printf 'no newline'", "true"]
        res = _sh(adb_steps_script(cmds))
        self.assertEqual(
            parse_adb_steps(res.stdout, res.returncode, len(cmds)),
            [(0, "first"), (3, "broken"), (0, "no newline"), (0, "")],
        )

    def test_a_phone_that_goes_away_half_way_is_never_a_success(self) -> None:
        self.assertEqual([rc for rc, _ in parse_adb_steps("@@pc-rc 0 0\r\n", 0, 3)], [0, 1, 1])
        self.assertEqual([rc for rc, _ in parse_adb_steps("", 124, 2)], [124, 124])


class OnboardHardeningTest(unittest.TestCase):
    def test_a_refused_tweak_is_named_and_the_others_still_run(self) -> None:
        def runner(argv: list[str], **_kw: object) -> subprocess.CompletedProcess:
            fakes = "device_config() { return 0; }; dumpsys() { return 0; }; settings() { [ \"$3\" != captive_portal_mode ] || { echo denied; return 5; }; }; "
            return _sh(fakes + argv[4].replace("/system/bin/device_config", "device_config"))

        res = apply_android_adb_hardening("SER9999", sdk_int=33, cmd_runner=runner)
        self.assertFalse(res["ok"])
        self.assertEqual([r["step"] for r in res["results"] if not r["ok"]], ["captive_portal_off"])
        self.assertEqual(res["results"][-1], {"step": "captive_portal_off", "ok": False, "returncode": 5, "detail": "denied"})
        self.assertEqual(len(res["results"]), 7)

    def test_a_timeout_fails_every_step(self) -> None:
        def runner(argv: list[str], **_kw: object) -> subprocess.CompletedProcess:
            raise subprocess.TimeoutExpired(argv, 90)

        res = apply_android_adb_hardening("SER9999", sdk_int=33, cmd_runner=runner)
        self.assertEqual([r["ok"] for r in res["results"]], [False] * 7)


class PhoneCallsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.w = FakePhones()
        self.addCleanup(self.w.close)

    def test_probe_script_reports_each_termux_app_from_a_real_shell(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pm = Path(tmp, "pm")
            pm.write_text('#!/bin/sh\n[ "$2" = com.termux.api ] && exit 1\necho "package:/data/app/$2/base.apk"\n')
            pm.chmod(0o755)
            kv = adb_setup._parse_kv(_sh(adb_setup._PROBE_SCRIPT, tmp).stdout)
        self.assertEqual(kv["pkg_com.termux"], "package:/data/app/com.termux/base.apk")
        self.assertEqual(kv["pkg_com.termux.boot"], "package:/data/app/com.termux.boot/base.apk")
        self.assertEqual(kv["pkg_com.termux.api"], "")

    def test_probe_is_one_call(self) -> None:
        self.w.add_android("SER1", packages=["com.termux"])
        info = adb_setup.probe_phone(self.w.client(), "SER1")
        self.assertEqual(info.packages, {"termux": True, "termux-boot": False, "termux-api": False})
        self.assertEqual(len(self.w.calls()), 1)

    def test_hardening_names_only_the_tweak_that_failed(self) -> None:
        self.w.add_android("SER1", refuses=["max_phantom_processes"])
        info = adb_setup.PhoneInfo(serial="SER1", os="android", sdk=33)
        failed, boot = adb_setup.harden_android(self.w.client(), info)
        self.assertEqual(failed, ["Phantom Process Killer (Android 12)"])
        self.assertTrue(boot)
        self.assertEqual(len(self.w.calls()), 1)

    def test_hardening_skips_device_config_before_android_12_and_sees_a_missing_boot_app(self) -> None:
        self.w.add_android("SER1", packages=["com.termux"])
        info = adb_setup.PhoneInfo(serial="SER1", os="android", sdk=30)
        self.assertEqual(adb_setup.harden_android(self.w.client(), info), ([], False))
        self.assertNotIn("device_config", str(self.w.calls()))

    def test_locked_screen_is_still_noticed(self) -> None:
        self.w.add_android("SER1", locked=True)
        self.assertFalse(adb_setup._screen_ready(self.w.client(), "SER1"))
        self.w.add_android("SER2")
        self.assertTrue(adb_setup._screen_ready(self.w.client(), "SER2"))

    def test_upgrade_refreshes_the_package_index_once(self) -> None:
        for upgrade, wanted in ((True, ["upgrade", "install"]), (False, ["update", "install"])):
            with self.subTest(upgrade=upgrade), tempfile.TemporaryDirectory() as tmp:
                script = adb_setup.render_phone_setup_script(
                    run_key="0" * 16, channel="termux", master="127.0.0.1:1", bundle_sha256="0" * 64,
                    hub_url="http://127.0.0.1:1", upgrade=upgrade)
                part = script.split("# 1. Packages\n", 1)[1].split("step packages", 1)[0]
                log = Path(tmp, "log")
                prelude = (f'CHANNEL=termux; UPGRADE={int(upgrade)}; pkg() {{ echo "$1" >> {log}; }}; fail() {{ exit 9; }}\n'
                           f'dpkg() {{ echo repair >> {log}; false; }}\n')
                # No termux-wake-lock on this computer, so the packages count as missing.
                res = subprocess.run(["bash", "-c", prelude + part], capture_output=True, text=True, timeout=180)
                self.assertEqual(res.returncode, 0, res.stderr)
                # An installation that was cut off has to be finished first, or apt refuses everything.
                self.assertEqual(log.read_text().split(), ["repair", *wanted])

    def test_a_fresh_debian_gets_its_package_lists_first(self) -> None:
        for update_works in (True, False):
            with self.subTest(update_works=update_works), tempfile.TemporaryDirectory() as tmp:
                script = adb_setup.render_phone_setup_script(
                    run_key="0" * 16, channel="shell", master="127.0.0.1:1", bundle_sha256="0" * 64,
                    bundle_path="/tmp/pc-setup/phonecluster.tar.gz")
                part = script.split("# 1. Packages\n", 1)[1].split("step packages", 1)[0]
                log = Path(tmp, "log")
                prelude = (
                    "CHANNEL=shell; UPGRADE=0; id() { echo 0; }; fail() { exit 9; }\n"
                    'command() { [ "$2" = apt-get ]; }\n'  # neither python3 nor openssl is there yet
                    f'apt-get() {{ echo "$1" >> {log}; [ "$1" != update ] || {str(update_works).lower()}; }}\n'
                    f'dpkg() {{ echo repair >> {log}; false; }}\n'
                )
                res = subprocess.run(["bash", "-c", prelude + part], capture_output=True, text=True, timeout=180)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(log.read_text().split(), ["repair", "update", "install"])

    def test_a_setup_that_was_cut_off_does_not_block_the_next_one(self) -> None:
        script = adb_setup.render_phone_setup_script(
            run_key="0" * 16, channel="shell", master="127.0.0.1:1", bundle_sha256="0" * 64, bundle_path="/tmp/pc-setup/phonecluster.tar.gz")
        part = "mkdir -p" + script.split("\nmkdir -p", 1)[1].split("step started", 1)[0] + "\necho goes-on\n"
        with subprocess.Popen(["true"]) as gone:
            pass
        for holder, goes_on in ((str(gone.pid), True), (str(os.getpid()), False), ("", False)):
            with self.subTest(holder=holder), tempfile.TemporaryDirectory() as tmp:
                lock = Path(tmp, "work", "lock")
                lock.mkdir(parents=True)
                if holder:
                    (lock / "pid").write_text(holder)
                res = subprocess.run(["bash", "-c", f'WORK="{tmp}/work"\n{part}'], capture_output=True, text=True, timeout=20)
                self.assertEqual("goes-on" in res.stdout, goes_on, res.stderr)
                self.assertEqual(lock.exists(), not goes_on)


if __name__ == "__main__":
    unittest.main()
