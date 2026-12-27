"""`pc ssh-setup user@phone` (Linux phones over SSH) and start-at-boot for `pc join` on Linux."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))

import fake_adb  # noqa: E402
from free_ports import free_port as _free_port  # noqa: E402

from phonecluster import autostart  # noqa: E402
from phonecluster.adb_setup import AdbSetupError  # noqa: E402
from phonecluster.config import load_config, save_config  # noqa: E402
from phonecluster.ssh_setup import (  # noqa: E402
    PROBE_SCRIPT,
    SshClient,
    SshSetupOptions,
    classify,
    parse_probe,
    parse_target,
    setup_linux_phone,
)


def _probe(home: Path, **over: str) -> str:
    kv = {"os_id": "postmarketos", "os_like": "alpine", "os_name": "postmarketOS v24.06", "user": "user", "uid": "1000",
          "home": str(home), "init": "openrc", "ip": "127.0.0.1", "has_doas": "1", "has_apk": "1"}
    for tool in ("bash", "python3", "openssl", "tar"):
        kv[f"has_{tool}"] = "1"
    kv.update(over)
    return "".join(f"{k}={v}\n" for k, v in kv.items() if v != "")


class TestParsing(unittest.TestCase):
    def test_targets(self) -> None:
        self.assertEqual(parse_target("user@192.168.1.60"), ("user@192.168.1.60", "user", "192.168.1.60"))
        self.assertEqual(parse_target("pine.lan")[2], "pine.lan")
        for bad in ("-oProxyCommand=evil", "user@-x", "us er@host", "user@host;rm", "", "user@"):
            with self.assertRaises(ValueError, msg=bad):
                parse_target(bad)

    def test_families(self) -> None:
        self.assertEqual(classify({"os_id": "postmarketos"}), "alpine")
        self.assertEqual(classify({"os_id": "mobian", "os_like": "debian"}), "debian")
        self.assertEqual(classify({"os_id": "droidian", "os_like": "debian"}), "debian")
        self.assertEqual(classify({"os_id": "manjaro-arm", "os_like": "arch"}), "arch")
        self.assertEqual(classify({"os_id": "fedora"}), "fedora")
        self.assertEqual(classify({"os_id": "ubuntu", "ut": "1"}), "ubuntu-touch")
        self.assertEqual(classify({"os_id": "nixos"}), "unknown")

    def test_probe_parsing_and_missing_tools(self) -> None:
        info = parse_probe("user@h", "h", _probe(Path("/home/user"), has_bash="", has_python3="", ip="not-an-ip"))
        self.assertEqual((info.family, info.init, info.uid, info.elevate), ("alpine", "openrc", 1000, "doas"))
        self.assertEqual(info.missing, ["bash", "python3"])
        self.assertEqual(info.ip, "")
        self.assertTrue(PROBE_SCRIPT.startswith("#pc-probe"))
        self.assertNotIn("bash", PROBE_SCRIPT.split("\n", 1)[0])

    def test_ssh_argv_has_no_option_injection_and_shares_one_connection(self) -> None:
        c = SshClient("user@192.168.1.60", binary="/usr/bin/ssh", port=2222)
        try:
            argv = c._argv("echo hi", tty=False)
            self.assertEqual(argv[-3:], ["--", "user@192.168.1.60", "echo hi"])
            self.assertIn("ControlMaster=auto", argv)
            self.assertIn("2222", argv)
        finally:
            c.close()


class FakeLinuxPhone:
    def __init__(self, **probe_over: str) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pc-ssh-test-")
        self.base = Path(self._tmp.name)
        self.state = self.base / "ssh"
        self.state.mkdir()
        self.root = self.base / "phone"
        (self.root / "home").mkdir(parents=True)
        self.ssh_bin = self.base / "bin" / "ssh"
        self.ssh_bin.parent.mkdir()
        self.ssh_bin.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{TESTS_DIR / "fake_ssh.py"}" "$@"\n')
        self.ssh_bin.chmod(0o755)
        self.config = self.base / "master" / "cluster.json"
        self.write(probe=_probe(self.root / "home", **probe_over))
        self._env = mock.patch.dict(os.environ, {"FAKE_SSH_DIR": str(self.state)})
        self._env.start()

    def write(self, **kw: object) -> None:
        path = self.state / "phone.json"
        data = json.loads(path.read_text()) if path.exists() else {"root": str(self.root)}
        data.update(kw)
        path.write_text(json.dumps(data))

    def calls(self) -> list[dict]:
        path = self.state / "calls.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def options(self, **kw: object) -> SshSetupOptions:
        base = dict(target="user@127.0.0.1", config_path=str(self.config), master_host="127.0.0.1",
                    pair_port=_free_port(), worker_port=_free_port(), ssh_binary=str(self.ssh_bin),
                    setup_timeout=180.0, health_timeout=120.0)
        base.update(kw)
        return SshSetupOptions(**base)  # type: ignore[arg-type]

    def close(self) -> None:
        fake_adb.stop_phone(self.root)
        self._env.stop()
        self._tmp.cleanup()


def _fast_sleep(sec: float) -> None:
    time.sleep(min(sec, 0.05))


class TestEndToEnd(unittest.TestCase):
    def test_postmarketos_phone_end_to_end_then_skipped(self) -> None:
        w = FakeLinuxPhone()
        self.addCleanup(w.close)
        lines: list[str] = []
        res = setup_linux_phone(w.options(), say=lines.append, sleep=_fast_sleep)
        self.assertEqual(res["status"], "ok", "\n".join(lines))
        self.assertTrue(any("answers over pinned TLS" in s for s in res["steps"]))
        cfg = load_config(w.config)
        node = next(n for n in cfg.nodes if n.id == res["node_id"])
        self.assertTrue(node.tls_fingerprint and node.auth_token != cfg.auth_token)
        self.assertIn("ssh-host:127.0.0.1", node.tags)
        self.assertTrue((w.root / "home/phonecluster/phonecluster_cli.py").is_file())
        self.assertFalse(list((w.root / "home/.cache/phonecluster-setup").glob("ssh-*")), "staging cleaned up")

        calls = w.calls()
        elevated = [c["argv"][-1] for c in calls if c["argv"][-1].startswith(("doas ", "sudo "))]
        self.assertEqual(len(elevated), 1, elevated)
        self.assertIn("09_postmarketos_node_setup.sh", elevated[0])
        self.assertIn("--no-docker", elevated[0])
        self.assertIn(f"--node-id {node.id}", elevated[0])
        # The one-time PIN never appeared on any ssh command line.
        self.assertFalse(any(__import__("re").search(r"\b\d{6}\b", c["argv"][-1]) for c in calls))

        res2 = setup_linux_phone(w.options(worker_port=node.worker_port), say=lambda _m: None, sleep=_fast_sleep)
        self.assertEqual(res2["status"], "skipped")

    def test_phone_that_gets_docker_becomes_a_docker_phone(self) -> None:
        """It joins before it has Docker, so the tier noted at that moment must not stay."""
        for answers in (True, False):
            w = FakeLinuxPhone()

            def docker_answers(*_a: object) -> bool:
                cfg = load_config(w.config)  # the dashboard saved something while Docker was installed
                cfg.app_secret_key = "k" * 43
                save_config(cfg, w.config)
                return answers

            with self.subTest(docker_answers=answers), mock.patch("phonecluster.ssh_setup._docker_answers", docker_answers):
                self.addCleanup(w.close)
                w.write(env={"PHONECLUSTER_TIER": "2"})
                lines: list[str] = []
                res = setup_linux_phone(w.options(docker=True, docker_timeout=0.0), say=lines.append, sleep=_fast_sleep)
                saved = load_config(w.config)
                self.assertEqual(saved.app_secret_key, "k" * 43)
                node = next(n for n in saved.nodes if n.id == res["node_id"])
                self.assertEqual((node.tier, node.pool), (3, "docker") if answers else (2, "services"), lines)
                self.assertEqual([t for t in node.tags if t.startswith("tier")], ["tier3" if answers else "tier2"])
                self.assertEqual(any("WARNING: Docker does not answer" in line for line in lines), not answers)

    def test_missing_packages_are_installed_with_the_right_tool(self) -> None:
        w = FakeLinuxPhone(os_id="mobian", os_like="debian", init="systemd", has_doas="", has_sudo="1",
                           has_apk="", has_apt_get="1", has_openssl="")
        self.addCleanup(w.close)
        w.write(fail_install=True)  # stop right after the install attempt
        with self.assertRaises(AdbSetupError):
            setup_linux_phone(w.options(), say=lambda _m: None, sleep=_fast_sleep)
        elevated = [c["argv"][-1] for c in w.calls() if c["argv"][-1].startswith("sudo ")]
        self.assertEqual(len(elevated), 1)
        self.assertIn("apt-get install -y bash python3 openssl", elevated[0])
        self.assertIn("-t", w.calls()[-1]["argv"], "a terminal, so sudo can ask for the password")

    def test_refusals_and_dry_run(self) -> None:
        w = FakeLinuxPhone(uid="0", user="root")
        self.addCleanup(w.close)
        with self.assertRaises(AdbSetupError) as ctx:
            setup_linux_phone(w.options(), say=lambda _m: None)
        self.assertIn("root", str(ctx.exception))
        w.write(probe=_probe(w.root / "home", has_python3="", has_doas="", has_sudo=""))
        with self.assertRaises(AdbSetupError) as ctx:
            setup_linux_phone(w.options(), say=lambda _m: None)
        self.assertIn("no sudo or doas", str(ctx.exception))
        w.write(probe=_probe(w.root / "home"))
        res = setup_linux_phone(w.options(dry_run=True), say=lambda _m: None)
        self.assertEqual(res["status"], "planned")
        self.assertFalse(w.config.exists(), "a dry run changes nothing on the Master")

    def test_cli(self) -> None:
        from phonecluster.cli import main

        w = FakeLinuxPhone()
        self.addCleanup(w.close)
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out), mock.patch.dict(os.environ, {"PHONECLUSTER_SSH": str(w.ssh_bin)}):
            code = main(["--config", str(w.config), "ssh-setup", "user@127.0.0.1", "--dry-run", "--json"])
        self.assertEqual(code, 0, out.getvalue())
        self.assertEqual(json.loads(out.getvalue())["status"], "planned")
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = main(["--config", str(w.config), "ssh-setup", "--", "-oProxyCommand=x"])
        self.assertEqual(code, 2)


class TestAutostart(unittest.TestCase):
    def test_unit_and_guards(self) -> None:
        unit = autostart.systemd_user_unit(Path("/home/u/phonecluster"), "pine", 8765, python="/usr/bin/python3")
        self.assertIn("ExecStart=/usr/bin/python3 /home/u/phonecluster/phonecluster_cli.py --config "
                      "/home/u/phonecluster/config/cluster.json worker --node-id pine --bind 0.0.0.0 --port 8765", unit)
        self.assertIn("WantedBy=default.target", unit)
        for bad in ("pi ne", "-x", "a;b"):
            with self.assertRaises(ValueError):
                autostart.systemd_user_unit(Path("/x"), bad, 8765)
        with mock.patch.dict(os.environ, {"PHONECLUSTER_NO_BOOT_SETUP": "1"}):
            self.assertIn("PHONECLUSTER_NO_BOOT_SETUP", autostart.boot_setup_disabled())
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"HOME": tmp}):
            os.environ.pop("PHONECLUSTER_NO_BOOT_SETUP", None)
            self.assertIn("HOME", autostart.boot_setup_disabled(), "a sandboxed HOME never touches real services")

    def test_install_with_fake_systemctl(self) -> None:
        calls: list[list[str]] = []

        def run(argv, **_kw):
            calls.append(argv)
            out = "no" if argv[:2] == ["loginctl", "show-user"] else ""
            return subprocess.CompletedProcess(argv, 0, out, "")

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(autostart, "boot_setup_disabled", return_value=""), \
                mock.patch.object(Path, "home", return_value=Path(tmp)), \
                mock.patch.object(autostart.shutil, "which", return_value="/usr/bin/x"):
            res = autostart.install_systemd_user_worker(Path(tmp) / "phonecluster", "pine", 8765, run=run)
            self.assertTrue(res["ok"], res)
            self.assertTrue((Path(tmp) / ".config/systemd/user/phonecluster-worker.service").is_file())
        self.assertIn(["systemctl", "--user", "enable", "phonecluster-worker.service"], calls)
        self.assertIn(["systemctl", "--user", "restart", "phonecluster-worker.service"], calls)
        self.assertEqual(calls[-1][:2], ["loginctl", "enable-linger"])

    def _ensure(self, tmp: Path, *, active: str = "active", linger_rc: int = 0, sudo_rc: int = 1,
                **patches: object) -> tuple[dict, list[list[str]]]:
        """ensure_master_worker against a fake systemd, in a throwaway home."""
        calls: list[list[str]] = []

        def run(argv, **_kw):
            calls.append(argv)
            if argv[:2] == ["loginctl", "enable-linger"]:
                return subprocess.CompletedProcess(argv, linger_rc, "", "")
            if argv[0] == "sudo":
                return subprocess.CompletedProcess(argv, sudo_rc, "", "")
            return subprocess.CompletedProcess(argv, 0, active if argv[2:3] == ["is-active"] else "", "")

        env = {"SUDO_USER": "", "PREFIX": ""}
        env.update(patches.pop("env", {}))  # type: ignore[arg-type,call-overload]
        with mock.patch.dict(os.environ, env), mock.patch.object(autostart, "boot_setup_disabled", return_value=""), \
                mock.patch.object(autostart, "init_system", return_value=patches.pop("init", "systemd")), \
                mock.patch("phonecluster.telemetry.is_ubuntu_touch_os", return_value=False), \
                mock.patch.object(autostart.time, "sleep"), mock.patch.object(autostart, "_missing_groups", return_value=[]), \
                mock.patch.object(autostart.os, "geteuid", return_value=patches.pop("euid", 1000)), \
                mock.patch.object(Path, "home", return_value=tmp), \
                mock.patch.object(autostart.shutil, "which", return_value="/usr/bin/x"):
            with mock.patch.object(autostart, "_service_settled", return_value=active == "active"):
                res = autostart.ensure_master_worker(tmp / "phonecluster", "node0", tmp / "my.json", run=run)
        return res, calls

    def test_master_worker_becomes_a_boot_service_with_its_own_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res, calls = self._ensure(Path(tmp))
            unit = (Path(tmp) / ".config/systemd/user/phonecluster-worker.service").read_text()
        self.assertTrue(res["ok"], res)
        self.assertIn(f"--config {tmp}/my.json worker --node-id node0 --bind 0.0.0.0\n", unit)
        self.assertNotIn("--port", unit, "the port comes from the config, so changing it there keeps working")
        self.assertEqual(res["notes"], ["It starts again after a reboot."])
        self.assertFalse([c for c in calls if c[0] == "sudo"], "no sudo when logind allows it")

    def test_boot_start_is_only_promised_when_lingering_is_on(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            denied, calls = self._ensure(Path(tmp), linger_rc=1)
            self.assertIn(["sudo", "-n", "loginctl", "enable-linger"], [c[:4] for c in calls])
            allowed, _ = self._ensure(Path(tmp), linger_rc=1, sudo_rc=0)
        self.assertTrue(denied["ok"])
        self.assertIn("Run once: sudo loginctl enable-linger", denied["notes"][0])
        self.assertEqual(allowed["notes"], ["It starts again after a reboot."])

    def test_a_service_that_cannot_run_is_switched_off_again(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res, calls = self._ensure(Path(tmp), active="failed")
        self.assertFalse(res["ok"])
        self.assertEqual(calls[-1], ["systemctl", "--user", "disable", "--now", "phonecluster-worker.service"])

    def test_master_worker_is_left_alone_under_sudo_or_without_systemd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res, calls = self._ensure(Path(tmp), euid=0, env={"SUDO_USER": "pi"})
            self.assertFalse(res["ok"])
            self.assertIn("without it: pc sync --node node0", res["notes"][0])
            self.assertEqual(calls, [])
            self.assertEqual(self._ensure(Path(tmp), init=""), ({"ok": False, "notes": []}, []))
            self.assertFalse((Path(tmp) / ".config").exists())

    def test_boot_status_reads_user_and_system_services(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(autostart, "boot_setup_disabled", return_value=""), \
                mock.patch.object(autostart, "init_system", return_value="systemd"), \
                mock.patch("phonecluster.telemetry.is_ubuntu_touch_os", return_value=False), \
                mock.patch.object(Path, "home", return_value=Path(tmp)):
            system, linger = Path(tmp) / "system", Path(tmp) / "linger"
            linger.mkdir()

            def state(node: str = "node0") -> str:
                return autostart.boot_status(node, system_dir=system, linger_dir=linger)["state"]

            def enable(folder: Path, target: str) -> None:
                (folder / f"{target}.wants").mkdir(parents=True)
                (folder / autostart.UNIT_NAME).write_text("ExecStart=x worker --node-id node0 --bind 0.0.0.0\n")
                (folder / f"{target}.wants" / autostart.UNIT_NAME).symlink_to(folder / autostart.UNIT_NAME)

            self.assertEqual(state(), "missing")
            enable(Path(tmp) / ".config/systemd/user", "default.target")
            self.assertEqual(state(), "linger")
            self.assertEqual(state("node"), "missing", "another node's service does not count")
            (linger / autostart.pwd.getpwuid(os.getuid()).pw_name).touch()
            self.assertEqual(state(), "ok")
            for p in linger.iterdir():
                p.unlink()
            enable(system, "multi-user.target")
            self.assertEqual(state(), "ok", "a system service needs no lingering")

    def test_doctor_reports_whether_the_master_worker_starts_at_boot(self) -> None:
        from phonecluster.config import create_default_config
        from phonecluster.doctor import _master_worker_boot_check

        cfg = create_default_config(master_host="127.0.0.1", worker_hosts=[])
        for state, status, hint in (("ok", "ok", ""), ("linger", "warn", "sudo loginctl enable-linger pi"),
                                    ("missing", "warn", "pc sync --node node0")):
            with mock.patch.object(autostart, "boot_status", return_value={"state": state, "user": "pi"}):
                check = _master_worker_boot_check(cfg)
            assert check is not None
            self.assertEqual(check.status, status)
            self.assertIn(hint, check.fix_hint)
        with mock.patch.object(autostart, "boot_status", return_value={"state": "unknown", "user": ""}):
            self.assertIsNone(_master_worker_boot_check(cfg))
        cfg.get_node("node0").host = "192.0.2.1"
        with mock.patch.object(autostart, "boot_status", side_effect=AssertionError("not this computer")):
            self.assertIsNone(_master_worker_boot_check(cfg))

    def test_openrc_command(self) -> None:
        cmd = autostart.openrc_boot_command(Path("/home/u/phonecluster"), "pine", 8765)
        self.assertIn("09_postmarketos_node_setup.sh --node-id pine --port 8765", cmd)
        self.assertTrue(cmd.endswith("--no-docker"))


if __name__ == "__main__":
    unittest.main()


class TestInstaller(unittest.TestCase):
    """install.sh on a plain Linux phone: join codes are accepted, and missing tools are named with the fix."""

    def _run(self, *args: str, tools: tuple[str, ...]) -> subprocess.CompletedProcess:
        import shutil

        tmp = tempfile.mkdtemp(prefix="pc-inst-")
        self.addCleanup(shutil.rmtree, tmp, True)
        bindir = Path(tmp) / "bin"
        bindir.mkdir()
        for tool in ("bash", "id", "dirname", "cat", "sed", "grep", "tr", "uname", "hostname", *tools):
            src = shutil.which(tool)
            if src:
                (bindir / tool).symlink_to(src)
        for fake in ("apk", "doas"):
            (bindir / fake).write_text("#!/bin/sh\nexit 0\n")
            (bindir / fake).chmod(0o755)
        script = Path(__file__).resolve().parent.parent / "install.sh"
        return subprocess.run([str(bindir / "bash"), str(script), *args], capture_output=True, text=True,
                              env={"HOME": tmp, "PATH": str(bindir)}, timeout=180)

    def test_join_code_accepted_and_missing_tools_named(self) -> None:
        res = self._run("--join", "192.168.1.20:8767/A4F2-91C8", tools=("python3", "openssl", "tar", "curl"))
        self.assertNotIn("Invalid --join code", res.stderr)
        self.assertIn("missing on this device: git", res.stderr)
        self.assertIn("doas apk add git", res.stderr)
        self.assertEqual(res.returncode, 1)
        bad = self._run("--join", "evil;rm/A4F2-91C8", tools=("python3", "openssl", "tar", "curl"))
        self.assertIn("Invalid --join code", bad.stderr)
        self.assertEqual(bad.returncode, 2)
        v6 = self._run("--join", "[fd00::5]:8767/A4F2-91C8", tools=("python3", "openssl", "tar", "curl"))
        self.assertNotIn("Invalid --join code", v6.stderr)
