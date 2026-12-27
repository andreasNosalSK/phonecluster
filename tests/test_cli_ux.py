"""Everyday CLI help: a short grouped overview, "did you mean" errors, and one `pc add` for any phone."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import cli

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, out.getvalue(), err.getvalue()


class QuickHelpTests(unittest.TestCase):
    def test_dash_h_and_help_show_the_grouped_overview(self):
        for argv in (["-h"], ["--help"], ["help"]):
            code, out, _err = _run(argv)
            self.assertEqual(code, 0, argv)
            self.assertEqual(out, cli.QUICK_HELP, argv)
        self.assertLess(len(cli.QUICK_HELP.splitlines()), 30)

    def test_every_command_in_the_overview_exists(self):
        sub = next(a for a in cli.build_parser()._actions if isinstance(a, argparse._SubParsersAction))
        mentioned = set(re.findall(r"^\s+pc ([a-z][a-z-]*)", cli.QUICK_HELP, re.M))
        self.assertTrue({"add", "doctor", "dashboard", "status", "apps", "backup", "help"} <= mentioned)
        self.assertEqual(mentioned - set(sub.choices), set())

    def test_help_all_and_help_for_one_command(self):
        code, out, _ = _run(["help", "all"])
        self.assertEqual(code, 0)
        self.assertIn("usage: phonecluster", out)
        self.assertIn("ssh-setup", out)
        code, out, _ = _run(["help", "apps"])
        self.assertEqual(code, 0)
        self.assertIn("usage: phonecluster apps", out)


class SuggestionTests(unittest.TestCase):
    def test_a_typo_gets_a_suggestion_instead_of_every_command(self):
        code, _out, err = _run(["stauts"])
        self.assertEqual(code, 2)
        self.assertIn("invalid choice: 'stauts'. Did you mean 'status'?", err)
        self.assertNotIn("choose from", err)
        self.assertNotIn("usage:", err)
        self.assertLess(len(err), 200)

    def test_subcommand_typos_and_short_choice_lists(self):
        code, _out, err = _run(["apps", "deplyo"])
        self.assertEqual(code, 2)
        self.assertIn("Did you mean 'deploy'?", err)
        code, _out, err = _run(["dashboard", "zzz"])
        self.assertEqual(code, 2)
        self.assertIn("Choose from: serve, install-service.", err)
        code, _out, err = _run(["qqqqqq"])
        self.assertIn("Run 'pc help'", err)

    def test_other_argument_errors_are_unchanged(self):
        code, _out, err = _run(["status", "--definitely-not-a-flag"])
        self.assertEqual(code, 2)
        self.assertIn("unrecognized arguments", err)


class AddPhoneTests(unittest.TestCase):
    def add(self, devices, *, target="", tty=True, config=None):
        args = argparse.Namespace(target=target, no_pair=False, config=config)
        with mock.patch("phonecluster.usbhub.list_adb_devices", return_value=devices), \
                mock.patch.object(cli, "main", return_value=0) as main_mock, \
                mock.patch.object(cli.sys.stdin, "isatty", return_value=tty), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli._cmd_add(args)
        return code, main_mock, out.getvalue()

    def test_phones_on_adb_are_set_up(self):
        code, main_mock, out = self.add([{"serial": "abc", "state": "device"}, {"serial": "x", "state": "offline"}])
        self.assertEqual(code, 0)
        main_mock.assert_called_once_with(["adb", "setup"])
        self.assertIn("Found 1 phone(s)", out)

    def test_a_linux_phone_is_set_up_over_ssh(self):
        _code, main_mock, _out = self.add([], target="user@10.0.0.5", config="/tmp/c.json")
        main_mock.assert_called_once_with(["-c", "/tmp/c.json", "ssh-setup", "user@10.0.0.5"])

    def test_no_pair_is_a_preview_even_with_an_ssh_target_or_connected_phone(self):
        for target in ("", "user@10.0.0.5"):
            args = argparse.Namespace(target=target, no_pair=True, config=None)
            with self.subTest(target=target), \
                    mock.patch("phonecluster.usbhub.list_adb_devices", return_value=[{"state": "device"}]) as scan, \
                    mock.patch.object(cli, "main") as dispatch, contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli._cmd_add(args), 0)
                scan.assert_not_called()
                dispatch.assert_not_called()
                self.assertIn("USB debugging", out.getvalue())
                self.assertIn("pc add <user>@<phone-ip>", out.getvalue())
                self.assertIn("pc pair", out.getvalue())

    def test_without_a_connected_phone_it_opens_pairing_or_explains(self):
        code, main_mock, out = self.add([], tty=True)
        main_mock.assert_called_once_with(["pair"])
        self.assertIn("pc add <user>@<phone-ip>", out)
        code, main_mock, out = self.add([], tty=False)
        self.assertEqual(code, 1)
        main_mock.assert_not_called()
        self.assertIn("Start Wi-Fi pairing with: pc pair", out)


class InstallerNextStepsTests(unittest.TestCase):
    def run_installer(
        self, root: Path, home: Path, *extra_env: tuple[str, str], node_id: str = ""
    ) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items()
               if k not in {"PHONECLUSTER_CONFIRM_OVERWRITE_MASTER", "TERMUX_VERSION", "PREFIX", "UBUNTU_TOUCH",
                            "LOMIRI_SESSION", "PHONECLUSTER_NO_MODIFY_PATH", "PHONECLUSTER_CONFIG"}}
        env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"), **dict(extra_env))
        cmd = ["bash", str(root / "phonecluster" / "install.sh"), "--master", "--non-interactive"]
        if node_id:
            cmd.extend(["--node-id", node_id])
        return subprocess.run(cmd, env=env, capture_output=True, text=True, start_new_session=True, timeout=180)

    def test_custom_master_id_and_token_survive_reinstall(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            checkout = root / "phonecluster"
            checkout.mkdir()
            for name in ("install.sh", "phonecluster_cli.py"):
                shutil.copyfile(REPO_ROOT / name, checkout / name)
            for name in ("scripts", "phonecluster"):
                shutil.copytree(REPO_ROOT / name, checkout / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            first = self.run_installer(root, home, node_id="pi-main")
            self.assertEqual(first.returncode, 0, first.stderr)
            path = checkout / "config" / "cluster.json"
            saved = path.read_bytes()
            cfg = json.loads(saved)
            self.assertEqual([n["id"] for n in cfg["nodes"] if n["role"] == "master"], ["pi-main"])
            self.assertTrue(cfg["auth_token"])
            again = self.run_installer(root, home, node_id="pi-main")
            self.assertEqual(again.returncode, 0, again.stderr)
            self.assertTrue(path.read_bytes() == saved, "reinstall changed cluster config")
            mismatch = self.run_installer(root, home, node_id="other")
            self.assertEqual(mismatch.returncode, 2, mismatch.stderr)
            self.assertTrue(path.read_bytes() == saved, "mismatched ID changed cluster config")

    def test_master_install_ends_with_next_steps_and_puts_pc_on_the_path_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(REPO_ROOT, root / "phonecluster",
                            ignore=shutil.ignore_patterns(".git", "__pycache__", "logs", "build", "*.egg-info",
                                                          "cluster.json", "*.zip", "phonecluster-performance-kit-v2", "gh"))
            home = root / "home"
            home.mkdir()
            (home / ".bashrc").write_text("# mine\n", encoding="utf-8")
            first = self.run_installer(root, home)
            self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
            out = first.stdout
            self.assertIn("PhoneCluster Installed!", out)
            self.assertIn("Next steps:", out)
            self.assertRegex(out, r"pc dashboard   then open http://[^ ]+:8080")
            self.assertRegex(out, r"2\. Let this computer run jobs too:  pc sync --node node0 ")
            self.assertIn("3. Add a phone:          pc add", out)
            self.assertIn("Most used commands: pc help", out)
            self.assertIn("Open a new terminal first", out)
            self.assertNotIn("Installing the dashboard as a system service", out)  # only with --service or a yes
            for rc in (".profile", ".bashrc"):
                self.assertEqual((home / rc).read_text(encoding="utf-8").count("added by the PhoneCluster installer"), 1)
            self.assertFalse((home / ".zshrc").exists())
            self.assertTrue((home / ".local" / "bin" / "pc").exists())

            again = self.run_installer(root, home)
            self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
            self.assertEqual((home / ".profile").read_text(encoding="utf-8").count("added by the PhoneCluster installer"), 1)

            other = root / "home2"
            other.mkdir()
            opted_out = self.run_installer(root, other, ("PHONECLUSTER_NO_MODIFY_PATH", "1"))
            self.assertEqual(opted_out.returncode, 0, opted_out.stdout + opted_out.stderr)
            self.assertFalse((other / ".profile").exists())
            self.assertIn("Note: Add", opted_out.stdout)


if __name__ == "__main__":
    unittest.main()
