"""`pc` asks for sudo itself: `sudo pc` is "command not found" where pc lives in the user's home."""

from __future__ import annotations

import contextlib
import io
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import cli

ROOT = Path(__file__).resolve().parent.parent


class Exec(Exception):
    pass


class RunAsRootTests(unittest.TestCase):
    def start(self, *args: str, uid: int = 1000, tty: bool = True, sudo: str | None = "/usr/bin/sudo"):
        """What `pc <args>` does as a program: (the command it became or None, exit code, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        ran: list[list[str]] = []

        def execvp(_file, argv):
            ran.append(argv)
            raise Exec

        def handler(_args):
            return 0

        with mock.patch.object(sys, "argv", ["pc", *args]), mock.patch.object(sys, "stdin", mock.Mock(isatty=lambda: tty)), \
                mock.patch.object(cli.os, "geteuid", return_value=uid), mock.patch.object(cli.os, "execvp", side_effect=execvp), \
                mock.patch.object(cli.shutil, "which", return_value=sudo), \
                mock.patch.multiple(cli, _cmd_dashboard=handler, _cmd_usb_hub=handler, _cmd_remote=handler, _cmd_serial_bridge=handler), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main()
            except Exec:
                code = None
        return (ran[0] if ran else None), code, out.getvalue(), err.getvalue()

    def test_commands_that_change_the_system_go_through_sudo(self) -> None:
        for args in (["dashboard", "install-service", "--apply"], ["serial-bridge", "service", "--apply"],
                     ["remote", "setup", "wireguard", "--apply"], ["remote", "off", "--apply"],
                     ["usb-hub", "pin-udev", "--apply"], ["usb-hub", "isolate", "--apply", "--allow-ntp"],
                     ["usb-hub", "isolate", "--remove"], ["usb-hub", "usbguard", "generate", "--apply"]):
            argv, *_ = self.start("--config", "/home/me/cluster.json", *args)
            self.assertIsNotNone(argv, args)
            self.assertEqual(argv[:2], ["sudo", "env"])
            self.assertIn("PHONECLUSTER_CONFIG=/home/me/cluster.json", argv)
            self.assertEqual(argv[argv.index(str(ROOT / "phonecluster_cli.py")) + 1:], ["--config", "/home/me/cluster.json", *args])

    def test_previews_and_everything_else_never_ask(self) -> None:
        for args in (["dashboard", "install-service"], ["dashboard", "install-service", "--apply", "--unit-path", "/tmp/x.service"],
                     ["serial-bridge", "service"], ["remote", "setup", "wireguard"], ["remote", "off"], ["remote", "status"],
                     ["usb-hub", "isolate"], ["usb-hub", "isolate", "--apply", "--dry-run"], ["usb-hub", "scan"]):
            self.assertEqual(self.start(*args)[:2], (None, 0), args)

    def test_root_runs_it_directly(self) -> None:
        self.assertEqual(self.start("remote", "off", "--apply", uid=0)[:2], (None, 0))

    def test_without_a_terminal_it_prints_the_command_instead_of_hanging(self) -> None:
        for kw in ({"tty": False}, {"sudo": None}):
            argv, code, _out, err = self.start("remote", "off", "--apply", **kw)
            self.assertEqual((argv, code), (None, 1))
            self.assertRegex(err, r"needs root.*env PHONECLUSTER_CONFIG=\S+ .*phonecluster_cli\.py remote off --apply")

    def test_code_that_calls_main_is_never_sent_to_sudo(self) -> None:
        with mock.patch.object(cli.os, "geteuid", return_value=1000), mock.patch.object(cli.os, "execvp") as ex, \
                mock.patch.object(cli, "_cmd_remote", return_value=0):
            self.assertEqual(cli.main(["remote", "off", "--apply"]), 0)
        ex.assert_not_called()

    def test_services_find_the_program_without_pc_on_the_path(self) -> None:
        with mock.patch.object(cli.shutil, "which", return_value=None):
            command = cli._pc_command()
        res = subprocess.run([*command, "--version"], cwd="/", capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_no_guide_or_message_says_sudo_pc(self) -> None:
        files = [ROOT / "README.md", ROOT / "install.sh", *(ROOT / "docs").glob("*.md"), *(ROOT / "scripts").glob("*.sh"),
                 *(ROOT / "phonecluster").glob("*.py")]
        found = [f"{f.name}: {m}" for f in files
                 for m in re.findall(r"sudo pc (?:dashboard|usb-hub|remote|serial-bridge)\b.*", f.read_text(encoding="utf-8"))]
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
