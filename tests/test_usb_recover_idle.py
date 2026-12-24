"""The privileged USB helper: started by systemd's socket it leaves when idle, and nothing gets lost by that."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
HELPER = REPO_ROOT / "scripts" / "phonecluster-usb-recover.py"

# What systemd does: hand over a listening socket as fd 3 and name the process it is for.
ACTIVATE = """
import os, runpy, sys
fd = int(sys.argv[1])
if fd != 3:
    os.dup2(fd, 3)
os.set_inheritable(3, True)
os.environ.update(LISTEN_FDS="1", LISTEN_PID=str(os.getpid()))
idle, sys.argv = float(sys.argv[2]), sys.argv[3:]
mod = runpy.run_path(sys.argv[0], run_name="helper")
mod["main"].__globals__["IDLE_EXIT_SEC"] = idle
raise SystemExit(mod["main"](sys.argv[1:]))
"""


@unittest.skipIf(os.geteuid() == 0, "as root the helper accepts only a root-owned install")
class IdleExitTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name, "s"))
        self.args = ["--package-root", str(REPO_ROOT), "--config", str(Path(tmp.name, "none.json")),
                     "--socket", self.path, "--allowed-uid", str(os.getuid())]

    def _activated(self, srv: socket.socket, idle: float) -> subprocess.Popen:
        proc = subprocess.Popen(
            [sys.executable, "-c", ACTIVATE, str(srv.fileno()), str(idle), str(HELPER), *self.args],
            pass_fds=[srv.fileno()])
        self.addCleanup(proc.wait, 10)
        self.addCleanup(proc.kill)
        return proc

    def _ask(self) -> dict:
        with socket.socket(socket.AF_UNIX) as c:
            c.settimeout(20)
            c.connect(self.path)
            c.sendall(b'{"stage": 9}\n')
            return json.loads(c.makefile().readline())

    def test_helper_answers_leaves_when_idle_and_the_next_one_takes_over(self) -> None:
        with socket.socket(socket.AF_UNIX) as srv:
            srv.bind(self.path)
            srv.listen(8)
            for _ in range(2):  # systemd starts a second one on the same socket
                proc = self._activated(srv, 0.5)
                self.assertIn("stage must be", self._ask()["error"])
                self.assertEqual(proc.wait(20), 0)  # exit code 0: Restart=on-failure leaves it alone

    def test_request_sent_while_no_helper_runs_is_answered_by_the_next(self) -> None:
        with socket.socket(socket.AF_UNIX) as srv, socket.socket(socket.AF_UNIX) as c:
            srv.bind(self.path)
            srv.listen(8)
            self.assertEqual(self._activated(srv, 0.05).wait(20), 0)
            c.settimeout(20)
            c.connect(self.path)
            c.sendall(b'{"stage": 9}\n')
            self._activated(srv, 0.5)
            self.assertIn("stage must be", json.loads(c.makefile().readline())["error"])


if __name__ == "__main__":
    unittest.main()
