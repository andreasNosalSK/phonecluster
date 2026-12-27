"""The process scans that Tier 2 setup runs on a phone: right owners, and few process starts."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import tier2_debian
from phonecluster.tier2_debian import render_tier2_magisk_boot_script

WORKER = b"python3\0/root/phonecluster/phonecluster_cli.py\0--config\0c.json\0worker\0"


class ProcScanTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.proc = Path(tmp.name) / "proc"
        self.bin = Path(tmp.name) / "bin"
        self.bin.mkdir()
        self.log = Path(tmp.name) / "started"
        for tool in ("tr", "grep"):
            path = self.bin / tool
            path.write_text(f'#!/bin/sh\necho {tool} >> "{self.log}"\nexec "{shutil.which(tool)}" "$@"\n', encoding="utf-8")
            path.chmod(0o755)
        self.process(2, 0, b"", ppid=0)
        for pid in range(3, 60):
            self.process(pid, 0, b"", ppid=2)
        self.process(100, 0, b"/system/bin/init\0second_stage\0", ppid=0)
        self.process(101, 10100, b"com.example.app\0")

    def process(self, pid: int, uid: int, cmdline: bytes, ppid: int = 1) -> None:
        folder = self.proc / str(pid)
        folder.mkdir(parents=True)
        (folder / "status").write_text(f"Name:\tx y\nPid:\t{pid}\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n",
                                       encoding="utf-8")
        (folder / "cmdline").write_bytes(cmdline)

    def sh(self, script: str) -> subprocess.CompletedProcess[str]:
        self.log.write_text("", encoding="utf-8")
        script = re.sub(r"export PATH=.*\n", "", script).replace("/proc/", f"{self.proc}/")
        return subprocess.run(["sh", "-c", script], env={**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}"},
                              capture_output=True, text=True, timeout=180, check=False)

    def started(self) -> int:
        return len(self.log.read_text(encoding="utf-8").splitlines())

    def audit(self) -> list[str]:
        scripts: list[str] = []
        done = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(tier2_debian, "adb_run_root", side_effect=lambda _s, script, **_kw: scripts.append(script) or done), \
                mock.patch.object(tier2_debian, "_run_host_cmd", return_value=done):
            tier2_debian._verify_debian_ssh_and_uids("SERIAL", "127.0.0.1")
        res = self.sh(scripts[0])
        self.assertEqual(res.returncode, 0)
        return [line.strip() for line in res.stdout.splitlines()]

    def test_audit_lists_servers_and_workers_with_their_owner(self) -> None:
        self.assertEqual(self.audit(), [])
        self.process(200, 0, b"sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\0")
        self.process(201, 0, WORKER)
        self.process(202, 10234, b"/data/data/com.termux/files/usr/bin/sshd\0")
        self.process(203, 0, b"vim\0sshd_config\0")
        self.process(204, 0, b"python3\0phonecluster_cli.py\0status\0")
        self.assertEqual(self.audit(), [
            "PROC|sshd|0|200|sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
            f"PROC|worker|0|201|{WORKER.decode().replace(chr(0), ' ').strip()}",
            "PROC|sshd|10234|202|/data/data/com.termux/files/usr/bin/sshd",
        ])
        self.assertLess(self.started(), 20)  # and not several for each of the kernel's own threads

    def test_boot_script_finds_only_root_s_worker(self) -> None:
        script = render_tier2_magisk_boot_script(1, node_id="n1")
        functions = script[script.index("proc_owner() {"):script.index("apply_usb() {")]
        ask = functions + "\nhas_root_proc 'phonecluster_cli\\.py.*worker'\n"
        self.process(300, 10234, WORKER)
        self.assertEqual(self.sh(ask).returncode, 1)
        self.assertLess(self.started(), 5)
        self.process(301, 0, WORKER)
        self.assertEqual(self.sh(ask).returncode, 0)

    def test_a_process_that_ends_during_the_scan_is_skipped(self) -> None:
        (self.proc / "101" / "status").write_text("", encoding="utf-8")
        (self.proc / "100" / "cmdline").unlink()
        self.process(200, 0, WORKER)
        self.assertEqual(len(self.audit()), 1)


if __name__ == "__main__":
    unittest.main()
