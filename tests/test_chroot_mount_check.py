"""Commands inside a phone's Debian chroot: mounted folders are recognised without starting a process for each."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from phonecluster.supervisor import build_chroot_shell_command

ROOT = "/data/local/linux/debian13"
MOUNTS = ("proc", "sys", "dev", "dev/pts", "dev/shm")


class ChrootMountTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.log = self.dir / "calls"
        self.table = self.dir / "mounts"
        for tool in ("mkdir", "mount", "chroot"):
            self.tool(tool, "")
        self.tool("cat", f'exec "$REAL_CAT" "{self.table}"')
        self.tool("mountpoint", 'case "$MOUNTED" in *"[$2]"*) exit 0;; esac; exit 1')

    def tool(self, name: str, body: str) -> None:
        path = self.dir / name
        path.write_text(f'#!/bin/sh\necho "{name} $*" >> "{self.log}"\n{body}\n', encoding="utf-8")
        path.chmod(0o755)

    def run_command(self, listed: list[str], *, really_mounted: list[str] | None = None, **kwargs) -> list[str]:
        """The programs that ran before `chroot`, with `listed` in /proc/mounts."""
        self.log.write_text("", encoding="utf-8")
        self.table.write_text("".join(f"none {p} ext4 rw 0 0\n" for p in ["/", *listed]), encoding="utf-8")
        env = {"PATH": str(self.dir), "REAL_CAT": shutil.which("cat") or "/bin/cat",
               "MOUNTED": "".join(f"[{p}]" for p in (listed if really_mounted is None else really_mounted))}
        script = build_chroot_shell_command(ROOT, "true", **kwargs)
        res = subprocess.run([shutil.which("sh") or "/bin/sh", "-c", script], env=env, capture_output=True, text=True, check=False)
        self.assertEqual((res.returncode, res.stderr), (0, ""))
        calls = self.log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(calls[-1].startswith(f"chroot {ROOT} "), calls)
        return calls[:-1]

    def test_everything_mounted_costs_one_process(self) -> None:
        paths = [f"{ROOT}/{m}" for m in MOUNTS]
        self.assertEqual(self.run_command(paths), ["cat /proc/mounts"])
        extra = [f"{ROOT}/root/data", f"{ROOT}/sys/fs/cgroup"]
        self.assertEqual(self.run_command(paths + extra, bind_paths=["/root/data"], mount_cgroup=True), ["cat /proc/mounts"])

    def test_after_a_reboot_everything_is_mounted_in_order(self) -> None:
        calls = self.run_command([], bind_paths=["/root/my data"], mount_cgroup=True)
        self.assertEqual([c for c in calls if c.startswith("mount ")], [
            f"mount -t proc proc {ROOT}/proc",
            f"mount -t sysfs sysfs {ROOT}/sys",
            f"mount -o bind /dev {ROOT}/dev",
            f"mount -t devpts devpts {ROOT}/dev/pts",
            f"mount -t tmpfs -o size=256M tmpfs {ROOT}/dev/shm",
            f"mount --bind /root/my data {ROOT}/root/my data",
            f"mount -t cgroup2 none {ROOT}/sys/fs/cgroup",
        ])
        self.assertLess(calls.index(f"mount -o bind /dev {ROOT}/dev"), calls.index(f"mkdir -p {ROOT}/dev/pts"))

    def test_only_what_is_missing_is_mounted(self) -> None:
        calls = self.run_command([f"{ROOT}/{m}" for m in MOUNTS if m != "dev/pts"])
        self.assertEqual(calls[1:], [f"mkdir -p {ROOT}/dev/pts", f"mountpoint -q {ROOT}/dev/pts",
                                     f"mount -t devpts devpts {ROOT}/dev/pts"])

    def test_a_similar_path_is_not_the_mount(self) -> None:
        others = [f"{ROOT}/{m}" for m in MOUNTS if m != "proc"]
        calls = self.run_command([*others, f"{ROOT}/proc/fs", f"/mnt{ROOT}/proc", f"{ROOT}2/proc"])
        self.assertIn(f"mount -t proc proc {ROOT}/proc", calls)

    def test_nothing_is_mounted_twice_when_the_list_cannot_be_read(self) -> None:
        self.tool("cat", "exit 1")
        calls = self.run_command([], really_mounted=[f"{ROOT}/{m}" for m in MOUNTS])
        self.assertEqual([c for c in calls if c.startswith("mount ")], [])

    @unittest.skipIf(os.name == "nt", "POSIX shells only")
    def test_every_shell_at_hand_accepts_it(self) -> None:
        script = build_chroot_shell_command(ROOT, "echo 'a b'", bind_paths=["/root/my data"], mount_cgroup=True)
        for shell in ("sh", "bash", "dash", "mksh"):
            if shutil.which(shell):
                with self.subTest(shell):
                    self.assertEqual(subprocess.run([shell, "-n", "-c", script], check=False).returncode, 0)


if __name__ == "__main__":
    unittest.main()
