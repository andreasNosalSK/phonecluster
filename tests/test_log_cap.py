"""A daemon's own log file stays small, and no line gets lost when it is rotated."""

from __future__ import annotations

import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

WRITER = """
import logging, os, sys, threading
from phonecluster import log_cap
log_cap.MAX_BYTES = int(sys.argv[1])
logging.basicConfig(level=logging.INFO, format="%(message)s")
log_cap.cap_own_log()
print("ready", flush=True)
def write(name):
    for i in range(int(sys.argv[2])):
        logging.info("%s-%05d", name, i)
threads = [threading.Thread(target=write, args=(n,)) for n in sys.argv[3]]
[t.start() for t in threads]; [t.join() for t in threads]
print("handlers", len(logging.getLogger().handlers), flush=True)
"""


@unittest.skipUnless(sys.platform.startswith("linux"), "needs /proc")
class LogCapTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "worker-p1.log"
        self.old = Path(tmp.name) / "worker-p1.log.1"

    def start(self, limit: int, lines: int, threads: str = "a", redirect: str = ">>", **kwargs: object) -> subprocess.Popen:
        return subprocess.Popen(
            ["/bin/sh", "-c", f'exec "$0" -c "$1" {limit} {lines} {threads} {redirect} "$2" 2>&1', sys.executable, WRITER, str(self.log)],
            cwd=ROOT, **kwargs)

    def test_rotation_loses_no_line_and_keeps_the_limit(self) -> None:
        self.log.touch(mode=0o640)
        os.chmod(self.log, 0o640)
        self.assertEqual(self.start(20_000, 700, "abcd").wait(timeout=60), 0)  # 2800 lines of 8 bytes: one rotation
        lines = self.old.read_text().splitlines() + self.log.read_text().splitlines()
        self.assertEqual(lines[0], "ready")
        self.assertEqual(lines[-1], "handlers 2")
        self.assertEqual(sorted(lines[1:-1]), sorted(f"{n}-{i:05d}" for n in "abcd" for i in range(700)))
        self.assertEqual(stat.S_IMODE(self.log.stat().st_mode), 0o640)
        self.assertLess(self.log.stat().st_size, 20_000)

    def test_many_rotations_keep_the_newest_lines(self) -> None:
        self.assertEqual(self.start(2_000, 5000).wait(timeout=60), 0)
        lines = self.old.read_text().splitlines() + self.log.read_text().splitlines()
        kept = [ln for ln in lines if ln.startswith("a-")]
        self.assertEqual(kept, [f"a-{i:05d}" for i in range(5000 - len(kept), 5000)])
        self.assertGreater(len(kept), 200)
        self.assertLess(self.old.stat().st_size + self.log.stat().st_size, 4_200)
        self.assertEqual(sorted(p.name for p in self.log.parent.iterdir()), [self.log.name, self.old.name])

    def test_a_log_from_before_the_limit_is_cut_to_its_end(self) -> None:
        self.log.write_text("".join(f"old-{i:06d}\n" for i in range(50_000)))
        self.assertEqual(self.start(20_000, 1).wait(timeout=60), 0)
        lines = self.old.read_text().splitlines()
        self.assertEqual(lines[-3:], ["old-049999", "ready", "a-00000"])
        self.assertTrue(all(len(ln) == 10 for ln in lines[:-2]))
        self.assertTrue(18_000 < self.old.stat().st_size <= 20_000)

    def test_a_killed_daemon_leaves_every_line_in_one_of_the_two_files(self) -> None:
        for _ in range(5):
            for path in (self.log, self.old):
                path.unlink(missing_ok=True)
            proc = self.start(1_000, 10_000_000)
            deadline = time.monotonic() + 30
            while not self.old.exists() and time.monotonic() < deadline:
                time.sleep(0.001)
            proc.send_signal(signal.SIGKILL)
            proc.wait(timeout=30)
            text = self.old.read_text() + (self.log.read_text() if self.log.exists() else "")
            numbers = [int(ln[2:]) for ln in text.splitlines() if ln.startswith("a-")]
            self.assertEqual(numbers, list(range(numbers[0], numbers[0] + len(numbers))))

    def test_other_outputs_are_left_alone(self) -> None:
        # Not in append mode: the shell's `>` would go on writing at its old position.
        self.assertEqual(self.start(1_000, 500, redirect=">").wait(timeout=60), 0)
        self.assertIn("handlers 1", self.log.read_text())
        self.assertFalse(self.old.exists())
        out = subprocess.run([sys.executable, "-c", WRITER, "1000", "500", "a"], cwd=ROOT, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, timeout=180).stdout
        self.assertIn("handlers 1", out)

    def test_warnings_are_still_written_without_configured_logging(self) -> None:
        script = WRITER.replace('logging.basicConfig(level=logging.INFO, format="%(message)s")\n', "").replace(
            "logging.info(", "logging.warning(")
        proc = subprocess.run(["/bin/sh", "-c", 'exec "$0" -c "$1" 100000 5 a >> "$2" 2>&1', sys.executable, script, str(self.log)],
                              cwd=ROOT, timeout=180)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("a-00004", self.log.read_text())

    def test_a_log_somebody_else_replaced_is_left_to_them(self) -> None:
        script = WRITER.replace('print("ready", flush=True)', 'os.rename(sys.argv[4], sys.argv[4] + ".mine")')
        proc = subprocess.run(["/bin/sh", "-c", 'exec "$0" -c "$1" 1000 500 a "$2" >> "$2" 2>&1', sys.executable, script, str(self.log)],
                              cwd=ROOT, timeout=180)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual([p.name for p in self.log.parent.iterdir()], [f"{self.log.name}.mine"])


if __name__ == "__main__":
    unittest.main()
