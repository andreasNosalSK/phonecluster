"""tests/run_parallel.py must run every test file and never report a bad run as good."""

from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import run_parallel  # noqa: E402

TESTS = Path(__file__).resolve().parent


class RunParallelTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "tests"
        self.root.mkdir()

    def add(self, name: str, body: str) -> None:
        (self.root / name).write_text("import os, unittest, warnings\nclass T(unittest.TestCase):\n" + body, encoding="utf-8")

    def run_all(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        with mock.patch.object(run_parallel, "TESTS", self.root), contextlib.redirect_stdout(out):
            code = run_parallel.main(["-j", "2", *args])
        return code, out.getvalue()

    def test_it_picks_every_file_that_unittest_discover_would(self) -> None:
        self.assertEqual({p.name for p in run_parallel.pick_files([])}, {p.name for p in TESTS.glob("test*.py")})
        self.assertEqual({p.parent for p in TESTS.rglob("test*.py")}, {TESTS},
                         "run_parallel.py only looks in tests/ itself; teach it about new folders first")

    def test_passing_files_are_counted_and_get_their_own_home(self) -> None:
        self.add("test_a.py", f"    def test_home(self): self.assertNotEqual(os.environ['HOME'], {os.environ.get('HOME')!r})\n"
                              "    @unittest.skip('later')\n    def test_skipped(self): pass\n")
        self.add("test_b.py", "    def test_one(self): pass\n")
        code, out = self.run_all()
        self.assertEqual(code, 0, out)
        self.assertIn("ok   test_a.py: 2 tests", out)
        self.assertIn("Ran 3 tests from 2 files", out)
        self.assertIn("(1 skipped)", out)
        self.assertEqual(out.splitlines()[-1], "OK")

    def test_failures_warnings_broken_and_empty_files_fail_the_run(self) -> None:
        self.add("test_good.py", "    def test_one(self): pass\n")
        self.add("test_fails.py", "    def test_one(self): self.fail('see me')\n")
        self.add("test_warns.py", "    def test_one(self): warnings.warn('old call', DeprecationWarning)\n")
        self.add("test_dies.py", "    def test_one(self): os._exit(0)\n")
        self.add("test_empty.py", "    pass\n")
        (self.root / "test_broken.py").write_text("import no_such_module\n", encoding="utf-8")
        code, out = self.run_all()
        self.assertEqual(code, 1)
        self.assertEqual(out.splitlines()[-1],
                         "FAILED: test_broken.py, test_dies.py, test_empty.py, test_fails.py, test_warns.py")
        for needle in ("AssertionError: see me", "DeprecationWarning: old call", "No module named 'no_such_module'"):
            self.assertIn(needle, out)

    def test_a_hung_file_is_stopped_and_shows_its_output(self) -> None:
        self.add("test_hangs.py", "    def test_one(self):\n        print('got here', flush=True)\n        __import__('time').sleep(600)\n")
        for limit in (1.5, 15, 120):  # a busy computer needs longer to start the test
            with mock.patch.object(run_parallel, "FILE_TIMEOUT_SEC", limit):
                code, out = self.run_all()
            self.assertEqual(code, 1)
            self.assertIn(f"stopped after {limit:g}s", out)
            if "got here" in out:
                break
        self.assertIn("got here", out)

    def test_a_pattern_without_files_is_an_error(self) -> None:
        with self.assertRaisesRegex(SystemExit, "no test file matches"):
            self.run_all("test_missing.py")


if __name__ == "__main__":
    unittest.main()
