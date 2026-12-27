"""`pc fieldtest`: the steps come from the guide, answers survive a stop, and a broken check never blocks the owner."""

from __future__ import annotations

import io
import json
import os
import re
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from free_ports import free_port

from phonecluster import cli, fieldtest
from phonecluster.config import ClusterConfig, NodeConfig, save_config
from phonecluster.support_report import Scrubber

GUIDE = """
## A. First (1 min)
| # | Do | You should see |
|---|----|----------------|
| A1 | run `one` | **green** |
| A2 | run [two](x.md) | blue |
## C. Not in the walk
| C1 | no | no |
## D. Later
| D1 | deploy | an app |
"""


class FieldTestTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.cfg_path = self.home / "config" / "cluster.json"
        self.cfg_path.parent.mkdir()
        cfg = ClusterConfig("c", "t" * 40, [NodeConfig("node0", "127.0.0.1", role="master", worker_port=free_port(), auth_token="u" * 40)])
        cfg.dashboard_port = free_port()
        save_config(cfg, self.cfg_path)
        env = mock.patch.dict(os.environ, {"HOME": str(self.home), "PHONECLUSTER_NO_BOOT_SETUP": "1"})
        env.start()
        self.addCleanup(env.stop)
        self.guide = self.home / "guide.md"
        self.guide.write_text(GUIDE, encoding="utf-8")

    def walk(self, answers: list, checks: dict, *args: str) -> str:
        """Runs the command; `answers` are typed one after the other, then the input ends."""
        out, typed = io.StringIO(), iter(answers)

        def read(question: str = "") -> str:
            print(question)
            try:
                return next(typed)
            except StopIteration:
                raise EOFError from None

        with mock.patch.object(fieldtest, "GUIDE", self.guide), mock.patch.object(fieldtest, "CHECKS", checks), \
                mock.patch("builtins.input", read), redirect_stdout(out):
            self.assertEqual(cli.main(["-c", str(self.cfg_path), "fieldtest", *args]), 0)
        self.assertEqual(list(typed), [], "not every answer was asked for")
        return out.getvalue()

    def saved(self) -> dict:
        return json.loads(fieldtest.state_path(self.cfg_path).read_text())["steps"]

    def test_every_check_belongs_to_a_step_of_the_guide(self) -> None:
        steps = fieldtest.read_steps(fieldtest.GUIDE.read_text(encoding="utf-8"))
        numbers = [s[0] for s in steps]
        self.assertEqual({n[0] for n in numbers}, set("ABDE"))
        self.assertEqual(len(numbers), len(set(numbers)))
        in_guide = re.findall(r"(?m)^\| ([ABDE]\d+) \|", fieldtest.GUIDE.read_text(encoding="utf-8"))
        self.assertEqual(numbers, in_guide)  # none is lost because its line looks different
        self.assertLessEqual(set(fieldtest.CHECKS) | fieldtest.ASK_TOO, set(numbers))
        self.assertLessEqual(fieldtest.ASK_TOO, set(fieldtest.CHECKS))

    def test_stop_and_continue(self) -> None:
        out = self.walk(["", "y", "q"], {})
        self.assertIn("Do:      run `one`\n    Expect:  green", out)
        self.assertIn("Still open: A2, D1", out)
        self.assertEqual(self.saved()["A1"]["result"], "ok")
        out = self.walk(["l", "s"], {})  # A2 later, D1 skipped
        self.assertNotIn("run `one`", out)
        self.assertNotIn("C1", out)
        self.assertIn("Still open: A2.", out)
        self.assertEqual(self.saved()["D1"]["result"], "skipped")
        out = self.walk(["", "n", "it was red"], {})
        self.assertIn("All steps are done", out)
        self.assertEqual(self.saved()["A2"]["note"], "it was red")
        self.walk(["y", "", "y"], {})  # only the step that did not match is repeated
        self.assertEqual(self.saved()["A2"]["result"], "ok")
        self.assertEqual(self.saved()["D1"]["result"], "skipped")
        self.assertEqual(self.walk([], {}, "--restart").count("Do:"), 1)
        self.assertFalse(fieldtest.state_path(self.cfg_path).exists())

    def test_a_check_decides_and_can_be_repeated(self) -> None:
        results = iter([(False, "no phone"), (True, "one phone"), (True, "two phones"), (False, "still red")])
        checks = {n: (lambda _cluster: next(results)) for n in ("A1", "A2", "D1")}
        # A1 is one of ASK_TOO: its check sees only a part, so the owner is asked too. D1 also asks for the app.
        self.walk(["", "a", "y", "", "", "kuma", "n", "a note"], checks)
        saved = self.saved()
        self.assertEqual((saved["A1"]["result"], saved["A1"]["by"], saved["A1"]["found"]), ("ok", "owner", "one phone"))
        self.assertEqual((saved["A2"]["result"], saved["A2"]["by"]), ("ok", "program"))
        self.assertEqual((saved["D1"]["result"], saved["D1"]["by"], saved["D1"]["note"]), ("problem", "program", "a note"))
        self.assertEqual(fieldtest.load_state(self.cfg_path)["app"], "kuma")

    def test_a_broken_check_leaves_the_answer_to_the_owner(self) -> None:
        def broken(_cluster):
            raise RuntimeError("no such thing")

        out = self.walk(["", "y", "q"], {"A1": broken})
        self.assertIn("the check itself failed: RuntimeError: no such thing", out)
        self.assertEqual(self.saved()["A1"]["by"], "owner")

    def test_the_real_checks_answer_on_a_cluster_where_nothing_is_set_up(self) -> None:
        cluster = fieldtest.Cluster(self.cfg_path, fieldtest.load_state(self.cfg_path))
        for number, check in fieldtest.CHECKS.items():
            if number in ("A4", "B2"):  # a service of this computer; `pc selftest` has its own tests
                continue
            with self.subTest(number):
                ok, found = check(cluster)
                self.assertIsInstance(found, str)
                self.assertFalse(ok and number not in ("A2", "E7"), f"{number}: {found}")

    def test_backup_check_wants_a_verified_copy_newer_than_the_manual_one(self) -> None:
        now = time.time()
        cluster = fieldtest.Cluster(self.cfg_path, {"app": "kuma", "steps": {"D3": {"at": now}}})
        row = {"app": "kuma", "last_success_at": now - 5, "last_verified_ok_at": now - 4, "last_verify_ok": True}
        with mock.patch.object(cluster, "pc", lambda *a: {"enabled": True, "apps": [row]}):
            self.assertTrue(fieldtest.CHECKS["D3"](cluster)[0])
            self.assertFalse(fieldtest.CHECKS["D4"](cluster)[0])  # that is still the copy made by hand
            row.update(last_success_at=now + 5)
            self.assertFalse(fieldtest.CHECKS["D4"](cluster)[0])  # new, not checked yet
            row.update(last_verified_ok_at=now + 6)
            self.assertTrue(fieldtest.CHECKS["D4"](cluster)[0])

    def test_notes_are_private_and_cleaned_for_the_report(self) -> None:
        self.walk(["", "n", "password: hunter2 at 93.184.216.34", "q"], {})
        self.assertEqual(fieldtest.state_path(self.cfg_path).stat().st_mode & 0o777, 0o600)
        text = Scrubber().clean(fieldtest.summary(self.cfg_path))
        self.assertIn("1 did not", text)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("93.184", text)

    def test_a_damaged_answer_file_and_a_missing_guide(self) -> None:
        fieldtest.state_path(self.cfg_path).write_text("{damaged")
        self.assertIn("not been started", fieldtest.summary(self.cfg_path))
        self.guide.unlink()
        err = io.StringIO()
        with mock.patch.object(fieldtest, "GUIDE", self.guide), redirect_stderr(err):
            self.assertEqual(cli.main(["-c", str(self.cfg_path), "fieldtest"]), 2)
        self.assertIn("is missing here", err.getvalue())


if __name__ == "__main__":
    unittest.main()
