"""A restore that is killed in the middle leaves nothing behind for good, and nothing of the owner's is touched."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import leftovers
from phonecluster.restore_container_test import run_container_restore_test
from phonecluster.supervisor import ServiceSupervisor

ROOT = Path(__file__).resolve().parent.parent

KILLED = """
import json, os, signal, sys
from types import SimpleNamespace
from pathlib import Path
from phonecluster.supervisor import ServiceSupervisor
from phonecluster import supervisor
home = Path(sys.argv[1])
sup = ServiceSupervisor(SimpleNamespace(node_id="n1"), state_dir=home / "state", docker_data_root=home / "data")
def die(*a, **k):
    os.kill(os.getpid(), signal.SIGKILL)
supervisor.os.fsync = supervisor.os.replace = die
entries = {"appdata/notes/meta.json": json.dumps({"name": "notes", "adapter": "tier3_docker"}).encode(), "appdata/notes/docker-data/d/a.db": b"x" * 1000}
sup.restore_new_app("notes", entries) if sys.argv[2] == "new" else sup.restore_app_backup_entries(entries)
"""


class CutRestoreTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.data = self.home / "data"

    def supervisor(self) -> ServiceSupervisor:
        sup = ServiceSupervisor(SimpleNamespace(node_id="n1", on_battery=False), state_dir=self.home / "state", docker_data_root=self.data)
        sup._monitor_loop = sup._status_refresh_loop = lambda: None  # type: ignore[method-assign]
        return sup

    def kill_during(self, kind: str) -> list[Path]:
        done = subprocess.run([sys.executable, "-c", KILLED, str(self.home), kind], cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        left = [p for p in self.data.rglob("*") if p.is_file()]
        self.assertTrue(left, "nothing was left behind, so this proves nothing")
        return left

    def files(self) -> list[str]:
        return sorted(str(p.relative_to(self.data)) for p in self.data.rglob("*") if p.is_file())

    def test_the_next_start_of_the_worker_cleans_up(self) -> None:
        for kind in ("new", "over"):
            with self.subTest(kind):
                self.kill_during(kind)
                own = {"other/.restore-notes": "a", "notes2/.a.db.abcd1234.tmp": "b", "notes/d/.a.db.abcd1234.tmp": "an app's own file"}
                for name, text in own.items():
                    (self.data / name).parent.mkdir(parents=True, exist_ok=True)
                    (self.data / name).write_text(text)
                outside = self.home / "outside"
                outside.mkdir(exist_ok=True)
                (outside / "keep").write_text("x")
                if not (self.data / ".restore-x-abcd1234").is_symlink():
                    (self.data / ".restore-x-abcd1234").symlink_to(outside)
                sup = self.supervisor()
                sup.start()
                self.addCleanup(sup.stop)
                self.assertEqual(self.files(), sorted(own))
                self.assertTrue((outside / "keep").is_file())
                for name in own:
                    (self.data / name).unlink()

    def test_the_next_restore_cleans_up_first(self) -> None:
        self.kill_during("over")
        sup = self.supervisor()
        entries = {"appdata/notes/docker-data/d/a.db": b"whole"}
        self.assertEqual(sup.restore_app_backup_entries(entries), list(entries))
        self.assertEqual(self.files(), ["notes/d/a.db"])
        (self.data / "notes/d/a.db").unlink()
        for empty in ("notes/d", "notes"):
            (self.data / empty).rmdir()
        self.kill_during("new")
        meta = {"appdata/notes/meta.json": json.dumps({"name": "notes", "adapter": "tier3_docker"}).encode()}
        self.assertEqual(sup.restore_new_app("notes", {**entries, **meta}), 1)
        self.assertEqual(self.files(), ["notes/d/a.db"])

    def test_logins_for_a_container_start_that_was_killed_do_not_stay(self) -> None:
        env = self.data / ".phonecluster-env" / "run-abcd1234.env"
        env.parent.mkdir(parents=True)
        env.write_text("PASSWORD=x")
        sup = self.supervisor()
        sup.start()
        self.addCleanup(sup.stop)
        self.assertFalse(env.exists())

    def test_unpacked_backups_in_the_temporary_folder_go_after_a_day(self) -> None:
        made = {n: self.home / n for n in ("pc-wrest-abcd1234", "pc-restore-test-abcd1234", "pc-offsite-fresh123", "pc-offsite-of-somebody", "photos")}
        for path in made.values():
            path.mkdir()
            (path / "f").write_text("x")
            if "fresh" not in path.name:
                os.utime(path, (1.0, 1.0))
        with mock.patch.object(leftovers.tempfile, "gettempdir", return_value=str(self.home)):
            self.assertEqual(leftovers.sweep_temp_folders(), 2)
        self.assertEqual([n for n, p in made.items() if p.exists()], ["pc-offsite-fresh123", "pc-offsite-of-somebody", "photos"])

    def test_a_backup_check_removes_the_container_of_one_that_was_killed(self) -> None:
        calls: list[list[str]] = []

        def cli(argv, **_kw):
            calls.append(argv[1:])
            out = "0123456789ab\n" if argv[1] == "ps" else ""
            return subprocess.CompletedProcess(argv, 1 if argv[1] == "create" else 0, out, "")

        engine = SimpleNamespace(kind="docker", label="Docker", argv=lambda args: ["docker", *args])
        run_container_restore_test("notes", {"adapters": {"tier3_docker": {"image": "notes:1"}}}, self.home, {}, engine=engine, runner=cli)
        self.assertIn(["rm", "-f", "-v", "0123456789ab"], calls)
        self.assertIn("name=^/?pc-restoretest-notes-[0-9a-f]{6}$", next(c for c in calls if c[0] == "ps"))


if __name__ == "__main__":
    unittest.main()
