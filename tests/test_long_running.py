"""What a Master and a phone that run for months must not pile up."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import test_app_upgrades as upgrades
from free_ports import free_port
from phonecluster import app_backups, leftovers
from phonecluster.config import ClusterConfig, NodeConfig, SafetyConfig, save_config
from phonecluster.state_vault import store_received_backup_archive
from phonecluster.worker import BatteryGuardLoop, WorkerState

REPO = Path(__file__).resolve().parents[1]
OLD = time.time() - 3 * 86400

WRITER = """
import os, sys, time
from pathlib import Path
from phonecluster import state_vault
state_vault.os.fsync = lambda _fd: (print("writing", flush=True), time.sleep(60))
state_vault._atomic_write_bytes(Path(sys.argv[1]), b"x" * 1000000)
"""


def killed_while_writing(dest: Path) -> Path:
    """A real process that dies just before its file is complete. Returns what it leaves behind."""
    before = set(dest.parent.iterdir())
    with subprocess.Popen([sys.executable, "-c", WRITER, str(dest)], stdout=subprocess.PIPE, cwd=REPO) as proc:
        assert proc.stdout is not None
        proc.stdout.readline()
        proc.send_signal(signal.SIGKILL)
    (left,) = set(dest.parent.iterdir()) - before
    return left


def aged(path: Path, at: float = OLD) -> Path:
    os.utime(path, (at, at))
    return path


class Folder(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def file(self, name: str, *, old: bool = True) -> Path:
        path = self.dir / name
        path.write_text("x")
        return aged(path) if old else path


class LeftoverTests(Folder):
    def test_only_unfinished_files_go(self) -> None:
        gone = [aged(killed_while_writing(self.dir / "cron.json")), aged(killed_while_writing(self.dir / "snap-1-w1.tar.gz"))]
        young = killed_while_writing(self.dir / "cluster.json")
        kept = [young, *map(self.file, ("cron.json", ".cron.json.lock", "notes.tmp", ".mine.tmp", "a.abcdefgh.tmp", ".a.ABCDEFGH.tmp"))]
        folder = self.dir / ".b.abcdefgh.tmp"
        folder.mkdir()
        aged(folder)
        link = self.dir / ".c.abcdefgh.tmp"
        link.symlink_to(kept[1])
        self.assertEqual(leftovers.sweep(self.dir), 2_000_000)
        self.assertEqual([p.exists() for p in gone], [False, False])
        self.assertEqual({p for p in self.dir.iterdir()}, {*kept, folder, link})

    def test_a_linked_or_missing_folder_is_left_alone(self) -> None:
        self.file(".a.abcdefgh.tmp")
        link = self.dir / "link"
        link.symlink_to(self.dir)
        self.assertEqual((leftovers.sweep(link), leftovers.sweep(self.dir / "none")), (0, 0))

    def test_a_full_storage_phone_first_drops_the_half_backup(self) -> None:
        half = self.file(".snap-1-w1.tar.gz.abcdefgh.tmp")
        with mock.patch("phonecluster.state_vault.check_disk_space", side_effect=lambda *_a, **_k: (not half.exists(), 0, 0)), \
                self.assertRaises(tarfile.ReadError):
            store_received_backup_archive(filename="snap-2-w1.tar.gz", archive_b64="eHh4", backup_dir=self.dir)
        self.assertFalse(half.exists())

    def test_the_first_look_comes_when_leftovers_of_the_last_run_are_old_enough(self) -> None:
        with mock.patch.object(leftovers.time, "monotonic", return_value=1000.0) as now:
            daily = leftovers.DailySweep()
            asked = []
            for at in (0, leftovers.MIN_AGE_SEC + 299, leftovers.MIN_AGE_SEC + 301, 80000, 86400 + 4000):
                now.return_value = 1000.0 + at
                asked.append(daily.due())
        self.assertEqual(asked, [False, False, True, False, True])


class WorkerLeftoverTests(Folder):
    def worker(self) -> WorkerState:
        work = self.dir / "work"
        work.mkdir()
        return WorkerState(node_id="n1", role="worker", auth_token="t" * 32, max_concurrency=2, safety=SafetyConfig(),
                           workdir=work, supervisor_dir=self.dir / "state",
                           health_provider=lambda: {"temp_c": 25.0, "mem_available_mb": 4096, "battery_pct": 60})

    def test_scripts_of_jobs_that_died_with_the_worker_go_and_other_scripts_stay(self) -> None:
        from phonecluster import worker

        state = self.worker()
        seen: list[Path] = []

        def dies(argv, **_kw):
            seen.append(Path(argv[1]))
            raise KeyboardInterrupt

        with mock.patch.object(worker.subprocess, "Popen", side_effect=dies), \
                mock.patch.object(Path, "unlink"), self.assertRaises(KeyboardInterrupt):
            worker._execute_job_payload(state, {"job_id": "nightly", "script_content": "echo hi", "script_name": "a.sh"})
        (script,) = seen
        mine = state.workdir / "pc_backup_settings.sh"
        mine.write_text("x")
        aged(mine)
        state.sweep_leftovers()
        self.assertTrue(script.exists())  # the job may still run: it has a day
        aged(script)
        guard = BatteryGuardLoop(state, mock.Mock(is_set=mock.Mock(side_effect=[False, True])))
        guard.check_once = lambda: None  # type: ignore[method-assign]
        guard._sweeps = SimpleNamespace(due=lambda: True)  # type: ignore[assignment]
        guard.run()
        self.assertEqual((script.exists(), mine.exists()), (False, True))

    def test_cleaning_up_never_ends_the_battery_guard(self) -> None:
        state = self.worker()
        rounds: list[int] = []
        guard = BatteryGuardLoop(state, mock.Mock(is_set=mock.Mock(side_effect=[False, False, True])))
        guard.check_once = lambda: rounds.append(1)  # type: ignore[method-assign]
        guard._sweeps = SimpleNamespace(due=lambda: True)  # type: ignore[assignment]
        with mock.patch.object(WorkerState, "sweep_leftovers", side_effect=RuntimeError("odd file")), self.assertLogs("phonecluster", "WARNING"):
            guard.run()
        self.assertEqual(len(rounds), 2)


class AppLogTests(unittest.TestCase):
    LOGS = ("web.log", "web.log.1", "web.log.2", "web.log.3")

    def setUp(self) -> None:
        phone = upgrades.WorkerTests()
        self.addCleanup(phone.doCleanups)
        phone.setUp()
        self.sup, self.first = phone.sup, phone.first

    def write_logs(self, *names: str, at: float = OLD) -> None:
        self.sup.logs_dir.mkdir(exist_ok=True)
        for name in names:
            path = self.sup.logs_dir / name
            path.write_text("line")
            aged(path, at)

    def logs(self) -> set[str]:
        return {p.name for p in self.sup.logs_dir.iterdir()}

    def test_logs_go_with_the_data(self) -> None:
        self.first()
        self.write_logs(*self.LOGS, "web2.log", "web.log.txt")
        self.assertEqual(self.sup.service_action("web", {"action": "remove", "purge_data": True})[0], 200)
        self.assertEqual(self.logs(), {"web2.log", "web.log.txt"})

    def test_logs_of_an_app_that_kept_its_data_go_after_a_month(self) -> None:
        self.first()
        self.write_logs(*self.LOGS, "apt-hook.log", at=time.time() - 31 * 86400)
        self.write_logs("other.log", "other.log.1")
        self.sup.drop_logs_of_removed_apps()
        everything = {*self.LOGS, "apt-hook.log", "other.log", "other.log.1"}
        self.assertEqual(self.logs(), everything)
        self.assertEqual(self.sup.service_action("web", {"action": "remove"})[0], 200)
        self.assertEqual(self.logs(), everything)
        self.sup.drop_logs_of_removed_apps()
        self.assertEqual(self.logs(), everything - {*self.LOGS})


DASHBOARD = """
import sys
from phonecluster import cli, log_cap
log_cap.MAX_BYTES = 4000
sys.exit(cli.main(["--config", sys.argv[1], "dashboard", "--bind", "127.0.0.1", "--port", sys.argv[2], "--no-usb-watchdog"]))
"""


@unittest.skipUnless(sys.platform.startswith("linux"), "needs /proc")
class MasterLogTests(Folder):
    def test_the_log_of_a_master_on_a_phone_stays_small(self) -> None:
        config, log, port = self.dir / "cluster.json", self.dir / "dashboard.log", free_port()
        save_config(ClusterConfig(cluster_name="log", auth_token="local-test-token-0123456789", nodes=[NodeConfig(id="master", host="127.0.0.1", role="master")]), config)
        env = {**os.environ, "HOME": str(self.dir), "PHONECLUSTER_NO_BOOT_SETUP": "1", "XDG_RUNTIME_DIR": str(self.dir)}
        with log.open("ab") as out, subprocess.Popen([sys.executable, "-c", DASHBOARD, str(config), str(port)], cwd=REPO, env=env,
                                                     stdin=subprocess.DEVNULL, stdout=out, stderr=out) as proc:
            self.addCleanup(proc.wait, 20)
            self.addCleanup(proc.terminate)
            deadline = time.monotonic() + 60
            answers = 0
            while answers < 200:
                self.assertTrue(proc.poll() is None and time.monotonic() < deadline, log.read_text())
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/auth/status", timeout=10) as reply:
                        reply.read()
                        answers += 1
                except urllib.error.URLError:
                    time.sleep(0.05)
            proc.terminate()
        self.assertTrue(Path(f"{log}.1").exists())
        self.assertLess(log.stat().st_size + Path(f"{log}.1").stat().st_size, 10_000)


class OldImageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.phone = upgrades.WorkerTests()
        self.addCleanup(self.phone.doCleanups)
        self.phone.setUp()
        self.eng, self.sup, self.now = self.phone.eng, self.phone.sup, self.phone.first()

    def upgrade(self, version: int, code: int = 200) -> None:
        new = f"{version:032x}"
        self.assertEqual(self.phone.upgrade(f"web:{version}", self.now, new)[0], code)
        self.now = new
        for thread in threading.enumerate():
            if thread.name == "old-image":
                thread.join(10)

    def test_a_phone_keeps_the_running_version_and_the_one_to_go_back_to(self) -> None:
        self.upgrade(2)
        self.assertEqual(self.eng.here, {"web:1", "web:2"})
        for version in range(3, 8):
            self.upgrade(version)
            self.assertEqual(self.eng.here, {f"web:{version - 1}", f"web:{version}"})
        self.assertFalse([c for c in self.eng.calls if "force" in c or " -f" in c])

    def test_an_image_that_something_else_uses_stays(self) -> None:
        self.sup.deploy_service({**upgrades.payload("web:1"), "name": "second"})
        self.upgrade(2)
        self.upgrade(3)
        self.assertNotIn("image rm web:1", self.eng.calls)
        self.eng.containers["by-hand"] = {"image": "web:2"}
        self.upgrade(4)
        self.assertIn("image rm web:2", self.eng.calls)
        self.assertEqual(self.eng.here, {"web:1", "web:2", "web:3", "web:4"})

    def test_a_version_that_does_not_start_deletes_nothing(self) -> None:
        self.upgrade(2)
        self.eng.behaviour["web:3"] = {"run_error": "no"}
        self.upgrade(3, 500)
        self.assertEqual(self.eng.here, {"web:1", "web:2", "web:3"})


class BackupLeftoverTests(upgrades.MasterFixture):
    def setUp(self) -> None:
        super().setUp()
        self.deploy("db")
        self.folder = self.ctrl.app_backups.target_dir() / "db"

    def files(self) -> list[str]:
        return sorted(p.name for p in self.folder.iterdir())

    def test_the_next_backup_removes_what_a_killed_master_left(self) -> None:
        self.assertTrue(self.ctrl.app_backups.run_backup("db")["ok"])
        whole = self.files()
        killed_while_writing(self.folder / "snap-9-w1.tar.gz")
        self.assertEqual(len(self.files()), 2)
        self.assertTrue(self.ctrl.app_backups.run_backup("db")["ok"])
        self.assertEqual(self.files(), whole)

    def test_a_removed_app_gets_no_next_backup_so_the_daily_look_does_it(self) -> None:
        self.assertTrue(self.ctrl.app_backups.run_backup("db")["ok"])
        whole = self.files()
        aged(killed_while_writing(self.folder / "snap-9-w1.tar.gz"))
        state = aged(killed_while_writing(self.cfg_path))
        with mock.patch.object(self.ctrl.alerts, "state_dir", self.root):
            self.assertEqual(self.ctrl.sweep_leftovers(), 2_000_000)
        self.assertEqual((self.files(), state.exists()), (whole, False))

    def test_a_backup_that_cannot_be_listed_does_not_stay_on_the_full_disk(self) -> None:
        mgr = self.ctrl.app_backups
        self.assertTrue(mgr.run_backup("db")["ok"])
        before = self.files()
        with mock.patch.object(app_backups.BackupStatusStore, "save", side_effect=OSError(28, "No space left on device")):
            for i in range(3):
                (self.root / "phone/data/db/data/rows.txt").write_text(f"changed {i}")
                with self.assertRaises(OSError):
                    mgr.run_backup("db")
        self.assertEqual(self.files(), before)
        self.assertTrue(mgr.run_backup("db")["ok"])
        self.assertEqual(len(self.files()), 2)


if __name__ == "__main__":
    unittest.main()
