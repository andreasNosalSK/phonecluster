"""Fifth round of speed-ups: counting the files of all apps, and what else came after the fourth round."""

from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from phonecluster import dashboard, storage_guard, worker
from phonecluster.config import ClusterConfig, NodeConfig, SafetyConfig
from phonecluster.master import MasterController

TOKEN = "local-test-token-0123456789"


class VolumeScanTests(unittest.TestCase):
    """GET /storage/volumes asks the storage about every file, and the companion app asks every few seconds."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for app, files in (("immich", 60), ("nextcloud", 5)):
            (self.root / "vol" / app).mkdir(parents=True)
            for i in range(files):
                (self.root / "vol" / app / f"{i}.jpg").write_bytes(b"x" * 10)
        self.state = worker.WorkerState(
            node_id="n1", role="worker", auth_token=TOKEN, safety=SafetyConfig(),
            workdir=self.root, supervisor_dir=self.root / "state", load_persisted_supervisor=False)
        self.state.volume_roots = [self.root / "vol"]
        self.now = 1000.0  # what the worker's clock says; a scan takes `self.takes`
        self.takes = 0.0
        self.scans: list[int] = []
        self.gate = threading.Event()  # lets background counts finish
        self.gate.set()
        real = storage_guard.scan_app_volumes

        def scan(roots: Any, *, max_entries: int, max_sec: float) -> dict[str, Any]:
            self.scans.append(max_entries)
            if threading.current_thread().name == "volume-scan":
                self.assertTrue(self.gate.wait(20))
            self.now += self.takes
            return real(roots, max_entries=max_entries, max_sec=60)

        clock = mock.Mock(wraps=worker.time, monotonic=lambda: self.now)
        for patch in (mock.patch.object(storage_guard, "scan_app_volumes", scan), mock.patch.object(worker, "time", clock)):
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(self.finish_background)

    def finish_background(self) -> None:
        self.gate.set()
        if self.state._volume_thread:
            self.state._volume_thread.join(20)

    def files(self, scan: dict[str, Any]) -> dict[str, int]:
        return {v["app"]: v["file_count"] for v in scan["volumes"]}

    def test_an_expensive_result_is_used_again_in_proportion_to_its_cost(self) -> None:
        self.takes = 2.0
        self.state.scan_storage_volumes()
        for _ in range(9):
            self.now += 3.0
            self.state.scan_storage_volumes()
        self.assertEqual(len(self.scans), 1)
        self.now += 14.0
        self.state.scan_storage_volumes()
        self.assertEqual(len(self.scans), 2)

    def test_a_cheap_one_is_always_fresh(self) -> None:
        self.takes = 0.01
        self.state.scan_storage_volumes()
        (self.root / "vol" / "nextcloud" / "new.txt").write_bytes(b"x")
        self.assertEqual(self.files(self.state.scan_storage_volumes())["nextcloud"], 6)

    def test_a_large_library_is_counted_to_the_end_behind_the_first_answer(self) -> None:
        self.gate.clear()
        first = self.state.scan_storage_volumes(max_entries=30)
        self.assertTrue(first["truncated"])
        self.assertNotIn("nextcloud", self.files(first))
        for _ in range(3):  # nobody starts a second count meanwhile
            self.assertIs(self.state.scan_storage_volumes(max_entries=30), first)
        self.finish_background()
        self.assertEqual(self.scans, [30, worker.VOLUME_SCAN_LARGE_ENTRIES])
        done = self.state._volume_scan
        assert done is not None
        self.assertEqual((self.files(done), done["truncated"]), ({"immich": 60, "nextcloud": 5}, False))

    def test_known_large_ones_are_only_counted_in_the_background(self) -> None:
        self.takes = 40.0
        self.state.scan_storage_volumes(max_entries=30)
        self.finish_background()
        self.now += worker.VOLUME_SCAN_MAX_AGE_SEC
        (self.root / "vol" / "nextcloud" / "new.txt").write_bytes(b"x")
        old = self.state._volume_scan
        self.gate.clear()
        self.assertIs(self.state.scan_storage_volumes(max_entries=30, max_sec=0.01), old)
        self.finish_background()
        self.assertEqual(self.scans, [30] + [worker.VOLUME_SCAN_LARGE_ENTRIES] * 2)
        self.assertEqual(self.files(self.state.scan_storage_volumes(max_entries=30))["nextcloud"], 6)

    def test_without_a_free_thread_the_first_part_is_still_answered(self) -> None:
        with mock.patch.object(worker.threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            for _ in range(2):
                self.assertTrue(self.state.scan_storage_volumes(max_entries=30)["truncated"])

    def test_the_owner_sees_how_old_a_reused_result_is(self) -> None:
        srv = worker.WorkerHTTPServer(("127.0.0.1", 0), self.state)
        self.addCleanup(srv.server_close)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(srv.shutdown)
        ctrl = MasterController(ClusterConfig(cluster_name="t", auth_token=TOKEN, nodes=[
            NodeConfig(id="n1", host="127.0.0.1", worker_port=srv.server_address[1], role="worker")]))
        self.takes = 20.0
        for age in (0, 90):
            volumes = ctrl.collect_app_volume_usage()["volumes"]
            self.assertEqual([(v["app"], v["file_count"], v["age_sec"]) for v in volumes],
                             [("immich", 60, age), ("nextcloud", 5, age)])
            self.now += 90.0
        self.assertEqual(len(self.scans), 1)


class QuietLogTests(unittest.TestCase):
    """The companion app asks for these every 3 or 10 seconds; each line would go to the SD card or the phone's flash."""

    def logged(self, handler_class: type, log: Any, path: str, code: int, command: str = "GET") -> bool:
        handler = object.__new__(handler_class)
        handler.path, handler.command, handler.client_address = path, command, ("127.0.0.1", 1)
        handler.requestline = f"{command} {path} HTTP/1.1"
        with self.assertLogs(log, "INFO") as logs:
            log.info("only this line")
            handler.log_request(code)
        return len(logs.output) == 2

    def test_master(self) -> None:
        def logged(*args: Any) -> bool:
            return self.logged(dashboard.DashboardRequestHandler, dashboard.LOG, *args)

        for path in ("/api/live?fresh=1", "/api/attention", "/api/power", "/api/apps/deployed", "/api/storage/volumes?quota_mb=5"):
            with self.subTest(path):
                self.assertFalse(logged(path, 200))
                self.assertTrue(logged(path, 401))
        self.assertTrue(logged("/api/selftest", 200, "POST"))
        self.assertTrue(logged("/api/secrets", 200))
        self.assertTrue(logged("/api/logs/recent", 200))

    def test_worker(self) -> None:
        def logged(*args: Any) -> bool:
            return self.logged(worker.WorkerRequestHandler, worker.LOG, *args)

        for path in ("/health", "/services", "/storage/volumes"):
            with self.subTest(path):
                self.assertFalse(logged(path, 200))
                self.assertTrue(logged(path, 401))
        self.assertTrue(logged("/services", 200, "POST"))
        self.assertTrue(logged("/services/db/logs", 200))


if __name__ == "__main__":
    unittest.main()
