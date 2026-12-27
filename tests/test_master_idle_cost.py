"""The Master does no needless work: config reads, name lookups, wake-ups and log lines, without missing a change."""

from __future__ import annotations

import http.client
import io
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import config, dashboard, master
from phonecluster.alerts import AlertManager
from phonecluster.config import ClusterConfig, ConfigAutoReloader, NodeConfig, normalize_host, save_config

TOKEN = "idle-cost-token-0123456789"


class NormalizeHostTests(unittest.TestCase):
    def test_same_answers_as_before_and_long_text_is_not_kept(self) -> None:
        for raw, want in {
            " 10.0.0.1 ": "10.0.0.1", "[::1]": "::1", "[ fe80::1 ]": "fe80::1", "::ffff:10.0.0.9": "10.0.0.9",
            "2001:DB8::0:1": "2001:db8::1", "fe80::1%eth0": "fe80::1%eth0", "Phone.Local": "Phone.Local", "": "", "[]": "",
        }.items():
            self.assertEqual(normalize_host(raw), want)
            self.assertEqual(normalize_host(raw), want)
        self.assertEqual(normalize_host(None), "")  # type: ignore[arg-type]
        kept = config._normalize_host_text.cache_info().currsize
        self.assertEqual(normalize_host("a" * 5000), "a" * 5000)
        self.assertEqual(config._normalize_host_text.cache_info().currsize, kept)


class ReloaderTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.path = self.dir / "cluster.json"
        self.write("one")
        self.ctrl = SimpleNamespace(config=None, config_lock=threading.RLock(), headers={})
        self.reloader = ConfigAutoReloader(self.ctrl, self.path)
        reads = mock.patch.object(self.reloader, "_read_signature", wraps=self.reloader._read_signature)
        self.reads = reads.start()
        self.addCleanup(reads.stop)
        self.later = 0.0
        clock = mock.patch.object(config, "time", SimpleNamespace(time=lambda: time.time() + self.later))
        clock.start()
        self.addCleanup(clock.stop)

    def write(self, name: str) -> None:
        save_config(ClusterConfig(name, TOKEN, [NodeConfig(id="a", host="127.0.0.1")]), self.path,
                    expected_revision=config.config_revision(self.path))

    def test_settled_file_is_read_once_and_every_change_is_still_seen(self) -> None:
        self.later = 60.0
        for _ in range(5):
            self.assertFalse(self.reloader.check_and_reload())
        self.assertEqual(self.reads.call_count, 1)
        self.write("two")
        self.assertTrue(self.reloader.check_and_reload())
        self.assertEqual(self.ctrl.config.cluster_name, "two")

    def test_same_size_and_modification_time_do_not_hide_a_change(self) -> None:
        self.later = 60.0
        self.assertFalse(self.reloader.check_and_reload())
        before = self.path.stat()
        self.path.write_bytes(self.path.read_bytes().replace(b'"one"', b'"two"'))
        os.utime(self.path, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual((self.path.stat().st_size, self.path.stat().st_mtime_ns), (before.st_size, before.st_mtime_ns))
        self.assertTrue(self.reloader.check_and_reload())
        self.assertEqual(self.ctrl.config.cluster_name, "two")

    def test_a_file_written_a_moment_ago_is_always_read(self) -> None:
        for later in (0.0, -3600.0):  # the second: a clock that was set back, as on a Pi without a battery clock
            self.later = later
            self.reads.reset_mock()
            for _ in range(3):
                self.assertFalse(self.reloader.check_and_reload())
            self.assertEqual(self.reads.call_count, 3)

    def test_broken_file_is_tried_again_and_a_symlink_is_refused(self) -> None:
        self.later = 60.0
        self.assertFalse(self.reloader.check_and_reload())
        good = self.path.read_bytes()
        self.path.write_text("{", encoding="utf-8")
        self.reads.reset_mock()
        for _ in range(2):
            self.assertFalse(self.reloader.check_and_reload())
        self.assertEqual(self.reads.call_count, 2)
        other = self.dir / "other.json"
        other.write_bytes(good.replace(b'"one"', b'"two"'))
        self.path.unlink()
        self.path.symlink_to(other)
        self.assertFalse(self.reloader.check_and_reload())
        self.assertIsNone(self.ctrl.config)


class PollTests(unittest.TestCase):
    def setUp(self) -> None:
        self.node = NodeConfig(id="p1", host="192.0.2.10", role="worker")
        self.ctrl = master.MasterController(ClusterConfig("q", TOKEN, [self.node]))

    def test_jobs_of_a_phone_that_is_off_do_not_wait_the_whole_timeout(self) -> None:
        self.ctrl._note_reachability("p1", False)
        with mock.patch.object(master, "_DIRECT_OPENER") as opener, \
                mock.patch.object(master.socket, "create_connection", side_effect=OSError("timed out")) as connect:
            got = self.ctrl.get_node_jobs(self.node)
        self.assertEqual((got["online"], got["error"], got["active"], got["recent"]), (False, "timed out", [], []))
        self.assertEqual(connect.call_args.kwargs["timeout"], master.QUICK_CONNECT_SEC)
        opener.open.assert_not_called()

    def poll(self, health: dict, jobs: dict, *, announced: object):
        host, port, _plane = self.ctrl.transport.control_endpoint(self.node)
        self.ctrl._record_worker_capabilities("p1", host, port, {"worker_capabilities": ["combined_health_jobs"]})
        body = json.dumps({"health": health, "jobs_ok": True, "jobs": jobs}).encode("utf-8")

        class Reply(io.BytesIO):
            length = len(body) if announced is True else announced

        with mock.patch.object(master, "_DIRECT_OPENER") as opener, \
                mock.patch.object(master, "safe_json_dumps", wraps=master.safe_json_dumps) as measured:
            opener.open.return_value = Reply(body)
            return (*self.ctrl.check_node_health_and_jobs(self.node), measured.call_count)

    def test_only_large_or_unannounced_replies_are_measured_and_limits_still_hold(self) -> None:
        health = {"ready_for_jobs": True}
        snap, jobs, measured = self.poll(health, {"recent": [{"job_id": "1"}]}, announced=True)
        self.assertEqual((snap.online, jobs["online"], measured), (True, True, 0))
        for unknown in (None, -1):
            self.assertEqual(self.poll(health, {}, announced=unknown)[2], 2)
        snap, jobs, _ = self.poll({**health, "blob": "x" * (260 * 1024)}, {}, announced=True)
        self.assertFalse(snap.online)
        snap, jobs, _ = self.poll(health, {"recent": [{"blob": "x" * (520 * 1024)}]}, announced=True)
        self.assertEqual((snap.online, jobs["online"]), (True, False))


class ServerTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "cluster.json"
        cfg = ClusterConfig("idle", TOKEN, [NodeConfig(id="a", host="phone.example.com")])
        save_config(cfg, path)
        self.srv = dashboard.DashboardHTTPServer(
            ("127.0.0.1", 0), master.MasterController(cfg), config_path=path, enable_pairing_beacon=False,
            enable_usb_watchdog=False, enable_transport_prober=False, enable_ingress=False)
        self.addCleanup(self.srv.server_close)

    def serve(self) -> threading.Thread:
        t = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 60.0}, daemon=True)
        t.start()
        return t

    def get(self, path: str, host: str = "localhost") -> int:
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=20.0)
        try:
            conn.request("GET", path, headers={"Host": host})
            return conn.getresponse().status
        finally:
            conn.close()

    def test_shutdown_does_not_wait_for_the_next_poll(self) -> None:
        if not dashboard.sys.platform.startswith("linux"):
            self.skipTest("other systems use a short poll instead")
        thread = self.serve()
        self.assertEqual(self.get("/api/auth/status"), 200)
        self.srv.shutdown()
        thread.join(timeout=20.0)
        self.assertFalse(thread.is_alive())

    def test_host_check_and_quiet_log(self) -> None:
        self.srv.sample_live_in_background = True
        self.srv.latest_live = {"summary": {"nodes": []}, "jobs": [], "history": {}}
        self.serve()
        self.addCleanup(self.srv.shutdown)
        with self.assertLogs("phonecluster.dashboard", level="INFO") as logs:
            self.assertEqual(self.get("/api/live"), 200)
            self.assertEqual(self.get("/api/live", "evil.example.org"), 403)
            self.assertEqual(self.get("/api/auth/status", "phone.example.com"), 200)  # a configured phone's name
        lines = [r.getMessage() for r in logs.records]
        self.assertFalse([m for m in lines if "/api/live" in m and " 200 " in m])
        self.assertTrue([m for m in lines if "/api/live" in m and " 403 " in m])
        self.assertTrue([m for m in lines if "/api/auth/status" in m])

    def test_sampler_sleeps_through_its_delay_and_stops_at_once(self) -> None:
        sampled, stop = threading.Event(), threading.Event()

        def live(_ctrl):
            sampled.set()
            return {"summary": {"nodes": []}, "jobs": [], "history": {}}

        with mock.patch.object(dashboard, "_collect_live", side_effect=live) as collect, \
                mock.patch.object(self.srv, "next_sample_delay", return_value=60.0):
            thread = dashboard._start_background_sampler(self.srv, stop)
            self.assertTrue(sampled.wait(20.0))
            stop.set()
            self.srv._live_refresh_event.set()
            thread.join(timeout=20.0)
        self.assertFalse(thread.is_alive())
        self.assertEqual(collect.call_count, 1)


class AlertWorkerTests(unittest.TestCase):
    def test_worker_blocks_until_needed_ends_on_stop_and_survives_an_old_wake_up(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctrl = SimpleNamespace(config=ClusterConfig("a", TOKEN, []), config_lock=threading.RLock())
            alerts = AlertManager(ctrl, state_dir=Path(td))
            sent = threading.Event()
            with mock.patch.object(alerts, "_deliver_item", side_effect=lambda _item: sent.set()):
                alerts._queue.put(None)  # left behind by an earlier stop()
                alerts.dispatch("k", "title", "message", bypass_enabled=True)
                self.assertTrue(sent.wait(20.0))
                worker = alerts._worker_thread
                alerts.stop()
                worker.join(timeout=20.0)
                self.assertFalse(worker.is_alive())


if __name__ == "__main__":
    unittest.main()
