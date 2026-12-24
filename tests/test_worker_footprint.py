"""What keeps the worker small and quick to start on an old phone. Loopback and fakes only."""

import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import auth, worker
from phonecluster.config import SafetyConfig

TOKEN = "footprint-test-token-0123456789"


class ReplayCacheTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        patcher = mock.patch.object(auth.time, "monotonic", lambda: self.now)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_worker_polled_for_a_day_keeps_minutes_of_nonces(self):
        cache = auth.ReplayCache(ttl_sec=150.0, max_entries=4096)
        for i in range(21600):
            self.now += 4.0
            self.assertTrue(cache.check_and_record(f"nonce-{i}"))
            self.assertLessEqual(len(cache._seen), 40)

    def test_a_nonce_is_refused_for_the_whole_window_and_the_flood_limit_holds(self):
        cache = auth.ReplayCache(ttl_sec=150.0, max_entries=64)
        self.assertTrue(cache.check_and_record("a"))
        self.now += 149.0
        self.assertTrue(cache.check_and_record("b"))
        self.assertFalse(cache.check_and_record("a"))
        self.now += 2.0
        self.assertFalse(cache.check_and_record("b"))
        for i in range(500):
            self.assertTrue(cache.check_and_record(f"flood-{i}"))
            self.assertLessEqual(len(cache._seen), 64)
        self.assertFalse(cache.check_and_record("flood-499"))


class WorkerServerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="pc-footprint-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.state = worker.WorkerState(
            node_id="n1", role="worker", auth_token=TOKEN, safety=SafetyConfig(), workdir=root,
            supervisor_dir=root / "state", home_dir=root, health_provider=lambda: {"ready_for_jobs": True},
        )

    def test_starting_never_waits_for_a_dns_answer(self):
        slow = AssertionError("the worker asked DNS for its own name")
        with mock.patch.object(socket, "getfqdn", side_effect=slow), \
                mock.patch.object(socket, "gethostbyaddr", side_effect=slow):
            server, _guard, _stop = worker.create_worker_server("127.0.0.1", 0, self.state)
        self.addCleanup(server.server_close)
        self.assertEqual(server.server_port, server.server_address[1])


if __name__ == "__main__":
    unittest.main()
