"""What keeps the worker small and quick to start on an old phone. Loopback and fakes only."""

import base64
import json
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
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

    def serve(self):
        server, _guard, _stop = worker.create_worker_server("127.0.0.1", 0, self.state)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def post(self, server, path, payload):
        body = json.dumps(payload).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}{path}", data=body,
                                     headers=auth.build_signed_auth_headers(TOKEN, "POST", path, body))
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.load(resp)
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.load(exc)

    def test_starting_never_waits_for_a_dns_answer(self):
        slow = AssertionError("the worker asked DNS for its own name")
        with mock.patch.object(socket, "getfqdn", side_effect=slow), \
                mock.patch.object(socket, "gethostbyaddr", side_effect=slow):
            server, _guard, _stop = worker.create_worker_server("127.0.0.1", 0, self.state)
        self.addCleanup(server.server_close)
        self.assertEqual(server.server_port, server.server_address[1])

    def test_a_restore_does_not_hold_the_request_and_the_archive_at_once(self):
        server = self.serve()
        seen = {}

        def fake_restore(archive, *, supervisor, restore_app_data):
            seen["bytes"] = Path(archive).read_bytes()
            seen["restore_app_data"] = restore_app_data
            return {"restored": True}

        with mock.patch.object(worker, "restore_worker_state_snapshot", fake_restore):
            code, _body = self.post(server, "/backup/restore",
                                    {"archive_b64": base64.b64encode(b"archive").decode(), "restore_app_data": False})
        self.assertEqual((code, seen), (200, {"bytes": b"archive", "restore_app_data": False}))
        for bad in ("not base64!", "\u00e9"):
            for path in ("/backup/restore", "/backup/restore-app"):
                code, body = self.post(server, path, {"app": "demo", "archive_b64": bad})
                self.assertEqual((code, body["restored"]), (400, False), (path, bad))

    def test_only_transfers_change_the_allocator_and_any_allocator_is_fine(self):
        server = self.serve()
        with mock.patch.object(worker, "_return_big_blocks") as tune:
            self.post(server, "/cancel", {"job_id": "none"})
            tune.assert_not_called()
            self.post(server, "/backup/fetch", {})
            tune.assert_called_once_with()
        for failure in (OSError("no libc"), None):  # None: a libc without mallopt (musl)
            worker._return_big_blocks.cache_clear()
            with mock.patch("ctypes.CDLL", side_effect=failure, return_value=object()):
                worker._return_big_blocks()
        worker._return_big_blocks.cache_clear()



class MasterServerTests(unittest.TestCase):
    def test_the_master_opens_its_ports_without_a_name_lookup(self):
        from phonecluster.dashboard import DashboardHTTPServer
        from phonecluster.pairing import NoLookupHTTPServer, StandalonePairingServer

        self.assertTrue(issubclass(DashboardHTTPServer, NoLookupHTTPServer))
        for name in ("getfqdn", "gethostbyaddr"):
            with mock.patch.object(socket, name, side_effect=AssertionError("DNS lookup")):
                server = StandalonePairingServer(("0.0.0.0", 0), mock.Mock())
                self.addCleanup(server.server_close)
                self.assertGreater(server.server_port, 0)


if __name__ == "__main__":
    unittest.main()
