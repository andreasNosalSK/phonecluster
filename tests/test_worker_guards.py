"""The worker's own protections: empty battery, strangers on its port, a changed certificate, odd log lines."""

from __future__ import annotations

import os
import signal
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_worker_start
from phonecluster import log_stream, supervisor, telemetry, worker, workertls
from phonecluster.config import SafetyConfig
from phonecluster.ups_guard import UpsGuardConfig
from phonecluster.worker import BatteryGuardLoop, WorkerHTTPServer, WorkerState
from test_worker_start import soon


class EmptyBatteryTests(test_worker_start.StartFixture):
    def setUp(self) -> None:
        super().setUp()
        self.health = {"battery_pct": 3, "battery_status": "DISCHARGING", "battery_health": "GOOD", "temp_c": 30.0,
                       "has_battery": True}
        self.state = WorkerState("n1", "worker", "tok-12345678", SafetyConfig(), health_provider=lambda: dict(self.health))
        self.state.supervisor = self.sup
        self.state.autonomous_power_guard.apply_config(
            UpsGuardConfig(autonomous_shutdown_enabled=True, auto_resume_on_recovery=True, resume_stagger_sec=0))
        self.sup.start()

    def test_an_app_that_is_being_deployed_does_not_keep_the_others_from_stopping(self) -> None:
        guard = BatteryGuardLoop(self.state, threading.Event())
        lock = self.sup._service_op_lock("api")  # as a deploy holds it while the new image downloads
        lock.acquire()
        t = threading.Thread(target=guard.check_once, daemon=True)
        t.start()
        try:
            soon(lambda: self.status()["web"] == self.status()["zdb"] == "stopped", "the apps that nobody works on")
        finally:
            lock.release()
            t.join(10)
        self.assertEqual(set(self.status().values()), {"stopped"})

    def test_apps_stay_off_when_the_power_goes_again_while_they_start(self) -> None:
        for name in ("api", "web", "zdb"):
            self.sup.service_action(name, {"action": "stop", "reason": "power"})
        self.health["battery_status"] = "CHARGING"
        guard, real, started = BatteryGuardLoop(self.state, threading.Event()), self.sup.service_action, []

        def action(name: str, payload: dict):
            if payload["action"] == "power_resume":
                started.append(name)
                self.health["battery_status"] = "DISCHARGING"  # the power goes while the first app starts
                guard.check_once()
            return real(name, payload)

        with mock.patch.object(self.state.autonomous_power_guard, "resume_due", return_value=True), \
                mock.patch.object(self.sup, "service_action", action):
            guard.check_once()
            self.state._power_resume_thread.join(10)
        self.assertEqual(started, ["zdb"])


class ConnectionTests(unittest.TestCase):
    def server(self, **kw) -> WorkerHTTPServer:
        state = WorkerState("n1", "worker", "tok-12345678", SafetyConfig(), health_provider=lambda: {}, **kw)
        srv = WorkerHTTPServer(("127.0.0.1", 0), state)
        self.addCleanup(srv.server_close)
        return srv

    def test_refused_addresses_leave_room_for_the_master(self) -> None:
        srv = self.server(allowed_client_ips={"127.0.0.1", "192.0.2.1"})
        got = 0
        for host in range(10, 90):  # many addresses, a few connections each
            for _ in range(4):
                got += srv._acquire_ip_slot(f"198.51.100.{host}") is not None
        self.assertLess(got, 64 - srv._max_conns_per_ip, "strangers hold every connection")
        self.assertIsNotNone(srv._acquire_ip_slot("192.0.2.1"))

    def test_a_connection_gives_its_place_back_when_the_allowed_addresses_change(self) -> None:
        srv = self.server(allowed_client_ips={"192.0.2.1"})
        entered, go = threading.Event(), threading.Event()
        self.addCleanup(go.set)

        def wait(*_a) -> None:
            entered.set()
            go.wait(20)

        with mock.patch.object(srv, "finish_request", wait):
            a, b = socket.socketpair()
            self.addCleanup(b.close)
            srv.process_request(a, ("198.51.100.7", 5))
            self.assertTrue(entered.wait(20.0))
            srv.state.allowed_client_ips = set()
            srv.state._compile_allowed_clients()
            go.set()
            soon(lambda: not srv._ip_conns, "the place")

    def test_large_unproven_requests_do_not_fill_the_memory(self) -> None:
        srv = self.server()
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        self.addCleanup(t.join, 10)
        self.addCleanup(srv.shutdown)
        go, lock, asked, now, most = threading.Event(), threading.Lock(), [], [0], [0]
        self.addCleanup(go.set)
        real_scheme = worker.extract_auth_scheme

        def scheme(headers):
            asked.append(1)
            return real_scheme(headers)

        def read(handler, **_kw):
            with lock:
                now[0] += 1
                most[0] = max(most[0], now[0])
            go.wait(20)
            with lock:
                now[0] -= 1
            return b"{}"

        with mock.patch.object(worker, "extract_auth_scheme", scheme), \
                mock.patch.object(worker.WorkerRequestHandler, "_read_raw_body", read), \
                mock.patch.object(srv.state.rate_limiter, "is_blocked", return_value=(False, 0)):
            socks = []
            for i in range(9):
                s = socket.create_connection(srv.server_address, timeout=20)
                self.addCleanup(s.close)
                s.sendall((f"POST /update/apply HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: 24000000\r\nAuthorization: "
                           f"PC-HMAC-SHA256 ts={int(time.time())},nonce={i:032x},sig={'0' * 64}\r\n\r\n").encode())
                socks.append(s)
            soon(lambda: len(asked) == 9 and now[0] >= 4, "the requests")
            go.set()
            answers = [s.recv(12) for s in socks]
        self.assertEqual(answers, [b"HTTP/1.0 401"] * 9)
        self.assertLessEqual(most[0], 4)
        self.assertEqual(srv._big_bodies, {})


@unittest.skipUnless(workertls.find_openssl(), "needs openssl")
class CertificateTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "tls"
        old = workertls.ensure_worker_identity(self.dir)
        self.old = old.fingerprint
        state = WorkerState("n1", "worker", "tok-12345678", SafetyConfig(), health_provider=lambda: {},
                            tls_fingerprint=self.old)
        self.srv = WorkerHTTPServer(("127.0.0.1", 0), state, tls_dir=self.dir,
                                    tls_context=workertls.build_server_context(old.cert_path, old.key_path))
        self.addCleanup(self.srv.server_close)
        self.assertEqual(self.srv.handle_tls_rotate({"action": "stage"})[0], 200)

    def full_disk(self, action: str) -> None:
        """The action fails between the two files."""
        real, failed = worker._atomic_write_tls_file, []

        def write(dest: Path, data: bytes, mode: int) -> None:
            if dest == self.dir / workertls.CERT_FILENAME and not failed:
                failed.append(1)
                raise OSError(28, "No space left on device")
            real(dest, data, mode)

        with mock.patch.object(worker, "_atomic_write_tls_file", write):
            self.assertEqual(self.srv.handle_tls_rotate({"action": action})[0], 500)

    def test_a_failed_change_keeps_the_old_certificate_usable(self) -> None:
        self.full_disk("activate")
        self.assertEqual(workertls.load_worker_identity(self.dir).fingerprint, self.old)

    def test_a_failed_way_back_keeps_the_current_certificate_usable(self) -> None:
        self.assertEqual(self.srv.handle_tls_rotate({"action": "activate"})[0], 200)
        new = self.srv.state.tls_fingerprint
        self.full_disk("rollback")
        self.assertEqual(workertls.load_worker_identity(self.dir).fingerprint, new)


class OddInputTests(unittest.TestCase):
    def test_a_log_line_from_the_edge_of_time_is_shown_like_any_other(self) -> None:
        for line in ("9999-12-31T23:59:59-10:00 x", "0001-01-01T00:00:00+10:00 x"):
            self.assertEqual(log_stream._parse_line_timestamp(line, 5.0), 5.0)
            log_stream._format_iso_utc(log_stream._parse_line_timestamp(line, 5.0))

    def test_a_hanging_battery_query_leaves_nothing_behind(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            script, pid_file = Path(tmp) / "termux-battery-status", Path(tmp) / "pid"
            script.write_text(f"#!/bin/sh\nsleep 300 &\necho $! > {pid_file}.new; mv {pid_file}.new {pid_file}\nwait\n")
            script.chmod(0o755)
            real = telemetry.subprocess.Popen.communicate

            def communicate(proc, *a, **kw):  # the time runs out once the helper of the script runs
                if kw.get("timeout") == 4.0:
                    soon(pid_file.is_file, "the script")
                    kw["timeout"] = 0.01
                return real(proc, *a, **kw)

            with mock.patch.object(telemetry.shutil, "which", return_value=str(script)), \
                    mock.patch.object(telemetry.subprocess.Popen, "communicate", communicate):
                self.assertIsNone(telemetry.read_battery_via_termux())
            pid = int(pid_file.read_text())
            try:
                soon(lambda: not supervisor._process_start(pid), "the end of the helper", timeout=5)
            finally:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
