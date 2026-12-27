"""On Android the relays use splice only after a child process proved that the phone allows it."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from phonecluster import gateway, ingress
from phonecluster.config import IngressRouteConfig

_BULK = bytes((i * 13) % 251 for i in range(1024 * 1024)) * 4
_SPLICE_HERE = ingress._HAS_SPLICE


def _probe_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == "splice-probe"]


class _AndroidCase(unittest.TestCase):
    """This computer pretends to be a phone: splice exists, but nobody knows whether it is allowed."""

    def setUp(self) -> None:
        for name, value in (("_HAS_SPLICE", False), ("_ANDROID_SPLICE", ingress._AndroidSplice(True))):
            patcher = mock.patch.object(ingress, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(self._wait_probe)

    def _wait_probe(self) -> None:
        for thread in _probe_threads():
            thread.join(timeout=30.0)

    def _ask_with(self, code: str, timeout: float = 20.0) -> bool:
        with mock.patch.object(ingress, "_SPLICE_PROBE_CODE", code), \
                mock.patch.object(ingress, "_SPLICE_PROBE_TIMEOUT_SEC", timeout):
            self.assertIsNone(ingress._open_splice_pipe())
            self._wait_probe()
        self.assertFalse(ingress._ANDROID_SPLICE.unasked)
        return ingress._HAS_SPLICE


class TestProbe(_AndroidCase):
    @unittest.skipUnless(_SPLICE_HERE, "needs os.splice (Linux, Python 3.10+)")
    def test_working_splice_is_turned_on_for_later_pipes(self) -> None:
        self.assertTrue(self._ask_with(ingress._SPLICE_PROBE_CODE))
        pipe = ingress._open_splice_pipe()
        self.assertIsNotNone(pipe)
        ingress._close_splice_pipe(pipe)

    def test_a_child_killed_by_the_system_call_filter_leaves_it_off(self) -> None:
        arrived = "import os, signal, sys; sys.stdout.buffer.write(bytes(range(256)) * 32); sys.stdout.flush(); "
        self.assertFalse(self._ask_with(arrived + "os.kill(os.getpid(), signal.SIGSYS)"))

    def test_a_hanging_child_is_ended_and_leaves_it_off(self) -> None:
        children = []

        class Popen(subprocess.Popen):
            def __init__(self, *args, **kwargs) -> None:
                super().__init__(*args, **kwargs)
                children.append(self)

        with mock.patch.object(subprocess, "Popen", Popen):
            self.assertFalse(self._ask_with("import time; time.sleep(60)", timeout=0.3))
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].returncode, "the child must be ended and collected")

    def test_wrong_output_errors_and_no_interpreter_leave_it_off(self) -> None:
        good = "import sys; sys.stdout.buffer.write(bytes(range(256)) * 32)"
        self.assertTrue(self._ask_with(good), "the check itself must be able to succeed")
        for code in ("", good + "[:-1]", good + "; sys.stdout.write('x')", good + "; sys.exit(1)"):
            with self.subTest(code), mock.patch.object(ingress, "_SPLICE_PROBE_CODE", code):
                self.assertFalse(ingress._splice_works_in_child())
        for executable in ("", None, "/nonexistent/python"):
            with self.subTest(executable), mock.patch.object(sys, "executable", executable):
                self.assertFalse(ingress._splice_works_in_child())

    def test_many_threads_ask_once(self) -> None:
        started = threading.Barrier(16)

        def ask() -> None:
            started.wait(10.0)
            ingress._open_splice_pipe()

        with mock.patch.object(ingress, "_splice_works_in_child", return_value=False) as probe:
            threads = [threading.Thread(target=ask) for _ in range(16)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
            self._wait_probe()
            ingress._open_splice_pipe()
            self._wait_probe()
        self.assertEqual(probe.call_count, 1)

    def test_no_thread_to_spare_is_harmless(self) -> None:
        with mock.patch.object(ingress.threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            self.assertIsNone(ingress._open_splice_pipe())
        self.assertFalse(ingress._HAS_SPLICE)


class TestRelays(_AndroidCase):
    def setUp(self) -> None:
        super().setUp()
        self.app = socket.create_server(("127.0.0.1", 0), backlog=16)
        self.addCleanup(self.app.close)
        self.port = self.app.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()
        route = IngressRouteConfig(listen_port=1, target_node="n", target_port=self.port, bind_host="127.0.0.1")
        object.__setattr__(route, "listen_port", 0)
        self.proxy = ingress.TcpIngressProxy(route, lambda: ("127.0.0.1", self.port))
        self.proxy.start()
        self.addCleanup(self.proxy.stop)

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.app.accept()
            except OSError:
                return
            threading.Thread(target=self._answer, args=(conn,), daemon=True).start()

    @staticmethod
    def _answer(conn: socket.socket) -> None:
        with conn:
            conn.sendall(_BULK if conn.recv(1) == b"b" else b"small")

    def _get(self, kind: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.proxy.bound_port), timeout=20.0) as c:
            c.sendall(kind)
            return b"".join(iter(lambda: c.recv(65536), b""))

    def test_only_a_large_transfer_asks_and_it_does_not_wait_for_the_answer(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)

        def slow_probe() -> bool:
            release.wait(30.0)
            return _SPLICE_HERE

        with mock.patch.object(ingress, "_splice_works_in_child", side_effect=slow_probe) as probe, \
                mock.patch.object(ingress, "_close_splice_pipe", side_effect=ingress._close_splice_pipe) as closed:
            self.assertEqual(self._get(b"s"), b"small")
            self.assertEqual(probe.call_count, 0)
            results: list[bool] = []
            jobs = [threading.Thread(target=lambda: results.append(self._get(b"b") == _BULK)) for _ in range(6)]
            for job in jobs:
                job.start()
            for job in jobs:
                job.join(timeout=30.0)
            self.assertEqual(results, [True] * 6)  # all of it copied, while the probe still runs
            self.assertEqual((probe.call_count, closed.call_count), (1, 0))
            release.set()
            self._wait_probe()
            self.assertTrue(self._get(b"b") == _BULK)
            self.assertEqual(probe.call_count, 1)
            deadline = time.monotonic() + 20.0
            while self.proxy.active_connections and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(closed.call_count, 1 if _SPLICE_HERE else 0)  # this one went through the kernel

    def test_a_refused_splice_is_never_called_by_the_relay(self) -> None:
        with mock.patch.object(ingress, "_splice_works_in_child", return_value=False), \
                mock.patch.object(os, "splice", side_effect=AssertionError("would kill the worker"), create=True):
            for _ in range(3):
                self.assertTrue(self._get(b"b") == _BULK)
                self._wait_probe()

    def test_gateway_tunnel_asks_too(self) -> None:
        with mock.patch.object(ingress, "_splice_works_in_child", return_value=False) as probe:
            client, a = socket.socketpair()
            b, far = socket.socketpair()
            relay = threading.Thread(target=gateway._relay_bidirectional, args=(a, b, 10.0, threading.Event()))
            relay.start()
            sender = threading.Thread(target=lambda: (far.sendall(_BULK), far.close()))
            sender.start()
            client.settimeout(20.0)
            self.assertTrue(b"".join(iter(lambda: client.recv(65536), b"")) == _BULK)
            client.close()
            relay.join(timeout=10.0)
            sender.join(timeout=10.0)
            self._wait_probe()
            a.close()
            b.close()
        self.assertEqual(probe.call_count, 1)


@unittest.skipIf(ingress._ON_ANDROID, "for computers that are not phones")
class TestNotAndroid(unittest.TestCase):
    def test_nothing_is_asked(self) -> None:
        self.assertFalse(ingress._ANDROID_SPLICE.unasked)
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no process on normal Linux")), \
                mock.patch.object(ingress, "_HAS_SPLICE", False):
            self.assertIsNone(ingress._open_splice_pipe())
            self.assertEqual(_probe_threads(), [])
            self.assertFalse(ingress._HAS_SPLICE)


if __name__ == "__main__":
    unittest.main()
