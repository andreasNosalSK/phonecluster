"""Contract, backpressure, TLS pending-bound, half-close, and lifecycle tests for TcpIngressProxy."""

from __future__ import annotations

import array
import errno
import fcntl
import hashlib
import os
import select
import socket
import ssl
import sys
import tempfile
import termios
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import phonecluster.ingress as ingress_mod
import phonecluster.ingress_hostname as hostname_mod
from phonecluster.config import IngressRouteConfig
from phonecluster.ingress import TcpIngressProxy
from phonecluster.tls_ca import build_ingress_server_ssl_context, init_local_cluster_ca

sys.path.insert(0, str(Path(__file__).resolve().parent))
from free_ports import free_port as _free_port  # noqa: E402
from waiting import wait_until  # noqa: E402


def _make_route(port: int, target_port: int, *, tls: bool = False, max_connections: int = 32) -> IngressRouteConfig:
    return IngressRouteConfig(
        listen_port=port,
        target_node="w1",
        target_port=target_port,
        proto="tcp",
        bind_host="127.0.0.1",
        tls=tls,
        max_connections=max_connections,
        idle_timeout_sec=10.0,
    )


def _open_fd_count() -> int:
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        return -1


class _TcpTestServer:
    """Small deterministic TCP server for relay tests."""

    def __init__(self, handler) -> None:
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(32)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._accept = threading.Thread(target=self._loop, daemon=True)
        self._accept.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._run_conn, args=(conn,), daemon=True)
            self._threads.append(t)
            t.start()

    def _run_conn(self, conn: socket.socket) -> None:
        try:
            self._handler(conn)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.shutdown(socket.SHUT_RDWR)  # ends the wait for the next client at once
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept.join(timeout=20.0)
        for t in self._threads:
            t.join(timeout=20.0)


class _PartialSendSocketWrapper:
    """Wraps a real socket, capping each send() to a tiny slice and injecting BlockingIOError."""

    def __init__(self, sock: socket.socket, *, max_send: int = 113) -> None:
        self._sock = sock
        self._max_send = max_send
        self._send_calls = 0
        self.max_seen_write_len = 0
        self.shutdown_seen_after_bytes: int | None = None
        self.total_sent = 0

    def fileno(self) -> int:
        return self._sock.fileno()

    def setblocking(self, flag: bool) -> None:
        self._sock.setblocking(flag)

    def setsockopt(self, *args, **kwargs) -> None:
        self._sock.setsockopt(*args, **kwargs)

    def recv(self, n: int) -> bytes:
        return self._sock.recv(n)

    def recv_into(self, buf, nbytes: int = 0) -> int:
        return self._sock.recv_into(buf, nbytes)

    def send(self, data) -> int:
        self._send_calls += 1
        mv = memoryview(data)
        try:
            if len(mv) > self.max_seen_write_len:
                self.max_seen_write_len = len(mv)
            if self._send_calls % 3 == 0:
                raise BlockingIOError("synthetic EAGAIN")
            cap = min(len(mv), self._max_send)
            sent = self._sock.send(mv[:cap])
            self.total_sent += sent
            return sent
        finally:
            mv.release()

    def shutdown(self, how: int) -> None:
        if how == socket.SHUT_WR:
            self.shutdown_seen_after_bytes = self.total_sent
        self._sock.shutdown(how)

    def close(self) -> None:
        self._sock.close()


class TestTcpIngressRelay(unittest.TestCase):
    def test_single_and_eight_streams_checksums_and_byte_counts(self) -> None:
        def sha_sink(conn: socket.socket) -> None:
            h = hashlib.sha256()
            while True:
                d = conn.recv(65536)
                if not d:
                    break
                h.update(d)
            conn.sendall(h.hexdigest().encode("ascii"))

        srv = _TcpTestServer(sha_sink)
        proxy = TcpIngressProxy(_make_route(_free_port(), srv.port), lambda: ("127.0.0.1", srv.port))
        proxy.start()
        try:
            payload = (b"0123456789abcdef" * 4096)  # 64 KiB
            per_stream = 512 * 1024  # 512 KiB per stream
            expected = hashlib.sha256(payload * (per_stream // len(payload))).hexdigest()

            def run_stream(out_errs: list[str]) -> None:
                try:
                    with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=20.0) as c:
                        for _ in range(per_stream // len(payload)):
                            c.sendall(payload)
                        c.shutdown(socket.SHUT_WR)
                        got = b""
                        while len(got) < 64:
                            part = c.recv(64 - len(got))
                            if not part:
                                break
                            got += part
                        if got.decode("ascii") != expected:
                            out_errs.append(f"digest mismatch: {got!r}")
                except Exception as exc:
                    out_errs.append(str(exc))

            # 1 stream
            errs: list[str] = []
            run_stream(errs)
            self.assertEqual(errs, [])
            # 8 concurrent streams
            threads = [threading.Thread(target=run_stream, args=(errs,)) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15.0)
            self.assertEqual(errs, [])

            # Wait briefly for all relay threads to finish teardown
            deadline = time.monotonic() + 20.0
            while proxy.stats()["active_connections"] > 0 and time.monotonic() < deadline:
                time.sleep(0.01)

            st = proxy.stats()
            self.assertEqual(st["active_connections"], 0)
            self.assertEqual(st["total_connections"], 9)
            self.assertEqual(st["bytes_out"], 9 * per_stream)
            self.assertEqual(st["bytes_in"], 9 * 64)
        finally:
            proxy.stop()
            srv.close()

    def test_bidirectional_full_duplex_and_half_closes(self) -> None:
        server_payload = bytes((i * 7) % 256 for i in range(256 * 1024))
        client_payload = bytes((i * 13) % 256 for i in range(256 * 1024))
        server_seen = []

        def bidir_handler(conn: socket.socket) -> None:
            def send_side() -> None:
                conn.sendall(server_payload)
                conn.shutdown(socket.SHUT_WR)

            st = threading.Thread(target=send_side, daemon=True)
            st.start()
            chunks = []
            while True:
                d = conn.recv(32768)
                if not d:
                    break
                chunks.append(d)
            st.join(timeout=20.0)
            server_seen.append(b"".join(chunks))

        srv = _TcpTestServer(bidir_handler)
        proxy = TcpIngressProxy(_make_route(_free_port(), srv.port), lambda: ("127.0.0.1", srv.port))
        proxy.start()
        try:
            with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=20.0) as c:
                def c_send() -> None:
                    c.sendall(client_payload)
                    c.shutdown(socket.SHUT_WR)

                ct = threading.Thread(target=c_send, daemon=True)
                ct.start()
                got = []
                while True:
                    d = c.recv(32768)
                    if not d:
                        break
                    got.append(d)
                ct.join(timeout=20.0)
            self.assertEqual(b"".join(got), server_payload)
            deadline = time.monotonic() + 20.0
            while not server_seen and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(server_seen, [client_payload])
            deadline = time.monotonic() + 20.0
            while proxy.stats()["active_connections"] > 0 and time.monotonic() < deadline:
                time.sleep(0.01)
            st = proxy.stats()
            self.assertEqual(st["bytes_out"], len(client_payload))
            self.assertEqual(st["bytes_in"], len(server_payload))
        finally:
            proxy.stop()
            srv.close()

    def test_upstream_half_close_before_client_finishes_sending(self) -> None:
        upstream_received = []

        def up_closes_first(conn: socket.socket) -> None:
            conn.sendall(b"HELLO-FROM-UPSTREAM")
            conn.shutdown(socket.SHUT_WR)
            rest = []
            while True:
                d = conn.recv(4096)
                if not d:
                    break
                rest.append(d)
            upstream_received.append(b"".join(rest))

        srv = _TcpTestServer(up_closes_first)
        proxy = TcpIngressProxy(_make_route(_free_port(), srv.port), lambda: ("127.0.0.1", srv.port))
        proxy.start()
        try:
            with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=20.0) as c:
                got = b""
                while True:
                    part = c.recv(4096)
                    if not part:
                        break
                    got += part
                self.assertEqual(got, b"HELLO-FROM-UPSTREAM")
                c.sendall(b"LATE-CLIENT-PAYLOAD")
                c.shutdown(socket.SHUT_WR)
            deadline = time.monotonic() + 20.0
            while not upstream_received and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(upstream_received, [b"LATE-CLIENT-PAYLOAD"])
        finally:
            proxy.stop()
            srv.close()

    def test_partial_writes_backpressure_and_strict_buffer_bound(self) -> None:
        payload = bytes((i * 31) % 256 for i in range(64 * 1024))
        expected = hashlib.sha256(payload).hexdigest()
        wrappers: list[_PartialSendSocketWrapper] = []
        orig_create_conn = socket.create_connection

        def wrapped_create_conn(addr, timeout=None):
            raw = orig_create_conn(addr, timeout=timeout)
            if addr[1] == srv.port:
                w = _PartialSendSocketWrapper(raw, max_send=113)
                wrappers.append(w)
                return w
            return raw

        def sha_sink(conn: socket.socket) -> None:
            h = hashlib.sha256()
            while True:
                d = conn.recv(4096)
                if not d:
                    break
                h.update(d)
            conn.sendall(h.hexdigest().encode("ascii"))

        srv = _TcpTestServer(sha_sink)
        proxy = TcpIngressProxy(_make_route(_free_port(), srv.port), lambda: ("127.0.0.1", srv.port))
        with mock.patch.object(ingress_mod, "RELAY_MAX_BUF_BYTES", 4096), \
             mock.patch.object(ingress_mod, "RELAY_CHUNK_BYTES", 16384), \
             mock.patch.object(socket, "create_connection", side_effect=wrapped_create_conn):
            proxy.start()
            try:
                with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=20.0) as c:
                    c.sendall(payload)
                    c.shutdown(socket.SHUT_WR)
                    got = b""
                    while len(got) < 64:
                        part = c.recv(64 - len(got))
                        if not part:
                            break
                        got += part
                self.assertEqual(got.decode("ascii"), expected)
                self.assertEqual(len(wrappers), 1)
                # Strict bound: buffered write passed to upstream never exceeds max_buf (4096)
                self.assertLessEqual(wrappers[0].max_seen_write_len, 4096)
                # Half-close SHUT_WR was deferred until every single byte flushed
                self.assertEqual(wrappers[0].shutdown_seen_after_bytes, len(payload))
            finally:
                proxy.stop()
                srv.close()

    def test_tls_pending_reads_strictly_bounded_by_free_buffer_space(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_dir = Path(td) / "ca"
            ca_info = init_local_cluster_ca(ca_dir=ca_dir)
            srv_ctx = build_ingress_server_ssl_context(ca_dir=ca_dir)
            cli_ctx = ssl.create_default_context(cafile=str(ca_info["ca_cert_path"]))
            cli_ctx.check_hostname = False

            wrappers: list[_PartialSendSocketWrapper] = []
            orig_create_conn = socket.create_connection

            def wrapped_create_conn(addr, timeout=None):
                raw = orig_create_conn(addr, timeout=timeout)
                if addr[1] == srv.port:
                    w = _PartialSendSocketWrapper(raw, max_send=257)
                    wrappers.append(w)
                    return w
                return raw

            # Send 128 KiB client->upstream and 128 KiB upstream->client over TLS with tiny max_buf=4096
            c2s = bytes((i * 17) % 256 for i in range(128 * 1024))
            s2c = bytes((i * 23) % 256 for i in range(128 * 1024))

            def echo_hash_and_reply(conn: socket.socket) -> None:
                h = hashlib.sha256()
                got = 0
                while got < len(c2s):
                    d = conn.recv(4096)
                    if not d:
                        break
                    h.update(d)
                    got += len(d)
                conn.sendall(h.hexdigest().encode("ascii") + s2c)
                conn.shutdown(socket.SHUT_WR)

            srv = _TcpTestServer(echo_hash_and_reply)
            proxy = TcpIngressProxy(
                _make_route(_free_port(), srv.port, tls=True),
                lambda: ("127.0.0.1", srv.port),
                ssl_context=srv_ctx,
            )
            with mock.patch.object(ingress_mod, "RELAY_MAX_BUF_BYTES", 4096), \
                 mock.patch.object(ingress_mod, "RELAY_CHUNK_BYTES", 16384), \
                 mock.patch.object(socket, "create_connection", side_effect=wrapped_create_conn):
                proxy.start()
                try:
                    with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=20.0) as raw:
                        with cli_ctx.wrap_socket(raw, server_hostname="localhost") as tls_c:
                            tls_c.sendall(c2s)
                            resp = bytearray()
                            expected_len = 64 + len(s2c)
                            while len(resp) < expected_len:
                                part = tls_c.recv(16384)
                                if not part:
                                    break
                                resp.extend(part)
                    self.assertEqual(resp[:64].decode("ascii"), hashlib.sha256(c2s).hexdigest())
                    self.assertEqual(bytes(resp[64:]), s2c)
                    self.assertEqual(len(wrappers), 1)
                    # Even when OpenSSL decrypts 16 KiB records into pending(), queued bytes never exceed max_buf!
                    self.assertLessEqual(wrappers[0].max_seen_write_len, 4096)
                finally:
                    proxy.stop()
                    srv.close()

    def test_idle_expiry_closes_connection_and_releases_resources(self) -> None:
        def silent(conn: socket.socket) -> None:
            conn.settimeout(20.0)
            try:
                while conn.recv(1024):
                    pass
            except OSError:
                pass

        srv = _TcpTestServer(silent)
        route = _make_route(_free_port(), srv.port)
        proxy = TcpIngressProxy(route, lambda: ("127.0.0.1", srv.port))
        proxy._MIN_IDLE_TIMEOUT_SEC = 0.05
        # Override validated attribute directly on test instance so test runs in <0.5s
        object.__setattr__(proxy.route, "idle_timeout_sec", 0.15)
        proxy.start()
        try:
            with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=20.0) as c:
                c.settimeout(20.0)
                t0 = time.monotonic()
                data = c.recv(1024)
                elapsed = time.monotonic() - t0
                self.assertEqual(data, b"")
                self.assertLess(elapsed, 15)
            deadline = time.monotonic() + 20.0
            while proxy.stats()["active_connections"] > 0 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(proxy.stats()["active_connections"], 0)
        finally:
            proxy.stop()
            srv.close()

    def test_route_replacement_and_clean_shutdown_fd_cleanup(self) -> None:
        def tag_server(tag: bytes):
            def handler(conn: socket.socket) -> None:
                conn.sendall(tag)
                conn.shutdown(socket.SHUT_WR)
                conn.settimeout(1.0)
                try:
                    while conn.recv(1024):
                        pass
                except OSError:
                    pass
            return handler

        def hold_server(conn: socket.socket) -> None:
            conn.settimeout(0.2)
            while True:
                try:
                    d = conn.recv(1024)
                    if not d:
                        break
                except socket.timeout:
                    continue
                except OSError:
                    break

        srv_a = _TcpTestServer(tag_server(b"UPSTREAM-A"))
        srv_b = _TcpTestServer(tag_server(b"UPSTREAM-B"))
        srv_hold = _TcpTestServer(hold_server)
        port = _free_port()
        try:
            # Route A -> stop -> Route B on identical port
            p1 = TcpIngressProxy(_make_route(port, srv_a.port), lambda: ("127.0.0.1", srv_a.port))
            p1.start()
            with socket.create_connection(("127.0.0.1", port), timeout=20.0) as c:
                self.assertEqual(c.recv(64), b"UPSTREAM-A")
            p1.stop()
            self.assertEqual(p1.stats()["active_connections"], 0)

            p2 = TcpIngressProxy(_make_route(port, srv_b.port), lambda: ("127.0.0.1", srv_b.port))
            p2.start()
            with socket.create_connection(("127.0.0.1", port), timeout=20.0) as c:
                self.assertEqual(c.recv(64), b"UPSTREAM-B")
            p2.stop()
            self.assertEqual(p2.stats()["active_connections"], 0)

            # Shutdown under 4 active connections & FD leak check
            fd_before = _open_fd_count()
            p3 = TcpIngressProxy(_make_route(_free_port(), srv_hold.port), lambda: ("127.0.0.1", srv_hold.port))
            p3.start()
            clients = []
            try:
                for _ in range(4):
                    c = socket.create_connection(("127.0.0.1", p3.bound_port), timeout=20.0)
                    c.sendall(b"ping")
                    clients.append(c)
                deadline = time.monotonic() + 20.0
                while p3.stats()["active_connections"] < 4 and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(p3.stats()["active_connections"], 4)
                t0 = time.monotonic()
                p3.stop()
                self.assertLess(time.monotonic() - t0, 15)
                self.assertEqual(p3.stats()["active_connections"], 0)
                self.assertEqual(p3._conn_counters, {})
                self.assertEqual(len(p3._relay_threads), 0)
            finally:
                for c in clients:
                    try:
                        c.close()
                    except OSError:
                        pass
            if fd_before >= 0:
                wait_until(lambda: _open_fd_count() <= fd_before + 2, "the closed descriptors")
        finally:
            srv_a.close()
            srv_b.close()
            srv_hold.close()


    def test_live_stats_while_connected_and_no_double_count_on_close(self) -> None:
        def echo_handler(conn: socket.socket) -> None:
            while True:
                d = conn.recv(4096)
                if not d:
                    break
                conn.sendall(d)

        srv = _TcpTestServer(echo_handler)
        proxy = TcpIngressProxy(_make_route(_free_port(), srv.port), lambda: ("127.0.0.1", srv.port))
        proxy.start()
        try:
            msg = b"LIVE-BYTE-COUNTER-CHECK!" * 100  # 2400 bytes
            with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=20.0) as c:
                c.sendall(msg)
                got = b""
                while len(got) < len(msg):
                    got += c.recv(len(msg) - len(got))
                self.assertEqual(got, msg)
                # Wait briefly for the relay thread to finish recording bytes after send() unblocks recv()
                deadline = time.monotonic() + 20.0
                st_open = proxy.stats()
                while (
                    st_open["bytes_out"] < len(msg) or st_open["bytes_in"] < len(msg)
                ) and time.monotonic() < deadline:
                    time.sleep(0.005)
                    st_open = proxy.stats()
                self.assertEqual(st_open["active_connections"], 1)
                self.assertEqual(st_open["bytes_out"], len(msg))
                self.assertEqual(st_open["bytes_in"], len(msg))
            deadline = time.monotonic() + 20.0
            while proxy.stats()["active_connections"] > 0 and time.monotonic() < deadline:
                time.sleep(0.01)
            # After close, totals must remain exact (no double counting)
            st_closed = proxy.stats()
            self.assertEqual(st_closed["active_connections"], 0)
            self.assertEqual(st_closed["bytes_out"], len(msg))
            self.assertEqual(st_closed["bytes_in"], len(msg))
        finally:
            proxy.stop()
            srv.close()


_BULK = bytes((i * 11) % 251 for i in range(1024 * 1024)) * 6  # well over _SPLICE_AFTER_BYTES


class TestBulkSplice(unittest.TestCase):
    """Bulk transfers through a kernel pipe must behave exactly like the copying relay."""

    def _start(self, handler) -> TcpIngressProxy:
        srv = _TcpTestServer(handler)
        self.addCleanup(srv.close)
        proxy = TcpIngressProxy(_make_route(_free_port(), srv.port), lambda: ("127.0.0.1", srv.port))
        proxy.start()
        self.addCleanup(proxy.stop)
        return proxy

    def _wait_closed(self, proxy: TcpIngressProxy) -> dict:
        deadline = time.monotonic() + 20.0
        while proxy.stats()["active_connections"] > 0 and time.monotonic() < deadline:
            time.sleep(0.005)
        st = proxy.stats()
        self.assertEqual(st["active_connections"], 0)
        return st

    def _both_ways(self) -> None:
        """Bulk in both directions at once, a half-close each way and a reader that starts late."""
        seen: list[bytes] = []
        client_sent, app_done = threading.Event(), threading.Event()

        def handler(conn: socket.socket) -> None:
            t = threading.Thread(target=lambda: (conn.sendall(_BULK), conn.shutdown(socket.SHUT_WR)), daemon=True)
            t.start()
            client_sent.wait(1.0)  # the relay has to hold data back until then
            got = bytearray()
            while True:
                d = conn.recv(65536)
                if not d:
                    break
                got += d
            t.join(timeout=10.0)
            seen.append(bytes(got))
            app_done.set()

        proxy = self._start(handler)
        with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=10.0) as c:
            def send() -> None:
                c.sendall(_BULK[:100])
                client_sent.set()
                c.sendall(_BULK[100:])
                c.shutdown(socket.SHUT_WR)

            t = threading.Thread(target=send, daemon=True)
            t.start()
            got = bytearray()
            while True:
                d = c.recv(65536)
                if not d:
                    break
                got += d
            t.join(timeout=10.0)
        st = self._wait_closed(proxy)
        self.assertTrue(got == _BULK, "upstream -> client data differs")
        self.assertTrue(app_done.wait(10.0))  # it may still be reading what the relay had already passed on
        self.assertTrue(seen == [_BULK], "client -> upstream data differs")
        self.assertEqual((st["bytes_in"], st["bytes_out"]), (len(_BULK), len(_BULK)))

    @unittest.skipUnless(ingress_mod._HAS_SPLICE, "needs os.splice (Linux, Python 3.10+)")
    def test_bulk_is_spliced_and_the_pipes_are_closed(self) -> None:
        opened: list[tuple[int, int]] = []
        real = ingress_mod._open_splice_pipe

        def spy():
            pipe = real()
            opened.append(pipe)
            return pipe

        before = _open_fd_count()
        with mock.patch.object(ingress_mod, "_open_splice_pipe", side_effect=spy), \
             mock.patch.object(ingress_mod, "_close_splice_pipe", side_effect=ingress_mod._close_splice_pipe) as close:
            self._both_ways()
        self.assertTrue(opened)
        self.assertEqual(close.call_count, len(opened))
        self.assertLessEqual(_open_fd_count(), before + 4)  # the listeners of this test

    @unittest.skipUnless(ingress_mod._HAS_SPLICE, "needs os.splice (Linux, Python 3.10+)")
    def test_falls_back_to_copying_when_splice_is_refused(self) -> None:
        real = os.splice
        for allowed in (0, 1, 2, 5):  # refused while reading, while writing, and in the middle
            calls = []

            def refusing(*a, **kw):
                calls.append(1)
                if len(calls) > allowed:
                    raise OSError(errno.EINVAL, "not here")
                return real(*a, **kw)

            with self.subTest(allowed=allowed), mock.patch.object(os, "splice", side_effect=refusing):
                self._both_ways()
                self.assertGreater(len(calls), allowed)

    def test_works_without_splice_or_pipes(self) -> None:
        with mock.patch.object(ingress_mod, "_HAS_SPLICE", False):
            self._both_ways()
        with mock.patch.object(os, "pipe", side_effect=OSError(errno.EMFILE, "too many open files")):
            self._both_ways()

    def test_client_disconnect_mid_transfer_ends_the_upstream(self) -> None:
        upstream_ended = threading.Event()

        def endless(conn: socket.socket) -> None:
            try:
                while True:
                    conn.sendall(_BULK)
            except OSError:
                upstream_ended.set()

        proxy = self._start(endless)
        with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=10.0) as c:
            left = 3 * 1024 * 1024
            while left > 0:
                left -= len(c.recv(65536))
        self.assertTrue(upstream_ended.wait(20.0))
        self._wait_closed(proxy)


class TestIdleRelay(unittest.TestCase):
    def test_idle_connection_waits_without_polling_and_stop_wakes_it(self) -> None:
        srv = _TcpTestServer(lambda conn: [conn.sendall(d) for d in iter(lambda: conn.recv(4096), b"")])
        self.addCleanup(srv.close)
        timeouts: list[float] = []

        class Spy(ingress_mod.RelaySelector):
            def select(self, timeout=None):
                timeouts.append(timeout)
                return super().select(timeout)

        proxy = TcpIngressProxy(_make_route(_free_port(), srv.port), lambda: ("127.0.0.1", srv.port))
        with mock.patch.object(ingress_mod, "RelaySelector", Spy):
            proxy.start()
            try:
                with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=20.0) as c:
                    c.sendall(b"hello")
                    self.assertEqual(c.recv(64), b"hello")
                    self.assertGreater(min(timeouts), 5.0)  # the route's idle timeout is 10 s
                    t0 = time.monotonic()
                    proxy.stop()
                    self.assertLess(time.monotonic() - t0, 8)
                    self.assertEqual(proxy.stats()["active_connections"], 0)
                    self.assertEqual(c.recv(64), b"")
            finally:
                proxy.stop()

    @unittest.skipUnless(sys.platform == "linux", "counts file descriptors in /proc")
    def test_an_open_connection_holds_two_descriptors(self) -> None:
        srv = _TcpTestServer(lambda conn: [conn.sendall(d) for d in iter(lambda: conn.recv(4096), b"")])
        self.addCleanup(srv.close)
        proxy = TcpIngressProxy(_make_route(_free_port(), srv.port), lambda: ("127.0.0.1", srv.port))
        proxy.start()
        self.addCleanup(proxy.stop)
        clients: list[socket.socket] = []
        before = _open_fd_count()
        for _ in range(10):
            c = socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=20.0)
            self.addCleanup(c.close)
            clients.append(c)
            c.sendall(b"x")
            self.assertEqual(c.recv(1), b"x")
        # Four each: the client's socket, both sockets of the relay, and the one of the test server.
        self.assertEqual(_open_fd_count() - before, 40)

    def test_a_shortage_of_files_does_not_end_the_listener(self) -> None:
        srv = _TcpTestServer(lambda conn: [conn.sendall(d) for d in iter(lambda: conn.recv(4096), b"")])
        self.addCleanup(srv.close)
        proxy = TcpIngressProxy(_make_route(_free_port(), srv.port), lambda: ("127.0.0.1", srv.port))
        server = hostname_mod.HostnameHTTPSServer(hostname_mod.HostnameHTTPSRouter(), bind_host="127.0.0.1", listen_port=0)
        real_accept = socket.socket.accept
        for listener, attempts in ((proxy, []), (server, [])):
            with self.subTest(type(listener).__name__):
                def accept(sock, listener=listener, attempts=attempts):
                    if sock is listener._sock:
                        attempts.append(1)
                        if len(attempts) <= 2:
                            raise OSError(errno.EMFILE if len(attempts) == 1 else errno.ECONNABORTED, "no luck")
                    return real_accept(sock)

                with mock.patch.object(socket.socket, "accept", accept):
                    listener.start()
                    self.addCleanup(listener.stop)
                    with socket.create_connection(("127.0.0.1", listener.bound_port), timeout=20.0) as c:
                        if listener is proxy:
                            c.sendall(b"hello")
                            self.assertEqual(c.recv(64), b"hello")
                        else:
                            c.sendall(b"not TLS")
                            try:
                                c.recv(64)  # refused by the TLS handshake, so the connection was accepted
                            except ConnectionResetError:
                                pass
                    self.assertEqual(listener.total_connections, 1)
                    self.assertGreaterEqual(len(attempts), 3)
                    t0 = time.monotonic()
                    listener.stop()
                    self.assertFalse(listener._accept_thread.is_alive())
                    self.assertLess(time.monotonic() - t0, 15)

    def test_udp_session_reuses_its_target_only_briefly(self) -> None:
        lookups: list[int] = []
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_a, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_b, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
            for s in (up_a, up_b, other, cli):
                s.settimeout(20.0)
                s.bind(("127.0.0.1", 0))
            current = [up_a.getsockname()]

            def resolve() -> tuple[str, int]:
                lookups.append(1)
                return current[0]

            route = IngressRouteConfig(listen_port=_free_port(), target_node="w1", target_port=9, proto="udp",
                                       bind_host="127.0.0.1")
            proxy = ingress_mod.UdpIngressProxy(route, resolve)
            proxy.start()
            try:
                dest = ("127.0.0.1", proxy.bound_port)
                with mock.patch.object(ingress_mod, "_UDP_TARGET_TTL_SEC", 60.0):
                    for i in range(5):
                        cli.sendto(b"a%d" % i, dest)
                        self.assertEqual(up_a.recv(64), b"a%d" % i)
                    self.assertEqual(len(lookups), 1)
                    current[0] = up_b.getsockname()
                    other.sendto(b"new session", dest)  # looks up for itself
                    self.assertEqual(up_b.recv(64), b"new session")
                    proxy.route = ingress_mod.replace(route, target_port=10)  # a moved app applies at once
                    cli.sendto(b"moved", dest)
                    self.assertEqual(up_b.recv(64), b"moved")
                current[0] = up_a.getsockname()
                with mock.patch.object(ingress_mod, "_UDP_TARGET_TTL_SEC", 0.0):
                    cli.sendto(b"expired", dest)
                    self.assertEqual(up_a.recv(64), b"expired")
            finally:
                proxy.stop()

    def test_idle_udp_route_stops_at_once(self) -> None:
        took = []
        for _ in range(3):  # a busy computer may hold up one of them
            route = IngressRouteConfig(listen_port=_free_port(), target_node="w1", target_port=9, proto="udp",
                                       bind_host="127.0.0.1")
            proxy = ingress_mod.UdpIngressProxy(route, lambda: ("127.0.0.1", 9))
            proxy.start()
            t0 = time.monotonic()
            proxy.stop()
            took.append(time.monotonic() - t0)
            self.assertFalse(proxy._thread.is_alive())
        self.assertLess(min(took), 1.0)


class TestTlsHalfClose(unittest.TestCase):
    """An upstream that finishes first must still receive what the TLS client sends afterwards."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._td.cleanup)
        ca_dir = Path(cls._td.name) / "ca"
        info = init_local_cluster_ca(ca_dir=ca_dir)
        cls.srv_ctx = build_ingress_server_ssl_context(ca_dir=ca_dir)
        cls.cli_ctx = ssl.create_default_context(cafile=str(info["ca_cert_path"]))
        cls.cli_ctx.check_hostname = False

    def _late_client(self, port: int) -> None:
        with socket.create_connection(("127.0.0.1", port), timeout=20.0) as raw:
            with self.cli_ctx.wrap_socket(raw, server_hostname="localhost") as c:
                self.assertEqual(c.recv(64), b"BYE")
                select.select([c], [], [], 5.0)  # the end of the upstream's stream has arrived
                c.sendall(b"LATE")

    @staticmethod
    def _bye_first(seen: list[bytes]):
        def handler(conn: socket.socket) -> None:
            conn.sendall(b"BYE")
            conn.shutdown(socket.SHUT_WR)
            seen.append(b"".join(iter(lambda: conn.recv(4096), b"")))
        return handler

    def test_port_relay(self) -> None:
        seen: list[bytes] = []
        srv = _TcpTestServer(self._bye_first(seen))
        proxy = TcpIngressProxy(_make_route(_free_port(), srv.port, tls=True), lambda: ("127.0.0.1", srv.port),
                                ssl_context=self.srv_ctx)
        proxy.start()
        try:
            self._late_client(proxy.bound_port)
            deadline = time.monotonic() + 20.0
            while not seen and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertEqual(seen, [b"LATE"])
        finally:
            proxy.stop()
            srv.close()

    def test_records_that_are_there_are_read_without_asking_again(self) -> None:
        data = os.urandom(3 * 16384)  # three full TLS records
        got = bytearray()
        waits_at_end: list[int] = []
        waits: list[float | None] = []

        class Spy(ingress_mod.RelaySelector):
            def select(self, timeout=None):
                waits.append(timeout)
                return super().select(timeout)

        def collect(conn: socket.socket) -> None:
            while len(got) < len(data):
                got.extend(conn.recv(65536))
            waits_at_end.append(len(waits))
            conn.sendall(b"done")

        accepted: list[ssl.SSLSocket] = []
        ctx = mock.Mock()
        ctx.wrap_socket = lambda *a, **kw: accepted.append(self.srv_ctx.wrap_socket(*a, **kw)) or accepted[-1]

        def target() -> tuple[str, int]:
            # The relay starts when the whole upload has arrived. A finished sendall() does not promise that:
            # on a busy computer the last record can still be on its way.
            size = array.array("i", [0])
            deadline = time.monotonic() + 20.0
            while size[0] < len(data) + 3 * 22 and time.monotonic() < deadline:  # TLS 1.3 adds 22 bytes per record
                time.sleep(0.002)
                fcntl.ioctl(accepted[0], termios.FIONREAD, size)
            return "127.0.0.1", srv.port

        srv = _TcpTestServer(collect)
        self.addCleanup(srv.close)
        proxy = TcpIngressProxy(_make_route(_free_port(), srv.port, tls=True), target, ssl_context=ctx)
        with mock.patch.object(ingress_mod, "RelaySelector", Spy):
            proxy.start()
            self.addCleanup(proxy.stop)
            with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=20.0) as raw:
                with self.cli_ctx.wrap_socket(raw, server_hostname="localhost") as c:
                    c.sendall(data)
                    self.assertEqual(c.recv(64), b"done")
        self.assertEqual(bytes(got), data)
        self.assertLessEqual(waits_at_end[0], 2)  # one that found the data, and the one after it

    def test_websocket_relay(self) -> None:
        seen: list[bytes] = []
        srv = _TcpTestServer(self._bye_first(seen))
        self.addCleanup(srv.close)

        def relay(conn: socket.socket) -> None:
            with self.srv_ctx.wrap_socket(conn, server_side=True) as tls, \
                 socket.create_connection(("127.0.0.1", srv.port), timeout=20.0) as up:
                hostname_mod._relay_bidirectional(tls, up, idle_timeout_sec=5.0)

        front = _TcpTestServer(relay)
        self.addCleanup(front.close)
        self._late_client(front.port)
        deadline = time.monotonic() + 20.0
        while not seen and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(seen, [b"LATE"])


class _ScriptedSocket:
    """Gives out prepared pieces and records what had been delivered to `out` before each receive."""

    def __init__(self, pieces: list[bytes], out: "_RecordingSocket") -> None:
        self.pieces = list(pieces)
        self.out = out
        self.delivered_before_recv: list[int] = []

    def recv_into(self, buf, nbytes: int = 0) -> int:
        self.delivered_before_recv.append(len(b"".join(self.out.sends)))
        if not self.pieces:
            return 0
        piece = self.pieces.pop(0)
        n = min(len(piece), nbytes or len(buf))
        buf[:n] = piece[:n]
        if piece[n:]:
            self.pieces.insert(0, piece[n:])
        return n


class _RecordingSocket:
    def __init__(self) -> None:
        self.sends: list[bytes] = []

    def sendall(self, data) -> None:
        self.sends.append(bytes(data))


class TestHostnameStreaming(unittest.TestCase):
    def _stream(self, pieces: list[bytes], initial: bytes = b""):
        out = _RecordingSocket()
        src = _ScriptedSocket(pieces, out)
        writer = hostname_mod.CoalescingWriter(out)
        reader = hostname_mod._BufferedSocketReader(src, initial, writer=writer)
        return out, src, writer, reader

    def test_small_chunks_are_joined_and_nothing_waits_for_later_data(self) -> None:
        events = [b"5\r\nhello\r\n", b"3\r\nabc\r\n" * 100, b"0\r\nX-T: 1\r\n\r\n"]
        out, src, writer, reader = self._stream(events)
        total = hostname_mod._stream_chunked_body(reader, writer)
        writer.flush()
        body = b"".join(events)
        self.assertEqual(b"".join(out.sends), body)
        self.assertEqual(total, len(body))
        self.assertEqual(len(out.sends), 3)  # one per receive, not one per framing line
        self.assertEqual(src.delivered_before_recv, [0, len(events[0]), len(events[0]) + len(events[1])])

    def test_any_split_gives_the_same_bytes(self) -> None:
        body = b"".join(b"%x\r\n%s\r\n" % (n, b"z" * n) for n in (1, 9000, 70000, 200000, 16)) + b"0\r\n\r\n"
        for size in (1000, 8191, 65536, 300000):
            for cut in (0, 7):
                pieces = [body[i:i + size] for i in range(cut, len(body), size)]
                out, _src, writer, reader = self._stream(pieces, body[:cut])
                self.assertEqual(hostname_mod._stream_chunked_body(reader, writer), len(body))
                writer.flush()
                self.assertTrue(b"".join(out.sends) == body, (size, cut))

    def test_fixed_length_keeps_the_bytes_after_the_body(self) -> None:
        out, _src, writer, reader = self._stream([b"a" * 70000, b"b" * 30000 + b"NEXT"], b"xyz")
        writer.sendall(b"HEAD")
        self.assertEqual(reader.stream_exact_to(100003, writer), 100003)
        writer.flush()
        self.assertTrue(b"".join(out.sends) == b"HEADxyz" + b"a" * 70000 + b"b" * 30000)
        self.assertEqual(reader.remaining_buffered(), b"")  # never read past the declared length

    def test_bad_framing_is_still_refused(self) -> None:
        for bad in (b"zz\r\n", b"-1\r\n", b"3\r\nabcXX", b"5\r\nab", b"1" * 5000, b"1" * 4500 + b"\r\n"):
            _out, _src, writer, reader = self._stream([bad])
            with self.subTest(bad=bad[:12]), self.assertRaises(hostname_mod._HttpProtocolError):
                hostname_mod._stream_chunked_body(reader, writer)

    def test_header_character_checks(self) -> None:
        def head(target: str, value: str) -> bytes:
            return f"GET {target} HTTP/1.1\r\nA: {value}\r\n\r\n".encode("latin-1")

        for code in range(256):
            char = chr(code)
            allowed_value = code >= 32 and code != 127 or char == "\t"
            allowed_target = 32 < code < 127
            for raw, allowed in ((head("/", f"x{char}y"), allowed_value), (head(f"/x{char}y", "v"), allowed_target)):
                try:
                    hostname_mod._parse_request_head(raw)
                    ok = True
                except hostname_mod._HttpProtocolError:
                    ok = False
                self.assertEqual(ok, allowed, (code, raw))


class TestWebsocketRelay(unittest.TestCase):
    def _relay(self, **kw):
        client, a = socket.socketpair()
        b, upstream = socket.socketpair()
        for s in (client, a, b, upstream):
            s.settimeout(20.0)
            self.addCleanup(s.close)
        result: list[tuple[int, int]] = []

        def run() -> None:
            result.append(hostname_mod._relay_bidirectional(a, b, **kw))
            a.close()
            b.close()

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return client, upstream, a, b, t, result

    def test_slow_reader_gets_everything_and_half_close_works(self) -> None:
        client, upstream, _a, _b, t, result = self._relay(initial_to_client=b"first")
        sender = threading.Thread(target=lambda: (upstream.sendall(_BULK), upstream.shutdown(socket.SHUT_WR)))
        sender.start()
        sender.join(timeout=0.2)
        self.assertTrue(sender.is_alive(), "the relay must stop reading while the client does not read")
        got = bytearray()
        while len(got) < 5 + len(_BULK):
            got += client.recv(65536)
        self.assertEqual(client.recv(1), b"")
        self.assertTrue(got == b"first" + _BULK)
        client.sendall(b"late")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(upstream.recv(64), b"late")
        self.assertEqual(upstream.recv(64), b"")
        t.join(timeout=20.0)
        sender.join(timeout=20.0)
        self.assertEqual(result, [(5 + len(_BULK), 4)])

    def test_client_disconnect_mid_transfer_ends_the_relay(self) -> None:
        client, upstream, _a, _b, t, _result = self._relay()
        client.close()
        with self.assertRaises(OSError):
            for _ in range(100):
                upstream.sendall(b"x" * 65536)
        t.join(timeout=20.0)
        self.assertFalse(t.is_alive())

    def test_idle_relay_does_not_poll_and_shutdown_wakes_it(self) -> None:
        stop = threading.Event()
        timeouts: list[float] = []

        class Spy(hostname_mod.RelaySelector):
            def select(self, timeout=None):
                timeouts.append(timeout)
                return super().select(timeout)

        with mock.patch.object(hostname_mod, "RelaySelector", Spy):
            client, upstream, a, _b, t, _result = self._relay(idle_timeout_sec=30.0, stop_event=stop)
            client.sendall(b"ping")
            self.assertEqual(upstream.recv(64), b"ping")
            stop.set()
            a.shutdown(socket.SHUT_RDWR)
            t.join(timeout=20.0)
        self.assertFalse(t.is_alive())
        self.assertGreater(min(timeouts), 20.0)


if __name__ == "__main__":
    unittest.main()
