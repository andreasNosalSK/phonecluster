"""HTTPS names: a browser may send several requests on one connection, each with every check of the first."""

from __future__ import annotations

import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from phonecluster import ingress_hostname as mod
from phonecluster.config import ClusterConfig, NodeConfig
from phonecluster.forward_auth import ForwardAuthManager
from phonecluster.ingress import IngressManager

sys.path.insert(0, str(Path(__file__).resolve().parent))
from free_ports import free_port  # noqa: E402

HOST = "app.home.arpa"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"


def _read_response(sock: socket.socket) -> tuple[bytes, bytes]:
    """Head and body of one response: exact by its framing, or up to the end when it has none."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        piece = sock.recv(65536)
        if not piece:
            return buf, b""
        buf += piece
    head, _, body = buf.partition(b"\r\n\r\n")
    low = head.lower()
    if b"content-length: " in low:
        need = int(low.split(b"content-length: ")[1].split(b"\r\n")[0])
        done = lambda: len(body) >= need  # noqa: E731
    elif b"transfer-encoding: chunked" in low:
        done = lambda: body.endswith(b"0\r\n\r\n")  # noqa: E731
    else:
        done = lambda: False  # noqa: E731
    while not done():
        piece = sock.recv(65536)
        if not piece:
            break
        body += piece
    return head, body


class _App:
    """An app that answers every connection with `answer` and records what it received."""

    def __init__(self) -> None:
        self.answer = OK
        self.requests: list[bytes] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5.0)
            buf = b""
            try:
                while b"\r\n\r\n" not in buf:
                    buf += conn.recv(65536)
                head, _, body = buf.partition(b"\r\n\r\n")
                if b"content-length: " in head.lower():
                    need = int(head.lower().split(b"content-length: ")[1].split(b"\r\n")[0])
                    while len(body) < need:
                        body += conn.recv(65536)
                self.requests.append(head + b"\r\n\r\n" + body)
                conn.sendall(self.answer)
            except OSError:
                pass


class KeepAliveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._td.cleanup)
        cls.ca = Path(cls._td.name) / "ca"
        cls.router = mod.HostnameHTTPSRouter(ca_dir=cls.ca, auto_init_ca=True)
        cls.app = _App()
        cls.addClassCleanup(cls.app.sock.close)
        cls.router.register_route(cls._route())
        cls.ctx = ssl.create_default_context(cafile=str(cls.ca / "ca-cert.pem"))

    @classmethod
    def _route(cls, **kw) -> mod.HostnameRoute:
        return mod.HostnameRoute(**{"hostname": HOST, "target_host": "127.0.0.1", "target_port": cls.app.port,
                                    "app_name": "x", **kw})

    def setUp(self) -> None:
        self.app.answer = OK
        self.app.requests.clear()
        self.router.register_route(self._route())

    def _server(self, **kw) -> mod.HostnameHTTPSServer:
        srv = mod.HostnameHTTPSServer(self.router, bind_host="127.0.0.1", listen_port=0, **kw)
        srv.start()
        self.addCleanup(srv.stop)
        return srv

    def _open(self, srv: mod.HostnameHTTPSServer) -> ssl.SSLSocket:
        raw = socket.create_connection(("127.0.0.1", srv.bound_port), timeout=20.0)
        sock = self.ctx.wrap_socket(raw, server_hostname=HOST)
        self.addCleanup(sock.close)
        return sock

    def _ask(self, sock, line: str = "GET / HTTP/1.1", *headers: str, body: bytes = b"", host: str = HOST):
        sock.sendall("\r\n".join([line, f"Host: {host}", *headers, "", ""]).encode() + body)
        return _read_response(sock)

    def _wait_idle(self, srv: mod.HostnameHTTPSServer) -> None:
        deadline = time.monotonic() + 20.0
        while srv.active_connections and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual((srv.active_connections, srv._waiting), (0, set()))

    def _assert_closed(self, sock: ssl.SSLSocket) -> None:
        self.assertEqual(sock.recv(64), b"")

    def test_requests_share_a_connection_but_not_the_apps_connection(self) -> None:
        srv = self._server()
        sock = self._open(srv)
        for i in range(3):
            head, body = self._ask(sock, f"POST /{i} HTTP/1.1", "Content-Length: 5", body=b"abcd%d" % i)
            self.assertEqual(body, b"hi")
            self.assertIn(b"\r\nConnection: keep-alive\r\nKeep-Alive: timeout=10", head)
        head, body = self._ask(sock, "GET /last HTTP/1.1", "Connection: close")
        self.assertIn(b"\r\nConnection: close", head)
        self._assert_closed(sock)
        self.assertEqual(srv.total_connections, 1)
        self.assertEqual([r.split(b" ")[1] for r in self.app.requests], [b"/0", b"/1", b"/2", b"/last"])
        self.assertTrue(all(b"\r\nConnection: close\r\n" in r for r in self.app.requests))
        self.assertTrue(self.app.requests[1].endswith(b"\r\n\r\nabcd1"))
        self._wait_idle(srv)

    def test_answers_without_a_clear_end_close_the_connection(self) -> None:
        keep = [
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n", b"HTTP/1.1 200"),
            (b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi", b"HTTP/1.1 200"),
            (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi-ignored", b"HTTP/1.1 200"),
        ]
        close = [
            (b"HTTP/1.1 200 OK\r\n\r\nhi", b"HTTP/1.1 200"),
            (b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n", b"HTTP/1.0 200"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhi", b"HTTP/1.1 200"),  # the app dies half-way
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\nzz\r\n", b"HTTP/1.1 200"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\nhi", b"HTTP/1.1 502"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nhi", b"HTTP/1.1 502"),
            (b"", b"HTTP/1.1 502"),
        ]
        srv = self._server()
        for answers, stays in ((keep, True), (close, False)):
            for answer, status in answers:
                with self.subTest(answer):
                    self.app.answer = answer
                    sock = self._open(srv)
                    head, _body = self._ask(sock)
                    self.assertTrue(head.startswith(status), head)
                    if stays:
                        self.app.answer = OK
                        self.assertEqual(self._ask(sock)[1], b"hi")
                    else:
                        self._assert_closed(sock)
                    sock.close()
        self._wait_idle(srv)

    def test_bodyless_answers(self) -> None:
        srv = self._server()
        sock = self._open(srv)
        self.app.answer = b"HTTP/1.1 304 Not Modified\r\nETag: x\r\n\r\n"
        self.assertTrue(self._ask_head(sock, "GET / HTTP/1.1").startswith(b"HTTP/1.1 304"))
        self.app.answer = b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n"
        self.assertIn(b"Content-Length: 500", self._ask_head(sock, "HEAD / HTTP/1.1"))
        self.app.answer = OK
        self.assertEqual(self._ask(sock)[1], b"hi")

    def _ask_head(self, sock, line: str) -> bytes:
        sock.sendall(f"{line}\r\nHost: {HOST}\r\n\r\n".encode())
        buf = b""
        while not buf.endswith(b"\r\n\r\n"):
            buf += sock.recv(65536)
        return buf

    def test_smuggled_and_early_bytes_never_become_a_request(self) -> None:
        srv = self._server()
        hidden = f"GET /admin HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode()
        sock = self._open(srv)
        head, _ = self._ask(sock, "POST /a HTTP/1.1", "Content-Length: 3", body=b"abc" + hidden)
        self.assertIn(b"Connection: close", head)
        self._assert_closed(sock)
        self.assertEqual(len(self.app.requests), 1)
        for headers in (("Content-Length: 3", "Transfer-Encoding: chunked"), ("Content-Length: 3", "Content-Length: 4"),
                        ("Transfer-Encoding: gzip, chunked",), ("Content-Length : 3",), ("Content-Length: +3",)):
            with self.subTest(headers):
                sock = self._open(srv)
                self.assertEqual(self._ask(sock)[1], b"hi")
                self.app.requests.clear()
                head, _ = self._ask(sock, "POST /a HTTP/1.1", *headers, body=b"0\r\n\r\n" + hidden)
                self.assertRegex(head, rb"^HTTP/1\.1 (400|501) ")
                self.assertEqual(self.app.requests, [])

    def test_every_request_is_checked_again(self) -> None:
        srv = self._server(forward_auth=ForwardAuthManager("t" * 40))
        changes = [
            (lambda: self.router.register_route(self._route(allow_from=("192.0.2.1",))), {}, b"HTTP/1.1 403"),
            (lambda: self.router.register_route(self._route(require_cluster_login=True)), {}, b"HTTP/1.1 302"),
            (lambda: None, {"host": "other.home.arpa"}, b"HTTP/1.1 421"),
            (lambda: self.router.unregister_route(HOST), {}, b""),
        ]
        for change, ask, status in changes:
            with self.subTest(status):
                self.router.register_route(self._route())
                sock = self._open(srv)
                self.assertEqual(self._ask(sock)[1], b"hi")
                self.app.requests.clear()
                change()
                head, _ = self._ask(sock, **ask)
                self.assertEqual(head[:12], status)
                self._assert_closed(sock)
                self.assertEqual(self.app.requests, [])

    def test_waiting_connections_end_on_timeout_stop_and_when_the_browser_leaves(self) -> None:
        srv = self._server(keep_alive_sec=0.3)
        sock = self._open(srv)
        self._ask(sock)
        self._assert_closed(sock)
        self._wait_idle(srv)
        self.assertEqual(srv.last_error, "")

        srv = self._server()
        gone, stays = self._open(srv), self._open(srv)
        self._ask(gone)
        self._ask(stays)
        gone.close()
        deadline = time.monotonic() + 20.0
        while srv.active_connections > 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(srv.active_connections, 1)
        srv.stop()
        self._assert_closed(stays)
        self._wait_idle(srv)

    def test_waiting_browsers_leave_half_of_the_connections_free(self) -> None:
        srv = self._server(max_connections=4)
        socks = [self._open(srv) for _ in range(3)]
        self.assertIn(b"Connection: close", self._ask(socks[0])[0])  # three of four are in use
        self._assert_closed(socks[0])
        deadline = time.monotonic() + 20.0
        while srv.active_connections > 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIn(b"Connection: keep-alive", self._ask(socks[1])[0])  # now half of them

    def test_old_clients_and_switched_off(self) -> None:
        srv = self._server()
        for line in ("GET / HTTP/1.0",):
            sock = self._open(srv)
            self.assertIn(b"Connection: close", self._ask(sock, line, "Connection: keep-alive")[0])
            self._assert_closed(sock)
        sock = self._open(self._server(keep_alive_sec=0))
        self.assertIn(b"Connection: close", self._ask(sock)[0])
        self._assert_closed(sock)

    def test_uploads_that_ask_first_do_not_wait(self) -> None:
        srv = self._server()
        sock = self._open(srv)
        sock.sendall(f"PUT /f HTTP/1.1\r\nHost: {HOST}\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n".encode())
        self.assertEqual(sock.recv(65536), b"HTTP/1.1 100 Continue\r\n\r\n")
        sock.sendall(b"data")
        self.assertEqual(_read_response(sock)[1], b"hi")
        self.assertNotIn(b"expect", self.app.requests[0].lower())
        # A refused upload is told so without being asked for its body.
        self.router.register_route(self._route(require_cluster_login=True))
        sock = self._open(self._server(forward_auth=ForwardAuthManager("t" * 40)))
        head, _ = self._ask(sock, "PUT /f HTTP/1.1", "Expect: 100-continue", "Content-Length: 4")
        self.assertTrue(head.startswith(b"HTTP/1.1 401"), head)

    def test_websocket_after_a_normal_request(self) -> None:
        srv = self._server()
        sock = self._open(srv)
        self._ask(sock)
        self.app.answer = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nhello"
        sock.sendall(f"GET /ws HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".encode())
        got = b"".join(iter(lambda: sock.recv(4096), b""))
        self.assertTrue(got.startswith(b"HTTP/1.1 101") and got.endswith(b"hello"), got)
        sock.close()
        self._wait_idle(srv)

    def test_a_replaced_cluster_token_ends_old_logins(self) -> None:
        old, new = "o" * 40, "n" * 40
        cfg = ClusterConfig(cluster_name="t", auth_token=old,
                            nodes=[NodeConfig(id="master", host="127.0.0.1", role="master")])
        cfg.hostname_routes = [self._route(require_cluster_login=True).to_dict()]
        cfg.hostname_https_port = free_port()
        controller = SimpleNamespace(config=cfg, config_lock=threading.RLock(), transport=None)
        manager = IngressManager(controller, ca_dir=self.ca)
        self.addCleanup(manager.stop_all)
        manager.start_hostname_listener(bind_host="127.0.0.1")
        srv = manager._hostname_server
        cookie = "Cookie: " + ForwardAuthManager(old).issue_host_cookie(HOST)[1].split(";")[0]
        sock = self._open(srv)
        self.assertEqual(self._ask(sock, "GET / HTTP/1.1", cookie)[1], b"hi")
        manager.sync_with_config()
        self.assertEqual(self._ask(sock, "GET / HTTP/1.1", cookie)[1], b"hi")  # other changes keep logins
        cfg.auth_token = new
        manager.sync_with_config()
        self.assertIs(manager._hostname_server, srv)
        self.assertTrue(self._ask(sock, "GET / HTTP/1.1", cookie)[0].startswith(b"HTTP/1.1 302"))
        self.assertFalse(srv._forward_auth.verify_master_token(old))
        self.assertTrue(srv._forward_auth.verify_master_token(new))


if __name__ == "__main__":
    unittest.main()
