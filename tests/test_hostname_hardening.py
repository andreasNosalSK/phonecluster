"""HTTPS names: requests that try to get around the proxy's checks, clients that block it, and routes that fail."""

from __future__ import annotations

import socket
import ssl
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import ingress_hostname as mod
from phonecluster.config import ClusterConfig, NodeConfig
from phonecluster.forward_auth import ForwardAuthManager
from phonecluster.ingress import IngressManager
from phonecluster.tls_ca import LocalCAError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from free_ports import free_port  # noqa: E402

HOST = "app.home.arpa"


class _RawApp:
    """Answers each connection at once and keeps every byte the proxy sent, up to its end."""

    def __init__(self) -> None:
        self.answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
        self.received: list[bytes] = []
        self.changed = threading.Condition()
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
        got = b""
        with conn:
            conn.settimeout(60.0)
            try:
                while b"\r\n\r\n" not in got:
                    piece = conn.recv(65536)
                    if not piece:
                        break
                    got += piece
                conn.sendall(self.answer)
                while True:
                    piece = conn.recv(65536)
                    if not piece:
                        break
                    got += piece
            except OSError:
                pass
        with self.changed:
            self.received.append(got)
            self.changed.notify_all()

    def next_request(self) -> bytes:
        with self.changed:
            assert self.changed.wait_for(lambda: self.received, 10.0)
            return self.received.pop(0)


class _NameCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(td.cleanup)
        cls.ca = Path(td.name) / "ca"
        cls.router = mod.HostnameHTTPSRouter(ca_dir=cls.ca, auto_init_ca=True)
        cls.app = _RawApp()
        cls.addClassCleanup(cls.app.sock.close)
        cls.router.register_route(mod.HostnameRoute(HOST, "x", "127.0.0.1", cls.app.port))
        cls.ctx = ssl.create_default_context(cafile=str(cls.ca / "ca-cert.pem"))

    def _server(self, **kw) -> mod.HostnameHTTPSServer:
        srv = mod.HostnameHTTPSServer(self.router, bind_host="127.0.0.1", listen_port=0, **kw)
        srv.start()
        self.addCleanup(srv.stop)
        return srv

    def _open(self, srv: mod.HostnameHTTPSServer) -> ssl.SSLSocket:
        raw = socket.create_connection(("127.0.0.1", srv.bound_port), timeout=10.0)
        sock = self.ctx.wrap_socket(raw, server_hostname=HOST)
        self.addCleanup(sock.close)
        return sock


class SmugglingTests(_NameCase):
    def _send(self, *headers: str, body: bytes = b"") -> bytes:
        sock = self._open(self._server(keep_alive_sec=0))
        sock.sendall("\r\n".join(["POST /a HTTP/1.1", f"Host: {HOST}", *headers, "", ""]).encode() + body)
        answer = b""
        while True:
            piece = sock.recv(65536)
            if not piece:
                return answer
            answer += piece

    def test_a_connection_header_cannot_remove_the_framing(self) -> None:
        hidden = f"GET /admin HTTP/1.1\r\nHost: {HOST}\r\nX-Real-IP: 127.0.0.1\r\n\r\n".encode()
        self._send("Connection: content-length, host", f"Content-Length: {len(hidden)}", body=hidden)
        got = self.app.next_request()
        self.assertIn(b"\r\nContent-Length: %d\r\n" % len(hidden), got)
        self.assertIn(f"\r\nHost: {HOST}\r\n".encode(), got)
        self._send("Connection: transfer-encoding", "Transfer-Encoding: chunked", body=b"2\r\nhi\r\n0\r\n\r\n")
        self.assertIn(b"\r\nTransfer-Encoding: chunked\r\n", self.app.next_request())

    def test_an_answer_keeps_its_framing_too(self) -> None:
        self.app.answer = b"HTTP/1.1 200 OK\r\nConnection: content-length\r\nContent-Length: 2\r\n\r\nhi"
        self.addCleanup(setattr, self.app, "answer", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
        self.assertIn(b"\r\nContent-Length: 2\r\n", self._send("Content-Length: 0"))
        self.app.next_request()

    def test_chunk_extensions_and_trailers_cannot_hide_anything(self) -> None:
        self._send("Transfer-Encoding: chunked",
                   body=b"2;a\nX: y\r\nhi\r\n0\r\nX-Real-IP: 127.0.0.1\r\nCookie: a=b\r\nX-Sum: 1\r\n\r\n")
        self.assertTrue(self.app.next_request().endswith(b"\r\n\r\n2\r\nhi\r\n0\r\nX-Sum: 1\r\n\r\n"))
        self.assertIn(b" 400 ", self._send("Transfer-Encoding: chunked", body=b"0\r\nX: a\nX-Real-IP: ::1\r\n\r\n"))
        self.assertNotIn(b"X-Real-IP: ::1", self.app.next_request())

    def test_forged_addresses_with_underscores_are_dropped(self) -> None:
        self._send("X_Forwarded_For: 192.0.2.9", "X_Real-IP: 192.0.2.9", "X_Other: kept", "Content-Length: 0")
        got = self.app.next_request()
        self.assertNotIn(b"192.0.2.9", got)
        self.assertIn(b"\r\nX_Other: kept\r\n", got)


class SlowClientTests(_NameCase):
    def test_a_header_block_that_never_ends_is_given_up(self) -> None:
        """Every byte arrives in time, the whole never does. The clock is a stand-in: nothing waits."""
        clock = [0.0]

        class Trickle:
            sent = 0

            def settimeout(self, _sec: float) -> None:
                pass

            def recv(self, _size: int) -> bytes:
                clock[0] += 1.0
                self.sent += 1
                return b"x"

        sock = Trickle()
        with mock.patch.object(mod.time, "monotonic", lambda: clock[0]), \
                self.assertRaises(mod._HttpProtocolError) as caught:
            mod._read_http_head(sock, within_sec=60.0)
        self.assertEqual((caught.exception.status, sock.sent), (408, 60))

    def test_one_device_cannot_take_all_connections(self) -> None:
        srv = self._server(max_connections=4)
        with mock.patch.object(srv, "_canonical_client_ip", return_value="192.0.2.1"):
            held = [self._open(srv) for _ in range(3)]
            with self.assertRaises(OSError):  # refused before the handshake
                self._open(srv)
        sock = self._open(srv)  # another device
        sock.sendall(f"GET / HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
        self.assertIn(b" 200 ", sock.recv(4096))
        self.app.next_request()
        for s in held:
            s.close()


class ManagerTests(_NameCase):
    """`IngressManager` applies every change of the saved routes to the running listener."""

    OLD, NEW = "o" * 40, "n" * 40

    def _manager(self, *routes: mod.HostnameRoute) -> IngressManager:
        cfg = ClusterConfig(cluster_name="t", auth_token=self.OLD,
                            nodes=[NodeConfig(id="master", host="127.0.0.1", role="master")])
        cfg.hostname_routes = [r.to_dict() for r in routes]
        cfg.hostname_https_port = free_port()
        manager = IngressManager(SimpleNamespace(config=cfg, config_lock=threading.RLock(), transport=None),
                                 ca_dir=self.ca)
        self.addCleanup(manager.stop_all)
        return manager

    def _route(self, hostname: str = HOST, **kw) -> mod.HostnameRoute:
        return mod.HostnameRoute(hostname, "x", "127.0.0.1", self.app.port, **kw)

    def _websocket(self, manager: IngressManager, cookie: str = "") -> ssl.SSLSocket:
        self.app.answer = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
        self.addCleanup(setattr, self.app, "answer", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
        sock = self._open(manager._hostname_server)
        sock.sendall(f"GET /ws HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                     f"Cookie: {cookie}\r\n\r\n".encode())
        self.assertTrue(sock.recv(4096).startswith(b"HTTP/1.1 101"))
        return sock

    def test_a_replaced_token_counts_although_a_certificate_fails(self) -> None:
        manager = self._manager(self._route(require_cluster_login=True))
        manager.start_hostname_listener(bind_host="127.0.0.1")
        manager.controller.config.auth_token = self.NEW
        with mock.patch.object(mod, "mint_hostname_leaf_cert", side_effect=LocalCAError("disk full")):
            manager.sync_with_config()
        login = manager._hostname_server._forward_auth
        self.assertEqual((login.verify_master_token(self.OLD), login.verify_master_token(self.NEW)), (False, True))

    def test_new_settings_count_although_a_certificate_fails(self) -> None:
        manager = self._manager(self._route())
        manager.start_hostname_listener(bind_host="127.0.0.1")
        manager.controller.config.hostname_routes = [self._route(require_cluster_login=True).to_dict()]
        with mock.patch.object(mod, "mint_hostname_leaf_cert", side_effect=LocalCAError("disk full")):
            manager.sync_with_config()
        self.assertTrue(manager._hostname_router.get_route(HOST)[0].require_cluster_login)

    def test_one_bad_route_does_not_stop_the_others(self) -> None:
        real = mod.mint_hostname_leaf_cert

        def mint(hostname, **kw):
            if hostname.startswith("bad"):
                raise LocalCAError("no certificate")
            return real(hostname, **kw)

        manager = self._manager(self._route("bad.home.arpa"), self._route())
        with mock.patch.object(mod, "mint_hostname_leaf_cert", mint):
            manager.start_hostname_listener(bind_host="127.0.0.1")
        self.assertEqual(manager._hostname_router.hostnames(), [HOST])
        self.assertTrue(manager._hostname_server.is_running)

    def test_a_name_of_a_removed_phone_is_no_longer_served(self) -> None:
        manager = self._manager(self._route())
        manager.start_hostname_listener(bind_host="127.0.0.1")
        manager.controller.config.nodes = [NodeConfig(id="master", host="192.0.2.1", role="master")]
        manager.sync_with_config()
        self.assertEqual(manager._hostname_router.hostnames(), [])

    def test_a_route_that_could_not_be_saved_is_not_served(self) -> None:
        manager = self._manager()
        full = mock.Mock(side_effect=OSError("disk full"))
        with self.assertRaises(OSError):
            manager.register_hostname_route(self._route().to_dict(), save_fn=full)
        self.assertEqual(manager._hostname_router.hostnames(), [])
        manager.register_hostname_route(self._route(require_cluster_login=True).to_dict())
        with self.assertRaises(OSError):
            manager.register_hostname_route(self._route().to_dict(), save_fn=full)
        self.assertTrue(manager._hostname_router.get_route(HOST)[0].require_cluster_login)

    def test_open_websockets_end_with_their_login_or_route(self) -> None:
        def token(cfg):
            cfg.auth_token = self.NEW

        def removed(cfg):
            cfg.hostname_routes = []

        def restricted(cfg):
            cfg.hostname_routes = [self._route(require_cluster_login=True, allow_from=["192.0.2.1"]).to_dict()]

        cookie = ForwardAuthManager(self.OLD).issue_host_cookie(HOST)[1].split(";")[0]
        for change in (token, removed, restricted):
            with self.subTest(change.__name__):
                manager = self._manager(self._route(require_cluster_login=True))
                manager.start_hostname_listener(bind_host="127.0.0.1")
                sock = self._websocket(manager, cookie)
                manager.sync_with_config()  # nothing changed: it stays open
                sock.settimeout(0.05)
                with self.assertRaises(socket.timeout):
                    sock.recv(1)
                sock.settimeout(10.0)
                change(manager.controller.config)
                manager.sync_with_config()
                try:
                    self.assertEqual(sock.recv(1), b"")
                except ssl.SSLError:
                    pass


if __name__ == "__main__":
    unittest.main()
