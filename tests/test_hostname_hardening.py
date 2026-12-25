"""HTTPS names: requests that try to get around the proxy's checks, clients that block it, and routes that fail."""

from __future__ import annotations

import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path

from phonecluster import ingress_hostname as mod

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
            conn.settimeout(10.0)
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


if __name__ == "__main__":
    unittest.main()
