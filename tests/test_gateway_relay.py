"""Byte-exact relaying, half-close, slow readers and quarantine checks of the Network Guard proxy."""

from __future__ import annotations

import itertools
import socket
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from phonecluster import gateway
from phonecluster.config import NodeConfig

_BULK = bytes((i * 11) % 251 for i in range(1024 * 1024)) * 4


class _Recorder:
    """A client socket that keeps every send apart."""

    def __init__(self) -> None:
        self.sends: list[bytes] = []

    def sendall(self, data) -> None:
        self.sends.append(bytes(data))

    def settimeout(self, _seconds) -> None:
        pass


class _Upstream(_Recorder):
    """Delivers prepared pieces, noting how much the client already had before each receive."""

    def __init__(self, pieces: list[bytes], client: _Recorder) -> None:
        super().__init__()
        self.pieces = [p for p in pieces if p]
        self.client = client
        self.client_had: list[int] = []

    def recv(self, limit: int) -> bytes:
        self.client_had.append(len(b"".join(self.client.sends)))
        if not self.pieces:
            return b""
        piece = self.pieces.pop(0)
        if piece[limit:]:
            self.pieces.insert(0, piece[limit:])
        return piece[:limit]


def _respond(pieces: list[bytes], *, method: str = "GET", abort_check=None):
    client = _Recorder()
    upstream = _Upstream(pieces, client)
    error = None
    try:
        gateway._relay_http_response(client, upstream, method, "HTTP/1.1", 5.0, threading.Event(), abort_check)
    except OSError as exc:
        error = exc
    return client, upstream, error


class TestHttpRelay(unittest.TestCase):
    HEAD = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    OUT_HEAD = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"

    def test_chunked_response_is_byte_exact_for_any_split(self) -> None:
        body = b"".join(b"%x\r\n%s\r\n" % (n, b"z" * n) for n in (1, 9000, 70000, 200000, 16)) + b"0\r\nX-T: 1\r\n\r\n"
        raw = self.HEAD + body
        for size in (997, 8192, 65536, 400000):
            client, _up, error = _respond([raw[i:i + size] for i in range(0, len(raw), size)])
            self.assertIsNone(error)
            self.assertTrue(b"".join(client.sends) == self.OUT_HEAD + body, size)

    def test_small_chunks_are_joined_and_never_wait_for_later_data(self) -> None:
        events = [self.HEAD + b"5\r\nhello\r\n", b"3\r\nabc\r\n" * 200, b"0\r\n\r\n"]
        client, up, error = _respond(events)
        self.assertIsNone(error)
        self.assertEqual(len(client.sends), 3)
        first = len(self.OUT_HEAD) + 10
        self.assertEqual(up.client_had, [0, first, first + 200 * 8])

    def test_valid_data_before_an_error_is_still_delivered(self) -> None:
        client, _up, error = _respond([self.HEAD + b"3\r\nabc\r\nzz\r\n"])
        self.assertIn("malformed upstream chunk size", str(error))
        self.assertEqual(b"".join(client.sends), self.OUT_HEAD + b"3\r\nabc\r\n")

    def test_framing_line_limits_still_apply(self) -> None:
        for line in (b"1" * 20000, b"1;" + b"x" * 17000 + b"\r\n"):
            _client, _up, error = _respond([self.HEAD + line])
            self.assertIn("truncated upstream chunked response size line", str(error))

    def test_quarantine_stops_a_response(self) -> None:
        checks = iter([False, False, True])
        client, _up, error = _respond([self.HEAD, b"3\r\nabc\r\n", b"3\r\ndef\r\n"], abort_check=lambda: next(checks))
        self.assertIn("quarantined", str(error))
        self.assertNotIn(b"def", b"".join(client.sends))

    def test_chunked_request_is_canonical_and_byte_counted(self) -> None:
        upstream = _Recorder()
        conn = _Upstream([b"llo\r\n3;a=b\r\nabc", b"\r\n0\r\nCookie: x\r\nX-T: 1\r\n\r\n"], upstream)
        counter = [0]
        sent = gateway._relay_chunked_request_body(conn, upstream, b"05\r\nhe", 5.0, threading.Event(),
                                                   sent_counter=counter)
        want = b"5\r\nhello\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n"
        self.assertEqual(b"".join(upstream.sends), want)
        self.assertEqual((sent, counter[0]), (len(want), len(want)))


class TestTunnel(unittest.TestCase):
    def _tunnel(self, abort_check=None):
        client, a = socket.socketpair()
        b, upstream = socket.socketpair()
        for s in (client, a, b, upstream):
            s.settimeout(20.0)
            self.addCleanup(s.close)
        result: list[tuple[int, int]] = []

        def run() -> None:
            result.append(gateway._relay_bidirectional(a, b, 5.0, threading.Event(), abort_check))
            a.close()
            b.close()

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return client, upstream, t, result

    def test_slow_reader_and_half_close(self) -> None:
        client, upstream, t, result = self._tunnel()
        sender = threading.Thread(target=lambda: (upstream.sendall(_BULK), upstream.shutdown(socket.SHUT_WR)))
        sender.start()
        sender.join(timeout=0.2)
        self.assertTrue(sender.is_alive(), "the tunnel must stop reading while the client does not read")
        got = b"".join(iter(lambda: client.recv(65536), b""))
        self.assertTrue(got == _BULK)
        client.sendall(b"late")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(b"".join(iter(lambda: upstream.recv(64), b"")), b"late")
        t.join(timeout=20.0)
        sender.join(timeout=20.0)
        self.assertEqual(result, [(len(_BULK), 4)])

    def test_client_disconnect_mid_transfer_ends_the_tunnel(self) -> None:
        client, upstream, t, _result = self._tunnel()
        client.close()
        with self.assertRaises(OSError):
            for _ in range(100):
                upstream.sendall(b"x" * 65536)
        t.join(timeout=20.0)
        self.assertFalse(t.is_alive())

    def test_no_byte_passes_after_quarantine(self) -> None:
        quarantined = threading.Event()
        client, upstream, t, _result = self._tunnel(quarantined.is_set)
        client.sendall(b"before")
        self.assertEqual(upstream.recv(64), b"before")
        quarantined.set()
        client.sendall(b"after")
        self.assertEqual(upstream.recv(64), b"")
        t.join(timeout=20.0)
        self.assertFalse(t.is_alive())


class TestOwnNetwork(unittest.TestCase):
    def test_public_addresses_of_the_home_are_not_the_internet(self) -> None:
        """The kernel answers which address it would send from; here a stand-in with one IPv6 and one IPv4."""
        probe = mock.MagicMock()
        probe.__enter__.return_value = probe

        def make(family, kind):
            self.assertEqual(kind, socket.SOCK_DGRAM)
            source = "2a00:1450:1:2::10" if family == socket.AF_INET6 else "93.184.216.34"
            probe.getsockname.return_value = (source, 1)
            return probe

        def allowed(ip: str, block: bool = True) -> bool:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            return gateway.resolve_and_validate_target(
                ip, 443, block, lookup=lambda _h, _p: [(family, socket.SOCK_STREAM, 6, "", (ip, 443))])[0] is not None

        with mock.patch.object(gateway.socket, "socket", make):
            for ip, want in (("2a00:1450:1:2::10", False), ("2a00:1450:1:2::1", False), ("93.184.216.34", False),
                             ("2a00:1450:1:3::1", True), ("93.184.216.35", True)):
                self.assertEqual(allowed(ip), want, ip)
            self.assertTrue(allowed("2a00:1450:1:2::1", block=False))


class TestQuarantinedSource(unittest.TestCase):
    def test_source_address_lookup(self) -> None:
        nodes = [NodeConfig(id="m", host="10.0.0.1", role="master"),
                 NodeConfig(id="w1", host="10.0.0.2", wifi_host="10.0.1.2")]
        gw = SimpleNamespace(quarantined_nodes=[])
        server = SimpleNamespace(cluster_config=SimpleNamespace(nodes=nodes, gateway=gw))
        lookup = gateway.NetworkGuardServer.is_quarantined_source_ip
        self.assertIsNone(lookup(server, "10.0.0.2"))
        gw.quarantined_nodes = ["w1"]
        for ip, want in (("10.0.0.2", "w1"), ("::ffff:10.0.0.2", "w1"), ("10.0.1.2", "w1"),
                         ("10.0.0.3", None), ("127.0.0.1", None)):
            self.assertEqual(lookup(server, ip), want, ip)


class TestRuleLookup(unittest.TestCase):
    def test_same_answer_as_trying_every_rule_in_order(self) -> None:
        labels = ("a", "b", "*", "")
        names = [".".join(p) for n in (1, 2, 3) for p in itertools.product(labels, repeat=n)]
        names += [" A.b ", "B.A.", "a.b..", "10.0.0.1", "*.0.0.1", "::1", "xa.b"]
        for host in names:
            for pattern in names:
                want = pattern if gateway.domain_matches(host, pattern) else None
                self.assertEqual(gateway.first_matching_rule(host, [pattern]), want, (host, pattern))
            for rules in (names, names[::-1], names[7::3]):
                want = next((p for p in rules if gateway.domain_matches(host, p)), None)
                self.assertEqual(gateway.first_matching_rule(host, rules), want, host)
        self.assertIsNone(gateway.first_matching_rule("a.b", []))

    def test_a_rule_changed_in_place_applies_to_the_next_request(self) -> None:
        gw = gateway.GatewayConfig(mode="allowlist", allowed_ports=[443], allowed_domains=["*.example.com"],
                                   blocked_domains=[])
        self.assertEqual(gateway.evaluate_policy("api.example.com", 443, gw),
                         (True, "allowlist match '*.example.com'"))
        gw.blocked_domains.append("API.example.com")
        self.assertEqual(gateway.evaluate_policy("api.example.com", 443, gw),
                         (False, "blocked domain rule 'API.example.com'"))
        gw.blocked_domains[0] = "other.example.com"
        gw.allowed_domains.clear()
        self.assertEqual(gateway.evaluate_policy("api.example.com", 443, gw), (False, "domain not in allowlist"))


if __name__ == "__main__":
    unittest.main()
