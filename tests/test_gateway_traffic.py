"""The running Network Guard proxy over real loopback sockets: live rule changes, tunnels, bulk data, name cache."""

from __future__ import annotations

import base64
import errno
import os
import socket
import struct
import sys
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import gateway, ingress
from phonecluster.config import ClusterConfig, GatewayConfig, NodeConfig

sys.path.insert(0, str(Path(__file__).resolve().parent))
from waiting import wait_until  # noqa: E402


def _recv_head(sock: socket.socket) -> tuple[bytes, bytes]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        piece = sock.recv(4096)
        if not piece:
            break
        buf += piece
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head, rest


def _recv_all(sock: socket.socket) -> bytes:
    return b"".join(iter(lambda: sock.recv(65536), b""))


class _ProxyCase(unittest.TestCase):
    def setUp(self) -> None:
        self.upstream = socket.create_server(("127.0.0.1", 0))
        self.upstream.settimeout(5.0)
        self.addCleanup(self.upstream.close)
        self.up_port = self.upstream.getsockname()[1]
        self.manager = gateway.GatewayManager(self._config())
        ok, msg = self.manager.start()
        self.assertTrue(ok, msg)
        self.addCleanup(self.manager.stop)
        self.port = self.manager.bound_port

    def _config(self, **gw) -> ClusterConfig:
        opts = {"enabled": True, "bind_host": "127.0.0.1", "port": 0, "mode": "allowlist",
                "allowed_domains": ["localhost"], "allowed_ports": [self.up_port], "block_private_ips": False, **gw}
        return ClusterConfig(
            cluster_name="t", auth_token="m" * 40,
            nodes=[NodeConfig(id="master", host="127.0.0.1", role="master"),
                   NodeConfig(id="w1", host="127.0.0.1", auth_token="a" * 40),
                   NodeConfig(id="w2", host="127.0.0.1", auth_token="b" * 40)],
            gateway=GatewayConfig(**opts))

    def _reload(self, cfg: ClusterConfig) -> None:
        """What the dashboard does when `cluster.json` was changed by the `pc` command."""
        self.manager.config = cfg
        cfg.gateway.port = self.port
        ok, msg = self.manager.sync_with_config()
        self.assertTrue(ok, msg)
        self.assertEqual(self.manager.bound_port, self.port)

    def _send(self, raw: str, node: str = "w1") -> socket.socket:
        cfg = self._config()
        secret = gateway.derive_proxy_password(cfg.token_for_node(cfg.get_node(node)), node)
        cred = base64.b64encode(f"{node}:{secret}".encode()).decode()
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=20.0)
        self.addCleanup(sock.close)
        sock.sendall(raw.replace("AUTH", f"Proxy-Authorization: Basic {cred}").encode())
        return sock

    def _status(self, raw: str, node: str = "w1") -> int:
        with closing(self._send(raw, node)) as sock:
            return int(_recv_head(sock)[0].split(b" ")[1])

    def _connect_request(self, host: str = "localhost") -> str:
        return f"CONNECT {host}:{self.up_port} HTTP/1.1\r\nHost: {host}:{self.up_port}\r\nAUTH\r\n\r\n"

    def _tunnel(self, node: str = "w1") -> tuple[socket.socket, socket.socket]:
        client = self._send(self._connect_request(), node)
        self.assertIn(b" 200 ", _recv_head(client)[0])
        far, _ = self.upstream.accept()
        far.settimeout(20.0)
        self.addCleanup(far.close)
        return client, far


class TestLiveRules(_ProxyCase):
    def test_a_reloaded_config_applies_to_the_running_proxy(self) -> None:
        self.assertEqual(self._status(self._connect_request()), 200)
        self._reload(self._config(allowed_domains=["example.org"]))
        self.assertEqual(self._status(self._connect_request()), 403)
        self._reload(self._config())
        self.assertEqual(self._status(self._connect_request()), 200)
        gone = self._config()
        gone.nodes = [n for n in gone.nodes if n.id != "w1"]
        self._reload(gone)
        self.assertEqual(self._status(self._connect_request()), 407)

    def test_quarantine_or_removal_in_a_reload_cuts_open_tunnels(self) -> None:
        for change in ("quarantine", "remove"):
            with self.subTest(change):
                self._reload(self._config())
                client, far = self._tunnel("w1")
                other, other_far = self._tunnel("w2")
                cfg = self._config(quarantined_nodes=["w1"] if change == "quarantine" else [])
                if change == "remove":
                    cfg.nodes = [n for n in cfg.nodes if n.id != "w1"]
                started = time.monotonic()
                self._reload(cfg)
                self.assertEqual(client.recv(64), b"")
                self.assertEqual(far.recv(64), b"")
                self.assertLess(time.monotonic() - started, 15.0)
                other.sendall(b"still open")
                self.assertEqual(other_far.recv(64), b"still open")

    def test_stricter_rules_cut_open_tunnels_that_they_forbid(self) -> None:
        changes = ({"mode": "block_all"}, {"allowed_domains": ["example.org"]}, {"allowed_ports": [443]},
                   {"blocked_domains": ["localhost"]}, {"blocked_domains": ["127.0.0.1"]}, {"block_private_ips": True})
        for change in changes:
            with self.subTest(change):
                self._reload(self._config())
                client, far = self._tunnel()
                self._reload(self._config(max_requests_per_min_per_node=0))  # nothing that forbids it
                client.sendall(b"still open")
                self.assertEqual(far.recv(64), b"still open")
                self._reload(self._config(**change))
                self.assertEqual((client.recv(64), far.recv(64)), (b"", b""))

    def test_a_name_that_cannot_exist_is_answered_and_logged(self) -> None:
        for host in ("a..localhost", "a" * 64 + ".localhost"):
            with self.subTest(host[:12]):
                self._reload(self._config(allowed_domains=["*.localhost"]))
                self.assertEqual(self._status(self._connect_request(host)), 502)
                self.assertEqual(self.manager.audit_log.snapshot()["events"][0]["action"], "block")

    def test_a_shortage_of_files_does_not_keep_the_processor_busy(self) -> None:
        server = self.manager._server
        waits = []
        with mock.patch.object(gateway.socketserver.TCPServer, "get_request", side_effect=OSError(errno.EMFILE, "x")), \
                mock.patch.object(server, "stop_event", SimpleNamespace(wait=waits.append)), \
                self.assertRaises(OSError):
            server.get_request()
        self.assertEqual(len(waits), 1)


class TestSlots(_ProxyCase):
    def test_one_device_without_a_login_cannot_take_all_connections(self) -> None:
        server = self.manager._server
        real = server._canonical_ip_key

        with mock.patch.object(server, "_canonical_ip_key", lambda _ip: "192.0.2.1"):
            idle = [socket.create_connection(("127.0.0.1", self.port), timeout=20.0) for _ in range(40)]
            for sock in idle:
                self.addCleanup(sock.close)
            self.assertEqual(idle[-1].recv(1), b"")  # accepted in order: the last one is refused
        self.assertEqual(server._per_client, {"192.0.2.1": server._max_per_client})
        self.assertEqual(self._status(self._connect_request()), 200)
        with mock.patch.object(server, "_canonical_ip_key", lambda ip: "192.0.2.1"):
            for sock in idle:
                sock.close()
            deadline = time.monotonic() + 60.0
            while server._per_client.get("192.0.2.1") and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertEqual(server._per_client.get("192.0.2.1"), None)
        self.assertEqual(real("::ffff:192.0.2.1"), "192.0.2.1")


class TestTunnels(_ProxyCase):
    BULK = bytes((i * 7) % 251 for i in range(1024 * 1024)) * 6

    def _assert_released(self) -> None:
        """The tunnel must release its thread, so that a phone never runs out of connections."""
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and self.manager._server._active_node_sockets:
            time.sleep(0.01)
        self.assertEqual(self.manager._server._active_node_sockets, {})
        self.assertEqual(self.manager._server._active_node_conns, {})

    def test_bulk_data_is_exact_both_ways_at_once_with_half_close(self) -> None:
        for splice in (True, False):
            with self.subTest(splice=splice), mock.patch.object(ingress, "_HAS_SPLICE", splice and ingress._HAS_SPLICE):
                client, far = self._tunnel()
                other = self.BULK[::-1]
                got: dict[str, bytes] = {}
                jobs = [
                    threading.Thread(target=lambda: (client.sendall(self.BULK), client.shutdown(socket.SHUT_WR))),
                    threading.Thread(target=lambda: (far.sendall(other), far.shutdown(socket.SHUT_WR))),
                    threading.Thread(target=lambda: got.update(far=_recv_all(far))),
                    threading.Thread(target=lambda: got.update(client=_recv_all(client))),
                ]
                for job in jobs:
                    job.start()
                for job in jobs:
                    job.join(timeout=20.0)
                self.assertTrue(got.get("far") == self.BULK)
                self.assertTrue(got.get("client") == other)
                self._assert_released()
                event = self.manager.audit_log.snapshot()["events"][0]
                self.assertEqual((event["bytes_in"], event["bytes_out"]), (len(other), len(self.BULK)))

    def test_one_side_may_finish_long_before_the_other(self) -> None:
        client, far = self._tunnel()
        sender = threading.Thread(target=lambda: (client.sendall(self.BULK), client.shutdown(socket.SHUT_WR)))
        sender.start()
        self.assertTrue(_recv_all(far) == self.BULK)
        sender.join(timeout=20.0)
        far.sendall(b"answer")
        self.assertEqual(client.recv(64), b"answer")
        far.close()
        self.assertEqual(client.recv(64), b"")
        self._assert_released()

    def test_bulk_waits_for_a_slow_reader_and_loses_nothing(self) -> None:
        client, far = self._tunnel()
        data = self.BULK * 6
        sender = threading.Thread(target=lambda: (far.sendall(data), far.close()))
        sender.start()
        first = b""
        while len(first) < 3 * 1024 * 1024:  # past the switch to the kernel pipe
            first += client.recv(65536)
        time.sleep(0.3)
        self.assertTrue(sender.is_alive(), "the proxy must stop reading while the phone does not read")
        self.assertTrue(first + _recv_all(client) == data)
        client.close()
        sender.join(timeout=20.0)
        self._assert_released()

    def test_a_forbidden_splice_falls_back_without_losing_bytes(self) -> None:
        real = os.splice if hasattr(os, "splice") else None
        if real is None or not ingress._HAS_SPLICE:
            self.skipTest("no splice here")
        for allowed_calls in (0, 1, 4, 5):  # refused when filling the pipe, and when emptying it
            calls = []

            def limited(*args, **kwargs):
                calls.append(1)
                if len(calls) > allowed_calls:
                    raise PermissionError(errno.EPERM, "blocked by a system call filter")
                return real(*args, **kwargs)

            with self.subTest(allowed_calls), mock.patch.object(os, "splice", limited):
                client, far = self._tunnel()
                sender = threading.Thread(target=lambda: (far.sendall(self.BULK), far.shutdown(socket.SHUT_WR)))
                sender.start()
                self.assertTrue(_recv_all(client) == self.BULK)
                sender.join(timeout=20.0)
                client.close()
                self._assert_released()

    def test_vanished_peers_free_the_tunnel_and_the_pipes(self) -> None:
        free = ingress._SPLICE_SLOTS._value
        for vanish in ("client", "far"):
            client, far = self._tunnel()
            feeder = threading.Thread(target=self._send_until_refused, args=(far if vanish == "client" else client,))
            feeder.start()
            gone = client if vanish == "client" else far
            for _ in range(60):
                gone.recv(65536)
            gone.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # like a lost phone: RST
            gone.close()
            feeder.join(timeout=10.0)
            self.assertFalse(feeder.is_alive())
            self._assert_released()
        self.assertEqual(ingress._SPLICE_SLOTS._value, free)

    @staticmethod
    def _send_until_refused(sock: socket.socket) -> None:
        try:
            while True:
                sock.sendall(b"x" * 65536)
        except OSError:
            pass

    def test_idle_tunnel_does_not_wake_up_and_ends_with_the_proxy(self) -> None:
        waits: list[float | None] = []

        class Spy(gateway.RelaySelector):
            def select(self, timeout=None):
                waits.append(timeout)
                return super().select(timeout)

        with mock.patch.object(gateway, "RelaySelector", Spy):
            client, _far = self._tunnel()
            wait_until(lambda: waits, "the tunnel's first wait")
            time.sleep(0.3)
            before = len(waits)
            time.sleep(1.2)
            self.assertEqual((before, len(waits)), (1, 1))
        self.manager.stop()
        self.assertEqual(client.recv(64), b"")

    def test_idle_timeout_still_ends_a_silent_tunnel(self) -> None:
        self._reload(self._config(idle_timeout_sec=1.0))
        client, _far = self._tunnel()
        started = time.monotonic()
        client.settimeout(60.0)
        self.assertEqual(client.recv(64), b"")
        self.assertLess(time.monotonic() - started, 25.0)


class TestNameCache(_ProxyCase):
    def test_addresses_are_remembered_but_every_request_is_checked(self) -> None:
        real = socket.getaddrinfo
        with mock.patch.object(gateway.socket, "getaddrinfo", side_effect=real) as lookups:
            for _ in range(3):
                self.assertEqual(self._status(self._connect_request()), 200)
            self.assertEqual(sum(c.args[0] == "localhost" for c in lookups.call_args_list), 1)
            self._reload(self._config(block_private_ips=True))
            self.assertEqual(self._status(self._connect_request()), 403)
            self._reload(self._config(blocked_domains=["127.0.0.1", "::1"]))
            self.assertEqual(self._status(self._connect_request()), 403)
            self._reload(self._config(allowed_domains=["example.org"]))
            self.assertEqual(self._status(self._connect_request()), 403)

    def test_expiry_failures_size_and_forget(self) -> None:
        cache = gateway.NameCache(ttl_sec=20.0, max_entries=2)
        clock = [100.0]
        answers = mock.Mock(side_effect=lambda host, port, type=0: [host, len(answers.call_args_list)])
        with mock.patch.object(gateway.socket, "getaddrinfo", answers), \
                mock.patch.object(gateway.time, "monotonic", lambda: clock[0]):
            self.assertEqual(cache.lookup("A.example", 80), cache.lookup("a.example", 80))
            self.assertEqual(answers.call_count, 1)
            cache.lookup("a.example", 443)
            self.assertEqual(answers.call_count, 2)
            clock[0] += 20.0
            cache.lookup("a.example", 80)
            self.assertEqual(answers.call_count, 3)
            cache.lookup("b.example", 80)
            self.assertEqual(len(cache._entries), 2)
            cache.forget("b.example", 80)
            cache.lookup("b.example", 80)
            self.assertEqual(answers.call_count, 5)
            answers.side_effect = OSError("no such name")
            for _ in range(2):
                with self.assertRaises(OSError):
                    cache.lookup("c.example", 80)
            self.assertEqual(answers.call_count, 7)

    def test_dns_rebinding_gets_nothing_from_the_cache(self) -> None:
        """The checked addresses are the ones handed to connect(); a remembered answer is checked again."""
        def answer(*ips):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ips]

        clock = [0.0]
        cache = gateway.NameCache()
        dns = mock.Mock(return_value=answer("93.184.216.34"))

        def check(block: bool = True):
            return gateway.resolve_and_validate_target("evil.example", 443, block, lookup=cache.lookup)

        with mock.patch.object(gateway.socket, "getaddrinfo", dns), \
                mock.patch.object(gateway.time, "monotonic", lambda: clock[0]):
            public = [(socket.AF_INET, ("93.184.216.34", 443))]
            self.assertEqual(check()[0], public)
            dns.return_value = answer("192.168.1.1")  # the attacker changes the name now
            clock[0] = 19.9
            self.assertEqual(check()[0], public)  # still only the address that was checked
            self.assertEqual(dns.call_count, 1)
            clock[0] = 20.0  # use does not prolong an entry
            self.assertIsNone(check()[0])
            self.assertIsNotNone(check(block=False)[0])  # remembered while the check is off ...
            self.assertIsNone(check()[0])  # ... and refused again as soon as it is on
            self.assertEqual(dns.call_count, 2)
            clock[0] = 40.0
            dns.return_value = answer("93.184.216.34", "127.0.0.1")
            self.assertIsNone(check()[0])  # one private address refuses the whole name

    def test_a_dead_address_is_looked_up_again(self) -> None:
        self.assertEqual(self._status(self._connect_request()), 200)
        self.upstream.close()
        self.assertEqual(self._status(self._connect_request()), 502)
        self.assertEqual(self.manager._server.names._entries, {})


if __name__ == "__main__":
    unittest.main()
