"""The running Network Guard proxy over real loopback sockets: live rule changes, tunnels, bulk data, name cache."""

from __future__ import annotations

import base64
import socket
import threading
import time
import unittest
from contextlib import closing

from phonecluster import gateway
from phonecluster.config import ClusterConfig, GatewayConfig, NodeConfig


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
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5.0)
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
        far.settimeout(5.0)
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
                self.assertLess(time.monotonic() - started, 3.0)
                other.sendall(b"still open")
                self.assertEqual(other_far.recv(64), b"still open")


if __name__ == "__main__":
    unittest.main()
