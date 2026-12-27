"""allow_from: per-port source allowlists for app ports and Master ingress routes.

Covers fail-closed validation, real-socket enforcement on Master ingress (TCP accept / UDP
recvfrom), the Tier 3 worker guard (container published on 127.0.0.1 only, a guard on the public
port), refusal on tiers that cannot enforce it, Master placement and verification, ingress relays,
the CLI, the Caddyfile export, and cluster-stack export/plan/apply.
"""

from __future__ import annotations

import io
import json
import re
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from phonecluster.allowfrom import (
    SourceAllowlist,
    format_allow_from,
    merge_allow_from,
    parse_allow_from_args,
    validate_allow_from,
)
from phonecluster.apps import (
    AppCatalog,
    AppManager,
    analyze_profile_security,
    select_node_for_app,
    validate_profile,
)
from phonecluster.auth import build_signed_auth_headers
from phonecluster.cli import _fmt_service_allow_from
from phonecluster.cli import main as cli_main
from phonecluster.config import (
    ClusterConfig,
    IngressRouteConfig,
    NodeConfig,
    SafetyConfig,
    load_config,
    save_config,
)
from phonecluster.ingress import IngressManager
from phonecluster.master import MasterController, NodeSnapshot
from phonecluster.stack_sync import (
    apply_cluster_stack,
    export_cluster_stack,
    plan_cluster_stack,
    validate_stack_document,
)
from phonecluster.supervisor import SERVICE_FEATURES, ServiceSupervisor, validate_ports_spec
from phonecluster.tls_ca import export_caddyfile
from phonecluster.worker import WorkerHTTPServer, WorkerState

sys.path.insert(0, str(Path(__file__).resolve().parent))
from free_ports import free_port as _free_port  # noqa: E402

TEST_NET = "192.0.2.10"  # RFC 5737 documentation address: never the test client


def _tcp_roundtrip(port: int, payload: bytes = b"hello", timeout: float = 20.0) -> bytes:
    """Send `payload`; return the reply, or b"" when the far end closes without answering."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as cli:
        cli.sendall(payload)
        try:
            return cli.recv(1024)
        except (ConnectionResetError, socket.timeout):
            return b""


def _udp_roundtrip(port: int, payload: bytes, timeout: float = 20.0) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
        cli.settimeout(timeout)
        cli.sendto(payload, ("127.0.0.1", port))
        try:
            return cli.recvfrom(1024)[0]
        except socket.timeout:
            return b""


class _CountingTcpServer:
    """Loopback TCP echo server that counts accepted connections (stands in for an upstream app)."""

    def __init__(self, port: int = 0) -> None:
        self.accepted = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.accepted += 1
            try:
                conn.settimeout(20.0)
                data = conn.recv(4096)
                if data:
                    conn.sendall(b"ECHO:" + data)
            except OSError:
                pass
            finally:
                conn.close()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.shutdown(socket.SHUT_RDWR)  # ends the wait for the next client at once
        except OSError:
            pass
        self._sock.close()
        self._thread.join(timeout=20.0)


class _CountingUdpServer:
    def __init__(self, port: int = 0) -> None:
        self.received = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", port))
        self._sock.settimeout(0.1)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            self.received += 1
            try:
                self._sock.sendto(b"UDPECHO:" + data, addr)
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.shutdown(socket.SHUT_RDWR)  # ends the wait for the next client at once
        except OSError:
            pass
        self._sock.close()
        self._thread.join(timeout=20.0)


_OK = types.SimpleNamespace(returncode=0, stdout="", stderr="")


class _FakeDocker:
    """Stands in for the docker CLI. `docker run` starts loopback echo servers for every
    `-p 127.0.0.1:<port>:...` publish, so the worker guard has a real upstream to relay to."""

    def __init__(self) -> None:
        self.runs: list[list[str]] = []
        self.containers: dict[str, list] = {}
        self.server_version = ""  # What `docker version --format {{.Server.Version}}` prints

    def __call__(self, argv, **_kwargs):
        argv = [str(a) for a in argv]
        sub = argv[1] if len(argv) > 1 else ""
        if sub == "run":
            self.runs.append(argv)
            name = argv[argv.index("--name") + 1]
            servers: list = []
            for idx, arg in enumerate(argv):
                if arg == "-p" and argv[idx + 1].startswith("127.0.0.1:"):
                    _lo, loop_port, rest = argv[idx + 1].split(":")
                    proto = rest.split("/")[1]
                    servers.append(_CountingTcpServer(int(loop_port)) if proto == "tcp" else _CountingUdpServer(int(loop_port)))
            self._remove(name)
            self.containers[name] = servers
            return types.SimpleNamespace(returncode=0, stdout="c0ffee1234567890\n", stderr="")
        if sub in {"stop", "rm"}:
            self._remove(argv[-1])
            return _OK
        if sub == "inspect":
            return types.SimpleNamespace(returncode=1, stdout="", stderr="no such container")
        if sub == "version":
            return types.SimpleNamespace(returncode=0, stdout=self.server_version + "\n", stderr="")
        return _OK

    def _remove(self, name: str) -> None:
        for srv in self.containers.pop(name, []):
            srv.close()

    def close_all(self) -> None:
        for name in list(self.containers):
            self._remove(name)


def _docker_payload(name: str, ports: list, *, relay: list | None = None, network_mode: str = "bridge") -> dict:
    return {
        "name": name,
        "adapter": "tier3_docker",
        "persistent_dir": name,
        "min_ram_mb": 64,
        "thermal_pausable": True,
        "ports": ports,
        "ingress_relay_from": relay or [],
        "adapters": {"tier3_docker": {"image": "example/app:1.0", "network_mode": network_mode}},
    }


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

class TestAllowFromValidation(unittest.TestCase):
    def test_normalizes_entries_and_drops_duplicates(self) -> None:
        self.assertEqual(
            validate_allow_from(
                [" 192.168.1.20 ", "192.168.1.0/24", "::ffff:192.168.1.21", "2001:db8::/32", "[::1]", "192.168.1.20"]
            ),
            ["192.168.1.20", "192.168.1.0/24", "192.168.1.21", "2001:db8::/32", "::1"],
        )
        self.assertEqual(validate_allow_from(["::ffff:192.168.7.0/120"]), ["192.168.7.0/24"])
        self.assertEqual(validate_allow_from(None), [])
        self.assertEqual(validate_allow_from([]), [])

    def test_rejects_anything_ambiguous(self) -> None:
        cases = {
            "host names are not accepted": ["ha.local"],
            "host bits set; did you mean 192.168.1.0/24": ["192.168.1.20/24"],
            "matches every address": ["0.0.0.0/0"],
            "zone index": ["fe80::1%wlan0"],
            "empty entry": [""],
            "must be strings": [3232235796],
            "must be a list": "192.168.1.20",
            "at most 64 entries": [f"10.0.{i // 250}.{i % 250 + 1}" for i in range(65)],
        }
        for needle, raw in cases.items():
            with self.subTest(needle=needle):
                with self.assertRaises(ValueError) as ctx:
                    validate_allow_from(raw)
                self.assertIn(needle, str(ctx.exception))
        for wildcard in (["::/0"], ["::ffff:0:0/96"]):
            with self.assertRaises(ValueError):
                validate_allow_from(wildcard)

    def test_matcher_handles_mapped_scoped_and_tuple_peers(self) -> None:
        allow = SourceAllowlist(["192.168.1.20", "10.0.0.0/8", "2001:db8::/32"])
        self.assertTrue(allow.allows("192.168.1.20"))
        self.assertTrue(allow.allows("::ffff:192.168.1.20"))  # IPv4 peer on a dual-stack socket
        self.assertTrue(allow.allows(("::ffff:10.1.2.3", 5000, 0, 0)))
        self.assertTrue(allow.allows(("10.9.9.9", 80)))
        self.assertTrue(allow.allows("2001:db8::5%wlan0"))
        for peer in ("192.168.1.21", "::1", "127.0.0.1", "garbage", "", None, ()):
            with self.subTest(peer=peer):
                self.assertFalse(allow.allows(peer))
        with self.assertRaises(ValueError):
            SourceAllowlist([])  # "No restriction" is None, never an empty matcher

    def test_cli_values_split_and_fail_closed(self) -> None:
        self.assertIsNone(parse_allow_from_args(None))
        self.assertEqual(
            parse_allow_from_args(["192.168.1.20,192.168.1.21", "10.0.0.0/8"]),
            ["192.168.1.20", "192.168.1.21", "10.0.0.0/8"],
        )
        with self.assertRaises(ValueError):
            parse_allow_from_args(["192.168.1.20,"])
        self.assertEqual(merge_allow_from(["a"], None, ["a", "b"]), ["a", "b"])
        self.assertEqual(format_allow_from([]), "any")

    def test_ports_spec_carries_allow_from_only_when_set(self) -> None:
        ports = validate_ports_spec(
            [
                {"proto": "tcp", "internal": 10200, "expose": 10200, "allow_from": ["192.168.1.20"]},
                {"proto": "udp", "internal": 5353},
                {"proto": "tcp", "internal": 8080, "allow_from": []},
            ]
        )
        self.assertEqual(ports[0]["allow_from"], ["192.168.1.20"])
        self.assertNotIn("allow_from", ports[1])
        self.assertNotIn("allow_from", ports[2])
        with self.assertRaises(ValueError):
            validate_ports_spec([{"proto": "tcp", "internal": 10200, "allow_from": ["kitchen-pi"]}])
        with self.assertRaises(ValueError):  # Two entries for one published port cannot each have a guard
            validate_ports_spec(
                [
                    {"proto": "tcp", "internal": 80, "expose": 8080, "allow_from": ["192.168.1.20"]},
                    {"proto": "tcp", "internal": 81, "expose": 8080},
                ]
            )

    def test_ingress_route_config_validates_and_round_trips(self) -> None:
        route = IngressRouteConfig.from_dict(
            {"listen_port": 10200, "target_node": "dock", "target_port": 10200, "allow_from": ["192.168.1.20"]}
        )
        self.assertEqual(route.allow_from, ["192.168.1.20"])
        self.assertEqual(IngressRouteConfig.from_dict({"listen_port": 1, "target_node": "n", "target_port": 2}).allow_from, [])
        with self.assertRaises(ValueError):
            IngressRouteConfig(listen_port=10200, target_node="dock", target_port=10200, allow_from=["ha.local"])
        with self.assertRaises(ValueError):
            IngressRouteConfig.from_dict(
                {"listen_port": 10200, "target_node": "dock", "target_port": 10200, "allow_from": "192.168.1.20"}
            )

        cfg = ClusterConfig(
            cluster_name="rt",
            auth_token="tok-allow-from-roundtrip-123456",
            nodes=[NodeConfig(id="dock", host="192.168.1.30", role="worker")],
            ingress_routes=[route],
        )
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cluster.json"
            save_config(cfg, path)
            self.assertEqual(load_config(path).ingress_routes[0].allow_from, ["192.168.1.20"])
            # A tampered allowlist makes the whole config fail to load instead of opening the route.
            raw = json.loads(path.read_text(encoding="utf-8"))
            raw["ingress_routes"][0]["allow_from"] = ["0.0.0.0/0"]
            path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(path)

    def test_profiles_that_cannot_enforce_are_invalid(self) -> None:
        base = {
            "name": "guard-demo",
            "type": "app",
            "ports": [{"proto": "tcp", "internal": 10200, "expose": 10200, "allow_from": ["192.168.1.20"]}],
        }
        ok = validate_profile({**base, "adapters": {"tier3_docker": {"image": "example/app:1.0"}, "tier2_debian": {"start_cmd": "x"}}})
        self.assertEqual(ok["ports"][0]["allow_from"], ["192.168.1.20"])
        with self.assertRaisesRegex(ValueError, "no tier3_docker adapter"):
            validate_profile({**base, "adapters": {"tier1_termux": {"start_cmd": "x"}}})
        with self.assertRaisesRegex(ValueError, "network_mode 'host'"):
            validate_profile({**base, "adapters": {"tier3_docker": {"image": "example/app:1.0", "network_mode": "host"}}})
        review = analyze_profile_security({**base, "adapters": {"tier3_docker": {"image": "example/app:1.0"}}})
        self.assertTrue(review["valid"])
        self.assertTrue(any("only from 192.168.1.20" in w for w in review["warnings"]), review["warnings"])


# ---------------------------------------------------------------------------
# Master ingress enforcement (real sockets)
# ---------------------------------------------------------------------------

class TestIngressAllowFrom(unittest.TestCase):
    def setUp(self) -> None:
        cfg = ClusterConfig(
            cluster_name="ing-af",
            auth_token="tok-ingress-allow-1234567890",
            nodes=[NodeConfig(id="node1", host="127.0.0.1", role="worker")],
        )
        self.ctrl = MasterController(cfg)
        self.mgr = IngressManager(self.ctrl)

    def tearDown(self) -> None:
        self.mgr.stop_all()

    def _route(self, listen: int, target: int, proto: str, allow: list[str]) -> IngressRouteConfig:
        return IngressRouteConfig(
            listen_port=listen, target_node="node1", target_port=target, proto=proto, bind_host="127.0.0.1", allow_from=allow
        )

    def test_tcp_admits_listed_peers_and_drops_others_before_upstream(self) -> None:
        upstream = _CountingTcpServer()
        try:
            open_port, closed_port = _free_port(), _free_port()
            info = self.mgr.expose(self._route(open_port, upstream.port, "tcp", ["127.0.0.0/8"]))
            self.assertEqual(info["allow_from"], ["127.0.0.0/8"])
            self.assertEqual(_tcp_roundtrip(open_port, b"tts"), b"ECHO:tts")

            self.mgr.expose(self._route(closed_port, upstream.port, "tcp", [TEST_NET]))
            before = upstream.accepted
            for _ in range(3):
                self.assertEqual(_tcp_roundtrip(closed_port, b"let me in"), b"")
            time.sleep(0.2)
            self.assertEqual(upstream.accepted, before, "a refused peer must never reach the upstream")
            row = {r["listen_port"]: r for r in self.mgr.list_routes()}[closed_port]
            self.assertEqual(row["denied_connections"], 3)
            self.assertEqual(row["last_denied_from"], "127.0.0.1")
            self.assertEqual(row["active_connections"], 0)
            self.assertEqual(row["total_connections"], 0)
        finally:
            upstream.close()

    def test_udp_drops_unlisted_senders_without_a_session(self) -> None:
        upstream = _CountingUdpServer()
        try:
            open_port, closed_port = _free_port(), _free_port()
            self.mgr.expose(self._route(open_port, upstream.port, "udp", ["127.0.0.1"]))
            self.assertEqual(_udp_roundtrip(open_port, b"ping"), b"UDPECHO:ping")

            self.mgr.expose(self._route(closed_port, upstream.port, "udp", [TEST_NET]))
            before = upstream.received
            self.assertEqual(_udp_roundtrip(closed_port, b"spoof?", timeout=0.4), b"")
            self.assertEqual(upstream.received, before)
            row = {r["listen_port"]: r for r in self.mgr.list_routes()}[closed_port]
            self.assertEqual(row["denied_connections"], 1)
            self.assertEqual(row["active_sessions"], 0)
        finally:
            upstream.close()

    def test_tls_toggle_keeps_the_allowlist(self) -> None:
        port = _free_port()
        self.mgr.expose(self._route(port, 9, "tcp", ["192.168.1.20"]), start_listener=False)
        updated = self.mgr.set_route_tls(port, enabled=False, start_listener=False)
        self.assertEqual(updated["allow_from"], ["192.168.1.20"])
        self.assertEqual(self.ctrl.config.ingress_routes[0].allow_from, ["192.168.1.20"])

    def test_caddy_export_carries_the_allowlist(self) -> None:
        self.ctrl.config.ingress_routes = [
            IngressRouteConfig(listen_port=10200, target_node="node1", target_port=10200, app_name="wyoming-piper", allow_from=["192.168.1.20", "10.0.0.0/8"]),
            IngressRouteConfig(listen_port=8087, target_node="node1", target_port=8087, app_name="kiwix-offline-wiki"),
        ]
        with tempfile.TemporaryDirectory() as td:
            caddy = export_caddyfile(self.ctrl.config, ca_dir=Path(td) / "ca")
        piper_block = caddy.split("wyoming-piper.")[1].split("}\n")[0]
        self.assertIn("@pc_outside_allow_from not remote_ip 192.168.1.20 10.0.0.0/8", piper_block)
        self.assertIn("abort @pc_outside_allow_from", piper_block)
        kiwix_block = caddy.split("kiwix-offline-wiki.")[1]
        self.assertNotIn("remote_ip", kiwix_block.split("}\n")[0])


# ---------------------------------------------------------------------------
# Tier 3 worker guard and refusals on the worker
# ---------------------------------------------------------------------------

class TestWorkerGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.docker = _FakeDocker()
        self.state = types.SimpleNamespace(
            node_id="node1",
            lock=threading.Lock(),
            safety=SafetyConfig(max_temp_c=40.0, resume_temp_c=37.0, pause_running_at_c=44.0),
            get_health=lambda: {},
        )
        self._find = mock.patch(
            "phonecluster.supervisor.find_executable", side_effect=lambda name: "/usr/bin/docker" if name == "docker" else None
        )
        self._find.start()
        self.sup = self._supervisor(load_persisted=False)

    def tearDown(self) -> None:
        self.sup.stop()
        self._find.stop()
        self.docker.close_all()
        self._td.cleanup()

    def _supervisor(self, *, load_persisted: bool) -> ServiceSupervisor:
        sup = ServiceSupervisor(
            self.state,
            state_dir=self.root / "state",
            docker_data_root=self.root / "docker-data",
            cmd_runner=self.docker,
            load_persisted=load_persisted,
        )
        # Hermetic: never read this machine's own Docker configuration.
        sup.DOCKER_DAEMON_JSON_PATHS = (str(self.root / "daemon.json"),)
        sup.IP_FORWARD_PATH = str(self.root / "ip_forward")
        return sup

    def _service(self, name: str) -> dict:
        return {s["name"]: s for s in self.sup.list_services()}[name]

    def test_container_is_published_on_loopback_and_the_guard_enforces(self) -> None:
        pub = _free_port()
        code, res = self.sup.deploy_service(
            _docker_payload("voice", [{"proto": "tcp", "internal": 10200, "expose": pub, "allow_from": ["127.0.0.1"]}])
        )
        self.assertEqual(code, 200, res)
        publishes = [a for i, a in enumerate(self.docker.runs[-1]) if i and self.docker.runs[-1][i - 1] == "-p"]
        self.assertEqual(len(publishes), 1)
        self.assertRegex(publishes[0], r"^127\.0\.0\.1:\d+:10200/tcp$")
        guard = res["service"]["port_guards"][0]
        self.assertTrue(guard["listening"])
        self.assertEqual((guard["proto"], guard["port"], guard["allow_from"]), ("tcp", pub, ["127.0.0.1"]))
        self.assertEqual(publishes[0], f"127.0.0.1:{guard['loopback_port']}:10200/tcp")
        self.assertEqual(_tcp_roundtrip(pub, b"tts"), b"ECHO:tts")

        pub2 = _free_port()
        code, res = self.sup.deploy_service(
            _docker_payload("wiki", [{"proto": "tcp", "internal": 8080, "expose": pub2, "allow_from": [TEST_NET]}])
        )
        self.assertEqual(code, 200, res)
        container = self.docker.containers["pc-app-wiki"][0]
        self.assertEqual(_tcp_roundtrip(pub2, b"GET / HTTP/1.0\r\n\r\n"), b"")
        time.sleep(0.2)
        self.assertEqual(container.accepted, 0)
        guard = self._service("wiki")["port_guards"][0]
        self.assertEqual(guard["denied_connections"], 1)
        self.assertEqual(guard["last_denied_from"], "127.0.0.1")

        persisted = json.loads((self.root / "state" / "services.json").read_text(encoding="utf-8"))
        rows = {r["name"]: r for r in persisted["services"]}
        self.assertEqual(rows["wiki"]["ports"][0]["allow_from"], [TEST_NET])

    def test_udp_port_guard(self) -> None:
        pub, pub2 = _free_port(), _free_port()
        code, res = self.sup.deploy_service(
            _docker_payload(
                "voip",
                [
                    {"proto": "udp", "internal": 5060, "expose": pub, "allow_from": ["127.0.0.1"]},
                    {"proto": "udp", "internal": 5061, "expose": pub2, "allow_from": [TEST_NET]},
                ],
            )
        )
        self.assertEqual(code, 200, res)
        self.assertEqual(_udp_roundtrip(pub, b"ping"), b"UDPECHO:ping")
        self.assertEqual(_udp_roundtrip(pub2, b"ping", timeout=0.4), b"")
        self.assertEqual(self.docker.containers["pc-app-voip"][1].received, 0)

    def test_docker_setups_that_bypass_the_guard_are_reported(self) -> None:
        port = [{"proto": "tcp", "internal": 10200, "expose": None, "allow_from": ["127.0.0.1"]}]
        self.docker.server_version = "28.3.3"
        code, res = self.sup.deploy_service(_docker_payload("fine", [{**port[0], "internal": _free_port()}]))
        self.assertEqual(code, 200, res)
        self.assertNotIn("guard_warnings", res["service"])

        self.docker.server_version = "27.5.1"
        code, res = self.sup.deploy_service(_docker_payload("old", [{**port[0], "internal": _free_port()}]))
        self.assertEqual(code, 200, res)
        self.assertIn("Docker 27.5 is older than 28.0", " ".join(res["service"]["guard_warnings"]))

        self.docker.server_version = "28.3.3"
        (self.root / "daemon.json").write_text('{"iptables": false}', encoding="utf-8")
        (self.root / "ip_forward").write_text("1\n", encoding="ascii")
        code, res = self.sup.deploy_service(_docker_payload("noipt", [{**port[0], "internal": _free_port()}]))
        self.assertEqual(code, 200, res)
        self.assertIn('"iptables": false', " ".join(res["service"]["guard_warnings"]))

        (self.root / "ip_forward").write_text("0\n", encoding="ascii")  # No forwarding: no direct routing
        code, res = self.sup.deploy_service(_docker_payload("nofwd", [{**port[0], "internal": _free_port()}]))
        self.assertEqual(code, 200, res)
        self.assertNotIn("guard_warnings", res["service"])

    def test_guard_follows_the_service_lifecycle(self) -> None:
        pub = _free_port()
        code, _ = self.sup.deploy_service(
            _docker_payload("voice", [{"proto": "tcp", "internal": 10200, "expose": pub, "allow_from": ["127.0.0.1"]}])
        )
        self.assertEqual(code, 200)

        code, res = self.sup.service_action("voice", {"action": "stop"})
        self.assertEqual(code, 200, res)
        with self.assertRaises(ConnectionRefusedError):
            _tcp_roundtrip(pub)

        code, res = self.sup.service_action("voice", {"action": "start"})
        self.assertEqual(code, 200, res)
        self.assertTrue(res["service"]["port_guards"][0]["listening"])
        self.assertEqual(_tcp_roundtrip(pub, b"a"), b"ECHO:a")

        self.assertEqual(self.sup.check_thermal_once(90.0)["paused"], ["voice"])
        with self.assertRaises(ConnectionRefusedError):
            _tcp_roundtrip(pub)
        self.assertEqual(self.sup.check_thermal_once(30.0)["resumed"], ["voice"])
        self.assertEqual(_tcp_roundtrip(pub, b"b"), b"ECHO:b")

        code, res = self.sup.service_action("voice", {"action": "remove"})
        self.assertEqual(code, 200, res)
        with self.assertRaises(ConnectionRefusedError):
            _tcp_roundtrip(pub)

    def test_staged_move_copy_is_guarded_from_its_first_start(self) -> None:
        pub, move_id = _free_port(), "a" * 32
        payload = {
            **_docker_payload("moved", [{"proto": "tcp", "internal": 10200, "expose": pub, "allow_from": ["127.0.0.1"]}]),
            "move_id": move_id,
        }
        code, res = self.sup.deploy_service(payload, create_only=True)
        self.assertEqual(code, 200, res)
        self.assertEqual(self.docker.runs, [])  # Staged only: no container, no public port yet
        with self.assertRaises(ConnectionRefusedError):
            _tcp_roundtrip(pub)
        code, res = self.sup.service_action("moved", {"action": "start", "if_deployment_id": move_id})
        self.assertEqual(code, 200, res)
        guard = res["service"]["port_guards"][0]  # The Master's --finish check reads this reply
        self.assertTrue(guard["listening"])
        self.assertIn(f"127.0.0.1:{guard['loopback_port']}:10200/tcp", self.docker.runs[-1])
        self.assertEqual(_tcp_roundtrip(pub, b"hi"), b"ECHO:hi")

    def test_relay_sources_apply_only_to_ingress_ports(self) -> None:
        relayed, direct = _free_port(), _free_port()
        code, res = self.sup.deploy_service(
            _docker_payload(
                "pair",
                [
                    {"proto": "tcp", "internal": 10300, "expose": relayed, "allow_from": [TEST_NET]},
                    {"proto": "tcp", "internal": direct, "expose": None, "allow_from": [TEST_NET]},
                ],
                relay=["127.0.0.1"],  # The Master's address, as sent by the Master on deploy
            )
        )
        self.assertEqual(code, 200, res)
        guards = {g["port"]: g for g in res["service"]["port_guards"]}
        self.assertEqual(guards[relayed]["relay_from"], ["127.0.0.1"])
        self.assertEqual(guards[direct]["relay_from"], [])
        self.assertEqual(guards[relayed]["allow_from"], [TEST_NET])
        self.assertEqual(_tcp_roundtrip(relayed, b"via-master"), b"ECHO:via-master")
        self.assertEqual(_tcp_roundtrip(direct, b"direct"), b"")
        self.assertEqual(res["service"]["ingress_relay_from"], ["127.0.0.1"])

    def test_tiers_that_cannot_enforce_are_refused(self) -> None:
        port = [{"proto": "tcp", "internal": 9901, "allow_from": ["192.168.1.20"]}]
        for adapter, cfg in (("tier1_termux", {"start_cmd": "sleep 60"}), ("tier2_debian", {"start_cmd": "sleep 60"})):
            with self.subTest(adapter=adapter):
                code, res = self.sup.deploy_service({"name": "proc", "adapter": adapter, "ports": port, "adapters": {adapter: cfg}})
                self.assertEqual(code, 400)
                self.assertIn(f"allow_from cannot be enforced by {adapter}", res["error"])
        code, res = self.sup.deploy_service(_docker_payload("hostnet", port, network_mode="host"))
        self.assertEqual(code, 400)
        self.assertIn("network_mode 'host'", res["error"])
        self.assertEqual(self.docker.runs, [])
        self.assertEqual(self.sup.list_services(), [])

    def test_edited_services_json_never_starts_unguarded(self) -> None:
        state_dir = self.root / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "services.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "node_id": "node1",
                    "services": [
                        {
                            "name": "proc",
                            "adapter": "tier1_termux",
                            "manifest": {"adapters": {"tier1_termux": {"start_cmd": "sleep 60"}}},
                            "ports": [{"proto": "tcp", "internal": 9901, "allow_from": ["192.168.1.20"]}],
                        },
                        {
                            "name": "badlist",
                            "adapter": "tier3_docker",
                            "manifest": {"adapters": {"tier3_docker": {"image": "example/app:1.0"}}},
                            "ports": [{"proto": "tcp", "internal": 9902, "allow_from": ["kitchen-pi"]}],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        sup2 = self._supervisor(load_persisted=True)
        try:
            names = [s["name"] for s in sup2.list_services()]
            self.assertEqual(names, ["proc"])  # The record with an invalid allowlist is not loaded at all
            code, res = sup2.service_action("proc", {"action": "start"})
            self.assertEqual(code, 500)
            self.assertIn("cannot be enforced by tier1_termux", res["error"])
        finally:
            sup2.stop()

    def test_guard_that_cannot_open_its_port_stops_the_start(self) -> None:
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        taken = int(blocker.getsockname()[1])
        try:
            code, res = self.sup.deploy_service(
                _docker_payload("busy", [{"proto": "tcp", "internal": 80, "expose": taken, "allow_from": ["127.0.0.1"]}])
            )
            self.assertEqual(code, 500)
            self.assertIn("allow_from guard", res["error"])
            self.assertEqual(self.docker.runs, [], "the container must not start without its guard")
        finally:
            blocker.close()

    def test_worker_health_advertises_the_feature(self) -> None:
        self.assertIn("port_allow_from", SERVICE_FEATURES)
        token = "worker-allow-from-token-1234567890"
        state = WorkerState(
            node_id="node1",
            role="worker",
            auth_token=token,
            safety=SafetyConfig(),
            workdir=self.root,
            supervisor_dir=self.root / "wsup",
            health_provider=lambda: {"temp_c": 30.0, "ready_for_jobs": True},
        )
        srv = WorkerHTTPServer(("127.0.0.1", 0), state)
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            import urllib.request

            port = srv.server_address[1]
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/health",
                headers=build_signed_auth_headers(token, method="GET", path="/health"),
            )
            with urllib.request.urlopen(req, timeout=20.0) as resp:
                health = json.loads(resp.read().decode("utf-8"))
            self.assertIn("port_allow_from", health["service_features"])
        finally:
            srv.shutdown()
            srv.server_close()
            state.supervisor.stop()


# ---------------------------------------------------------------------------
# Master: placement, payload, verification, ingress relays, move
# ---------------------------------------------------------------------------

_DOCKER_ADAPTER = {"image": "example/app:1.0", "network_mode": "bridge"}
_PROFILES = {
    "guarded-svc": {
        "name": "guarded-svc",
        "ports": [{"proto": "tcp", "internal": 10200, "expose": 10200}],
        "adapters": {"tier3_docker": _DOCKER_ADAPTER, "tier2_debian": {"start_cmd": "serve --port 10200"}},
    },
    "plain-proc": {
        "name": "plain-proc",
        "ports": [{"proto": "tcp", "internal": 9901, "expose": 9901}],
        "adapters": {"tier1_termux": {"start_cmd": "serve"}},
    },
    "hostnet-svc": {
        "name": "hostnet-svc",
        "ports": [{"proto": "tcp", "internal": 8123, "expose": 8123}],
        "adapters": {"tier3_docker": {**_DOCKER_ADAPTER, "network_mode": "host"}},
    },
    "quiet-svc": {"name": "quiet-svc", "ports": [], "adapters": {"tier3_docker": _DOCKER_ADAPTER}},
    "mixed-stack": {"name": "mixed-stack", "type": "stack", "services": [{"app": "guarded-svc"}, {"app": "plain-proc"}]},
    "good-stack": {"name": "good-stack", "type": "stack", "services": [{"app": "guarded-svc"}, {"app": "quiet-svc"}]},
}


class TestMasterAllowFrom(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        apps_dir = self.root / "apps"
        apps_dir.mkdir()
        for name, prof in _PROFILES.items():
            (apps_dir / f"{name}.json").write_text(json.dumps(prof), encoding="utf-8")
        self.cfg_path = self.root / "config" / "cluster.json"
        self.cfg = ClusterConfig(
            cluster_name="af",
            auth_token="tok-allow-from-master-1234567890",
            nodes=[
                NodeConfig(id="master", host="192.168.1.10", role="master"),
                NodeConfig(id="dock", host="192.168.1.30", role="worker", tier=3),
                NodeConfig(id="dock2", host="192.168.1.32", role="worker", tier=3),
                NodeConfig(id="deb", host="192.168.1.31", role="worker", tier=2),
            ],
        )
        self.ctrl = MasterController(self.cfg)
        self.ctrl.apps = AppManager(self.ctrl, catalog=AppCatalog(apps_dir=apps_dir, custom_dir=self.root / "custom"))
        self.ing = IngressManager(self.ctrl)
        self.calls: list[tuple[str, str, str, dict | None]] = []
        self.services: dict[str, dict] = {}  # node id -> the one service the fake worker runs
        self.confirm_guards = True
        self.guard_warnings: list[str] = []

    def tearDown(self) -> None:
        self.ing.stop_all()
        self._td.cleanup()

    def _snap(self, node_id: str, *, docker: bool = True, features: bool = True) -> NodeSnapshot:
        node = self.cfg.get_node(node_id)
        health = {"tier": node.tier, "mem_available_mb": 4096, "tools": {"docker": docker}}
        if features:
            health["service_features"] = list(SERVICE_FEATURES)
        return NodeSnapshot(node=node, online=True, health=health)

    def _reply(self, svc: dict) -> dict:
        """What a worker reports for `svc`: a running guarded service lists its listening guards."""
        out = dict(svc)
        if svc["status"] == "running":
            guards = [
                {
                    "proto": p["proto"],
                    "port": p.get("expose") or p["internal"],
                    "allow_from": p["allow_from"],
                    "relay_from": svc.get("ingress_relay_from") or [],
                    "listening": True,
                    "loopback_port": 41000,
                }
                for p in svc.get("ports") or []
                if p.get("allow_from")
            ]
            if self.confirm_guards and guards:
                out["port_guards"] = guards
            if self.guard_warnings:
                out["guard_warnings"] = list(self.guard_warnings)
        return out

    def _fake_worker(self, node, method, path, payload=None, timeout_sec=60.0, max_attempts=2, **_kwargs):
        """A worker per node, with the endpoints deploys and two-step moves use."""
        self.calls.append((node.id, method, path, payload))
        if method == "GET" and path == "/services":
            svc = self.services.get(node.id)
            return 200, {"services": [self._reply(svc)] if svc else []}
        if path in {"/services/deploy", "/services/deploy-new"}:
            staged = path.endswith("deploy-new")
            svc = {
                "name": payload["name"],
                "adapter": payload["adapter"],
                "ports": payload.get("ports"),
                "deployment_id": payload.get("move_id") or f"dep{len(self.calls)}",
                "status": "stopped" if staged else "running",
                "bootstrap_pending": staged,
                "ingress_relay_from": payload.get("ingress_relay_from") or [],
            }
            self.services[node.id] = svc
            return 200, {"deployed": True, "service": self._reply(svc)}
        if path.endswith("/action") or path.endswith("/action-if-current"):
            svc = self.services.get(node.id)
            if svc is None:
                return 404, {"error": "not deployed here"}
            if payload.get("if_deployment_id") not in (None, svc["deployment_id"]):
                return 409, {"error": "deployment changed"}
            if payload["action"] == "start":
                svc.update(status="running", bootstrap_pending=False)
                return 200, {"ok": True, "service": self._reply(svc)}
            if payload["action"] == "remove":
                del self.services[node.id]
                return 200, {"ok": True}
        return 200, {"ok": True}

    def _deploy(self, name: str, snaps: list[NodeSnapshot], **kwargs):
        with mock.patch.object(self.ctrl, "poll_health", return_value=snaps), mock.patch.object(
            self.ctrl.apps, "_worker_request", side_effect=self._fake_worker
        ):
            kwargs.setdefault("ingress_manager", self.ing)
            kwargs.setdefault("start_ingress_listener", False)
            return self.ctrl.apps.deploy(name, config_path=self.cfg_path, **kwargs)

    def _deploy_payloads(self) -> list[dict]:
        return [c[3] for c in self.calls if c[2] == "/services/deploy"]

    def test_deploy_sends_allowlist_and_relay_and_creates_a_guarded_route(self) -> None:
        res = self._deploy("guarded-svc", [self._snap("dock"), self._snap("deb")], allow_from=["192.168.1.20", "192.168.1.0/24"])
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["node_id"], "dock")
        payload = self._deploy_payloads()[-1]
        self.assertEqual(payload["ports"][0]["allow_from"], ["192.168.1.20", "192.168.1.0/24"])
        self.assertIn("192.168.1.10", payload["ingress_relay_from"])  # The Master relays ingress traffic
        self.assertTrue(all(not a.startswith("127.") for a in payload["ingress_relay_from"]))
        route = self.ctrl.config.ingress_routes[0]
        self.assertEqual((route.listen_port, route.target_node, route.allow_from), (10200, "dock", ["192.168.1.20", "192.168.1.0/24"]))
        self.assertEqual(res["port_guards"][0]["port"], 10200)
        state = self.ctrl.apps.load_apps_state(config_path=self.cfg_path)
        self.assertEqual(state["guarded-svc"]["ports"][0]["allow_from"], ["192.168.1.20", "192.168.1.0/24"])

    def test_worker_caveats_reach_the_deploy_result(self) -> None:
        self.guard_warnings = ["Docker 27.5 is older than 28.0: ..."]
        res = self._deploy("guarded-svc", [self._snap("dock")], allow_from=["192.168.1.20"])
        self.assertTrue(res["ok"], res)
        self.assertIn("Docker 27.5 is older than 28.0: ...", res["warnings"])

    def test_no_expose_admits_no_master_relay(self) -> None:
        res = self._deploy("guarded-svc", [self._snap("dock")], allow_from=["192.168.1.20"], expose=False, ingress_manager=None)
        self.assertTrue(res["ok"], res)
        self.assertEqual(self._deploy_payloads()[-1]["ingress_relay_from"], [])
        self.assertEqual(self.ctrl.config.ingress_routes, [])

    def test_placement_refuses_what_cannot_enforce(self) -> None:
        with self.assertRaisesRegex(ValueError, "dock: its PhoneCluster version cannot enforce allow_from"):
            self._deploy("guarded-svc", [self._snap("dock", features=False)], allow_from=["192.168.1.20"])
        with self.assertRaisesRegex(ValueError, "deb: tier2_debian cannot enforce allow_from"):
            self._deploy("guarded-svc", [self._snap("deb", docker=False)], allow_from=["192.168.1.20"])
        with self.assertRaisesRegex(ValueError, "dock: tier2_debian cannot enforce allow_from"):
            # A Tier 3 phone without Docker falls back to the Debian adapter, which cannot enforce it.
            self._deploy("guarded-svc", [self._snap("dock", docker=False)], allow_from=["192.168.1.20"])
        with self.assertRaisesRegex(ValueError, "enforced only on Tier 3"):
            self._deploy("guarded-svc", [self._snap("deb")], allow_from=["192.168.1.20"], target_tier=2)
        with self.assertRaisesRegex(ValueError, "no tier3_docker adapter"):
            self._deploy("plain-proc", [self._snap("dock")], allow_from=["192.168.1.20"])
        with self.assertRaisesRegex(ValueError, "network_mode 'host'"):
            self._deploy("hostnet-svc", [self._snap("dock")], allow_from=["192.168.1.20"])
        with self.assertRaisesRegex(ValueError, "publishes no ports"):
            self._deploy("quiet-svc", [self._snap("dock")], allow_from=["192.168.1.20"])
        with self.assertRaisesRegex(ValueError, "host names are not accepted"):
            self._deploy("guarded-svc", [self._snap("dock")], allow_from=["ha.local"])
        self.assertEqual(self._deploy_payloads(), [])
        # Without allow_from the same Tier 2 phone is still a valid home for the app.
        profile = self.ctrl.apps.catalog.get_profile("guarded-svc")
        snap, adapter, _reason = select_node_for_app(profile, [self._snap("deb", docker=False)], self.cfg)
        self.assertEqual((snap.node.id, adapter), ("deb", "tier2_debian"))

    def test_unconfirmed_guard_removes_the_service(self) -> None:
        self.confirm_guards = False  # e.g. a worker that ignored the field
        res = self._deploy("guarded-svc", [self._snap("dock")], allow_from=["192.168.1.20"])
        self.assertFalse(res["ok"])
        self.assertIn("did not confirm allow_from enforcement for tcp:10200", res["error"])
        removals = [c for c in self.calls if c[2] == "/services/guarded-svc/action" and c[3]["action"] == "remove"]
        self.assertEqual([c[0] for c in removals], ["dock"])
        # Plain /action (an old worker has no action-if-current), scoped to the instance just started.
        self.assertTrue(removals[0][3]["if_deployment_id"].startswith("dep"))
        self.assertNotIn("dock", self.services)
        self.assertEqual(self.ctrl.config.ingress_routes, [])

    def test_stack_checks_every_service_before_deploying_any(self) -> None:
        with self.assertRaisesRegex(ValueError, "'plain-proc' cannot use allow_from"):
            self._deploy("mixed-stack", [self._snap("dock")], allow_from=["192.168.1.20"])
        self.assertEqual(self._deploy_payloads(), [])

        res = self._deploy("good-stack", [self._snap("dock")], allow_from=["192.168.1.20"])
        self.assertTrue(res["ok"], res)
        payloads = {p["name"]: p for p in self._deploy_payloads()}
        self.assertEqual(payloads["guarded-svc"]["ports"][0]["allow_from"], ["192.168.1.20"])
        self.assertEqual(payloads["quiet-svc"]["ports"], [])
        self.assertNotIn("ingress_relay_from", payloads["quiet-svc"])

    def test_routes_that_would_bypass_the_guard_are_removed_or_reported(self) -> None:
        self.ctrl.config.ingress_routes = [
            IngressRouteConfig(listen_port=10250, target_node="dock", target_port=10200, app_name="guarded-svc"),
            IngressRouteConfig(listen_port=10251, target_node="dock", target_port=10200, app_name="other"),
            IngressRouteConfig(listen_port=10252, target_node="dock", target_port=10200, allow_from=["192.168.1.20"]),
        ]
        res = self._deploy("guarded-svc", [self._snap("dock")], allow_from=["192.168.1.20"])
        self.assertTrue(res["ok"], res)
        listen_ports = sorted(r.listen_port for r in self.ctrl.config.ingress_routes)
        self.assertEqual(listen_ports, [10200, 10251, 10252])  # Stale open route of the same app removed
        joined = " ".join(res["warnings"])
        self.assertIn("Removed ingress route TCP:10250", joined)
        self.assertIn("TCP:10251 -> dock:10200 (app 'other') admits any", joined)
        self.assertNotIn("10252", joined)  # Same allowlist: nothing to report

    def _move(self, snaps: list[NodeSnapshot], **kwargs):
        apps_module = sys.modules["phonecluster.apps"]
        with mock.patch.object(self.ctrl, "poll_health", return_value=snaps), mock.patch.object(
            self.ctrl.apps, "_worker_request", side_effect=self._fake_worker
        ), mock.patch.object(self.ctrl, "probe_tcp_endpoint", return_value={"reachable": True}), mock.patch.object(
            apps_module, "_MOVE_READY_TIMEOUT", 0.0
        ):
            return self.ctrl.apps.move_app(
                "guarded-svc", config_path=self.cfg_path, ingress_manager=self.ing, save_config_fn=lambda: None, **kwargs
            )

    def test_move_keeps_the_recorded_allowlist(self) -> None:
        res = self._deploy("guarded-svc", [self._snap("dock")], allow_from=["192.168.1.20"])
        self.assertTrue(res["ok"], res)
        self.calls.clear()

        moved = self._move([self._snap("dock"), self._snap("dock2"), self._snap("deb", docker=False)])
        # No ingress listener runs in this test, so the move waits for the operator to check the route.
        self.assertEqual((moved["to_node"], moved["phase"], moved["ports_to_verify"]), ("dock2", "awaiting_ingress", [10200]))
        staged = next(c[3] for c in self.calls if c[2] == "/services/deploy-new")
        self.assertEqual(staged["ports"][0]["allow_from"], ["192.168.1.20"])
        # The copy admits the Master, whose ingress route is switched to it at --finish.
        self.assertIn("192.168.1.10", staged["ingress_relay_from"])
        route = self.ctrl.config.ingress_routes[0]
        self.assertEqual((route.target_node, route.allow_from), ("dock2", ["192.168.1.20"]))
        record = self.ctrl.apps.load_apps_state(config_path=self.cfg_path)["guarded-svc"]
        self.assertEqual((record["node_id"], record["ports"][0]["allow_from"]), ("dock2", ["192.168.1.20"]))
        with mock.patch.object(self.ctrl.apps, "_worker_request", side_effect=self._fake_worker):
            cleanup = self.ctrl.apps.service_action(
                "guarded-svc", "remove", node_id="dock", config_path=self.cfg_path, ingress_manager=self.ing
            )
        self.assertTrue(cleanup["ok"], cleanup)
        self.assertEqual(sorted(self.services), ["dock2"])
        self.assertEqual(self.ctrl.config.ingress_routes[0].allow_from, ["192.168.1.20"])

    def test_move_refuses_a_destination_that_cannot_enforce(self) -> None:
        self.assertTrue(self._deploy("guarded-svc", [self._snap("dock")], allow_from=["192.168.1.20"])["ok"])
        # Only a Tier 2 phone is left: the move is refused instead of dropping the allowlist.
        with self.assertRaisesRegex(ValueError, "cannot enforce allow_from"):
            self._move([self._snap("dock"), self._snap("deb", docker=False)])

    def test_move_stops_before_switching_routes_when_the_copy_is_unguarded(self) -> None:
        self.assertTrue(self._deploy("guarded-svc", [self._snap("dock")], allow_from=["192.168.1.20"])["ok"])
        self.confirm_guards = False  # The destination worker starts the copy without a guard
        moved = self._move([self._snap("dock"), self._snap("dock2")])
        self.assertFalse(moved["ok"])
        self.assertEqual(moved["phase"], "readiness", moved)
        self.assertIn("did not confirm allow_from enforcement for tcp:10200", moved["error"])
        # Routes, record and source are untouched: the source keeps serving behind its allowlist.
        self.assertEqual(self.ctrl.config.ingress_routes[0].target_node, "dock")
        self.assertIn("dock", self.services)
        record = self.ctrl.apps.load_apps_state(config_path=self.cfg_path)["guarded-svc"]
        self.assertEqual((record["node_id"], record["pending_move"]["to_node"]), ("dock", "dock2"))


# ---------------------------------------------------------------------------
# CLI and cluster-stack sync
# ---------------------------------------------------------------------------

class TestCliAndStackSync(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.cfg_path = self.root / "cluster.json"
        save_config(
            ClusterConfig(
                cluster_name="cli-af",
                auth_token="tok-allow-from-cli-1234567890",
                nodes=[
                    NodeConfig(id="master", host="192.168.1.10", role="master"),
                    NodeConfig(id="dock", host="192.168.1.30", role="worker", tier=3),
                ],
            ),
            self.cfg_path,
        )

    def tearDown(self) -> None:
        self._td.cleanup()

    def _cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli_main(["--config", str(self.cfg_path), *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_expose_and_ingress_list(self) -> None:
        rc, out, err = self._cli("expose", "10200", "dock:10200", "--app", "wyoming-piper", "--allow-from", "192.168.1.20,192.168.1.0/24")
        self.assertEqual(rc, 0, err)
        self.assertIn("allowed sources: 192.168.1.20, 192.168.1.0/24", out)
        self.assertEqual(load_config(self.cfg_path).ingress_routes[0].allow_from, ["192.168.1.20", "192.168.1.0/24"])

        rc, out, _err = self._cli("ingress", "list")
        self.assertEqual(rc, 0)
        self.assertIn("ALLOW FROM", out)
        self.assertIn("192.168.1.20, 192.168.1.0/24", out)

        rc, _out, err = self._cli("expose", "10201", "dock:10200", "--allow-from", "kitchen-pi")
        self.assertEqual(rc, 2)
        self.assertIn("host names are not accepted", err)
        self.assertEqual(len(load_config(self.cfg_path).ingress_routes), 1)

    def test_apps_deploy_rejects_a_bad_allowlist_before_contacting_workers(self) -> None:
        with mock.patch.object(AppManager, "deploy") as deploy:
            rc, _out, err = self._cli("apps", "deploy", "wyoming-piper", "--allow-from", "192.168.1.20/24")
        self.assertEqual(rc, 2)
        self.assertIn("did you mean 192.168.1.0/24", err)
        deploy.assert_not_called()

        with mock.patch.object(AppManager, "deploy", return_value={"ok": True, "type": "app", "name": "wyoming-piper", "node_id": "dock", "adapter": "tier3_docker"}) as deploy:
            rc, _out, err = self._cli("apps", "deploy", "wyoming-piper", "--allow-from", "192.168.1.20", "--allow-from", "10.8.0.0/24")
        self.assertEqual(rc, 0, err)
        self.assertEqual(deploy.call_args.kwargs["allow_from"], ["192.168.1.20", "10.8.0.0/24"])

    def test_ps_allow_from_cell(self) -> None:
        self.assertEqual(_fmt_service_allow_from({"ports": [{"proto": "tcp", "internal": 80}]}), "any")
        self.assertEqual(
            _fmt_service_allow_from(
                {"ports": [{"proto": "tcp", "internal": 10200, "expose": 10200, "allow_from": ["192.168.1.20"]}], "ingress_relay_from": ["192.168.1.10"]}
            ),
            "192.168.1.20 +Master relay",
        )
        self.assertEqual(
            _fmt_service_allow_from(
                {"ports": [{"proto": "tcp", "internal": 1, "allow_from": ["10.0.0.0/8"]}, {"proto": "udp", "internal": 2}]}
            ),
            "tcp:1=10.0.0.0/8; udp:2=any",
        )

    def test_stack_export_plan_and_apply_keep_allowlists(self) -> None:
        cfg = load_config(self.cfg_path)
        listen = _free_port()
        cfg.ingress_routes = [
            IngressRouteConfig(
                listen_port=listen, target_node="dock", target_port=10200, bind_host="127.0.0.1",
                app_name="wyoming-piper", max_connections=7, allow_from=["192.168.1.20"],
            )
        ]
        ctrl = MasterController(cfg)
        guarded_ports = [{"proto": "tcp", "internal": 10200, "expose": 10200, "allow_from": ["192.168.1.20"]}]
        ctrl.apps._record_app_state(
            "wyoming-piper", node_id="dock", adapter="tier3_docker", tier=3, env_overrides={}, expose=True,
            ports=guarded_ports, config_path=self.cfg_path,
        )
        live = [{"name": "wyoming-piper", "node_id": "dock", "status": "running"}]

        doc = export_cluster_stack(ctrl, config_path=self.cfg_path, live_svcs=live)
        self.assertEqual(doc["ingress_routes"][0]["allow_from"], ["192.168.1.20"])
        self.assertEqual(doc["apps"][0]["ports"][0]["allow_from"], ["192.168.1.20"])
        self.assertEqual(validate_stack_document(doc)["apps"][0]["ports"], guarded_ports)
        plan = plan_cluster_stack(ctrl, doc, config_path=self.cfg_path, live_svcs=live)
        self.assertTrue(plan["in_sync"], plan)

        # An export from before allow_from existed carries no allowlist: live ones are left alone.
        legacy = json.loads(json.dumps(doc))
        del legacy["ingress_routes"][0]["allow_from"]
        del legacy["apps"][0]["ports"]
        self.assertTrue(plan_cluster_stack(ctrl, legacy, config_path=self.cfg_path, live_svcs=live)["in_sync"])

        changed = json.loads(json.dumps(doc))
        changed["ingress_routes"][0]["allow_from"] = ["192.168.1.21"]
        changed["apps"][0]["ports"][0]["allow_from"] = ["192.168.1.21"]
        plan = plan_cluster_stack(ctrl, changed, config_path=self.cfg_path, live_svcs=live)
        self.assertEqual(plan["apps"][0]["action"], "update")
        self.assertTrue(plan["apps"][0]["redeploy"])
        self.assertEqual(plan["ingress_routes"][0]["action"], "update")

        mgr = IngressManager(ctrl)
        try:
            with mock.patch.object(ctrl.apps, "list_deployed", return_value=live), mock.patch.object(
                ctrl.apps, "deploy", return_value={"ok": True, "node_id": "dock"}
            ) as deploy:
                res = apply_cluster_stack(ctrl, changed, config_path=self.cfg_path, ingress_manager=mgr)
            self.assertEqual(res.get("errors") or [], [], res)
            kwargs = deploy.call_args.kwargs
            self.assertEqual(kwargs["target_node"], "dock")
            self.assertEqual(kwargs["ports_override"][0]["allow_from"], ["192.168.1.21"])
            route = ctrl.config.ingress_routes[0]
            self.assertEqual(route.allow_from, ["192.168.1.21"])
            self.assertEqual((route.bind_host, route.max_connections), ("127.0.0.1", 7))  # Other fields kept
        finally:
            mgr.stop_all()


if __name__ == "__main__":
    unittest.main()
