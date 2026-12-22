"""Bugs found by installing a fresh cluster from GitHub and walking through docs/FIELD_TEST.md."""

from __future__ import annotations

import socket
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import telemetry
from phonecluster.apps import select_node_for_app
from phonecluster.battery_guard import BatteryHealthGuard
from phonecluster.config import ClusterConfig, IngressRouteConfig, NodeConfig, load_config, save_config
from phonecluster.dashboard import DashboardHTTPServer
from phonecluster.ingress import IngressManager
from phonecluster.master import MasterController
from phonecluster.selftest import not_ready_fix

TOKEN = "field-trial-token-0123456789"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _Hello:
    """Answers every connection with its own name, then closes."""

    def __init__(self, name: bytes) -> None:
        self._name = name
        self._sock = socket.create_server(("127.0.0.1", 0))
        self.port = int(self._sock.getsockname()[1])
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            with conn:
                conn.sendall(self._name)

    def close(self) -> None:
        self._sock.close()


def _ask(port: int) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.settimeout(3)
        return s.recv(64)


def _config(routes: list[IngressRouteConfig] | None = None) -> ClusterConfig:
    return ClusterConfig(
        cluster_name="field-trial",
        auth_token=TOKEN,
        nodes=[
            NodeConfig(id="node0", host="127.0.0.1", role="master", worker_port=19879, auth_token=TOKEN),
            NodeConfig(id="node1", host="127.0.0.1", tier=1, worker_port=19880, auth_token=TOKEN + "1"),
            NodeConfig(id="node2", host="127.0.0.1", worker_port=19881, auth_token=TOKEN + "2"),
        ],
        ingress_routes=list(routes or []),
    )


class RunningDashboardFollowsCliRoutes(unittest.TestCase):
    """`pc apps deploy/remove` and `pc failover restore` edit cluster.json from another process."""

    def setUp(self) -> None:
        self.one, self.two = _Hello(b"one"), _Hello(b"two")
        self.addCleanup(self.one.close)
        self.addCleanup(self.two.close)
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.path = Path(td.name) / "cluster.json"
        save_config(_config(), self.path)
        self.port = _free_port()
        self.route = IngressRouteConfig(listen_port=self.port, target_node="node1", target_port=self.one.port,
                                        bind_host="127.0.0.1", app_name="demo")

    def _dashboard(self, **kw) -> DashboardHTTPServer:
        srv = DashboardHTTPServer(("127.0.0.1", 0), MasterController(load_config(self.path)), config_path=self.path,
                                  enable_usb_watchdog=False, enable_transport_prober=False, enable_alerts=False, **kw)
        self.addCleanup(srv.server_close)
        return srv

    def _cli_writes(self, *routes: IngressRouteConfig) -> None:
        cfg = load_config(self.path)
        cfg.ingress_routes = list(routes)
        save_config(cfg, self.path)

    def test_deploy_move_and_remove_reach_the_open_ports(self) -> None:
        srv = self._dashboard()
        self._cli_writes(self.route)
        self.assertTrue(srv.maybe_reload_config())
        self.assertEqual(_ask(self.port), b"one")

        proxy = srv.ingress_manager._proxies[("tcp", self.port)]
        self._cli_writes(replace(self.route, target_node="node2", target_port=self.two.port))
        self.assertTrue(srv.maybe_reload_config())
        self.assertEqual(_ask(self.port), b"two")
        self.assertIs(srv.ingress_manager._proxies[("tcp", self.port)], proxy, "a move must not drop the listener")

        self._cli_writes()
        self.assertTrue(srv.maybe_reload_config())
        with self.assertRaises(OSError):
            _ask(self.port)

    def test_dashboard_without_ingress_opens_nothing(self) -> None:
        srv = self._dashboard(enable_ingress=False)
        self._cli_writes(self.route)
        self.assertTrue(srv.maybe_reload_config())
        with self.assertRaises(OSError):
            _ask(self.port)

    def test_new_allowlist_takes_effect_and_disabled_or_unsafe_routes_close(self) -> None:
        ctrl = SimpleNamespace(config=_config([self.route]), config_lock=threading.RLock())
        mgr = IngressManager(ctrl)
        self.addCleanup(mgr.stop_all)
        mgr.sync_with_config()
        self.assertEqual(_ask(self.port), b"one")

        ctrl.config.ingress_routes = [replace(self.route, allow_from=["192.0.2.7"])]
        mgr.sync_with_config()
        self.assertNotEqual(self._try(self.port), b"one")

        # node1's own worker port is a control port: the route must stop, not keep its old target.
        for bad in (replace(self.route, enabled=False), replace(self.route, target_port=19880)):
            ctrl.config.ingress_routes = [self.route]
            mgr.sync_with_config()
            self.assertEqual(_ask(self.port), b"one")
            ctrl.config.ingress_routes = [bad]
            mgr.sync_with_config()
            self.assertEqual(mgr._proxies, {})

    def test_removed_hostname_is_no_longer_served(self) -> None:
        ctrl = SimpleNamespace(config=_config(), config_lock=threading.RLock())
        mgr = IngressManager(ctrl)
        mgr._hostname_router = router = mock.Mock()
        router.hostnames.return_value = ["gone.home.arpa", "kept.home.arpa"]
        ctrl.config.hostname_routes = [{"hostname": "kept.home.arpa"}]
        with mock.patch.object(mgr, "_start_hostname_listener_if_ready") as refresh:
            mgr.sync_with_config()
        router.unregister_route.assert_called_once_with("gone.home.arpa")
        refresh.assert_called_once_with()

    @staticmethod
    def _try(port: int) -> bytes:
        try:
            return _ask(port)
        except OSError:
            return b""


class ChipTemperatureIsNotBatteryTemperature(unittest.TestCase):
    def _health(self, *, battery_temp: str | None) -> dict:
        with tempfile.TemporaryDirectory() as td:
            bat = Path(td, "power", "BAT0")
            zone = Path(td, "thermal", "thermal_zone0")
            bat.mkdir(parents=True)
            zone.mkdir(parents=True)
            for name, value in {"type": "Battery", "capacity": "50", "status": "Charging"}.items():
                (bat / name).write_text(value)
            if battery_temp:
                (bat / "temp").write_text(battery_temp)
            (zone / "type").write_text("cpu-thermal")
            (zone / "temp").write_text("54000")
            by_power, by_thermal = telemetry.read_battery_via_sysfs, telemetry.read_thermal_zone_temp
            with mock.patch.object(telemetry, "read_battery_via_termux", return_value=None), \
                    mock.patch.object(telemetry, "read_battery_via_sysfs", lambda: by_power(Path(td, "power"))), \
                    mock.patch.object(telemetry, "read_thermal_zone_temp", lambda: by_thermal(Path(td, "thermal"))):
                info = telemetry.read_battery_info()
        return {"has_battery": True, "battery_pct": info.percentage, "temp_c": info.temperature_c,
                "battery_status": info.status, "battery_details": info.to_details_dict()}

    def _codes(self, health: dict) -> list[str]:
        found = BatteryHealthGuard(SimpleNamespace()).evaluate_node_health("node1", health)["findings"]
        return [f["code"] for f in found]

    def test_hot_cpu_does_not_cordon_a_charging_phone(self) -> None:
        health = self._health(battery_temp=None)
        self.assertEqual(health["temp_c"], 54.0, "the thermal limit still sees the chip temperature")
        self.assertNotIn("charging_overtemp", self._codes(health))

    def test_hot_battery_still_does(self) -> None:
        health = self._health(battery_temp="460")
        self.assertEqual(health["temp_c"], 46.0)
        self.assertIn("charging_overtemp", self._codes(health))

    def test_worker_that_does_not_name_the_sensor_is_still_guarded(self) -> None:
        self.assertIn("charging_overtemp", self._codes({"temp_c": 46.0, "battery_status": "CHARGING"}))

    def test_unreadable_battery_folder_does_not_stop_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            Path(td, "AC").mkdir()
            with mock.patch.object(Path, "is_dir", side_effect=PermissionError(13, "Permission denied")):
                self.assertIsNone(telemetry.read_battery_via_sysfs(Path(td)))
                self.assertIsNone(telemetry.read_thermal_zone_temp(Path(td)))


class Messages(unittest.TestCase):
    def test_cordon_hint_names_the_command_that_clears_it(self) -> None:
        fix = not_ready_fix("node1", ["node1: cordoned (Auto-cordon: Battery charging over-temperature on node1)"])
        self.assertIn("pc node uncordon node1", fix)
        self.assertIn("over-temperature", fix)
        self.assertIn("too hot", not_ready_fix("node1", ["overheated (41.0C >= 40.0C)"]))

    def test_placement_does_not_invent_a_temperature(self) -> None:
        cfg = _config()
        profile = {"name": "demo", "adapters": {"tier1_termux": {"command": "true"}}, "preferred_tiers": [1],
                   "min_ram_mb": 0}
        for temp, expected in ((None, "no temperature sensor"), (30.0, "30.0C (headroom")):
            snap = SimpleNamespace(node=cfg.nodes[1], online=True, error="",
                                   health={"mem_available_mb": 4000, "temp_c": temp, "ready_for_jobs": True})
            with self.subTest(temp=temp):
                self.assertIn(expected, select_node_for_app(profile, [snap], cfg)[2])


if __name__ == "__main__":
    unittest.main()
