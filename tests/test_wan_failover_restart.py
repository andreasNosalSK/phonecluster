"""Cellular failover: the owner's Network Guard settings survive restarts, reloads and edits during it."""

from __future__ import annotations

import json
import socket
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import wan_failover as mod
from phonecluster.config import ClusterConfig, GatewayConfig, NodeConfig

OWN = {"enabled": False, "mode": "monitor", "allowed_domains": ["example.org"], "allowed_ports": [80, 443, 8080]}
UP, DOWN = (lambda _t, _s: True), (lambda _t, _s: False)


class RestartTests(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.home = Path(td.name)
        self.path = self.home / ".phonecluster" / mod.STATE_FILENAME
        patcher = mock.patch.object(Path, "home", return_value=self.home)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.calls: list[str] = []
        self.answer = {"ok": True}
        self.now = 1000.0

    def _config(self, **gateway) -> ClusterConfig:
        cfg = ClusterConfig(cluster_name="t", auth_token="t" * 40, nodes=[
            NodeConfig(id="master", host="127.0.0.1", role="master"),
            NodeConfig(id="sim", host="10.77.1.2", usb_host="10.77.1.2", tags=["usb-mode:rndis"]),
        ], gateway=GatewayConfig.from_dict({**OWN, **gateway}))
        cfg.wan_failover = {"enabled": True, "sim_node_id": "sim"}
        return cfg

    def _call(self, _path: str, payload: dict, _timeout: float) -> dict:
        self.calls.append(payload["action"])
        return self.answer

    def _start(self, cfg: ClusterConfig, *, daemon: bool = True) -> mod.WanFailoverController:
        """A Master process that starts with `cfg`."""
        controller = SimpleNamespace(config=cfg, config_lock=threading.RLock(), alerts=None, reliability_daemon=daemon)
        return mod.WanFailoverController(controller, socket_call_fn=self._call)

    def _ticks(self, wan: mod.WanFailoverController, probe, count: int = 3, **kw) -> dict:
        for _ in range(count):
            self.now += 10.0
            out = wan.tick(probe_fn=probe, now=self.now, **kw)
        return out

    @staticmethod
    def _saved(cfg: ClusterConfig) -> ClusterConfig:
        """What the next start reads after the running Master saved its config."""
        return ClusterConfig.from_dict(json.loads(json.dumps(cfg.to_dict())))

    def _assert_own(self, cfg: ClusterConfig, **changed) -> None:
        for name, value in {**OWN, "blocked_domains": [], **changed}.items():
            self.assertEqual(getattr(cfg.gateway, name), value, name)

    def test_own_settings_come_back_after_a_restart_in_a_failover(self) -> None:
        for saved_meanwhile in (True, False):
            with self.subTest(saved_meanwhile=saved_meanwhile):
                cfg = self._config()
                self.assertEqual(self._ticks(self._start(cfg), DOWN)["state"], "cellular_failover")
                self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
                cfg = self._saved(cfg) if saved_meanwhile else self._config()
                self.calls.clear()
                wan = self._start(cfg)
                self.assertEqual(self._ticks(wan, DOWN, 2)["state"], "cellular_failover")
                self.assertEqual(self.calls, ["wan_route_enable"])  # a reboot had removed the route
                self.assertTrue(wan.is_auto_update_blocked())
                self.assertEqual(cfg.gateway.mode, "allowlist")
                self.assertIn("ghcr.io", cfg.gateway.blocked_domains)
                self.assertEqual(self._ticks(wan, UP)["state"], "primary")
                self._assert_own(cfg)

    def test_own_settings_come_back_when_the_config_was_not_saved_after_the_failover(self) -> None:
        cfg = self._config()
        wan = self._start(cfg)
        self._ticks(wan, DOWN)
        on_disk = self._saved(cfg)
        self._ticks(wan, UP)
        self._ticks(self._start(on_disk), UP, 1)
        self._assert_own(on_disk)
        changed = self._config(enabled=True, mode="block_all")  # the owner's later choice is left alone
        self._ticks(self._start(changed), UP, 1)
        self._assert_own(changed, enabled=True, mode="block_all")

    def test_the_used_data_is_not_forgotten(self) -> None:
        cfg = self._config()
        cfg.wan_failover["data_cap_mb"] = 1
        wan = self._start(cfg)
        self._ticks(wan, DOWN)
        busy = [SimpleNamespace(node=cfg.nodes[1], health={"net_rx_kbps": 100.0, "net_tx_kbps": 0.0})]
        self.assertEqual(self._ticks(wan, DOWN, 1, snapshots=busy)["cellular_bytes_used"], 1024000)
        cfg = self._saved(cfg)
        self.assertEqual(self._ticks(self._start(cfg), DOWN, 1)["cellular_bytes_used"], 1024000)

    def test_a_clock_that_is_set_does_not_use_up_the_data(self) -> None:
        cfg = self._config()
        wan = self._start(cfg)
        self._ticks(wan, DOWN)
        idle = [SimpleNamespace(node=cfg.nodes[1], health={"net_rx_kbps": 1.0, "net_tx_kbps": 0.0})]
        self.now += 20 * 365 * 86400.0
        self.assertEqual(self._ticks(wan, DOWN, 1, snapshots=idle)["state"], "cellular_failover")

    def test_a_reload_during_the_failover_keeps_the_policy_and_the_newer_settings(self) -> None:
        wan = self._start(self._config())
        self._ticks(wan, DOWN)
        cfg = wan.controller.config = self._config(allowed_domains=["new.example.org"])
        self._ticks(wan, DOWN, 1)
        self.assertIn("ghcr.io", cfg.gateway.blocked_domains)
        self._ticks(wan, UP)
        self._assert_own(cfg, allowed_domains=["new.example.org"])

    def test_an_edit_in_the_dashboard_during_the_failover_counts_and_stays(self) -> None:
        cfg = self._config()
        wan = self._start(cfg)
        self._ticks(wan, DOWN)
        cfg.gateway = GatewayConfig.from_dict({**cfg.gateway.__dict__, "allowed_ports": [443, 8443]})
        self._ticks(wan, DOWN, 1)
        self.assertEqual((cfg.gateway.allowed_ports, cfg.gateway.mode), ([443, 8443], "allowlist"))
        self._ticks(wan, UP)
        self._assert_own(cfg, allowed_ports=[443, 8443])

    def test_switching_the_feature_off_ends_the_failover(self) -> None:
        cfg = self._config()
        wan = self._start(cfg)
        self._ticks(wan, DOWN)
        cfg.wan_failover["enabled"] = False
        self.assertEqual(self._ticks(wan, DOWN, 1)["state"], "primary")
        self.assertFalse(wan.is_auto_update_blocked())
        self._assert_own(cfg)

    def test_the_master_still_looks_after_a_failover_when_the_feature_is_switched_off(self) -> None:
        cfg = self._config()
        self._ticks(self._start(cfg), DOWN)
        cfg.wan_failover["enabled"] = False
        wan = self._start(cfg)  # also after a restart
        self.assertTrue(wan.anything_to_do())
        self._ticks(wan, DOWN, 1)
        self.assertFalse(wan.anything_to_do())
        self.assertEqual(self.calls[-1], "wan_route_disable")
        self._assert_own(cfg)

    def test_an_unplugged_phone_does_not_keep_the_failover_active(self) -> None:
        for error in ("RTNETLINK answers: No such process", 'Cannot find device "pcusb1"'):
            with self.subTest(error):
                cfg = self._config()
                wan = self._start(cfg)
                self.answer = {"ok": True}
                self._ticks(wan, DOWN)
                self.answer = {"ok": False, "error": f"ip route del default failed: {error}"}
                self.assertEqual(self._ticks(wan, UP)["state"], "primary")
                self._assert_own(cfg)

    def test_a_damaged_state_file_is_ignored(self) -> None:
        self.path.parent.mkdir()
        for text in ("", "{", "[]", '{"state": "x"}', '{"state": "cellular_failover", "saved_gateway": {"mode": 1}}',
                     '{"state": "cellular_failover", "applied_settings": [1]}', "[" * 100000):
            with self.subTest(text[:40]):
                self.path.write_text(text, encoding="utf-8")
                cfg = self._config()
                self.assertEqual(self._ticks(self._start(cfg), UP, 1)["state"], "primary")
                self._assert_own(cfg)

    def test_a_pc_command_neither_reads_nor_writes_the_state(self) -> None:
        self._ticks(self._start(self._config(), daemon=False), DOWN)
        self.assertFalse(self.path.exists())
        self._ticks(self._start(self._config()), DOWN)
        self.assertEqual(self._ticks(self._start(self._config(), daemon=False), UP, 1)["state"], "primary")

    def test_an_answer_over_the_sim_phone_is_not_the_normal_internet(self) -> None:
        wan = self._start(self._config())
        with socket.create_server(("127.0.0.1", 0)) as server:
            target = f"127.0.0.1:{server.getsockname()[1]}"
            self.assertTrue(wan._probe_fn(target, 5.0))
            with mock.patch.object(mod, "node_usb_subnet_info", return_value=("127.0", 0, "127.0.0.1", "127.0.0.2")):
                self.assertFalse(wan._probe_fn(target, 5.0))


if __name__ == "__main__":
    unittest.main()
