"""Offline-safe unit tests for PhoneCluster Wave 1 phone-native modules.

Covers:
- `phonecluster.ups_guard`: ClusterUpsGuard & WorkerAutonomousPowerGuard
- `phonecluster.charge_loop`: ChargeLoopController, smart-plug LAN-SSRF guard & uhubctl_socket
- `phonecluster.wan_failover`: WanFailoverController, anti-flap, data cap, socket delegation & netguard
- `phonecluster.phone_sensors` + `scripts/sensors/`: camera, IMU, OLED bridges & POSIX/AST checks
- `phonecluster.adb_rndis_hook`: update.lock interlock, serial validation, rate limits & shell=False ADB

Zero network access, zero hardware requirements, Python 3.9+ stdlib only.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from phonecluster.adb_rndis_hook import AdbRndisRecoveryHook
from phonecluster.charge_loop import (
    ChargeLoopConfig,
    ChargeLoopController,
    build_smart_plug_request,
    validate_smart_plug_url,
)
from phonecluster.config import (
    ClusterConfig,
    DEFAULT_USB_RECOVER_SOCKET,
    GatewayConfig,
    NodeConfig,
)
from phonecluster.master import NodeSnapshot
from phonecluster.phone_sensors import (
    PhoneSensorManager,
    SensorBridgeConfig,
    build_sensor_command,
    build_worker_service_payload,
    check_node_sensor_compatibility,
    validate_sensor_kind,
    validate_sensor_target_url,
)
from phonecluster.state_vault import update_operation_lock
from phonecluster.ups_guard import (
    ClusterUpsGuard,
    UpsGuardConfig,
    WorkerAutonomousPowerGuard,
)
from phonecluster.wan_failover import (
    WanFailoverConfig,
    WanFailoverController,
    build_cellular_netguard_policy,
    generate_wan_failover_setup_script,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_SENSORS_DIR = REPO_ROOT / "scripts" / "sensors"


class _FakeAlerts:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def dispatch(
        self,
        event_key: str,
        title: str,
        message: str,
        *,
        severity: str = "warning",
        node_id: str = "",
        metadata: dict[str, Any] | None = None,
        bypass_cooldown: bool = False,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        rec = {
            "event_key": event_key,
            "title": title,
            "message": message,
            "severity": severity,
            "node_id": node_id,
            "metadata": dict(metadata or {}),
            "bypass_cooldown": bypass_cooldown,
        }
        self.events.append(rec)
        return {"dispatched": True}


class _FakeTransport:
    def __init__(self) -> None:
        self.overrides: list[tuple[str, str]] = []

    def set_plane_override(self, node_id: str, plane: str) -> None:
        self.overrides.append((node_id, plane))


def _make_controller(nodes: list[NodeConfig] | None = None) -> SimpleNamespace:
    all_nodes = nodes or [
        NodeConfig(id="master", host="192.168.1.10", role="master", tags=["sbc"]),
        NodeConfig(
            id="phone-1",
            host="10.77.1.2",
            usb_host="10.77.1.2",
            wifi_host="192.168.1.201",
            usb_serial="SERPHONE001",
            usb_iface="pcusb1",
            tags=["usb-hub", "usb-mode:rndis"],
        ),
        NodeConfig(
            id="phone-2",
            host="10.77.2.2",
            usb_host="10.77.2.2",
            wifi_host="192.168.1.202",
            usb_serial="SERPHONE002",
            usb_iface="pcusb2",
            tags=["usb-hub", "usb-mode:rndis"],
        ),
    ]
    cfg = ClusterConfig(
        cluster_name="test-cluster",
        auth_token="test-token-123456",
        nodes=all_nodes,
        gateway=GatewayConfig(enabled=True, mode="allowlist"),
    )
    return SimpleNamespace(
        config=cfg,
        config_lock=threading.RLock(),
        alerts=_FakeAlerts(),
        transport=_FakeTransport(),
        apps=None,
    )


def _snap(
    node: NodeConfig,
    *,
    battery_pct: int | None = 80,
    battery_status: str = "CHARGING",
    arch: str = "aarch64",
    online: bool = True,
    extra: dict[str, Any] | None = None,
) -> NodeSnapshot:
    health: dict[str, Any] = {
        "node_id": node.id,
        "arch": arch,
        "battery_pct": battery_pct,
        "battery_status": battery_status,
        "battery_details": {
            "status": battery_status,
            "voltage_mv": 3950 if battery_pct is not None else None,
            "current_ma": -350 if battery_status == "DISCHARGING" else 500,
            "temp_c": 31.0,
            "health": "GOOD" if battery_pct is not None else "UNKNOWN",
        },
    }
    if extra:
        health.update(extra)
    return NodeSnapshot(node=node, online=online, health=health)


# ---------------------------------------------------------------------------
# 1. UPS Guard Tests
# ---------------------------------------------------------------------------

class TestUpsGuard(unittest.TestCase):
    def test_disabled_by_default_noop(self) -> None:
        ctrl = _make_controller()
        guard = ClusterUpsGuard(ctrl)
        self.assertFalse(guard.status()["enabled"])
        res = guard.tick([_snap(ctrl.config.nodes[1], battery_pct=50, battery_status="DISCHARGING")])
        self.assertFalse(res["enabled"])
        self.assertEqual(res["state"], "ac_power")
        self.assertEqual(ctrl.alerts.events, [])

    def test_ignores_batteryless_amd64_and_intentionally_off_nodes(self) -> None:
        amd64_node = NodeConfig(id="amd64-box", host="192.168.1.50", tags=["amd64"])
        sbc_node = NodeConfig(id="pi-master", host="192.168.1.10", role="master", tags=["sbc"])
        phone_off = NodeConfig(
            id="phone-off",
            host="10.77.1.2",
            usb_host="10.77.1.2",
            wifi_host="192.168.1.201",
            tags=["usb-hub"],
        )
        ctrl = _make_controller([sbc_node, amd64_node, phone_off])

        # Wire real ChargeLoopController with phone-off intentionally turned OFF
        loop_cfg = ChargeLoopConfig(
            enabled=True,
            node_plugs={"phone-off": {"type": "shelly_gen1", "url": "http://192.168.1.60", "channel": 0}},
        )
        loop = ChargeLoopController(
            ctrl,
            loop_cfg,
            http_request_fn=lambda *_args: (True, 200, "HTTP 200"),
            now_fn=lambda: 1000.0,
        )
        ctrl.charge_loop = loop
        self.assertTrue(loop.set_manual_power("phone-off", False)["ok"])
        self.assertTrue(loop.is_node_intentionally_off("phone-off"))

        ups = ClusterUpsGuard(ctrl, UpsGuardConfig(enabled=True, debounce_polls=2))
        snaps = [
            _snap(sbc_node, battery_pct=None, battery_status="UNKNOWN", arch="aarch64"),
            _snap(amd64_node, battery_pct=None, battery_status="UNKNOWN", arch="x86_64"),
            _snap(phone_off, battery_pct=55, battery_status="DISCHARGING"),
        ]
        for t in (1001.0, 1010.0, 1020.0):
            res = ups.tick(snaps, now=t)
            self.assertEqual(res["state"], "ac_power")
            self.assertEqual(res["monitored_nodes"], [])
            reasons = {item["node_id"]: item["reason"] for item in res["ignored_nodes"]}
            self.assertEqual(reasons["phone-off"], "charge_loop_intentionally_off")
            self.assertEqual(reasons["amd64-box"], "no_battery_sensor")
        self.assertEqual(ctrl.alerts.events, [])

    def test_blackout_debounce_shedding_floor_and_recovery(self) -> None:
        ctrl = _make_controller()
        phone1 = ctrl.config.get_node("phone-1")
        running_apps = [
            {"name": "homestack", "node_id": "phone-1", "status": "running", "thermal_pausable": False},
            {"name": "adguard-home", "node_id": "phone-1", "status": "running", "thermal_pausable": False},
            {"name": "vaultwarden", "node_id": "phone-1", "status": "running", "thermal_pausable": False},
            {"name": "llama-server", "node_id": "phone-1", "status": "running", "thermal_pausable": True},
            {"name": "postgres-db", "node_id": "phone-1", "status": "running", "thermal_pausable": False},
            {"name": "filebrowser", "node_id": "phone-1", "status": "running", "thermal_pausable": False},
        ]
        stopped_log: list[str] = []
        started_log: list[str] = []

        def fake_stop(app_name: str, _nid: str) -> dict[str, Any]:
            stopped_log.append(app_name)
            for svc in running_apps:
                if svc["name"] == app_name:
                    svc["status"] = "stopped"
            return {"ok": True}

        def fake_start(app_name: str, _nid: str) -> dict[str, Any]:
            started_log.append(app_name)
            for svc in running_apps:
                if svc["name"] == app_name:
                    svc["status"] = "running"
            return {"ok": True}

        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / "ups_state.json"
            cfg = UpsGuardConfig(
                enabled=True,
                debounce_polls=2,
                min_usb_nodes_for_blackout=1,
                shed_floor_pct=15,
                auto_resume_on_recovery=False,
                grace_sec=0,
                shed_start_pct=100,
            )
            ups = ClusterUpsGuard(
                ctrl,
                cfg,
                list_apps_fn=lambda: list(running_apps),
                stop_app_fn=fake_stop,
                start_app_fn=fake_start,
                state_path=state_file,
            )

            # Poll 1 discharging: debounced, no transition and NO disk write!
            r1 = ups.tick([_snap(phone1, battery_pct=65, battery_status="DISCHARGING")], now=100.0)
            self.assertEqual(r1["state"], "ac_power")
            self.assertEqual(r1["discharging_streak"], 1)
            self.assertFalse(state_file.exists())
            self.assertEqual(stopped_log, [])

            # Poll 2 discharging: enters blackout, sheds non-critical (thermal_pausable first), keeps critical alive
            r2 = ups.tick([_snap(phone1, battery_pct=64, battery_status="DISCHARGING")], now=115.0)
            self.assertEqual(r2["state"], "blackout")
            self.assertEqual(r2["transition"], "ac_power->blackout")
            self.assertTrue(state_file.exists())
            self.assertEqual(stopped_log[0], "llama-server")
            self.assertIn("filebrowser", stopped_log)
            self.assertIn("postgres-db", stopped_log)
            self.assertNotIn("homestack", stopped_log)
            self.assertNotIn("adguard-home", stopped_log)
            self.assertNotIn("vaultwarden", stopped_log)
            self.assertEqual(ctrl.alerts.events[-1]["event_key"], "ups:cluster:blackout")
            self.assertEqual(ctrl.alerts.events[-1]["severity"], "critical")

            # Add redis-cache + homeassistant still running to test stateful-first order at 15% floor
            running_apps.append({"name": "redis-cache", "node_id": "phone-1", "status": "running"})
            running_apps.append({"name": "homeassistant", "node_id": "phone-1", "status": "running"})

            # Poll 3 at 15% floor: stops stateful/database apps FIRST and remaining critical apps
            r3 = ups.tick([_snap(phone1, battery_pct=15, battery_status="DISCHARGING")], now=200.0)
            self.assertEqual(r3["state"], "critical_floor")
            self.assertEqual(r3["transition"], "blackout->critical_floor")
            floor_names = [a["name"] for a in r3["shed_now"]]
            self.assertIn("homeassistant", floor_names)
            self.assertIn("redis-cache", floor_names)
            self.assertIn("vaultwarden", floor_names)
            self.assertIn("adguard-home", floor_names)
            # Stateful apps appear before non-stateful adguard-home
            self.assertLess(floor_names.index("homeassistant"), floor_names.index("adguard-home"))
            self.assertLess(floor_names.index("redis-cache"), floor_names.index("adguard-home"))
            self.assertEqual(ctrl.alerts.events[-1]["event_key"], "ups:cluster:critical_floor")

            # AC recovery poll 1: debounced (still critical_floor)
            r4 = ups.tick([_snap(phone1, battery_pct=18, battery_status="CHARGING")], now=260.0)
            self.assertEqual(r4["state"], "critical_floor")
            self.assertEqual(r4["ac_recovery_streak"], 1)

            # AC recovery poll 2: restores ac_power, fires info alert, reports ready_to_resume
            r5 = ups.tick([_snap(phone1, battery_pct=20, battery_status="CHARGING")], now=275.0)
            self.assertEqual(r5["state"], "ac_power")
            self.assertEqual(r5["transition"], "critical_floor->ac_power")
            self.assertEqual(ctrl.alerts.events[-1]["event_key"], "ups:cluster:ac_restored")
            self.assertEqual(ctrl.alerts.events[-1]["severity"], "info")
            self.assertGreaterEqual(len(r5["ready_to_resume"]), 4)
            self.assertEqual(started_log, [])

    def test_worker_autonomous_power_guard(self) -> None:
        clock = [1000.0]
        cfg = UpsGuardConfig(
            autonomous_shutdown_enabled=True,
            autonomous_master_timeout_sec=300,
            autonomous_shutdown_battery_pct=12,
        )
        wguard = WorkerAutonomousPowerGuard(cfg, now_fn=lambda: clock[0])
        stop_calls = [0]

        def stop_all() -> dict[str, Any]:
            stop_calls[0] += 1
            return {"stopped": 3}

        low_bat = {"battery_pct": 11, "battery_status": "DISCHARGING"}
        # Master contacted 100s ago -> not timed out yet
        clock[0] = 1100.0
        r1 = wguard.evaluate(low_bat, stop_services_fn=stop_all)
        self.assertFalse(r1["triggered"])
        self.assertEqual(stop_calls[0], 0)

        # Past 300s timeout, but battery is still 20% -> does NOT trigger
        clock[0] = 1350.0
        r2 = wguard.evaluate({"battery_pct": 20, "battery_status": "DISCHARGING"}, stop_services_fn=stop_all)
        self.assertFalse(r2["triggered"])
        self.assertEqual(stop_calls[0], 0)

        # Past 300s timeout AND <= 12% AND DISCHARGING -> triggers ONCE
        r3 = wguard.evaluate(low_bat, stop_services_fn=stop_all)
        self.assertTrue(r3["triggered"])
        self.assertEqual(stop_calls[0], 1)

        # Subsequent evaluation does not call stop_services_fn again
        clock[0] = 1380.0
        r4 = wguard.evaluate(low_bat, stop_services_fn=stop_all)
        self.assertFalse(r4["triggered"])
        self.assertTrue(r4["already_triggered"])
        self.assertEqual(stop_calls[0], 1)

        # Master returns -> resets contact & trigger latch
        wguard.record_master_contact(now=1400.0)
        self.assertFalse(wguard.status(now=1405.0)["shutdown_triggered"])


# ---------------------------------------------------------------------------
# 2. Charge Loop Tests
# ---------------------------------------------------------------------------

class TestChargeLoop(unittest.TestCase):
    def test_smart_plug_ssrf_and_request_builders(self) -> None:
        # Blocked targets: metadata, link-local, public internet, non-http, userinfo, loopback
        for bad_url in (
            "http://169.254.169.254/latest/meta-data",
            "http://[fe80::1]/relay/0",
            "http://8.8.8.8/relay/0",
            "https://example.com/switch",
            "file:///etc/passwd",
            "ftp://192.168.1.50/relay/0",
            "http://admin:secret@192.168.1.50",
            "http://127.0.0.1:8765",
            "http://localhost:8123",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_url}"):
                validate_smart_plug_url(bad_url, resolve_dns=False)

        # Allowed LAN targets
        self.assertEqual(validate_smart_plug_url("http://192.168.1.50/", resolve_dns=False), "http://192.168.1.50")
        # The webhook guard looks the name up even so; a real lookup of a .local name can take 5 s to fail.
        with mock.patch("socket.getaddrinfo", side_effect=OSError("name not known")):
            self.assertEqual(validate_smart_plug_url("https://ha.local:8123", resolve_dns=False), "https://ha.local:8123")

        # Shelly Gen1
        r_g1 = build_smart_plug_request({"type": "shelly_gen1", "url": "http://192.168.1.51", "channel": 0}, False, resolve_dns=False)
        self.assertEqual(r_g1["method"], "GET")
        self.assertEqual(r_g1["url"], "http://192.168.1.51/relay/0?turn=off")

        # Shelly Gen2
        r_g2 = build_smart_plug_request({"type": "shelly_gen2", "url": "http://192.168.1.52", "channel": 1}, True, resolve_dns=False)
        self.assertEqual(r_g2["url"], "http://192.168.1.52/rpc/Switch.Set?id=1&on=true")

        # Tasmota
        r_tas = build_smart_plug_request({"type": "tasmota", "url": "http://192.168.1.53"}, False, resolve_dns=False)
        self.assertEqual(r_tas["url"], "http://192.168.1.53/cm?cmnd=Power%20OFF")

        # Home Assistant with Bearer token from env
        r_ha = build_smart_plug_request(
            {
                "type": "home_assistant",
                "url": "http://192.168.1.10:8123",
                "entity_id": "switch.phone_1",
                "token_env": "TEST_HA_TOKEN",
            },
            True,
            environ={"TEST_HA_TOKEN": "ha-secret-token-xyz"},
            resolve_dns=False,
        )
        self.assertEqual(r_ha["method"], "POST")
        self.assertEqual(r_ha["url"], "http://192.168.1.10:8123/api/services/switch/turn_on")
        self.assertEqual(r_ha["headers"]["Authorization"], "Bearer ha-secret-token-xyz")
        self.assertEqual(json.loads(r_ha["body"].decode("utf-8")), {"entity_id": "switch.phone_1"})

    def test_hysteresis_cooldown_and_wifi_override(self) -> None:
        ctrl = _make_controller()
        phone1 = ctrl.config.get_node("phone-1")
        http_calls: list[tuple[str, str]] = []

        def fake_http(method: str, url: str, _hdrs: dict[str, str], _body: bytes | None, _to: float) -> tuple[bool, int, str]:
            http_calls.append((method, url))
            return True, 200, "HTTP 200"

        cfg = ChargeLoopConfig(
            enabled=True,
            high_pct=60,
            low_pct=45,
            min_toggle_interval_sec=120,
            node_plugs={"phone-1": {"type": "shelly_gen1", "url": "http://192.168.1.51", "channel": 0}},
        )
        loop = ChargeLoopController(ctrl, cfg, http_request_fn=fake_http)

        # At 52%: inside hysteresis band -> no toggle
        r0 = loop.tick([_snap(phone1, battery_pct=52, battery_status="CHARGING")], now=1000.0)
        self.assertEqual(r0["actions"][0]["action"], "hold_band")
        self.assertEqual(len(http_calls), 0)
        self.assertFalse(loop.is_node_intentionally_off("phone-1"))

        # At 60%: turns OFF + sets Wi-Fi plane override + marks intentionally off
        r1 = loop.tick([_snap(phone1, battery_pct=60, battery_status="CHARGING")], now=1010.0)
        self.assertEqual(r1["actions"][0]["action"], "turn_off")
        self.assertTrue(r1["actions"][0]["ok"])
        self.assertTrue(loop.is_node_intentionally_off("phone-1"))
        self.assertEqual(http_calls[-1][1], "http://192.168.1.51/relay/0?turn=off")
        self.assertEqual(ctrl.transport.overrides[-1], ("phone-1", "wifi"))

        # Drop immediately to 44% within 30s -> blocked by min_toggle_interval_sec cooldown
        r2 = loop.tick([_snap(phone1, battery_pct=44, battery_status="DISCHARGING")], now=1040.0)
        self.assertEqual(r2["actions"][0]["action"], "cooldown_active")
        self.assertTrue(loop.is_node_intentionally_off("phone-1"))

        # After cooldown (>= 120s): turns ON + clears Wi-Fi override + clears intentionally off
        r3 = loop.tick([_snap(phone1, battery_pct=45, battery_status="DISCHARGING")], now=1135.0)
        self.assertEqual(r3["actions"][0]["action"], "turn_on")
        self.assertTrue(r3["actions"][0]["ok"])
        self.assertFalse(loop.is_node_intentionally_off("phone-1"))
        self.assertEqual(http_calls[-1][1], "http://192.168.1.51/relay/0?turn=on")
        self.assertEqual(ctrl.transport.overrides[-1], ("phone-1", "auto"))

    def test_uhubctl_socket_delegation_and_safety_refusal(self) -> None:
        ctrl = _make_controller()
        phone1 = ctrl.config.get_node("phone-1")
        socket_calls: list[tuple[str, dict[str, Any]]] = []

        def fake_sock(sp: str, payload: dict[str, Any], _to: float) -> dict[str, Any]:
            socket_calls.append((sp, payload))
            return {"ok": True, "detail": "ok"}

        cfg = ChargeLoopConfig(
            enabled=True,
            backend="uhubctl_socket",
            high_pct=60,
            low_pct=45,
            min_toggle_interval_sec=60,
            socket_path=DEFAULT_USB_RECOVER_SOCKET,
        )

        # Case A: verify_uhubctl_safety refuses ganged hub -> socket MUST NOT be called!
        loop_refused = ChargeLoopController(
            ctrl,
            cfg,
            socket_call_fn=fake_sock,
            verify_uhubctl_fn=lambda *_a, **_kw: {"safe": False, "reason": "Refused uhubctl: hub uses ganged power switching"},
        )
        r_ref = loop_refused.tick([_snap(phone1, battery_pct=62, battery_status="CHARGING")], now=2000.0)
        self.assertFalse(r_ref["actions"][0]["ok"])
        self.assertTrue(r_ref["actions"][0]["refused"])
        self.assertEqual(socket_calls, [])
        self.assertFalse(loop_refused.is_node_intentionally_off("phone-1"))

        # Case B: verify_uhubctl_safety passes -> delegates uhubctl_off, then uhubctl_on even if absent from sysfs
        safety_state = [{"safe": True, "hub_location": "1-1.2", "port": 3}]
        loop_ok = ChargeLoopController(
            ctrl,
            cfg,
            socket_call_fn=fake_sock,
            verify_uhubctl_fn=lambda *_a, **_kw: dict(safety_state[0]),
        )
        r_off = loop_ok.tick([_snap(phone1, battery_pct=61, battery_status="CHARGING")], now=2000.0)
        self.assertTrue(r_off["actions"][0]["ok"])
        self.assertTrue(loop_ok.is_node_intentionally_off("phone-1"))
        self.assertEqual(socket_calls[-1][0], DEFAULT_USB_RECOVER_SOCKET)
        self.assertEqual(
            socket_calls[-1][1],
            {
                "node_id": "phone-1",
                "serial": "SERPHONE001",
                "action": "uhubctl_off",
                "hub_location": "1-1.2",
                "port": 3,
            },
        )

        # Simulate phone absent from sysfs while unpowered -> cached verified hub/port allows uhubctl_on
        safety_state[0] = {"safe": False, "reason": "USB device serial 'SERPHONE001' is not present in sysfs"}
        r_on = loop_ok.tick([_snap(phone1, battery_pct=45, battery_status="DISCHARGING")], now=2100.0)
        self.assertTrue(r_on["actions"][0]["ok"])
        self.assertFalse(loop_ok.is_node_intentionally_off("phone-1"))
        self.assertEqual(socket_calls[-1][1]["action"], "uhubctl_on")
        self.assertEqual(socket_calls[-1][1]["hub_location"], "1-1.2")
        self.assertEqual(socket_calls[-1][1]["port"], 3)


# ---------------------------------------------------------------------------
# 3. Cellular WAN Failover Tests
# ---------------------------------------------------------------------------

class TestWanFailover(unittest.TestCase):
    def test_cellular_netguard_policy_blocks_docker_and_autoupdate(self) -> None:
        pol = build_cellular_netguard_policy()
        self.assertEqual(pol["mode"], "allowlist")
        self.assertTrue(pol["block_docker_pulls"])
        self.assertTrue(pol["block_auto_update"])
        self.assertIn("registry-1.docker.io", pol["blocked_domains"])
        self.assertIn("ghcr.io", pol["blocked_domains"])
        self.assertIn("github.com", pol["blocked_domains"])
        self.assertIn("deb.debian.org", pol["blocked_domains"])
        self.assertIn("ntfy.sh", pol["allowed_domains"])
        self.assertIn("controlplane.tailscale.com", pol["allowed_domains"])
        self.assertIn("mobile-apps.home-assistant.io", pol["allowed_domains"])

        cap_pol = build_cellular_netguard_policy(cap_exceeded=True)
        self.assertEqual(cap_pol["mode"], "block_all")
        self.assertEqual(cap_pol["allowed_domains"], [])

    def test_requires_two_independent_targets(self) -> None:
        ctrl = _make_controller()
        cfg = WanFailoverConfig(
            enabled=True,
            sim_node_id="phone-1",
            probe_targets=["1.1.1.1:443", "1.1.1.1:80"],  # same host!
        )
        wan = WanFailoverController(ctrl, cfg, probe_fn=lambda _t, _to: False)
        res = wan.tick(now=100.0)
        self.assertFalse(res["ok"])
        self.assertIn("2 independent", res["error"])
        self.assertEqual(res["state"], "primary")

    def test_antiflap_failover_data_cap_and_failback(self) -> None:
        ctrl = _make_controller()
        orig_allowed = list(ctrl.config.gateway.allowed_domains)
        socket_reqs: list[tuple[str, dict[str, Any]]] = []
        byte_counter = [(1000, 1000)]

        def fake_sock(sp: str, payload: dict[str, Any], _to: float) -> dict[str, Any]:
            socket_reqs.append((sp, payload))
            return {"ok": True, "detail": "route updated"}

        cfg = WanFailoverConfig(
            enabled=True,
            sim_node_id="phone-1",
            probe_targets=["1.1.1.1:443", "9.9.9.9:443"],
            fail_threshold=3,
            recover_threshold=3,
            data_cap_mb=10,
            fallback_metric=600,
        )
        wan = WanFailoverController(
            ctrl,
            cfg,
            socket_call_fn=fake_sock,
            byte_reader_fn=lambda _nid: byte_counter[0],
        )

        # Single-target failure (1.1.1.1 down, 9.9.9.9 up) -> stays primary, streak stays 0
        r0 = wan.tick(probe_fn=lambda t, _to: t == "9.9.9.9:443", now=100.0)
        self.assertEqual(r0["state"], "primary")
        self.assertEqual(r0["consecutive_failures"], 0)

        # Failures 1 & 2 across BOTH targets -> stays primary (anti-flap)
        r1 = wan.tick(probe_fn=lambda _t, _to: False, now=110.0)
        r2 = wan.tick(probe_fn=lambda _t, _to: False, now=120.0)
        self.assertEqual(r1["state"], "primary")
        self.assertEqual(r2["state"], "primary")
        self.assertEqual(r2["consecutive_failures"], 2)
        self.assertEqual(socket_reqs, [])

        # Failure 3 -> switches to cellular_failover via socket helper + strict Network Guard
        r3 = wan.tick(probe_fn=lambda _t, _to: False, now=130.0)
        self.assertEqual(r3["state"], "cellular_failover")
        self.assertEqual(r3["transition"], "primary->cellular_failover")
        self.assertTrue(wan.is_auto_update_blocked())
        self.assertEqual(len(socket_reqs), 1)
        self.assertEqual(socket_reqs[0][1]["action"], "wan_route_enable")
        self.assertEqual(socket_reqs[0][1]["node_id"], "phone-1")
        self.assertEqual(socket_reqs[0][1]["serial"], "SERPHONE001")
        self.assertEqual(socket_reqs[0][1]["metric"], 600)
        self.assertIn("registry-1.docker.io", ctrl.config.gateway.blocked_domains)
        self.assertEqual(ctrl.alerts.events[-1]["event_key"], "wan:failover")
        self.assertEqual(ctrl.alerts.events[-1]["severity"], "critical")

        # Exceed 10 MB cellular data cap -> transitions to cellular_cap_exceeded + block_all
        byte_counter[0] = (1000 + 6 * 1024 * 1024, 1000 + 5 * 1024 * 1024)
        r4 = wan.tick(probe_fn=lambda _t, _to: False, now=140.0)
        self.assertEqual(r4["state"], "cellular_cap_exceeded")
        self.assertTrue(r4["cap_exceeded"])
        self.assertEqual(ctrl.config.gateway.mode, "block_all")

        # Failback requires 3 consecutive primary successes
        r5 = wan.tick(probe_fn=lambda _t, _to: True, now=150.0)
        r6 = wan.tick(probe_fn=lambda _t, _to: True, now=160.0)
        self.assertEqual(r5["state"], "cellular_cap_exceeded")
        self.assertEqual(r6["consecutive_recoveries"], 2)

        r7 = wan.tick(probe_fn=lambda _t, _to: True, now=170.0)
        self.assertEqual(r7["state"], "primary")
        self.assertEqual(r7["transition"], "cellular_cap_exceeded->primary")
        self.assertFalse(wan.is_auto_update_blocked())
        self.assertEqual(socket_reqs[-1][1]["action"], "wan_route_disable")
        self.assertEqual(ctrl.config.gateway.allowed_domains, orig_allowed)
        self.assertEqual(ctrl.alerts.events[-1]["severity"], "info")

    def test_generate_wan_failover_setup_script_posix_valid(self) -> None:
        script = generate_wan_failover_setup_script("phone-1", "pcusb1", "10.77.1.2", metric=600)
        self.assertTrue(script.startswith("#!/bin/sh\n"))
        self.assertNotIn("sudo", script)
        res = subprocess.run(["sh", "-n"], input=script, shell=False, capture_output=True, text=True, timeout=180)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        with self.assertRaises(ValueError):
            generate_wan_failover_setup_script("phone-1", "bad;iface", "10.77.1.2")


# ---------------------------------------------------------------------------
# 4. Phone Sensors + `scripts/sensors/` Tests
# ---------------------------------------------------------------------------

class TestPhoneSensors(unittest.TestCase):
    def test_validation_and_command_generation(self) -> None:
        self.assertEqual(validate_sensor_kind("CAMERA"), "camera")
        with self.assertRaises(ValueError):
            validate_sensor_kind("microphone")

        # SSRF & metacharacter rejections
        for kind, bad in (
            ("camera", "rtsp://169.254.169.254:8555/cam"),
            ("camera", "rtsp://user:pass@192.168.1.10:8555/cam"),
            ("camera", "rtsp://192.168.1.10:8555/cam;rm -rf /"),
            ("camera", "rtsp://8.8.8.8:8555/cam"),
            ("imu", "http://169.254.169.254/api/ingest"),
            ("imu", "https://example.com/api/ingest"),
            ("oled", "http://192.168.1.10:8765/health"),
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {kind}: {bad}"):
                validate_sensor_target_url(bad, kind=kind, resolve_dns=False)

        # Valid bridge builds (all strictly shell=False)
        cam_cfg = SensorBridgeConfig(
            node_id="phone-1",
            kind="camera",
            target_url="rtsp://192.168.1.10:8555/phone1",
            options={"mode": "rtsp", "fps": 12, "resolution": "640x480"},
        )
        cam_cmd = build_sensor_command(cam_cfg)
        self.assertFalse(cam_cmd["shell"])
        self.assertEqual(cam_cmd["argv"][0], "/bin/sh")
        self.assertIn("rtsp://192.168.1.10:8555/phone1", cam_cmd["argv"])

        imu_cfg = SensorBridgeConfig(
            node_id="phone-1",
            kind="imu",
            target_url="http://192.168.1.10:8184/api/ingest",
            options={"source": "iio", "sample_rate_hz": 100, "window_size": 128},
        )
        imu_payload = build_worker_service_payload(imu_cfg)
        self.assertFalse(imu_payload["shell"])
        self.assertEqual(imu_payload["name"], "pc-sensor-imu")
        self.assertEqual(imu_payload["argv"][0], "python3")

        oled_cfg = SensorBridgeConfig(node_id="phone-1", kind="oled", target_url="http://127.0.0.1:8765/health")
        oled_cmd = build_sensor_command(oled_cfg)
        self.assertFalse(oled_cmd["shell"])
        self.assertIn("--shift-cols", oled_cmd["argv"])

        compat = check_node_sensor_compatibility("camera", tier=1, tools={"ffmpeg": False}, os_env="termux")
        self.assertFalse(compat["compatible"])
        self.assertIn("ffmpeg", compat["missing_tools"])

    def test_sensor_manager_lifecycle(self) -> None:
        calls: list[tuple[str, str, str]] = []

        def fake_worker_action(nid: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
            calls.append((nid, action, str(payload.get("name") or "")))
            return {"ok": True}

        mgr = PhoneSensorManager(worker_action_fn=fake_worker_action, now_fn=lambda: 5000.0)
        res_start = mgr.start_bridge("phone-1", "oled")
        self.assertTrue(res_start["ok"])
        self.assertEqual(calls[-1], ("phone-1", "start", "pc-sensor-oled"))
        st = mgr.status(node_id="phone-1")
        self.assertEqual(st["bridge_count"], 1)
        self.assertEqual(st["bridges"][0]["state"], "running")

        res_stop = mgr.stop_bridge("phone-1", "oled")
        self.assertTrue(res_stop["ok"])
        self.assertEqual(calls[-1], ("phone-1", "stop", "pc-sensor-oled"))
        self.assertEqual(mgr.status()["bridges"][0]["state"], "stopped")

    def test_sensor_scripts_posix_ast_and_offline_execution(self) -> None:
        cam_sh = SCRIPTS_SENSORS_DIR / "camera_bridge.sh"
        oled_sh = SCRIPTS_SENSORS_DIR / "oled_status.sh"
        imu_py = SCRIPTS_SENSORS_DIR / "imu_bridge.py"

        # Verify POSIX syntax & zero curl|sh
        for sh_script in (cam_sh, oled_sh):
            content = sh_script.read_text(encoding="utf-8")
            self.assertTrue(content.startswith("#!/bin/sh\n"))
            self.assertNotIn("curl | sh", content)
            self.assertNotIn("curl|sh", content)
            chk = subprocess.run(["sh", "-n", str(sh_script)], shell=False, capture_output=True, text=True, timeout=180)
            self.assertEqual(chk.returncode, 0, msg=chk.stderr)

        # Verify Python 3.9 AST compatibility on imu_bridge.py
        ast.parse(imu_py.read_text(encoding="utf-8"), filename=str(imu_py), feature_version=(3, 9))

        # Execute camera_bridge.sh --check
        r_cam = subprocess.run(
            ["/bin/sh", str(cam_sh), "--check", "--target-url", "rtsp://192.168.1.10:8555/cam1", "--fps", "10"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(r_cam.returncode, 0, msg=r_cam.stderr)
        self.assertIn("camera_bridge: ok", r_cam.stdout)

        # Execute imu_bridge.py with synthetic source + fake IIO sysfs directory
        r_imu = subprocess.run(
            [sys.executable, str(imu_py), "--source", "synthetic", "--window-size", "16", "--sample-rate", "50", "--once"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(r_imu.returncode, 0, msg=r_imu.stderr)
        frame = json.loads(r_imu.stdout.strip())
        self.assertEqual(len(frame["x"]), 16)
        self.assertEqual(frame["sample_rate_hz"], 50.0)

        with tempfile.TemporaryDirectory() as td:
            iio_dev = Path(td) / "iio:device0"
            iio_dev.mkdir()
            (iio_dev / "in_accel_x_raw").write_text("100\n", encoding="utf-8")
            (iio_dev / "in_accel_y_raw").write_text("-50\n", encoding="utf-8")
            (iio_dev / "in_accel_z_raw").write_text("9810\n", encoding="utf-8")
            (iio_dev / "in_accel_scale").write_text("0.001\n", encoding="utf-8")
            r_iio = subprocess.run(
                [sys.executable, str(imu_py), "--source", "iio", "--iio-dir", td, "--window-size", "8", "--sample-rate", "200", "--once"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(r_iio.returncode, 0, msg=r_iio.stderr)
            iio_frame = json.loads(r_iio.stdout.strip())
            self.assertEqual(iio_frame["source"], "iio")
            self.assertEqual(iio_frame["x"][0], 0.1)
            self.assertEqual(iio_frame["z"][0], 9.81)

            # Execute oled_status.sh --once against a health JSON file with two different shift steps
            hfile = Path(td) / "health.json"
            hfile.write_text(
                json.dumps({"node_id": "phone-1", "battery_pct": 54, "battery_status": "CHARGING", "temp_c": 32.5, "cpu_pct": 14.0}),
                encoding="utf-8",
            )
            r_o0 = subprocess.run(
                ["/bin/sh", str(oled_sh), "--once", "--health-file", str(hfile), "--shift-step", "0"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=180,
            )
            r_o1 = subprocess.run(
                ["/bin/sh", str(oled_sh), "--once", "--health-file", str(hfile), "--shift-step", "1"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(r_o0.returncode, 0, msg=r_o0.stderr)
            self.assertEqual(r_o1.returncode, 0, msg=r_o1.stderr)
            self.assertIn("[shift 1,1]", r_o0.stdout)
            self.assertIn("[shift 2,1]", r_o1.stdout)
            self.assertIn("NODE=phone-1 BAT=54%(CHARGING)", r_o0.stdout)


# ---------------------------------------------------------------------------
# 5. ADB RNDIS Recovery Hook Tests
# ---------------------------------------------------------------------------

class TestAdbRndisHook(unittest.TestCase):
    def test_update_lock_deferral_and_bad_serial_rejection(self) -> None:
        cmds: list[list[str]] = []

        def fake_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            self.assertFalse(kwargs.get("shell", True))
            cmds.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, stdout="device\n", stderr="")

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            hook = AdbRndisRecoveryHook(state_dir, enabled=True, cmd_runner=fake_runner)
            node = NodeConfig(id="phone-1", host="10.77.1.2", usb_serial="SERPHONE001", tags=["usb-mode:rndis"])

            # While update.lock is held -> defers cleanly with ZERO adb subprocess calls
            with update_operation_lock(state_dir, reason="unit_test_update"):
                res_lock = hook.attempt(node)
                self.assertEqual(res_lock["action"], "deferred_update_lock")
                self.assertTrue(res_lock["ok"])
                self.assertEqual(cmds, [])

            # Bad serials rejected strictly
            for bad_ser in ("", "-badflag", "ab", "bad;serial", "bad serial"):
                bad_node = SimpleNamespace(id="bad-node", usb_serial=bad_ser)
                res_bad = hook.attempt(bad_node)
                self.assertFalse(res_bad["ok"])
                self.assertEqual(res_bad["action"], "invalid_serial")
            self.assertEqual(cmds, [])

    def test_shell_false_adb_restore_cooldown_and_hourly_cap(self) -> None:
        clock = [1000.0]
        cmds: list[list[str]] = []

        def fake_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            self.assertFalse(kwargs.get("shell", True))
            cmds.append(list(argv))
            if argv[-1] == "get-state":
                return subprocess.CompletedProcess(argv, 0, stdout="device\n", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as td:
            hook = AdbRndisRecoveryHook(
                Path(td),
                enabled=True,
                cooldown_sec=120.0,
                max_attempts_per_hour=2,
                cmd_runner=fake_runner,
                now_fn=lambda: clock[0],
            )
            node = NodeConfig(id="phone-1", host="10.77.1.2", usb_serial="SERPHONE001", tags=["usb-mode:rndis"])

            # Attempt 1 succeeds with exact shell=False argv
            r1 = hook.attempt(node)
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["action"], "adb_rndis_restored")
            self.assertEqual(cmds[0], ["adb", "-s", "SERPHONE001", "get-state"])
            self.assertEqual(cmds[1], ["adb", "-s", "SERPHONE001", "shell", "svc", "usb", "setFunctions", "rndis"])

            # Immediate retry blocked by cooldown
            clock[0] = 1030.0
            r_cd = hook.attempt(node)
            self.assertEqual(r_cd["action"], "cooldown_active")
            self.assertEqual(len(cmds), 2)

            # Attempt 2 after cooldown succeeds
            clock[0] = 1130.0
            r2 = hook.attempt(node)
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["action"], "adb_rndis_restored")

            # Attempt 3 within same hour hits hourly cap (max_attempts_per_hour=2)
            clock[0] = 1260.0
            r_cap = hook.attempt(node)
            self.assertFalse(r_cap["ok"])
            self.assertEqual(r_cap["action"], "rate_limited_hourly")


class TestWave1Integration(unittest.TestCase):
    def test_usb_watchdog_respects_charge_loop_off_and_socket_helper_actions(self) -> None:
        import importlib.util
        from phonecluster.config import ClusterConfig, UsbWatchdogConfig, save_config
        from phonecluster.master import MasterController
        from phonecluster.usb_watchdog import UsbFreezeWatchdog

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            node = NodeConfig(
                id="phone-1",
                host="10.77.1.2",
                role="worker",
                usb_host="10.77.1.2",
                wifi_host="192.168.1.50",
                usb_serial="SERPHONE001",
                usb_iface="pcusb1",
                tags=["usb-mode:rndis"],
                auth_token="worker-secret-token-12345678",
            )
            cfg = ClusterConfig(
                cluster_name="wave1-int",
                auth_token="master-secret-token-12345678",
                nodes=[node],
                usb_watchdog=UsbWatchdogConfig(enabled=True, allow_uhubctl=True),
                wan_failover={"enabled": True, "sim_node_id": "phone-1"},
            )
            save_config(cfg, cfg_path)
            ctrl = MasterController(cfg)

            # 1. Watchdog defers cleanly when node is intentionally off via ChargeLoop
            wd = UsbFreezeWatchdog(
                ctrl,
                state_dir=root / "state",
                is_node_intentionally_off=lambda nid: nid == "phone-1",
            )
            ev = wd.evaluate_node(node)
            self.assertEqual(ev["action"], "intentionally_powered_off")
            self.assertTrue(ev["ok"])

            # 2. Root socket helper executes wan_route_enable/disable & uhubctl_on with strict validation
            helper_path = Path(__file__).resolve().parents[1] / "scripts" / "phonecluster-usb-recover.py"
            spec = importlib.util.spec_from_file_location("pc_usb_recover_test", str(helper_path))
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

            ran_cmds: list[list[str]] = []

            def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                self.assertFalse(kwargs.get("shell", True))
                ran_cmds.append(list(argv))
                if argv[:2] == ["uhubctl", "-l"]:
                    return subprocess.CompletedProcess(argv, 0, stdout="Current status for hub 1-1 [per-port power switching]\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            r_wan = mod.execute_recovery_request(
                {"action": "wan_route_enable", "node_id": "phone-1", "serial": "SERPHONE001", "iface": "pcusb1", "metric": 600},
                config_path=cfg_path,
                cmd_runner=fake_run,
            )
            self.assertTrue(r_wan["ok"], r_wan)
            self.assertEqual(ran_cmds[-1], ["ip", "route", "replace", "default", "via", "10.77.1.2", "dev", "pcusb1", "metric", "600"])

            # Switched off during a failover: the route can still be removed, but not made again
            cfg.wan_failover = {**cfg.wan_failover, "enabled": False}
            save_config(cfg, cfg_path)
            wan_req = {"node_id": "phone-1", "serial": "SERPHONE001", "iface": "pcusb1", "metric": 600}
            for action, allowed in (("wan_route_disable", True), ("wan_route_enable", False)):
                ran_cmds.clear()
                res = mod.execute_recovery_request({"action": action, **wan_req}, config_path=cfg_path, cmd_runner=fake_run)
                self.assertEqual((res["ok"], bool(ran_cmds)), (allowed, allowed), res)

            r_on = mod.execute_recovery_request(
                {"action": "uhubctl_on", "node_id": "phone-1", "serial": "SERPHONE001", "hub_location": "1-1", "port": 2},
                config_path=cfg_path,
                cmd_runner=fake_run,
            )
            self.assertTrue(r_on["ok"], r_on)
            self.assertEqual(ran_cmds[-1], ["uhubctl", "-a", "on", "-l", "1-1", "-p", "2"])

            # Bad hub location or wrong serial rejected
            r_bad = mod.execute_recovery_request(
                {"action": "uhubctl_on", "node_id": "phone-1", "serial": "SERPHONE001", "hub_location": "1-1;rm", "port": 2},
                config_path=cfg_path,
                cmd_runner=fake_run,
            )
            self.assertFalse(r_bad["ok"])

    def test_dashboard_wave1_auth_lockout_and_cli_roundtrip(self) -> None:
        import io
        import threading
        import urllib.error
        import urllib.request
        from contextlib import redirect_stdout
        from phonecluster.cli import main as cli_main
        from phonecluster.config import ClusterConfig, save_config
        from phonecluster.dashboard import DashboardHTTPServer
        from phonecluster.master import MasterController

        token = "wave1-dash-secret-token-123456"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def _req(port: int, path: str, method: str = "GET", body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            headers = {"Authorization": f"Bearer {token}"}
            if data is not None:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
            try:
                with opener.open(req, timeout=20.0) as resp:
                    return int(resp.status), json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                with exc:
                    raw = exc.read().decode("utf-8", errors="ignore")
                    return int(exc.code), json.loads(raw) if raw else {}

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="wave1-dash",
                auth_token=token,
                dashboard_require_auth=False,
                nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master", worker_port=8765, auth_token=token)],
            )
            save_config(cfg, cfg_path)

            # 1. With --require-auth OFF: read endpoints work, mutating Wave 1 endpoints return 403 Forbidden
            ctrl = MasterController(cfg)
            srv = DashboardHTTPServer(("127.0.0.1", 0), ctrl, config_path=cfg_path, enable_usb_watchdog=False, enable_transport_prober=False, enable_ingress=False, enable_alerts=False)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                c_pn, b_pn = _req(port, "/api/phone-native/status")
                self.assertEqual(c_pn, 200)
                self.assertIn("ups_guard", b_pn)
                self.assertFalse(b_pn["dashboard_require_auth"])

                for mut_path, payload in (
                    ("/api/ups/config", {"enabled": True}),
                    ("/api/charge-loop/config", {"enabled": True}),
                    ("/api/charge-loop/toggle", {"node_id": "node0", "on": True}),
                    ("/api/wan-failover/config", {"enabled": True}),
                ):
                    code, _body = _req(port, mut_path, method="POST", body=payload)
                    self.assertEqual(code, 403, f"Expected 403 on {mut_path} when --require-auth is disabled")
            finally:
                srv.shutdown()
                srv.server_close()

            # 2. With --require-auth ON: mutating Wave 1 endpoint succeeds & persists
            cfg.dashboard_require_auth = True
            save_config(cfg, cfg_path)
            ctrl2 = MasterController(cfg)
            srv2 = DashboardHTTPServer(("127.0.0.1", 0), ctrl2, config_path=cfg_path, enable_usb_watchdog=False, enable_transport_prober=False, enable_ingress=False, enable_alerts=False)
            port2 = srv2.server_address[1]
            t2 = threading.Thread(target=srv2.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t2.start()
            try:
                code_ok, body_ok = _req(port2, "/api/ups/config", method="POST", body={"enabled": True, "shed_floor_pct": 18})
                self.assertEqual(code_ok, 200, body_ok)
                self.assertTrue(body_ok["ups_guard"]["enabled"])
            finally:
                srv2.shutdown()
                srv2.server_close()

            # 3. CLI round-trip for new Wave 1 subcommands
            for sub_argv in (
                ["ups", "status", "--json"],
                ["charge-loop", "status", "--json"],
                ["wan-failover", "status", "--json"],
                ["sensors", "status", "--json"],
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["--config", str(cfg_path), *sub_argv])
                self.assertEqual(rc, 0, sub_argv)
                self.assertIsInstance(json.loads(buf.getvalue()), dict)

    def test_verifier_regressions_usb_recover_fail_closed_worker_ups_and_dashboard(self) -> None:
        import importlib.util
        import io
        import subprocess
        import threading
        import urllib.error
        import urllib.request
        from contextlib import redirect_stdout
        from phonecluster.charge_loop import _PLUG_OPENER
        from phonecluster.cli import main as cli_main
        from phonecluster.config import ClusterConfig, SafetyConfig, save_config
        from phonecluster.dashboard import DashboardHTTPServer
        from phonecluster.master import MasterController
        from phonecluster.power import _NoRedirectHandler
        from phonecluster.worker import WorkerState

        # 1. charge_loop._PLUG_OPENER enforces LAN-only + no-redirect (blocks cross-host Bearer token leakage)
        self.assertTrue(any(isinstance(h, _NoRedirectHandler) for h in _PLUG_OPENER.handlers))

        # 2. WorkerState wires custom ups_guard policy into WorkerAutonomousPowerGuard
        with tempfile.TemporaryDirectory() as td:
            ws = WorkerState(
                node_id="node1",
                role="worker",
                auth_token="local-token-0123456789abcdef",
                safety=SafetyConfig(),
                workdir=Path(td),
                ups_guard={"enabled": True, "shed_floor_pct": 22, "autonomous_shutdown_battery_pct": 14},
            )
            self.assertTrue(ws.autonomous_power_guard.config.enabled)
            self.assertEqual(ws.autonomous_power_guard.config.shed_floor_pct, 22)
            self.assertEqual(ws.autonomous_power_guard.config.autonomous_shutdown_battery_pct, 14)

            # 3. Root socket helper fails closed when wan_failover is disabled or sim_node_id is unset
            cfg_path = Path(td) / "cluster.json"
            token = "verifier-wave1-token-12345678"
            node = NodeConfig(
                id="phone-1",
                host="10.77.1.2",
                usb_host="10.77.1.2",
                wifi_host="192.168.1.51",
                role="worker",
                tier=2,
                usb_serial="SERPHONE001",
                usb_iface="pcusb1",
                auth_token=token,
            )
            cfg = ClusterConfig(
                cluster_name="verifier-pn",
                auth_token=token,
                dashboard_require_auth=True,
                nodes=[node],
                wan_failover={"enabled": False, "sim_node_id": ""},
            )
            save_config(cfg, cfg_path)

            helper_path = Path(__file__).resolve().parents[1] / "scripts" / "phonecluster-usb-recover.py"
            spec = importlib.util.spec_from_file_location("pc_usb_recover_fc_test", str(helper_path))
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

            def fail_if_called(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                raise AssertionError(f"Subprocess must not run when fail-closed: {argv}")

            res_disabled = mod.execute_recovery_request(
                {"action": "wan_route_enable", "node_id": "phone-1", "serial": "SERPHONE001", "iface": "pcusb1", "metric": 600},
                config_path=cfg_path,
                cmd_runner=fail_if_called,
            )
            self.assertFalse(res_disabled["ok"])
            self.assertIn("not enabled", res_disabled["error"])

            cfg.wan_failover = {"enabled": True, "sim_node_id": ""}
            save_config(cfg, cfg_path)
            res_unset = mod.execute_recovery_request(
                {"action": "wan_route_enable", "node_id": "phone-1", "serial": "SERPHONE001", "iface": "pcusb1", "metric": 600},
                config_path=cfg_path,
                cmd_runner=fail_if_called,
            )
            self.assertFalse(res_unset["ok"])
            self.assertIn("not the configured WAN failover SIM node", res_unset["error"])

            # 4. CLI `pc wan-failover setup-script --sim-node phone-1` & `pc power` work cleanly
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--config", str(cfg_path), "wan-failover", "setup-script", "--sim-node", "phone-1"])
            self.assertEqual(rc, 0)
            sc_out = buf.getvalue()
            self.assertTrue(sc_out.startswith("#!/bin/sh\n"))
            self.assertIn("USB_IFACE='pcusb1'", sc_out)
            self.assertIn("USB_GATEWAY='10.77.1.2'", sc_out)

            # 5. Dashboard ignores `socket_path` on charge-loop & wan-failover config, and GET /api/power & /api/logs/recent return 200
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def _req(port: int, path: str, method: str = "GET", body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
                data = json.dumps(body).encode("utf-8") if body is not None else None
                headers = {"Authorization": f"Bearer {token}"}
                if data is not None:
                    headers["Content-Type"] = "application/json"
                req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
                try:
                    with opener.open(req, timeout=20.0) as resp:
                        return int(resp.status), json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    with exc:
                        raw = exc.read().decode("utf-8", errors="ignore")
                        return int(exc.code), json.loads(raw) if raw else {}

            ctrl = MasterController(cfg)
            srv = DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl,
                config_path=cfg_path,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
                enable_alerts=False,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                c_cl, _ = _req(port, "/api/charge-loop/config", method="POST", body={"enabled": True, "socket_path": "/tmp/evil.sock"})
                self.assertEqual(c_cl, 200)
                self.assertNotEqual(ctrl.config.charge_loop.get("socket_path"), "/tmp/evil.sock")

                c_wf, _ = _req(port, "/api/wan-failover/config", method="POST", body={"enabled": True, "sim_node_id": "phone-1", "socket_path": "/tmp/evil.sock"})
                self.assertEqual(c_wf, 200)
                self.assertNotEqual(ctrl.config.wan_failover.get("socket_path"), "/tmp/evil.sock")

                c_pw, b_pw = _req(port, "/api/power?kwh_rate=0.25")
                self.assertEqual(c_pw, 200, b_pw)
                self.assertIn("total_watts", b_pw)

                c_lg, b_lg = _req(port, "/api/logs/recent?limit=10")
                self.assertEqual(c_lg, 200, b_lg)
                self.assertIn("entries", b_lg)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
