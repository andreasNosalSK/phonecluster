"""Mocked unit tests for Universal Smart Print-Lab & Air-Quality Device Hub,
PrintFarm Fleet AI Coordinator, Tuya Local LAN Bridge, USB SDS011 Bridge,
Companion Profiles, and Generic ESPHome / Home Assistant Templates.
"""

from __future__ import annotations

import importlib.util
import json
import os
import random
import socket
import stat
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from fake_verdicts import failure_is
from phonecluster.apps import VALID_APP_CATEGORIES, VALID_APP_MODES, validate_profile

REPO_ROOT = Path(__file__).resolve().parent.parent
APPS_DIR = REPO_ROOT / "apps"
EDGE_DIR = REPO_ROOT / "scripts" / "apps"
ESP32_DIR = REPO_ROOT / "examples" / "esp32"
HA_DIR = REPO_ROOT / "examples" / "homeassistant"


def _load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _http_req(
    url: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    token: str | None = None,
) -> tuple[int, str]:
    headers: dict[str, str] = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw: bytes | None = None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=raw, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            return int(exc.code), exc.read().decode("utf-8", errors="replace")
        finally:
            exc.close()


class FakeClock:
    def __init__(self, start: float = 1700000000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now


class TestAirQualityHubFusionAndControl(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_script("air_quality_hub_test", EDGE_DIR / "air_quality_hub.py")

    def test_sensor_fusion_derived_metrics_warmup_heat_soak_and_staleness(self) -> None:
        clk = FakeClock(1700000000.0)
        with tempfile.TemporaryDirectory() as td:
            hub = self.mod.AirQualityHub(Path(td) / "air.db", clock=clk)
            try:
                # 1) Ingest fused SCD41 + ENS160 + warming SFA40 + high humidity + PCB delta
                st = hub.ingest(
                    {
                        "ts": clk.now,
                        "zone": "lab_zone_1",
                        "co2_ppm": 550.0,
                        "eco2_ppm": 950.0,
                        "hcho_ppb": "warming",
                        "warming_sensors": ["hcho_ppb"],
                        "temp_c": 24.0,
                        "humidity_pct": 62.0,
                        "sensor_pcb_temp_c": 29.5,  # +5.5 °C delta (> 4.0 °C)
                    }
                )
                # Warming sensor skipped cleanly without crashing
                self.assertNotIn("hcho_ppb", st["fused_metrics"])
                # Derived metrics
                self.assertEqual(st["derived"]["chemical_fume_anomaly_ppm"], 400.0)
                self.assertAlmostEqual(st["derived"]["dew_point_c"], 16.25, delta=0.3)
                self.assertGreater(st["derived"]["absolute_humidity_gm3"], 12.5)
                self.assertTrue(st["filament_moisture_alert"])
                self.assertAlmostEqual(st["derived"]["pcb_thermal_delta_c"], 5.5, delta=0.01)
                # Not yet 15 min -> no heat-soak warning yet
                self.assertFalse(st["pcb_heat_soak_warning"])

                # 2) Sustain >4.0 °C PCB delta for 15 minutes (900s) -> heat-soak warning triggers!
                clk.advance(905.0)
                st2 = hub.ingest(
                    {
                        "ts": clk.now,
                        "zone": "lab_zone_1",
                        "co2_ppm": 550.0,
                        "eco2_ppm": 520.0,  # eco2 < co2 -> chemical_fume_anomaly clamped to 0.0
                        "hcho_ugm3": 12.28,  # converts to 10.0 ppb
                        "temp_c": 24.0,
                        "humidity_pct": 40.0,
                        "sensor_pcb_temp_c": 29.0,
                    }
                )
                self.assertEqual(st2["derived"]["chemical_fume_anomaly_ppm"], 0.0)
                self.assertAlmostEqual(st2["fused_metrics"]["hcho_ppb"], 10.0, delta=0.1)
                self.assertFalse(st2["filament_moisture_alert"])
                self.assertTrue(st2["pcb_heat_soak_warning"])

                # 3) Advance past 300s staleness timeout -> sensor marked unavailable without crashing
                clk.advance(310.0)
                st_stale = hub.status()
                self.assertIn("lab_zone_1", st_stale["stale_sources"])
                self.assertTrue(st_stale["zones"]["lab_zone_1"]["unavailable"])
                self.assertEqual(st_stale["zones"]["lab_zone_1"]["status"], "unavailable")
                self.assertEqual(st_stale["severity"], 0.0)
            finally:
                hub.close()

    def test_stepped_hysteresis_printer_floor_duplicate_suppression_and_manual_override(self) -> None:
        clk = FakeClock(1700000000.0)
        mqtt_events: list[tuple[str, str, bool]] = []
        http_events: list[tuple[str, str, dict, bytes]] = []

        def _mqtt_cb(topic: str, payload: str, retain: bool) -> None:
            mqtt_events.append((topic, payload, retain))

        def _http_cb(method: str, url: str, headers: dict, body: bytes) -> tuple[int, str]:
            http_events.append((method, url, headers, body))
            return 200, '{"ok":true}'

        with tempfile.TemporaryDirectory() as td:
            hub = self.mod.AirQualityHub(
                Path(td) / "air.db",
                mqtt_host="127.0.0.1",
                clock=clk,
                mqtt_publish_fn=_mqtt_cb,
                http_dispatch_fn=_http_cb,
            )
            try:
                hub.register_device(
                    {
                        "id": "exhaust_pwm",
                        "type": "pwm_fan",
                        "transport": "mqtt",
                        "topic": "lab/fan/set",
                    }
                )
                hub.register_device(
                    {
                        "id": "lab_wled",
                        "type": "wled_hud",
                        "transport": "http_rest",
                        "url": "http://192.168.1.40",
                    }
                )
                hub.register_device(
                    {
                        "id": "tuya_purifier",
                        "type": "air_purifier",
                        "transport": "tuya_bridge",
                        "bridge_url": "http://127.0.0.1:8196",
                        "tuya_device_id": "purifier1",
                    }
                )
                hub.register_device(
                    {
                        "id": "ha_purifier",
                        "type": "air_purifier",
                        "transport": "homeassistant",
                        "ha_url": "http://192.168.1.30:8123",
                        "ha_token": "secret-ha-token",
                        "entity_id": "fan.lab_hepa",
                    }
                )
                hub.register_device(
                    {
                        "id": "stepped_duct",
                        "type": "slow_pwm_fan",
                        "control_mode": "stepped",
                        "transport": "mqtt",
                        "topic": "lab/duct/step",
                    }
                )

                # Live threshold update persists to data/config.json
                hub.update_thresholds({"hcho_ppb": 80.0, "pm2_5": 35.0})
                self.assertTrue((Path(td) / "config.json").is_file())

                # Nominal clean air -> 0%
                st0 = hub.ingest({"ts": clk.now, "pm2_5": 3.0, "co2_ppm": 450.0})
                self.assertEqual(st0["target_pct"], 0)

                # Step-up to 40% (severity = 16 / 35 = 0.457 >= 0.42)
                st40 = hub.ingest({"ts": clk.advance(10), "pm2_5": 16.0})
                self.assertEqual(st40["target_pct"], 40)

                # Hysteresis deadband: dip to severity 0.34 (12 / 35 = 0.343 >= 0.30 release) -> HOLDS 40%!
                dispatches_before = len([e for e in mqtt_events if e[0] == "lab/fan/set"])
                st_hold = hub.ingest({"ts": clk.advance(10), "pm2_5": 12.0})
                self.assertEqual(st_hold["target_pct"], 40)
                # Duplicate-command suppression: fan did NOT re-send identical 40% command!
                dispatches_after = len([e for e in mqtt_events if e[0] == "lab/fan/set"])
                self.assertEqual(dispatches_before, dispatches_after)
                self.assertGreater(hub.suppressed_command_count, 0)

                # Drop below 0.30 release (9 / 35 = 0.257 >= 0.15) -> steps down to 20% once that has lasted 5 minutes
                self.assertEqual(hub.ingest({"ts": clk.advance(10), "pm2_5": 9.0})["target_pct"], 40)
                st20 = hub.ingest({"ts": clk.advance(290), "pm2_5": 9.0})
                self.assertEqual(st20["target_pct"], 20)

                # Clean air with active PLA printer -> active_printers >= 1 keeps 20% floor!
                hub.set_fleet_state({"online_count": 1, "printing_count": 1, "paused_or_failed": 0, "active_materials": ["PLA"]})
                st_pla = hub.ingest({"ts": clk.advance(10), "pm2_5": 2.0})
                self.assertEqual(st_pla["target_pct"], 20)

                # High-VOC ABS printing raises baseline floor to 40%!
                hub.set_fleet_state({"online_count": 1, "printing_count": 1, "paused_or_failed": 0, "active_materials": ["ABS"]})
                st_abs = hub.status()
                self.assertEqual(st_abs["target_pct"], 40)

                # Check WLED Aurora state when printing & clean
                wled_bodies = [json.loads(b.decode("utf-8")) for _m, u, _h, b in http_events if "192.168.1.40" in u]
                self.assertTrue(any(p.get("preset_label") == "Aurora" and p["seg"][0]["sx"] == 100 for p in wled_bodies))

                # Manual override yield (default 20 min): user sets fan to 25% -> pauses auto step-up at moderate 0.65 severity
                hub.set_fleet_state({"online_count": 1, "printing_count": 0, "paused_or_failed": 0, "active_materials": []})
                hub.set_manual_override(25, minutes=20, source="ui")
                st_ov = hub.ingest({"ts": clk.advance(30), "pm2_5": 23.0})  # severity 0.657
                self.assertEqual(st_ov["target_pct"], 25)
                self.assertTrue(st_ov["override"]["active"])
                self.assertFalse(st_ov["override"]["emergency_override"])

                # Real hazard (HCHO >= 80 ppb -> ratio >= 1.0) breaks manual override to 100%!
                st_haz = hub.ingest({"ts": clk.advance(30), "hcho_ppb": 92.0, "pm2_5": 23.0})
                self.assertEqual(st_haz["target_pct"], 100)
                self.assertTrue(st_haz["override"]["emergency_override"])
                self.assertIn("Formaldehyde", st_haz["dominant_pollutant"])

                # WLED switches to Lava (sx=200) on fume alert; HA purifier receives Bearer token & turbo preset; stepped fan hits HIGH
                wled_bodies_after = [json.loads(b.decode("utf-8")) for _m, u, _h, b in http_events if "192.168.1.40" in u]
                self.assertEqual(wled_bodies_after[-1]["preset_label"], "Lava")
                self.assertEqual(wled_bodies_after[-1]["seg"][0]["sx"], 200)
                ha_calls = [(u, h, json.loads(b.decode("utf-8"))) for _m, u, h, b in http_events if "192.168.1.30:8123" in u]
                self.assertTrue(any(h.get("Authorization") == "Bearer secret-ha-token" and d.get("preset_mode") == "turbo" for _u, h, d in ha_calls))
                stepped_msgs = [json.loads(p) for t, p, _r in mqtt_events if t == "lab/duct/step"]
                self.assertTrue(any(m.get("level") == "LOW" for m in stepped_msgs))
                self.assertTrue(any(m.get("level") == "HIGH" for m in stepped_msgs))

                # After 20 minutes, manual override expires automatically back to auto curve
                clk.advance(20 * 60 + 5)
                st_exp = hub.ingest({"ts": clk.now, "hcho_ppb": 5.0, "pm2_5": 2.0})
                self.assertFalse(st_exp["override"]["active"])
                self.assertEqual(st_exp["target_pct"], 40)  # the room is aired for an hour after ABS
                clk.advance(3600)
                self.assertEqual(hub.ingest({"ts": clk.now, "hcho_ppb": 5.0, "pm2_5": 2.0})["target_pct"], 0)
            finally:
                hub.close()

    def test_sanitizer_safety_interlock_max_runtime_and_post_purge(self) -> None:
        clk = FakeClock(1700000000.0)
        with tempfile.TemporaryDirectory() as td:
            # Its commands arrive: a room whose OFF got lost stays unsafe
            hub = self.mod.AirQualityHub(Path(td) / "air.db", clock=clk, mqtt_publish_fn=lambda *_args: None)
            try:
                hub.register_device(
                    {
                        "id": "lab_ozone",
                        "type": "air_sanitizer",
                        "sanitizer_type": "ozone_open",
                        "transport": "mqtt",
                        "max_runtime_min": 15,
                        "exhaust_purge_min": 20,
                    }
                )
                # Blocked while occupancy is unknown
                with self.assertRaises(PermissionError):
                    hub.control_sanitizer("lab_ozone", "arm")
                with self.assertRaises(PermissionError):
                    hub.control_sanitizer("lab_ozone", "start")

                # Blocked while occupied
                hub.set_occupancy("occupied")
                with self.assertRaises(PermissionError):
                    hub.control_sanitizer("lab_ozone", "start")

                # Empty but NOT armed -> still blocked!
                hub.set_occupancy("empty")
                with self.assertRaises(PermissionError):
                    hub.control_sanitizer("lab_ozone", "start")

                # Empty + armed -> starts cleanly, safe_to_enter becomes False
                hub.control_sanitizer("lab_ozone", "arm")
                res = hub.control_sanitizer("lab_ozone", "start")
                self.assertTrue(res["sanitizer"]["active"])
                self.assertFalse(res["safe_to_enter"])

                # Advance past max_runtime_min (15 min) -> auto-stops, starts 20 min 100% exhaust purge!
                clk.advance(15 * 60 + 2)
                st_purge = hub.tick()
                self.assertFalse(st_purge["sanitizers"]["lab_ozone"]["active"])
                self.assertEqual(st_purge["sanitizers"]["lab_ozone"]["state"], "purging")
                self.assertTrue(st_purge["purge_active"])
                self.assertEqual(st_purge["target_pct"], 100)
                self.assertFalse(st_purge["safe_to_enter"])

                # Advance 10 min into purge -> still purging & unsafe to enter
                clk.advance(10 * 60)
                st_mid = hub.tick()
                self.assertTrue(st_mid["purge_active"])
                self.assertFalse(st_mid["safe_to_enter"])
                self.assertEqual(st_mid["target_pct"], 100)

                # Advance past 20 min purge -> safe_to_enter flips back to True!
                clk.advance(11 * 60)
                st_done = hub.tick()
                self.assertFalse(st_done["purge_active"])
                self.assertTrue(st_done["safe_to_enter"])
                self.assertEqual(st_done["sanitizers"]["lab_ozone"]["state"], "idle")

                # Mid-run occupancy abort: start again then someone enters -> immediate OFF + purge!
                hub.control_sanitizer("lab_ozone", "arm")
                hub.control_sanitizer("lab_ozone", "start")
                st_abort = hub.set_occupancy("occupied")
                self.assertFalse(st_abort["sanitizers"]["lab_ozone"]["active"])
                self.assertFalse(st_abort["sanitizers"]["lab_ozone"]["armed"])
                self.assertTrue(st_abort["purge_active"])
                self.assertEqual(st_abort["target_pct"], 100)
                self.assertFalse(st_abort["safe_to_enter"])
            finally:
                hub.close()

    def test_device_secret_redaction_ssrf_blocking_ha_discovery_ram_mode_and_tcp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_file = Path(td) / "air.db"
            # Test RAM-only logging mode (`logging_enabled=False` creates no SQLite file on disk)
            # and non-blocking async actuator dispatch with mocked HTTP transport.
            hub = self.mod.AirQualityHub(
                db_file,
                logging_enabled=False,
                http_dispatch_fn=lambda *a: (200, '{"ok":true}'),
                async_dispatch=True,
            )
            srv = ThreadingHTTPServer(("127.0.0.1", 0), self.mod.make_handler(hub, api_token="hub-test-token"))
            http_port = srv.server_address[1]
            tcp_srv = self.mod.AirQualityTcpServer(hub, "127.0.0.1", 0, api_token="hub-test-token")
            tcp_srv.start()
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
            try:
                self.assertFalse(db_file.exists(), "RAM-only mode must not create SQLite db file")

                # Register HA device with Bearer token -> redacted in GET, file mode 0600
                code, raw = _http_req(
                    f"http://127.0.0.1:{http_port}/api/devices",
                    method="POST",
                    token="hub-test-token",
                    body={
                        "id": "ha_purifier",
                        "type": "air_purifier",
                        "transport": "homeassistant",
                        "ha_url": "http://192.168.1.20:8123",
                        "ha_token": "super-secret-ha-bearer-token-999",
                        "entity_id": "fan.lab_purifier",
                        "local_key": "tuya-secret-local-key-xyz",
                    },
                )
                self.assertEqual(code, 200)
                self.assertNotIn("super-secret-ha-bearer-token-999", raw)
                self.assertNotIn("tuya-secret-local-key-xyz", raw)
                self.assertIn("***REDACTED***", raw)
                mode = stat.S_IMODE(os.stat(Path(td) / "devices.json").st_mode)
                self.assertEqual(mode, 0o600)

                # GET /api/devices also redacts secrets
                c_list, list_raw = _http_req(f"http://127.0.0.1:{http_port}/api/devices")
                self.assertEqual(c_list, 200)
                self.assertNotIn("super-secret-ha-bearer-token-999", list_raw)
                self.assertNotIn("tuya-secret-local-key-xyz", list_raw)

                # SSRF blocks cloud metadata & public internet IPs
                c_meta, _ = _http_req(
                    f"http://127.0.0.1:{http_port}/api/devices",
                    method="POST",
                    token="hub-test-token",
                    body={
                        "id": "bad_meta",
                        "type": "wled_hud",
                        "transport": "http_rest",
                        "url": "http://169.254.169.254/latest/meta-data",
                    },
                )
                self.assertEqual(c_meta, 400)

                c_pub, _ = _http_req(
                    f"http://127.0.0.1:{http_port}/api/devices",
                    method="POST",
                    token="hub-test-token",
                    body={
                        "id": "bad_pub",
                        "type": "wled_hud",
                        "transport": "http_rest",
                        "url": "http://8.8.8.8/json/state",
                    },
                )
                self.assertEqual(c_pub, 400)

                # Home Assistant MQTT Discovery payload structure: NO `device_class: gas` on HCHO!
                c_ha, ha_raw = _http_req(f"http://127.0.0.1:{http_port}/api/ha/discovery")
                self.assertEqual(c_ha, 200)
                configs = json.loads(ha_raw)["configs"]
                by_topic = {c["topic"]: c["payload"] for c in configs}
                hcho_cfg = by_topic["homeassistant/sensor/phonecluster_aq/hcho_ppb/config"]
                self.assertNotEqual(hcho_cfg.get("device_class"), "gas")
                self.assertNotIn("device_class", hcho_cfg)
                self.assertEqual(hcho_cfg["unit_of_measurement"], "ppb")
                self.assertEqual(hcho_cfg["state_class"], "measurement")
                self.assertIn("homeassistant/sensor/phonecluster_aq/chemical_fume_anomaly/config", by_topic)
                self.assertIn("homeassistant/binary_sensor/phonecluster_aq/ventilation_needed/config", by_topic)
                self.assertIn("homeassistant/fan/phonecluster_aq/exhaust/config", by_topic)
                self.assertIn("homeassistant/number/phonecluster_aq/thr_hcho_ppb/config", by_topic)

                # Prometheus /metrics & Markdown report
                c_m, m_txt = _http_req(f"http://127.0.0.1:{http_port}/metrics")
                self.assertEqual(c_m, 200)
                self.assertIn("phonecluster_aq_severity", m_txt)
                c_r, r_md = _http_req(f"http://127.0.0.1:{http_port}/api/report?format=md")
                self.assertEqual(c_r, 200)
                self.assertIn("# PhoneCluster Air Quality Lab Report", r_md)

                # TCP :8183 control socket smoke test
                with socket.create_connection(("127.0.0.1", tcp_srv.bound_port), timeout=5.0) as s:
                    s.sendall(b"PING\nAUTH hub-test-token\nOVERRIDE 60 15\nAUTO\n")
                    lines = b""
                    s.settimeout(2.0)
                    while lines.count(b"\n") < 4:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        lines += chunk
                    decoded = [json.loads(l) for l in lines.decode("utf-8").splitlines() if l.strip()]
                    self.assertTrue(decoded[0]["pong"])
                    self.assertEqual(decoded[1], {"auth": "ok"})
                    self.assertEqual(decoded[2]["target_pct"], 60)
                    self.assertTrue(decoded[2]["override"]["active"])
                    self.assertFalse(decoded[3]["override"]["active"])
            finally:
                tcp_srv.stop()
                srv.shutdown()
                srv.server_close()
                hub.close()


class TestPrintFarmFleetAndBridges(unittest.TestCase):
    def test_fleet_air_hub_sync_material_counters_batch_alert_and_ai_failsafe(self) -> None:
        fleet_mod = _load_script("printfarm_fleet_ai_test", EDGE_DIR / "printfarm_fleet_ai.py")

        # Verify $PHONECLUSTER_SERVICES auto-discovery
        discovered = fleet_mod.discover_service_url(
            "",
            fleet_mod._AIR_HUB_SERVICE_KEYS,
            services_env=json.dumps({"air-quality-ai-guardian": "http://10.77.1.2:8182"}),
        )
        self.assertEqual(discovered, "http://10.77.1.2:8182")

        calls: list[tuple[str, str, str]] = []
        hub_clean_mode = {"clean": True}

        def _mock_http(method: str, url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, str]:
            calls.append((method, url, body.decode("utf-8", errors="replace")))
            if url.endswith("/api/status"):
                if hub_clean_mode["clean"]:
                    return 200, json.dumps({"safe_to_enter": True, "target_pct": 0, "severity": 0.1, "purge_active": False})
                return 200, json.dumps({"safe_to_enter": False, "target_pct": 100, "severity": 0.95, "purge_active": True, "dominant_pollutant": "Formaldehyde (90 ppb)"})
            if "/chat/completions" in url:
                raise TimeoutError("simulated llama-server timeout")
            return 200, '{"ok":true}'

        with tempfile.TemporaryDirectory() as td:
            fleet = fleet_mod.PrintFarmFleetAI(
                moonraker_url="http://127.0.0.1:7125",
                air_quality_hub_url="http://127.0.0.1:8182",
                ai_supervisor_url="http://127.0.0.1:8081",
                restock_webhook_url="http://127.0.0.1:9999/restock",
                auto_pause=True,
                streak_threshold=2,
                restock_interval_g=1000.0,
                data_dir=Path(td),
                http_client_fn=_mock_http,
            )

            # 1) Bambu printer access_code is redacted in GET /status and /printers
            r1 = fleet.update_printer(
                {
                    "id": "printer_a",
                    "state": "printing",
                    "material": "ABS",
                    "access_code": "12345678",
                }
            )
            self.assertEqual(r1["printer"]["access_code"], "***REDACTED***")
            self.assertNotIn("12345678", json.dumps(fleet.status()))
            # Verified push to Air Quality Hub /api/fleet
            fleet_pushes = [json.loads(b) for m, u, b in calls if u.endswith("/api/fleet")]
            self.assertEqual(len(fleet_pushes), 1)
            self.assertEqual(fleet_pushes[0]["printing_count"], 1)
            self.assertEqual(fleet_pushes[0]["active_materials"], ["ABS"])

            # 2) Material gram counter triggers restock webhook on crossing 1000 g
            self.assertIsNone(fleet.record_material_usage("PLA", 600.0))
            restock_alert = fleet.record_material_usage("PLA+", 450.0)  # normalized -> PLA, total 1050 g
            self.assertIsNotNone(restock_alert)
            self.assertEqual(restock_alert["material"], "PLA")
            self.assertTrue(any(u.endswith("/restock") for _m, u, _b in calls))

            # 3) Batch finished (printing 1 -> 0) queries air hub -> clean alert
            r_done = fleet.update_printer({"id": "printer_a", "state": "idle", "material": "ABS"})
            self.assertIsNotNone(r_done["batch_alert"])
            self.assertIn("lab air is clean", r_done["batch_alert"]["message"])
            self.assertTrue(r_done["batch_alert"]["safe_to_enter"])

            # Start & finish second batch while hub is purging -> "exhaust still purging" alert
            hub_clean_mode["clean"] = False
            fleet.update_printer({"id": "printer_a", "state": "printing", "material": "ASA"})
            r_purging = fleet.update_printer({"id": "printer_a", "state": "idle", "material": "ASA"})
            self.assertIn("exhaust still purging", r_purging["batch_alert"]["message"])
            self.assertFalse(r_purging["batch_alert"]["safe_to_enter"])

            # 4) Deterministic fail-safe: even though llama-server times out, Moonraker auto-pause STILL runs!
            rng = random.Random(42)
            chaos = bytes(rng.randrange(0, 256) for _ in range(4096))
            fleet._watch.look = failure_is(chaos)
            fleet.evaluate_frame(chaos)
            rec2 = fleet.evaluate_frame(chaos)
            self.assertTrue(rec2["pause_triggered"])
            self.assertEqual(fleet.pause_triggered_count, 1)
            self.assertTrue(any("/printer/print/pause" in u for _m, u, _b in calls))
            self.assertFalse(rec2["ai_briefing"]["ok"])

    def test_tuya_local_bridge_lan_guard_redaction_and_dps(self) -> None:
        mod = _load_script("tuya_local_bridge_test", EDGE_DIR / "tuya_local_bridge.py")
        driver_calls: list[tuple[str, str, dict | None]] = []

        def _fake_driver(dev: dict, action: str, dps: dict | None) -> dict:
            driver_calls.append((dev["id"], action, dps))
            return {"dps": dps or {"1": True, "3": 40}}

        with tempfile.TemporaryDirectory() as td:
            bridge = mod.TuyaLocalBridge(Path(td), driver_fn=_fake_driver)
            # Blocks public & metadata IPs
            with self.assertRaises(ValueError):
                bridge.register_device({"id": "pub1", "ip": "8.8.8.8", "local_key": "abc"})
            with self.assertRaises(ValueError):
                bridge.register_device({"id": "meta1", "ip": "169.254.169.254", "local_key": "abc"})

            # Registers LAN device, stores chmod 0600, redacts local_key
            reg = bridge.register_device(
                {"id": "purifier1", "ip": "192.168.1.77", "local_key": "my-tuya-secret-key", "version": "3.4"}
            )
            self.assertEqual(reg["local_key"], "***REDACTED***")
            self.assertEqual(stat.S_IMODE(os.stat(Path(td) / "tuya_devices.json").st_mode), 0o600)
            self.assertNotIn("my-tuya-secret-key", json.dumps(bridge.list_devices()))

            # Set DPS & query status
            res = bridge.set_dps("purifier1", {"1": True, "3": 60})
            self.assertTrue(res["ok"])
            self.assertEqual(driver_calls[-1], ("purifier1", "set_dps", {"1": True, "3": 60}))
            st = bridge.get_status("purifier1")
            self.assertTrue(st["ok"])

    def test_sds011_frame_parsing_checksum_sleep_cmd_and_ha_discovery(self) -> None:
        mod = _load_script("usb_pm_sds011_bridge_test", EDGE_DIR / "usb_pm_sds011_bridge.py")
        sleep_cmd = mod.build_sds011_sleep_cmd(sleep=True)
        work_cmd = mod.build_sds011_sleep_cmd(sleep=False)
        self.assertEqual(len(sleep_cmd), 19)
        self.assertEqual(sleep_cmd[0], 0xAA)
        self.assertEqual(sleep_cmd[1], 0xB4)
        self.assertEqual(sleep_cmd[4], 0x00)
        self.assertEqual(work_cmd[4], 0x01)
        self.assertEqual(sleep_cmd[-1], 0xAB)

        # Construct valid 10-byte SDS011 frame: PM2.5 = 12.5 (125 = 0x7D, 0x00), PM10 = 34.0 (340 = 0x54, 0x01)
        data = bytes([0x7D, 0x00, 0x54, 0x01, 0xA1, 0xB2])
        cksum = sum(data) & 0xFF
        frame = bytes([0xAA, 0xC0]) + data + bytes([cksum, 0xAB])
        pm25, pm10 = mod.parse_sds011_frame(frame)
        self.assertEqual(pm25, 12.5)
        self.assertEqual(pm10, 34.0)

        # Corrupted checksum rejected
        bad_frame = bytes([0xAA, 0xC0]) + data + bytes([(cksum ^ 0xFF), 0xAB])
        with self.assertRaises(ValueError):
            mod.parse_sds011_frame(bad_frame)

        cfgs = mod.build_sds011_ha_discovery("lab_pm")
        self.assertEqual(len(cfgs), 2)
        self.assertEqual(cfgs[0][1]["device_class"], "pm25")
        self.assertEqual(cfgs[1][1]["device_class"], "pm10")


class TestCatalogAndHardwareTemplates(unittest.TestCase):
    def test_full_catalog_integrity_including_new_printlab_profiles(self) -> None:
        json_files = sorted(APPS_DIR.glob("*.json"))
        self.assertGreaterEqual(len(json_files), 49)

        reserved_ports = {8080, 8765, 8766, 8767, 8888}
        seen_exposed: dict[tuple[str, int], str] = {}
        by_name: dict[str, dict] = {}

        for p in json_files:
            clean = validate_profile(json.loads(p.read_text(encoding="utf-8")))
            self.assertEqual(clean["name"], p.stem)
            self.assertIn(clean["category"], VALID_APP_CATEGORIES)
            if clean["type"] == "app":
                self.assertIn(clean["mode"], VALID_APP_MODES)
                self.assertIsNotNone(clean["max_cpus"])
                for ps in clean["ports"]:
                    ex_port = int(ps.get("expose") or ps["internal"])
                    self.assertNotIn(ex_port, reserved_ports, f"{p.name} collides with reserved port {ex_port}")
                    key = (ps["proto"], ex_port)
                    self.assertNotIn(key, seen_exposed, f"Port collision {key} between {seen_exposed.get(key)} and {p.name}")
                    seen_exposed[key] = clean["name"]
                for ad_cfg in clean["adapters"].values():
                    if ad_cfg.get("install_script"):
                        self.assertTrue((REPO_ROOT / ad_cfg["install_script"]).is_file(), f"Missing {ad_cfg['install_script']}")
            by_name[clean["name"]] = clean

        # Verify all new profiles & stack exist and resolve cleanly
        for required in (
            "tuya-local-bridge",
            "usb-pm-sds011-bridge",
            "go2rtc-camera-hub",
            "printlab-smart-home-stack",
        ):
            self.assertIn(required, by_name)

        stack = by_name["printlab-smart-home-stack"]
        self.assertEqual(stack["type"], "stack")
        for step in stack["services"]:
            self.assertIn(step["app"], by_name)
            self.assertEqual(by_name[step["app"]]["type"], "app")

    def test_generic_esphome_and_homeassistant_templates(self) -> None:
        air_yaml = (ESP32_DIR / "esphome_air_monitor_scd41_ens160_sfa40.yaml").read_text(encoding="utf-8")
        fan_yaml = (ESP32_DIR / "esphome_fan_pwm_and_slowpwm.yaml").read_text(encoding="utf-8")
        ha_yaml = (HA_DIR / "printlab_bridge_automations.yaml").read_text(encoding="utf-8")

        self.assertIn("output_power: 8.5dB", air_yaml)
        self.assertIn("chemical_fume_anomaly_ppm", air_yaml)
        self.assertIn("dew_point_c", air_yaml)
        self.assertIn("absolute_humidity_gm3", air_yaml)
        self.assertIn("pcb_thermal_delta_c", air_yaml)
        # Ensure no active YAML directive sets invalid `device_class: gas` on formaldehyde
        non_comment_lines = [l for l in air_yaml.splitlines() if not l.lstrip().startswith("#")]
        air_yaml_code = "\n".join(non_comment_lines)
        self.assertNotIn("device_class: gas", air_yaml_code)
        self.assertNotIn('device_class: "gas"', air_yaml_code)

        self.assertIn("platform: ledc", fan_yaml)
        self.assertIn("platform: slow_pwm", fan_yaml)
        self.assertIn("ac_dimmer", fan_yaml)

        self.assertIn("/api/fleet", ha_yaml)
        self.assertIn("/api/override", ha_yaml)
        self.assertIn("/api/occupancy", ha_yaml)
        self.assertIn("context.user_id is not none", ha_yaml)


if __name__ == "__main__":
    unittest.main()
