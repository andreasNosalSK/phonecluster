"""The air-quality hub writes to flash rarely, and publishes to MQTT without starting programs."""

from __future__ import annotations

import importlib.util
import json
import socket
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

APPS_DIR = Path(__file__).resolve().parent.parent / "scripts" / "apps"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"{name}_bundled_test", APPS_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class FakeBroker:
    """Accepts MQTT 3.1.1 logins on 127.0.0.1 and keeps what is published."""

    def __init__(self) -> None:
        self.messages: list[tuple[int, str, bytes]] = []
        self.logins: list[bytes] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @staticmethod
    def _packet(stream: Any) -> tuple[int, bytes]:
        kind, size, shift = stream.read(1), 0, 0
        while kind:
            digit = stream.read(1)[0]
            size |= (digit & 127) << shift
            shift += 7
            if not digit & 128:
                return kind[0], stream.read(size)
        return 0, b""

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn, conn.makefile("rb") as stream:
                conn.settimeout(5)
                self.logins.append(self._packet(stream)[1])
                conn.sendall(b"\x20\x02\x00\x00")
                while True:
                    try:
                        kind, body = self._packet(stream)
                    except OSError:
                        break
                    if kind & 0xF0 == 0x30:
                        size = int.from_bytes(body[:2], "big")
                        self.messages.append((kind, body[2:2 + size].decode(), body[2 + size:]))
                    if kind in (0, 0xE0):
                        break

    def close(self) -> None:
        if self.sock.fileno() < 0:
            return
        self.sock.shutdown(socket.SHUT_RDWR)
        self.thread.join(5)
        self.sock.close()


class TestAirHub(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load("air_quality_hub")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "air.db"
        self.now = 1_700_000_000.0

    def _hub(self, **kwargs: Any) -> Any:
        hub = self.mod.AirQualityHub(self.db, clock=lambda: self.now, **kwargs)
        self.addCleanup(hub.close)
        return hub

    def _saved(self) -> list[float]:
        conn = sqlite3.connect(self.db)
        try:
            return [row[0] for row in conn.execute("SELECT pm25 FROM readings ORDER BY id")]
        finally:
            conn.close()

    def test_readings_are_saved_together_and_none_is_lost_on_a_normal_stop(self) -> None:
        hub = self._hub()
        with mock.patch.object(self.mod.time, "monotonic", return_value=10_000.0) as clock:
            for pm in range(1, 6):
                snap = hub.ingest({"pm2_5": pm, "ts": self.now})
                self.now += 60
            self.assertEqual(snap["count"], 5)
            self.assertEqual(self._saved(), [1.0])  # the first at once, the others wait
            clock.return_value += self.mod.DB_FLUSH_SEC
            hub.tick()
            self.assertEqual(self._saved(), [1.0, 2.0, 3.0, 4.0, 5.0])
            hub.ingest({"pm2_5": 6, "ts": self.now})
        hub.close()
        self.assertEqual(self._saved()[-1], 6.0)

        again = self._hub()
        self.assertEqual((again.status()["count"], again.status()["latest"]["pm25"]), (6, 6.0))

    def test_old_readings_go_and_a_future_date_does_not_empty_the_history(self) -> None:
        hub = self._hub()
        hub._last_flush = self.mod.time.monotonic()  # as on a computer that just started: all readings go in one batch
        old = self.now - self.mod.RETENTION_SEC - 60
        hub.ingest({"pm2_5": 1, "ts": old})
        hub.ingest({"pm2_5": 2, "ts": self.now})
        with hub._lock:
            hub._flush_readings_locked()
        self.assertEqual(self._saved(), [2.0])
        hub.ingest({"pm2_5": 3, "ts": self.now + 10 * self.mod.RETENTION_SEC})
        hub.close()
        self.assertEqual(self._saved(), [2.0, 3.0])

    def test_a_database_error_does_not_stop_the_fan_control(self) -> None:
        hub = self._hub()
        hub._conn.close()
        with mock.patch("builtins.print"):
            snap = hub.ingest({"pm2_5": 900, "ts": self.now})
        self.assertEqual(snap["target_pct"], 100)

    def test_ram_only_mode_keeps_no_database(self) -> None:
        hub = self._hub(logging_enabled=False)
        for pm in range(200):
            snap = hub.ingest({"pm2_5": pm, "ts": self.now})
        self.assertEqual(snap["count"], self.mod.ANALYTICS_ROWS)
        self.assertFalse(self.db.exists())
        self.assertEqual(hub._unsaved_rows, [])
        hub.set_logging_enabled(True)
        hub.ingest({"pm2_5": 7, "ts": self.now})
        hub.set_logging_enabled(False)
        self.assertEqual(self._saved(), [7.0])

    def test_home_assistant_state_is_retained_and_not_repeated(self) -> None:
        broker = FakeBroker()
        self.addCleanup(broker.close)
        hub = self._hub(mqtt_host="127.0.0.1", mqtt_port=broker.port, ha_mqtt_discovery=True)
        hub.start_mqtt_listener()
        for _ in range(500):  # it says once what it knows, as soon as the broker answers
            if any(topic == "phonecluster/aq/state" for _kind, topic, _body in broker.messages):
                break
            threading.Event().wait(0.02)
        with mock.patch.object(self.mod.time, "monotonic", return_value=self.mod.time.monotonic() + 1000) as clock:
            hub.ingest({"pm2_5": 4, "ts": self.now})
            hub.tick()
            hub.tick()
            hub.ingest({"pm2_5": 5, "ts": self.now})  # a mere measurement waits a little
            clock.return_value += self.mod.HA_STATE_MIN_SEC
            hub.ingest({"pm2_5": 6, "ts": self.now})
        hub.close()
        broker.close()
        states = [(kind, json.loads(body)["fused_metrics"].get("pm2_5"))
                  for kind, topic, body in broker.messages if topic == "phonecluster/aq/state"]
        self.assertEqual(states, [(0x31, None), (0x31, 4.0), (0x31, 6.0)])

    def test_an_absent_broker_is_not_tried_for_every_reading(self) -> None:
        hub = self._hub(mqtt_host="127.0.0.1", mqtt_port=9)
        hub.ha_mqtt_discovery = True
        with mock.patch.object(hub, "_mqtt_publish", return_value=False) as publish:
            for pm in range(5):
                hub.ingest({"pm2_5": pm, "ts": self.now})
            states = [c for c in publish.call_args_list if c.args[0] == "phonecluster/aq/state"]
            self.assertEqual(len(states), 1)
            hub._next_ha_state_at = 0.0
            hub.tick()
            states = [c for c in publish.call_args_list if c.args[0] == "phonecluster/aq/state"]
            self.assertEqual(len(states), 2)

    def test_the_tcp_server_stops_at_once_although_it_sleeps(self) -> None:
        srv = self.mod.AirQualityTcpServer(self._hub(), "127.0.0.1", 0, api_token="t")
        srv.start()
        with socket.create_connection(("127.0.0.1", srv.bound_port), timeout=5) as conn:
            conn.sendall(b"PING\n")
            self.assertEqual(json.loads(conn.recv(100)), {"pong": True})
        thread = srv._thread
        srv.stop()
        self.assertFalse(thread.is_alive())

    def test_a_broken_sensor_ends_neither_the_watchdog_nor_the_mqtt_listener(self) -> None:
        hub = self._hub(logging_enabled=False)
        hub.ingest({"zone": "lab", "pm2_5": 900, "temp_c": 21, "humidity_pct": 40})
        for value in (-273.15, -243.04, -243.6, -127.0, 1e308):
            with self.subTest(value=value):
                hub.handle_mqtt_message("printfarm/air/lab", json.dumps({"temp_c": value, "humidity_pct": 40}))
                snap = hub.tick()
                self.assertEqual((snap["target_pct"], snap["fused_metrics"]["temp_c"]), (100, 21.0))
        json.dumps(hub.ingest({"pm2_5": 1e308, "pressure_hpa": 1e308}), allow_nan=False)
        hub.handle_mqtt_message("phonecluster/aq/cmd/fan/percentage", "inf")
        hub.handle_mqtt_message("printfarm/air/lab", "[" * 100_000)

    def test_the_watchdog_goes_on_after_an_error(self) -> None:
        hub = self._hub(logging_enabled=False)
        second = threading.Event()

        def tick() -> None:
            if hub.tick.call_count > 1:
                second.set()
            raise ZeroDivisionError("float division by zero")

        with mock.patch.object(hub, "tick", side_effect=tick), mock.patch("builtins.print"):
            thread = threading.Thread(target=hub.watch, args=(0.001,), daemon=True)
            thread.start()
            self.assertTrue(second.wait(10))
            hub._stop.set()
            thread.join(10)
        self.assertFalse(thread.is_alive())

    def _ozone_hub(self, answers: Any, **kwargs: Any) -> Any:
        """A hub whose ozone generator records each command it gets; `answers()` says whether it is reachable."""
        def http(_method: str, _url: str, _headers: Any, body: bytes) -> tuple[int, str]:
            if not answers():
                return 503, "unreachable"
            self.commands.append(json.loads(body)["on"])
            return 200, "{}"

        self.commands: list[bool] = []
        return self._hub(http_dispatch_fn=http, logging_enabled=False, **kwargs)

    @staticmethod
    def _start_ozone(hub: Any) -> None:
        hub.register_device({
            "id": "ozone", "type": "air_sanitizer", "sanitizer_type": "ozone_open", "transport": "http_rest",
            "url": "http://192.168.1.9/relay", "max_runtime_min": 15, "exhaust_purge_min": 20,
        })
        hub.set_occupancy("empty")
        hub.control_sanitizer("ozone", "arm")
        hub.control_sanitizer("ozone", "start")

    def test_an_off_command_that_got_lost_is_sent_again_and_the_room_is_not_called_safe(self) -> None:
        reachable = True
        hub = self._ozone_hub(lambda: reachable)
        self._start_ozone(hub)
        reachable = False
        for _ in range(8):  # two hours, far longer than the purge
            self.now += 900
            snap = hub.tick()
        self.assertEqual(self.commands, [True])
        self.assertEqual((snap["safe_to_enter"], snap["target_pct"]), (False, 100))
        self.assertIn("DO NOT ENTER", snap["advisory"])

        again = self._ozone_hub(lambda: reachable)  # a restart does not forget it either
        self.assertFalse(again.tick()["safe_to_enter"])
        reachable = True
        self.now += 60
        again.tick()
        self.assertEqual(self.commands, [False])
        self.now += 19 * 60
        self.assertFalse(again.tick()["safe_to_enter"])  # the purge counts from the moment it was really off
        self.now += 2 * 60
        self.assertTrue(again.tick()["safe_to_enter"])
        self.assertEqual(self.commands, [False])

    def test_a_damaged_state_file_switches_the_sanitizer_off(self) -> None:
        self._start_ozone(self._ozone_hub(lambda: True))
        for damage in ("", "[]", '{"ozone": {"acti'):
            with self.subTest(damage=damage), mock.patch("builtins.print"):
                (self.db.parent / "sanitizer_state.json").write_text(damage, encoding="utf-8")
                hub = self._ozone_hub(lambda: True)
                self.assertEqual(self.commands, [False])
                self.assertFalse(hub.status()["safe_to_enter"])

    def test_a_sanitizer_does_not_start_when_its_state_cannot_be_saved(self) -> None:
        hub = self._ozone_hub(lambda: True)
        with mock.patch.object(self.mod, "_atomic_write_json", side_effect=OSError(28, "No space left on device")):
            hub.devices["ozone"] = {"id": "ozone", "type": "air_sanitizer", "transport": "http_rest", "url": "http://192.168.1.9/relay"}
            with self.assertRaisesRegex(PermissionError, "disk full"):
                hub.control_sanitizer("ozone", "start")
        self.assertEqual((self.commands, hub.status()["sanitizers"]["ozone"]["active"]), ([], False))

    def test_a_corrected_system_clock_neither_ends_a_purge_nor_prolongs_a_run(self) -> None:
        answers = {"http_dispatch_fn": lambda *_a: (200, "{}"), "logging_enabled": False}
        with mock.patch.object(self.mod.time, "time", return_value=self.now) as clock:
            hub = self.mod.AirQualityHub(self.db, **answers)
            self.addCleanup(hub.close)
            self._start_ozone(hub)
            hub.close()
            hub = self.mod.AirQualityHub(self.db, **answers)  # after a power cut: OFF, then a purge of 20 minutes
            self.addCleanup(hub.close)
            hub.ingest({"pm2_5": 4})
            clock.return_value += 3 * 3600  # now the time arrives from the network
            snap = hub.tick()
            self.assertEqual((snap["safe_to_enter"], snap["purge_active"], snap["stale_sources"]), (False, True, []))
            hub.close()
            clock.return_value -= 30 * 86400
            hub = self.mod.AirQualityHub(self.db, **answers)
            self.addCleanup(hub.close)
            left = hub._sanitizer_state["ozone"]["purge_until"] - hub._clock()
            self.assertTrue(0 < left <= 20 * 60, left)
            self.assertAlmostEqual(hub.ingest({"pm2_5": 4})["latest"]["ts"], clock.return_value, delta=1)


class TestMqttPassword(unittest.TestCase):
    """Every process of the phone's user can read the command lines of the others."""

    PASSWORD = "pass word-" + "x" * 32

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.seen = self.folder / "seen"
        for name in ("mosquitto_pub", "mosquitto_sub"):
            program = self.folder / name
            program.write_text(
                "#!/bin/sh\n"
                f'{{ echo "arguments $*"; ls -ld "$XDG_CONFIG_HOME/{name}"; cat "$XDG_CONFIG_HOME/{name}"; }} > "{self.seen}.new"\n'
                f'mv "{self.seen}.new" "{self.seen}"\n'
                "echo 'printfarm/air/lab {\"pm2_5\": 7}'\n"
            )
            program.chmod(0o755)
        path = mock.patch.dict("os.environ", {"PATH": f"{self.folder}:/usr/bin:/bin"})
        path.start()
        self.addCleanup(path.stop)

    def test_sending_starts_no_program(self) -> None:
        login = {"mqtt_host": "127.0.0.1", "mqtt_username": "me", "mqtt_password": self.PASSWORD}
        senders = {
            "printfarm_hub": lambda m, at: m.PrintFarmHub(**at)._emit_alert("k", "m"),
            "printfarm_fleet_ai": lambda m, at: m.PrintFarmFleetAI(**at)._emit_alert("k", "m"),
            "tuya_local_bridge": lambda m, at: m.TuyaLocalBridge(self.folder, **at)._publish_mqtt("plug", {"on": True}),
            "usb_pm_sds011_bridge": lambda m, at: m.Sds011Bridge(**at)._publish_mqtt("a/b", "{}"),
        }
        for name, send in senders.items():
            with self.subTest(program=name):
                broker = FakeBroker()
                self.addCleanup(broker.close)
                send(_load(name), {**login, "mqtt_port": broker.port})
                broker.close()
                self.assertEqual(len(broker.messages), 1)
                self.assertFalse(self.seen.exists())

    def test_the_air_hub_listens_without_a_program(self) -> None:
        mod = _load("air_quality_hub")
        broker = FakeBroker()
        self.addCleanup(broker.close)
        hub = mod.AirQualityHub(self.folder / "air.db", mqtt_host="127.0.0.1", mqtt_port=broker.port, mqtt_username="me", mqtt_password=self.PASSWORD)
        self.addCleanup(hub.close)
        hub.start_mqtt_listener()
        for _ in range(500):
            if broker.messages:
                break
            threading.Event().wait(0.02)
        self.assertTrue(broker.logins[0].endswith(b"\x00\x02me\x00" + bytes([len(self.PASSWORD)]) + self.PASSWORD.encode()))
        self.assertFalse(self.seen.exists())


if __name__ == "__main__":
    unittest.main()
