"""The air hub in a room with 3D printers: fan control, what it says about entering, MQTT, and the two sensor bridges."""

from __future__ import annotations

import contextlib
import http.client
import importlib.util
import json
import random
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

APPS_DIR = Path(__file__).resolve().parent.parent / "scripts" / "apps"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"{name}_print_air_test", APPS_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


AIR = _load("air_quality_hub")
MINUTE, HOUR = 60.0, 3600.0


class _HubCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.now = 1_700_000_000.0
        self.sent: list[tuple[str, str]] = []

    def _hub(self, **kwargs: Any) -> Any:
        kwargs.setdefault("mqtt_publish_fn", lambda topic, payload, _retain: self.sent.append((topic, payload)))
        hub = AIR.AirQualityHub(self.folder / "air.db", clock=lambda: self.now, logging_enabled=False, mqtt_host="127.0.0.1", **kwargs)
        self.addCleanup(hub.close)
        return hub

    def _print(self, hub: Any, *materials: str, online: int = 1, count: int | None = None, **more: Any) -> dict[str, Any]:
        return hub.set_fleet_state({
            "online_count": online, "printing_count": len(materials) if count is None else count, "active_materials": list(materials), **more,
        })

    def _later(self, hub: Any, seconds: float, **reading: Any) -> dict[str, Any]:
        """Let time pass as in the real program, with a reading or a tick every 15 seconds."""
        end = self.now + seconds
        while self.now < end:
            self.now = min(end, self.now + 15)
            snap = hub.ingest(reading) if reading else hub.tick()
        return snap


class TestFanControl(_HubCase):
    def test_the_room_is_aired_after_a_print(self) -> None:
        for material, speed, last in (("ABS", 40, 60), ("PLA", 20, 15)):
            with self.subTest(material=material):
                hub = self._hub()
                self.assertEqual(self._print(hub, material)["target_pct"], speed)
                self._later(hub, HOUR)
                self.assertEqual(self._print(hub)["target_pct"], speed)
                snap = self._later(hub, (last - 1) * MINUTE)
                self.assertEqual(snap["target_pct"], speed)
                self.assertIn("Airing after a print", snap["advisory"])
                self.assertEqual(self._later(hub, 7 * MINUTE)["target_pct"], 0)

    def test_abs_ends_while_pla_goes_on(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS", "PLA")
        self.assertEqual(self._print(hub, "PLA")["target_pct"], 40)
        self.assertEqual(self._later(hub, 70 * MINUTE)["target_pct"], 20)

    def test_filled_and_branded_materials_count_as_fumes(self) -> None:
        for name in ("ABS-CF", "ASA CF", "PA6-GF", "PAHT-CF", "PC BLEND", "GENERIC ABS+", "PA12", "PLA,ABS"):
            self.assertTrue(AIR.gives_off_fumes(name), name)
        for name in ("PLA", "PETG-CF", "TPU", "PCTG", "PLA+", "SPACE", ""):
            self.assertFalse(AIR.gives_off_fumes(name), name)

    def test_noise_does_not_make_the_fan_jump(self) -> None:
        hub, rng, changes, last = self._hub(), random.Random(7), 0, None
        for _ in range(4 * 360):  # six hours around the border between two speeds
            self.now += 15
            speed = hub.ingest({"tvoc_ppb": 260 * rng.gauss(1, 0.15)})["target_pct"]
            changes += last is not None and speed != last
            last = speed
        self.assertLess(changes, 24)  # it was more than 400

    def test_the_fan_speeds_up_at_once_and_goes_down_after_five_quiet_minutes(self) -> None:
        hub = self._hub()
        self.assertEqual(hub.ingest({"tvoc_ppb": 600})["target_pct"], 100)
        self.assertEqual(self._later(hub, 4 * MINUTE, tvoc_ppb=100)["target_pct"], 100)
        self.assertEqual(self._later(hub, 2 * MINUTE, tvoc_ppb=100)["target_pct"], 20)
        self.assertEqual(hub.ingest({"tvoc_ppb": 600})["target_pct"], 100)

    def test_a_hold_by_hand_does_not_jump_around_the_limit(self) -> None:
        hub = self._hub()
        hub.set_manual_override(20, minutes=60)
        speeds = set()
        for i in range(20):
            self.now += 15
            speeds.add(hub.ingest({"tvoc_ppb": 505 if i % 2 == 0 else 495})["target_pct"])
        self.assertEqual(speeds, {100})
        self.assertEqual(self._later(hub, 6 * MINUTE, tvoc_ppb=50)["target_pct"], 20)  # then the hold counts again

    def test_a_slow_dust_sensor_is_not_silent_between_its_readings(self) -> None:
        hub = self._hub()
        for _ in range(4):
            hub.ingest({"zone": "dust", "pm2_5": 40, "interval_sec": 300})
            self.assertEqual(self._later(hub, 310)["target_pct"], 100)
            self.assertEqual(hub.status()["stale_sources"], [])

    def test_a_sensor_that_falls_silent_in_bad_air_does_not_stop_the_fan(self) -> None:
        hub = self._hub()
        hub.ingest({"zone": "lab", "tvoc_ppb": 700})
        snap = self._later(hub, 30 * MINUTE)
        self.assertEqual((snap["target_pct"], snap["safe_to_enter"], snap["severity"]), (100, False, 0.0))
        self.assertIn("lab fell silent", snap["advisory"])
        snap = self._later(hub, 45 * MINUTE)
        self.assertEqual((snap["target_pct"], snap["safe_to_enter"]), (0, False))  # nobody measured that it is better
        self.assertTrue(hub.ingest({"zone": "lab", "tvoc_ppb": 50})["safe_to_enter"])

    def test_a_silent_sensor_counts_as_long_as_the_print_goes_on(self) -> None:
        hub = self._hub()
        self._print(hub, "PLA")
        hub.ingest({"tvoc_ppb": 420})
        self.assertEqual(self._later(hub, 5 * HOUR)["target_pct"], 80)

    def test_a_restart_during_a_print_keeps_the_fan_running(self) -> None:
        self._print(self._hub(), "ABS")
        self.sent.clear()
        hub = self._hub()
        hub.tick()
        self.assertEqual([json.loads(p)["fan_duty_pct"] for t, p in self.sent if t == "printfarm/fan/cmd"], [40])
        self.assertEqual(self._print(hub)["target_pct"], 40)  # the print ended meanwhile: airing
        self._later(hub, 50 * MINUTE)
        self.assertEqual(self._later(self._hub(), 50 * MINUTE)["target_pct"], 40)  # a restart begins the airing anew

    def test_the_print_state_is_written_only_when_it_changes(self) -> None:
        hub = self._hub()
        with mock.patch.object(AIR, "_atomic_write_json", wraps=AIR._atomic_write_json) as write:
            self._print(hub, "ABS", repeat_sec=300)
            for _ in range(24):
                self._later(hub, 5 * MINUTE, tvoc_ppb=80)
                self._print(hub, "ABS", repeat_sec=300)
            self._print(hub)
            self._later(hub, 2 * HOUR)
        self.assertEqual(write.call_count, 3)

    def test_a_damaged_print_state_is_put_aside(self) -> None:
        for damage in ("", "[]", '{"printing_count": "many"}', '{"printing_count": 1e999, "active_materials": [], "airing": ""}'):
            with self.subTest(damage=damage), mock.patch("builtins.print"):
                (self.folder / "print_state.json").write_text(damage, encoding="utf-8")
                self.assertEqual(self._hub().tick()["target_pct"], 0)
                self.assertTrue((self.folder / "print_state.json.damaged").exists())

    def test_a_silent_print_hub_does_not_end_the_print(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS", repeat_sec=300)
        self.assertFalse(self._later(hub, 10 * MINUTE)["print_hub_silent"])
        snap = self._later(hub, 10 * HOUR)
        self.assertEqual((snap["target_pct"], snap["print_hub_silent"]), (40, True))
        self.assertEqual(self._later(hub, 4 * HOUR)["target_pct"], 0)

    def test_an_older_print_hub_that_reports_only_changes_is_believed(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS")
        snap = self._later(hub, 20 * HOUR)
        self.assertEqual((snap["target_pct"], snap["print_hub_silent"]), (40, False))

    def test_a_printer_that_goes_offline_is_expected_to_print_on(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS", online=2)
        self._print(hub, online=1)
        self.assertEqual(self._later(hub, 110 * MINUTE)["target_pct"], 40)
        self.assertEqual(hub.status()["airing_after_print_sec"], 0)
        self._print(hub, online=2)  # back, and not printing: now the airing begins
        self.assertEqual(hub.status()["airing_after_print_sec"], 3600)

    def test_a_measured_warm_enclosure_keeps_its_warmth_while_the_air_is_good(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS")
        self.assertEqual(self._later(hub, 10 * MINUTE, enclosure_temp_c=50)["target_pct"], 40)  # nothing measures the fumes
        self.assertEqual(self._later(hub, 10 * MINUTE, enclosure_temp_c=50, tvoc_ppb=60)["target_pct"], 20)
        self.assertEqual(hub.ingest({"enclosure_temp_c": 50, "tvoc_ppb": 320})["target_pct"], 60)
        self._later(hub, 10 * MINUTE, enclosure_temp_c=50, tvoc_ppb=60)
        self.assertEqual(self._print(hub)["target_pct"], 40)

    def test_reading_the_status_changes_nothing(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS")
        hub.ingest({"tvoc_ppb": 600})
        before = (hub._auto, dict(hub._airing_until), dict(hub._zones), len(self.sent))
        self.now += 2 * 86400
        hub.status()
        self.assertEqual((hub._auto, dict(hub._airing_until), dict(hub._zones), len(self.sent)), before)


def _wait_for(what: Any, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while not what():
        if time.monotonic() > end:
            return False
        threading.Event().wait(0.01)
    return True


class LiveBroker:
    """An MQTT broker on 127.0.0.1 for one client at a time: keeps what it gets, and can speak and hang up."""

    def __init__(self) -> None:
        self.logins: list[bytes] = []
        self.topics: list[bytes] = []
        self.messages: list[tuple[int, str, str]] = []
        self.pings = 0
        self.keeps: dict[str, str] = {}  # retained messages: every new connection gets them
        self.conn: Any = None
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve_one, args=(conn,), daemon=True).start()

    def _serve_one(self, conn: Any) -> None:
        with conn, conn.makefile("rb") as stream:
            try:
                self._client(conn, stream)
            except (OSError, IndexError):
                pass
            if self.conn is conn:
                self.conn = None

    def _client(self, conn: Any, stream: Any) -> None:
        while True:
            kind, size, shift = stream.read(1)[0], 0, 0
            while True:
                digit = stream.read(1)[0]
                size |= (digit & 127) << shift
                shift += 7
                if not digit & 128:
                    break
            body = stream.read(size)
            if kind == 0x10:
                self.logins.append(body)
                conn.sendall(b"\x20\x02\x00\x00")
            elif kind == 0x82:
                self.topics.append(body)
                conn.sendall(b"\x90\x05\x00\x01\x00\x00\x00")
                self.conn = conn
                for topic, text in self.keeps.items():
                    self.say(topic, text, retained=True)
            elif kind == 0xC0:
                self.pings += 1
                conn.sendall(b"\xd0\x00")
            elif kind & 0xF0 == 0x30:
                end = 2 + int.from_bytes(body[:2], "big")
                self.messages.append((kind, body[2:end].decode(), body[end:].decode()))
            elif kind == 0xE0:
                return

    def say(self, topic: str, text: str, *, retained: bool = False, cut: int = 0) -> None:
        packet = AIR._mqtt_packet(0x31 if retained else 0x30, AIR._mqtt_text(topic) + text.encode())
        self.conn.sendall(packet[:cut] if cut else packet)
        if cut:
            threading.Event().wait(0.05)
            self.conn.sendall(packet[cut:])

    def got(self, topic: str) -> list[str]:
        return [text for _kind, name, text in self.messages if name == topic]

    def hang_up(self) -> None:
        conn = self.conn
        if conn is not None:
            with contextlib.suppress(OSError):  # the client may have left at this very moment
                conn.shutdown(socket.SHUT_RDWR)

    def close(self) -> None:
        if self.sock.fileno() >= 0:
            self.sock.shutdown(socket.SHUT_RDWR)
            self.sock.close()
            self.thread.join(5)
        self.hang_up()


class TestMqtt(_HubCase):
    def setUp(self) -> None:
        super().setUp()
        self.broker = LiveBroker()
        self.addCleanup(self.broker.close)
        quick = mock.patch.object(AIR, "MQTT_RETRY_SEC", 0.01)
        quick.start()
        self.addCleanup(quick.stop)

    def _live(self, **kwargs: Any) -> Any:
        hub = self._hub(mqtt_publish_fn=None, mqtt_port=self.broker.port, ha_mqtt_discovery=True, http_dispatch_fn=lambda *_a: (200, ""), **kwargs)
        before = self.broker.conn  # of an earlier hub: its last messages may still arrive
        hub.start_mqtt_listener()
        self.assertTrue(_wait_for(lambda: self.broker.conn not in (None, before) and self.broker.got("phonecluster/aq/state")))
        return hub

    def test_readings_and_commands_arrive_without_mosquitto_sub(self) -> None:
        hub = self._live()
        for topic in (b"printfarm/air/#", b"phonecluster/air/#", b"phonecluster/aq/cmd/#"):
            self.assertIn(topic, self.broker.topics[0])
        self.broker.say("printfarm/air/lab", json.dumps({"tvoc_ppb": 600, "note": "x" * 300}), cut=20)
        self.assertTrue(_wait_for(lambda: hub.status()["target_pct"] == 100))
        self.assertIn("lab", hub.status()["zones"])
        self.assertTrue(_wait_for(lambda: self.broker.got("printfarm/fan/cmd")[-1:] and json.loads(self.broker.got("printfarm/fan/cmd")[-1])["fan_duty_pct"] == 100))

    def test_retained_messages_are_of_unknown_age_and_do_not_count(self) -> None:
        hub = self._live()
        self.broker.say("phonecluster/aq/cmd/occupancy", "empty", retained=True)
        self.broker.say("printfarm/air/lab", '{"tvoc_ppb": 5}', retained=True)
        self.broker.say("printfarm/air/other", '{"tvoc_ppb": 6}')
        self.assertTrue(_wait_for(lambda: hub.status()["zones"]))
        self.assertEqual((hub.status()["occupancy"], list(hub.status()["zones"])), ("unknown", ["other"]))

    OZONE = {"id": "ozone", "type": "air_sanitizer", "sanitizer_type": "ozone_open", "transport": "http_rest", "url": "http://127.0.0.1:9/ozone"}
    ROOM = "phonecluster/aq/cmd/occupancy"

    def _sanitizer(self, *actions: str, over: str = ROOM) -> Any:
        """A hub that heard "empty" over MQTT, after these actions."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.broker.keeps = {}
        self.broker.messages.clear()
        hub = self._live()
        hub.register_device(self.OZONE)
        self.broker.say(over, "empty" if over == self.ROOM else '{"occupancy": "empty"}')
        self.assertTrue(_wait_for(lambda: hub.status()["occupancy"] == "empty"))
        for action in actions:
            hub.control_sanitizer("ozone", action)
        return hub

    def _break(self, **keeps: str) -> None:
        """The connection breaks, and the new one begins with the retained messages and one ordinary reading behind them."""
        self.broker.keeps = {name.replace("__", "/"): text for name, text in keeps.items()}
        seen = len(self.broker.topics)
        with mock.patch("builtins.print"):
            self.broker.hang_up()
            self.assertTrue(_wait_for(lambda: len(self.broker.topics) > seen and self.broker.conn is not None))

    def _heard_all(self, hub: Any) -> None:
        self.broker.say("printfarm/air/after", '{"tvoc_ppb": 6}')
        self.assertTrue(_wait_for(lambda: "after" in hub.status()["zones"]))

    def test_occupied_while_the_connection_was_down_stops_and_disarms(self) -> None:
        for topic, text in ((self.ROOM, "occupied"), (self.ROOM, "unknown"), ("printfarm/air/lab", '{"occupancy": "occupied", "tvoc_ppb": 5}')):
            for actions in (("arm", "start"), ("arm",)):
                with self.subTest(topic=topic, text=text, actions=actions):
                    hub = self._sanitizer(*actions)
                    commands: list[Any] = []
                    hub._http_dispatch_override = lambda _m, _u, _h, body, *_a: commands.append(json.loads(body)) or (200, "")
                    self._break(**{topic.replace("/", "__"): text})
                    self._heard_all(hub)
                    st = hub.status()["sanitizers"]["ozone"]
                    self.assertEqual((st["active"], st["armed"]), (False, False))
                    self.assertNotIn("lab", hub.status()["zones"])  # the old reading does not count
                    if "start" in actions:
                        self.assertTrue(_wait_for(lambda: [c["on"] for c in commands] == [False]))
                        self.assertEqual((st["state"], hub.status()["safe_to_enter"]), ("purging", False))
                    for action in ("arm", "start"):
                        with self.assertRaises(PermissionError):
                            hub.control_sanitizer("ozone", action)
                    hub.close()

    def test_occupied_counts_although_a_number_beside_it_is_wrong(self) -> None:
        for text in ('{"occupancy": "occupied", "pm2_5": "much"}', '{"pm2_5": NaN, "occupancy": "Occupied"}'):
            with self.subTest(text=text):
                hub = self._sanitizer("arm", "start")
                hub.handle_mqtt_message("printfarm/air/lab", text)
                st = hub.status()
                self.assertEqual((st["sanitizers"]["ozone"]["active"], st["sanitizers"]["ozone"]["armed"]), (False, False))
                self.assertEqual(st["occupancy"], "occupied")
                hub.handle_mqtt_message("printfarm/air/lab", '{"occupancy": "empty", "pm2_5": "much"}')
                self.assertEqual(hub.status()["occupancy"], "occupied")  # a refused message never says that the room is empty
                hub.close()

    def test_empty_from_before_a_lost_connection_starts_nothing(self) -> None:
        for over in (self.ROOM, "printfarm/air/lab"):
            with self.subTest(over=over):
                hub = self._sanitizer("arm", over=over)
                self._break(**{self.ROOM.replace("/", "__"): "empty"})  # nobody knows how old that is
                self._heard_all(hub)
                self.assertEqual(hub.status()["occupancy"], "unknown")
                with self.assertRaisesRegex(PermissionError, "report it again"):
                    hub.control_sanitizer("ozone", "start")
                hub.control_sanitizer("ozone", "disarm")
                with self.assertRaisesRegex(PermissionError, "report it again"):
                    hub.control_sanitizer("ozone", "arm")
                self.broker.say(self.ROOM, "empty")
                self.assertTrue(_wait_for(lambda: hub.status()["occupancy"] == "empty"))
                hub.control_sanitizer("ozone", "arm")
                hub.control_sanitizer("ozone", "start")
                hub.close()

    def test_a_lost_connection_alone_does_not_stop_a_running_cycle(self) -> None:
        hub = self._sanitizer("arm", "start")
        self._break()
        self._heard_all(hub)
        self.assertTrue(hub.status()["sanitizers"]["ozone"]["active"])
        self.now += 16 * MINUTE
        hub.tick()
        self.assertFalse(hub.status()["sanitizers"]["ozone"]["active"])  # its longest time still ends it

    def test_a_cycle_ends_when_nobody_can_report_over_mqtt_any_more(self) -> None:
        hub = self._sanitizer("arm", "start")
        with mock.patch("builtins.print"):
            self.broker.sock.shutdown(socket.SHUT_RDWR)
            self.broker.sock.close()
            self.broker.hang_up()
            self.assertTrue(_wait_for(lambda: hub.status()["occupancy"] == "unknown"))
            self.now += 45
            self.assertTrue(hub.tick()["sanitizers"]["ozone"]["active"])
            self.now += 30
            st = hub.tick()["sanitizers"]["ozone"]
            self.assertEqual((st["active"], st["state"]), (False, "purging"))
            self.assertIn("MQTT", st["last_abort_reason"])

    def test_empty_that_did_not_come_over_mqtt_does_not_depend_on_the_connection(self) -> None:
        hub = self._sanitizer()
        hub.set_occupancy("empty")
        self._break()
        self._heard_all(hub)
        self.assertEqual(hub.status()["occupancy"], "empty")

    def test_a_message_that_is_too_large_does_not_block_the_next_one(self) -> None:
        hub = self._live()
        hub.set_occupancy("empty")
        with mock.patch.object(AIR, "MAX_MQTT_PACKET", 1000):
            self.broker.say("printfarm/air/lab", "x" * 50_000, cut=700)
            self.broker.say("printfarm/air/lab", "x" * 1_500)
            self.broker.say(self.ROOM, "occupied")
            self.assertTrue(_wait_for(lambda: hub.status()["occupancy"] == "occupied"))
        self.assertEqual(len(self.broker.logins), 1)

    def test_after_a_lost_connection_everything_is_told_again(self) -> None:
        hub = self._live()
        self._print(hub, "ABS")
        self.assertTrue(_wait_for(lambda: self.broker.got("phonecluster/aq/fan/percentage")[-1:] == ["40"]))
        with mock.patch("builtins.print") as said:
            self.broker.messages.clear()
            self.broker.hang_up()
            self.assertTrue(_wait_for(lambda: self.broker.got("phonecluster/aq/state") and self.broker.got("printfarm/fan/cmd")))
        self.assertEqual(self.broker.got("phonecluster/aq/availability"), ["online"])
        self.assertEqual(json.loads(self.broker.got("printfarm/fan/cmd")[0])["fan_duty_pct"], 40)
        self.assertEqual(said.call_count, 1)
        self.assertEqual(len(self.broker.logins), 2)

    def test_a_sanitizer_command_counts_only_when_the_broker_answers_now(self) -> None:
        hub = self._hub(mqtt_publish_fn=None, mqtt_port=self.broker.port, http_dispatch_fn=lambda *_a: (200, ""))
        hub.start_mqtt_listener()
        self.assertTrue(_wait_for(lambda: self.broker.conn))
        hub.register_device({"id": "ozone", "type": "air_sanitizer", "sanitizer_type": "ozone_open", "transport": "mqtt", "topic": "lab/ozone"})
        hub.set_occupancy("empty")
        hub.control_sanitizer("ozone", "arm")
        hub.control_sanitizer("ozone", "start")
        self.assertTrue(_wait_for(lambda: self.broker.got("lab/ozone")))
        self.broker.sock.shutdown(socket.SHUT_RDWR)  # it takes no new connection; the lasting one looks alive
        self.broker.sock.close()
        snap = hub.set_occupancy("occupied")
        self.assertIsNotNone(self.broker.conn)
        self.assertTrue(snap["sanitizers"]["ozone"]["off_failed"])
        snap = self._later(hub, 40 * MINUTE)
        self.assertEqual((snap["safe_to_enter"], snap["entry"]["answer"], snap["target_pct"]), (False, "no", 100))

    def test_home_assistant_learns_that_the_hub_is_gone(self) -> None:
        hub = self._live()
        self.assertIn(AIR._mqtt_text("phonecluster/aq/availability") + AIR._mqtt_text("offline"), self.broker.logins[0])
        hub.close()
        self.assertTrue(_wait_for(lambda: self.broker.got("phonecluster/aq/availability") == ["online", "offline"]))

    def test_an_idle_connection_is_kept_alive_and_a_dead_one_is_noticed(self) -> None:
        with mock.patch.object(AIR, "MQTT_PING_SEC", 0.05):
            self._live()
            self.assertTrue(_wait_for(lambda: self.broker.pings >= 3))
            self.assertEqual(len(self.broker.logins), 1)
        dead = socket.create_server(("127.0.0.1", 0))  # takes the connection and never answers
        self.addCleanup(dead.close)
        link = AIR.MqttLink("127.0.0.1", dead.getsockname()[1], "", "", topics=(), will_topic="t", on_message=print, on_connect=print, on_lost=lambda: None)
        seconds = (float(i) for i in range(10**9))
        with mock.patch.object(link, "_receive", return_value=False), mock.patch.object(AIR.time, "monotonic", side_effect=lambda: next(seconds)):
            with self.assertRaisesRegex(OSError, "does not answer"):
                link._session()
            with self.assertRaisesRegex(OSError, "fell silent"):
                link._listen(dead, bytearray())

    def test_only_measured_values_are_announced(self) -> None:
        hub = self._live()
        announced = lambda: {t.split("/")[3] for _k, t, _b in self.broker.messages if t.startswith("homeassistant/")}  # noqa: E731
        self.assertIn("safe_to_enter", announced())
        self.assertNotIn("pm2_5", announced())
        self.broker.say("printfarm/air/lab", '{"pm2_5": 5}')
        self.assertTrue(_wait_for(lambda: "pm2_5" in announced()))
        self.assertNotIn("hcho_ppb", announced())
        hub.ingest({"pm2_5": 900})
        self.assertTrue(_wait_for(lambda: "pm2_5" in json.loads(self.broker.got("phonecluster/aq/state")[-1])["fused_metrics"]))
        order = [t if t != "phonecluster/aq/state" else f"{t} {'pm2_5' in json.loads(b)['fused_metrics']}" for _k, t, b in self.broker.messages]
        self.assertLess(order.index("homeassistant/sensor/phonecluster_aq/pm2_5/config"), order.index("phonecluster/aq/state True"))

    def test_measurements_wait_and_decisions_do_not(self) -> None:
        hub = self._live()
        states = lambda: self.broker.got("phonecluster/aq/state")  # noqa: E731
        for i in range(50):
            hub.ingest({"tvoc_ppb": 50 + i % 7})
        hub.ingest({"tvoc_ppb": 600})
        self.assertTrue(_wait_for(lambda: json.loads(states()[-1])["target_pct"] == 100))
        self.assertLessEqual(len(states()), 4)
        self.assertEqual(json.loads(states()[-1])["entry"], "no")


class TestHomeAssistantDiscovery(_HubCase):
    def test_every_entity_has_what_home_assistant_needs(self) -> None:
        configs = dict(self._hub().build_ha_discovery_configs())
        self.assertEqual(len({c["unique_id"] for c in configs.values()}), len(configs))
        for topic, cfg in configs.items():
            with self.subTest(topic=topic):
                platform = topic.split("/")[1]
                self.assertEqual(cfg["availability_topic"], "phonecluster/aq/availability")
                self.assertEqual(cfg["default_entity_id"].split(".")[0], platform)
                self.assertTrue(cfg["origin"]["name"])
        button = configs["homeassistant/button/phonecluster_aq/fan_auto/config"]
        hub = self._hub()
        hub.set_manual_override(70)
        hub.handle_mqtt_message(button["command_topic"], button["payload_press"])
        self.assertFalse(hub.status()["override"]["active"])

    def test_the_example_dashboard_uses_entities_that_exist(self) -> None:
        import re

        text = (APPS_DIR.parent.parent / "examples/homeassistant/printlab_lovelace_dashboard.yaml").read_text(encoding="utf-8")
        used = set(re.findall(r"\b(?:sensor|binary_sensor|fan|number)\.phonecluster_aq\w+", text))
        self.assertTrue(used)
        self.assertLessEqual(used, {c["default_entity_id"] for _t, c in self._hub().build_ha_discovery_configs()})


class TestSanitizerLock(_HubCase):
    OZONE = {"id": "ozone", "type": "air_sanitizer", "sanitizer_type": "ozone_open", "transport": "http_rest", "url": "http://127.0.0.1:9/ozone"}

    def _ready(self, **kwargs: Any) -> Any:
        hub = self._hub(**{"http_dispatch_fn": lambda *_a: (200, ""), **kwargs})
        hub.register_device(self.OZONE)
        return hub

    def test_a_sensor_that_sees_nobody_does_not_outweigh_one_that_does(self) -> None:
        hub = self._ready()
        hub.ingest({"zone": "door", "occupancy": "occupied"})
        hub.ingest({"zone": "corner", "occupancy": "empty", "tvoc_ppb": 5})
        with self.assertRaisesRegex(PermissionError, "'occupied'"):
            hub.control_sanitizer("ozone", "arm")
        hub.ingest({"zone": "door", "occupancy": "empty"})
        self.assertEqual(hub.status()["occupancy"], "empty")
        hub.control_sanitizer("ozone", "arm")
        hub.control_sanitizer("ozone", "start")
        hub.ingest({"zone": "door", "occupancy": "occupied"})
        self.assertFalse(hub.status()["sanitizers"]["ozone"]["active"])
        self.assertEqual(hub.set_occupancy("empty")["occupancy"], "empty")  # a person who says so knows better
        for number in range(200):
            hub.ingest({"zone": f"z{number}", "occupancy": "occupied"})
        self.assertLessEqual(len(hub._occupied_by), AIR.MAX_ZONES + 1)

    def test_empty_does_not_count_once_its_sensor_is_silent(self) -> None:
        hub = self._ready()
        hub.ingest({"zone": "lab", "occupancy": "empty", "tvoc_ppb": 5})
        hub.control_sanitizer("ozone", "arm")
        self.now += 6 * MINUTE
        with self.assertRaisesRegex(PermissionError, "sensor lab .* silent"):
            hub.control_sanitizer("ozone", "start")
        hub.ingest({"zone": "lab", "occupancy": "empty", "tvoc_ppb": 5})
        hub.control_sanitizer("ozone", "start")

    def test_the_type_cannot_be_changed_while_it_may_still_run(self) -> None:
        reached = True
        hub = self._ready(http_dispatch_fn=lambda *_a: (200, "") if reached else (503, ""))
        hub.set_occupancy("empty")
        hub.control_sanitizer("ozone", "arm")
        hub.register_device({**self.OZONE, "name": "other"})
        self.assertFalse(hub.status()["sanitizers"]["ozone"]["armed"])  # what was armed is not what would start
        hub.control_sanitizer("ozone", "arm")
        hub.control_sanitizer("ozone", "start")
        reached = False
        hub.control_sanitizer("ozone", "stop")
        self._later(hub, 40 * MINUTE)
        for change in ({"sanitizer_type": "hepa_uvc_enclosed"}, {"type": "pwm_fan"}):
            with self.assertRaisesRegex(PermissionError, "may still run"):
                hub.register_device({**self.OZONE, **change})
        self.assertFalse(hub.status()["safe_to_enter"])
        hub.register_device({**self.OZONE, "url": "http://127.0.0.1:10/ozone"})  # it moved: OFF goes to the new address
        self.assertFalse(hub.status()["safe_to_enter"])

    def test_off_reaches_the_sanitizer_while_another_device_trickles_its_answer(self) -> None:
        def trickle(listener: socket.socket) -> None:
            with contextlib.suppress(OSError):
                conn, _addr = listener.accept()
                conn.recv(65536)
                conn.sendall(b"HTTP/1.1 200 OK\r\nX-Long: ")
                while True:
                    time.sleep(0.02)
                    conn.sendall(b"x")

        off = threading.Event()

        def ozone(listener: socket.socket) -> None:
            with contextlib.suppress(OSError):
                while True:
                    conn, _addr = listener.accept()
                    with conn:
                        got = b""
                        while b"}" not in got:
                            got += conn.recv(65536)
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        if b'"on": false' in got:
                            off.set()

        ports = []
        for serve in (trickle, ozone):
            listener = socket.create_server(("127.0.0.1", 0))
            self.addCleanup(listener.close)
            ports.append(listener.getsockname()[1])
            threading.Thread(target=serve, args=(listener,), daemon=True).start()
        hub = self._hub(async_dispatch=True)
        hub.register_device({**self.OZONE, "url": f"http://127.0.0.1:{ports[1]}/"})
        hub.set_occupancy("empty")
        hub.control_sanitizer("ozone", "arm")
        hub.control_sanitizer("ozone", "start")
        self.assertTrue(_wait_for(lambda: hub._device_answers.get("ozone")))
        hub.register_device({**TestCommandsToDevices.FAN, "url": f"http://127.0.0.1:{ports[0]}/"})
        with mock.patch.object(AIR, "SLOW_ANSWER_FACTOR", 0.1):
            hub.ingest({"tvoc_ppb": 600})
            hub.set_occupancy("occupied")
            self.assertTrue(off.wait(20))
            self.assertTrue(_wait_for(lambda: hub._device_answers.get("fan") is False))  # and the fan's turn ends


class TestCommandsToDevices(_HubCase):
    FAN = {"id": "fan", "type": "pwm_fan", "transport": "http_rest", "url": "http://127.0.0.1:9/fan"}

    def test_a_fan_that_does_not_answer_is_not_called_with_every_reading(self) -> None:
        calls: list[int] = []
        works = False

        def http(_m: str, _u: str, _h: Any, body: bytes) -> tuple[int, str]:
            calls.append(json.loads(body)["target_pct"])
            return (200, "") if works else (503, "")

        hub = self._hub(http_dispatch_fn=http)
        hub.register_device(self.FAN)
        for _ in range(600):  # ten minutes, a reading every second
            self.now += 1
            hub.ingest({"tvoc_ppb": 230})
        self.assertLessEqual(len(calls), 60)  # it was 600
        calls.clear()
        hub.ingest({"tvoc_ppb": 600})
        self.assertEqual(calls, [100])  # a new command does not wait
        works = True
        self._later(hub, 3 * MINUTE, tvoc_ppb=600)
        self.assertEqual(calls[-1], 100)
        self.assertFalse(hub._command_retry)

    def test_in_a_purge_the_exhaust_fan_is_tried_with_every_check(self) -> None:
        calls: list[Any] = []
        hub = self._hub(http_dispatch_fn=lambda _m, u, *_a: (503, "") if u.endswith("/fan") and not calls.append(u) else (200, ""))
        hub.register_device(self.FAN)
        hub.register_device({"id": "ozone", "type": "air_sanitizer", "sanitizer_type": "ozone_open", "transport": "http_rest",
                             "url": "http://127.0.0.1:9/ozone"})
        hub.set_occupancy("empty")
        hub.control_sanitizer("ozone", "arm")
        hub.control_sanitizer("ozone", "start")
        hub.control_sanitizer("ozone", "stop")
        calls.clear()
        for _ in range(20):
            self.now += 1
            self.assertEqual(hub.tick()["target_pct"], 100)
        self.assertEqual(len(calls), 20)

    def test_a_running_fan_is_told_again_because_it_may_have_lost_its_power(self) -> None:
        calls: list[Any] = []
        hub = self._hub(http_dispatch_fn=lambda _m, u, _h, body: calls.append((u.rsplit("/", 1)[-1], json.loads(body))) or (200, ""))
        hub.register_device(self.FAN)
        hub.register_device({"id": "purifier", "type": "air_purifier", "transport": "http_rest", "url": "http://127.0.0.1:9/purifier"})
        self._print(hub, "ABS")
        self._later(hub, 31 * MINUTE)
        self.assertEqual(sum(name == "fan" for name, _ in calls), 7)
        self.assertEqual(sum(name == "purifier" for name, _ in calls), 1)
        self.assertEqual(sum(t == "printfarm/fan/cmd" for t, _ in self.sent), 7)

    def test_only_the_newest_command_waits_and_a_sanitizer_goes_off_first(self) -> None:
        busy, first = threading.Event(), threading.Event()
        calls: list[tuple[str, Any]] = []

        def http(_m: str, url: str, _h: Any, body: bytes) -> tuple[int, str]:
            if not url.endswith("/ozone"):
                first.set()
                busy.wait(30)
            calls.append((url.rsplit("/", 1)[-1], json.loads(body)))
            return 200, ""

        hub = self._hub(http_dispatch_fn=http, async_dispatch=True)
        self.addCleanup(busy.set)
        for name in ("a", "b", "c"):
            hub.register_device({**self.FAN, "id": name, "url": f"http://127.0.0.1:9/{name}"})
        hub.register_device({"id": "ozone", "type": "air_sanitizer", "sanitizer_type": "ozone_open", "transport": "http_rest",
                             "url": "http://127.0.0.1:9/ozone"})
        hub.ingest({"tvoc_ppb": 130})
        self.assertTrue(first.wait(10))
        hub.set_occupancy("empty")
        hub.control_sanitizer("ozone", "arm")
        hub.control_sanitizer("ozone", "start")
        hub.ingest({"tvoc_ppb": 230})
        hub.ingest({"tvoc_ppb": 600})
        hub.set_occupancy("occupied")
        self.assertTrue(_wait_for(lambda: calls))
        self.assertEqual([(name, command["on"]) for name, command in calls], [("ozone", False)])  # though "a" still hangs
        busy.set()  # and the start that waited is gone
        self.assertTrue(_wait_for(lambda: len(calls) >= 5))
        self.assertEqual([c["target_pct"] for name, c in calls if name == "b"], [100])
        self.assertEqual(sum(name == "ozone" for name, _ in calls), 1)


class TestMayAPersonGoIn(_HubCase):
    def _answer(self, hub: Any) -> str:
        return hub.status()["entry"]["answer"]

    def test_nobody_knows_without_a_fresh_measurement(self) -> None:
        hub = self._hub()
        self.assertEqual(self._answer(hub), "unknown")
        hub.ingest({"co2_ppm": 500})
        self.assertEqual(self._answer(hub), "unknown")
        hub.ingest({"tvoc_ppb": 50, "warming_up": True})
        self.assertEqual(self._answer(hub), "unknown")
        hub.ingest({"tvoc_ppb": 50})
        self.assertEqual(self._answer(hub), "yes")
        self.now += 6 * MINUTE
        self.assertEqual(self._answer(hub), "unknown")
        self.assertIn("silent for 6 min", hub.status()["entry"]["why"])

    def test_dust_alone_says_nothing_about_an_abs_print(self) -> None:
        hub = self._hub()
        hub.ingest({"pm2_5": 5})
        self.assertEqual(self._answer(hub), "yes")
        self._print(hub, "ABS")
        self.assertEqual(self._answer(hub), "unknown")
        self._print(hub)
        self.assertEqual(self._answer(hub), "unknown")
        self._later(hub, 61 * MINUTE, pm2_5=5)
        self.assertEqual(self._answer(hub), "yes")

    def test_never_yes_where_the_interlock_says_no(self) -> None:
        reached = True
        hub = self._hub(http_dispatch_fn=lambda *_a: (200, "") if reached else (503, ""))
        hub.register_device({"id": "ozone", "type": "air_sanitizer", "sanitizer_type": "ozone_open", "transport": "http_rest",
                             "url": "http://127.0.0.1:9/ozone", "max_runtime_min": 15, "exhaust_purge_min": 20})
        fresh = {"tvoc_ppb": 50}
        hub.ingest(fresh)
        self.assertEqual(self._answer(hub), "yes")
        hub.set_occupancy("empty")
        hub.control_sanitizer("ozone", "arm")
        self.assertEqual(self._answer(hub), "no")
        hub.control_sanitizer("ozone", "start")
        self.assertIn("running", hub.status()["entry"]["why"])
        reached = False
        self._later(hub, 16 * MINUTE, **fresh)
        self.assertIn("by hand", hub.status()["entry"]["why"])
        reached = True
        self._later(hub, MINUTE, **fresh)
        self.assertIn("aired", hub.status()["entry"]["why"])
        for _ in range(80):
            snap = self._later(hub, 15, **fresh)
            self.assertFalse(snap["entry"]["answer"] == "yes" and not snap["safe_to_enter"])
        self.assertEqual(self._answer(hub), "yes")


class TestPage(_HubCase):
    def _get(self, hub: Any, path: str) -> tuple[Any, str]:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), AIR.make_handler(hub, api_token="t"))
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}{path}", timeout=10) as answer:
                return answer.headers, answer.read().decode()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_foreign_web_pages_cannot_read_along(self) -> None:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), AIR.make_handler(self._hub(), api_token="t"))
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        def ask(path: str, **headers: str) -> tuple[int, bytes]:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
            conn.request("GET", path, headers=headers)
            answer = conn.getresponse()
            with contextlib.closing(conn):
                return answer.status, answer.read()

        for path in ("/", "/api/view", "/api/status", "/api/devices", "/api/report", "/api/events", "/metrics"):
            code, text = ask(path, Host="evil.example:8182")
            self.assertEqual(code, 403, path)
            self.assertIn(b"IP address", text)
        for host in ("192.168.1.5:8182", "phone1", "air.local", "[fd00::1]:8182"):
            self.assertEqual(ask("/api/status", Host=host)[0], 200)
        self.assertEqual(ask("/metrics", Host="evil.example", Authorization="Bearer t")[0], 200)

    def test_many_connections_do_not_become_many_threads(self) -> None:
        with mock.patch.object(AIR, "MAX_CONNECTIONS", 3):
            srv = AIR._HardenedHTTPServer(("127.0.0.1", 0), AIR.make_handler(self._hub(), api_token="t"))
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        conns = [socket.create_connection(srv.server_address, timeout=8) for _ in range(5)]
        for conn in conns:
            self.addCleanup(conn.close)
        self.assertEqual([conn.recv(1) for conn in conns[3:]], [b"", b""])
        for conn in conns[:3]:
            conn.close()

        def answers() -> bool:
            with contextlib.suppress(OSError):
                return bool(urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/api/status", timeout=10).status == 200)
            return False

        self.assertTrue(_wait_for(answers))

    def test_the_answer_comes_first_and_without_a_script(self) -> None:
        hub = self._hub()
        headers, page = self._get(hub, "/")
        self.assertIn("Not known if it is safe", page.split("<script>")[0])
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        hub.ingest({"tvoc_ppb": 900})
        self.assertIn("Do not enter", self._get(hub, "/")[1].split("<script>")[0])

    def test_the_page_brings_everything_itself_and_builds_no_html_from_text(self) -> None:
        page = AIR._PAGE_HTML
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "http://", "https://", "eval("):
            self.assertNotIn(forbidden, page)
        hub = self._hub(http_dispatch_fn=lambda *_a: (200, ""))
        hub.register_device({"id": "oz", "name": "<img src=x>", "type": "air_sanitizer", "sanitizer_type": "ozone_open",
                             "transport": "http_rest", "url": "http://127.0.0.1:9/x"})
        hub.set_occupancy("empty")
        hub.control_sanitizer("oz", "arm")
        self.assertIn("&lt;img src=x&gt; is armed", hub.render_html())
        self.assertNotIn("<img", hub.render_html())

    def test_what_the_page_asks_for_is_small_and_complete(self) -> None:
        hub = self._hub(http_dispatch_fn=lambda *_a: (503, ""))
        hub.register_device({**TestCommandsToDevices.FAN, "ha_token": "secret"})
        self._print(hub, "ABS")
        self._later(hub, 4 * HOUR, tvoc_ppb=400, temp_c=24, humidity_pct=70)
        raw = self._get(hub, "/api/view")[1]
        view = json.loads(raw)
        self.assertLess(len(raw), 4000)
        self.assertNotIn("secret", raw)
        self.assertEqual(view["entry"]["answer"], "yes")
        self.assertEqual(view["printing"], {"count": 1, "materials": ["ABS"], "hub_silent": False})
        self.assertEqual([(v["value"], v["part"]) for v in view["values"]], [("400", 80), ("24.0", None), ("70", None)])
        self.assertEqual((view["devices"][0]["answered"], view["devices"][0]["kind"]), (False, "Fan"))
        self.assertTrue(view["moisture"])
        self.assertEqual(len(view["trend"]), AIR.TREND_MINUTES)
        self.assertEqual(view["trend"][-1][1:], [80, 80])


class TestStorage(_HubCase):
    def test_a_reading_per_second_does_not_fill_the_phone(self) -> None:
        hub = AIR.AirQualityHub(self.folder / "air.db", clock=lambda: self.now)
        self.addCleanup(hub.close)
        for i in range(600):
            self.now += 1
            hub.ingest({"zone": "a" if i % 2 else "b", "pm2_5": 5 + i % 3 / 10})
        hub.ingest({"zone": "a", "pm2_5": 60})  # a jump is kept at once
        with sqlite3.connect(self.folder / "air.db") as conn, hub._lock:
            hub._flush_readings_locked()
            rows = conn.execute("SELECT source, pm25 FROM readings").fetchall()
        conn.close()
        self.assertLessEqual(len(rows), 23)
        self.assertEqual(rows[-1], ("a", 60.0))

    def test_filter_hours_survive_a_restart_and_are_counted_right(self) -> None:
        hub = self._hub(http_dispatch_fn=lambda *_a: (200, ""))
        hub.register_device({"id": "purifier", "type": "air_purifier", "transport": "http_rest", "url": "http://127.0.0.1:9/p"})
        self._print(hub, "ABS")
        with mock.patch.object(hub, "_save_devices", wraps=hub._save_devices) as save:
            for _ in range(2 * 3600 * 2):
                self.now += 0.5
                hub.tick()
            self.assertEqual(save.call_count, 0)
            self._later(hub, 5 * HOUR)
            self.assertEqual(save.call_count, 1)
        hub.close()
        self.assertAlmostEqual(self._hub().devices["purifier"]["filter_hours_used"], 7.0, delta=0.02)


class TestPrintHubReports(unittest.TestCase):
    def test_a_lost_report_is_sent_again_and_all_are_repeated(self) -> None:
        hub_mod = _load("printfarm_hub")
        sent: list[dict[str, Any]] = []
        works = False

        def http(_m: str, url: str, _h: Any, body: bytes, _t: float) -> tuple[int, str]:
            if url.endswith("/api/fleet"):
                sent.append(json.loads(body))
                return (200, "{}") if works else (503, "")
            return 200, "{}"

        with tempfile.TemporaryDirectory() as folder, mock.patch.object(hub_mod.time, "monotonic", return_value=10_000.0) as clock:
            hub = hub_mod.PrintFarmHub(data_dir=Path(folder), allow_loopback_urls=True, air_quality_hub_url="http://127.0.0.1:9", http_client_fn=http)
            hub._last_fleet_summary = {**hub._last_fleet_summary, "printing_count": 1}
            hub._sync_fleet_transitions()
            hub._sync_fleet_transitions()
            self.assertEqual(len(sent), 1)
            works = True
            clock.return_value += 31
            for _ in range(3):
                hub._sync_fleet_transitions()
            self.assertEqual(len(sent), 2)
            clock.return_value += 301
            for _ in range(3):
                hub._sync_fleet_transitions()
        self.assertEqual(len(sent), 3)
        self.assertEqual(sent[-1]["repeat_sec"], 300)


class TestBothHubsTogether(_HubCase):
    """The real print hub reports to the real air hub, with one clock for both."""

    def setUp(self) -> None:
        super().setUp()
        self.air = self._hub()
        self.reports = True
        self.answer: dict[str, Any] | None = {"state": "idle"}
        for name in ("time", "monotonic"):
            patcher = mock.patch.object(time, name, lambda: self.now)
            patcher.start()
            self.addCleanup(patcher.stop)
        hub_mod = _load("printfarm_hub")
        case = self

        class Printer:
            default_port = 80

            def forget(self, _pid: str) -> None:
                pass

            def poll(self, _printer: Any) -> dict[str, Any]:
                if case.answer is None:
                    raise OSError("no route to host")
                return {"online": True, "progress_pct": 50.0, "filename": "case.gcode", **case.answer}

        def http(_m: str, url: str, _h: Any, body: bytes, _t: float) -> tuple[int, str]:
            if not case.reports:
                return 503, ""
            if url.endswith("/api/fleet"):
                case.air.set_fleet_state(json.loads(body))
                return 200, "{}"
            return 200, json.dumps(case.air.status())

        data = self.folder / "prints"
        data.mkdir()
        self.prints = hub_mod.PrintFarmHub(data_dir=data, allow_loopback_urls=True, air_quality_hub_url="http://127.0.0.1:9", http_client_fn=http)
        self.prints.drivers["moonraker"] = Printer()
        self.prints.upsert_printer({"id": "a", "driver": "moonraker", "host": "127.0.0.1", "port": 9, "material": "ABS"})

    def _run_on(self, seconds: float, answer: dict[str, Any] | None) -> list[tuple[int, float]]:
        """Fan speed and what is left of the airing, every 15 seconds."""
        self.answer, seen = answer, []
        for _ in range(int(seconds / 15)):
            self.now += 15
            self.prints.poll_printer("a")
            snap = self.air.tick()
            seen.append((snap["target_pct"], snap["airing_after_print_sec"]))
        return seen

    def test_a_print_that_ends_while_the_printer_is_offline_is_aired_once(self) -> None:
        self._run_on(HOUR, {"state": "printing"})
        self.assertEqual(set(self._run_on(5 * HOUR, None)), {(40, 0)})
        seen = self._run_on(3 * HOUR, {"state": "idle"})
        left = [sec for _speed, sec in seen]
        self.assertGreaterEqual(left[0], 3585)
        self.assertEqual(left, sorted(left, reverse=True))  # it never begins anew
        aired = sum(speed > 0 for speed, _sec in seen) * 15
        self.assertTrue(HOUR <= aired <= HOUR + 6 * MINUTE, aired)

    def test_a_printer_that_is_switched_off_after_its_print_is_not_a_lost_one(self) -> None:
        self._run_on(HOUR, {"state": "printing"})
        self.reports = False
        self._run_on(15, {"state": "complete"})
        self.reports = True
        seen = self._run_on(3 * HOUR, None)  # the air hub hears of the end and of the switched-off printer in one message
        aired = sum(speed > 0 for speed, _sec in seen) * 15
        self.assertTrue(HOUR <= aired <= HOUR + 7 * MINUTE, aired)

    def test_a_printer_that_never_comes_back_does_not_keep_the_fan_on_for_ever(self) -> None:
        self._run_on(HOUR, {"state": "printing", "remaining_sec": 7200})
        seen = self._run_on(30 * HOUR, None)
        aired = sum(speed > 0 for speed, _sec in seen) * 15
        self.assertTrue(27 * HOUR <= aired <= 27 * HOUR + 7 * MINUTE, aired)  # 2 h that were left, 24 h of waiting, 1 h of airing


class TestDustBridge(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load("usb_pm_sds011_bridge")
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.tty = self.root / "class"
        self.tty.mkdir()
        patch = mock.patch.object(self.mod, "SYS_TTY", self.tty)
        patch.start()
        self.addCleanup(patch.stop)

    def _plug(self, name: str, socket_name: str, chip: str = "1a86:7523") -> None:
        for old in self.tty.iterdir():
            if (self.tty / old.name).exists() and socket_name in str((old / "device").resolve()):
                self._unplug(old.name)
        usb = self.root / "devices" / socket_name
        port = usb / f"{socket_name}:1.0" / name
        port.mkdir(parents=True, exist_ok=True)
        (usb / "idVendor").write_text(chip.split(":")[0] + "\n")
        (usb / "idProduct").write_text(chip.split(":")[1] + "\n")
        (self.tty / name).mkdir(exist_ok=True)
        (self.tty / name / "device").symlink_to(port)

    def _unplug(self, name: str) -> None:
        (self.tty / name / "device").unlink()
        (self.tty / name).rmdir()

    def test_the_sensor_is_found_again_under_another_name_and_a_printer_is_left_alone(self) -> None:
        self._plug("ttyUSB0", "1-1")
        self._plug("ttyUSB1", "1-2")  # a printer with the same chip
        bridge = self.mod.Sds011Bridge(serial_port="/dev/ttyUSB0")
        bridge._socket = self.mod.usb_socket("/dev/ttyUSB0")
        self.assertEqual(bridge._socket[1], "1a86:7523")
        self.assertEqual(bridge.find_port(), "/dev/ttyUSB0")
        self._unplug("ttyUSB0")
        with self.assertRaisesRegex(FileNotFoundError, "gone from its USB socket"):
            bridge.find_port()
        self._plug("ttyUSB2", "1-1")
        self.assertEqual(bridge.find_port(), "/dev/ttyUSB2")
        self._unplug("ttyUSB2")
        self._unplug("ttyUSB1")
        self._plug("ttyUSB0", "1-2")  # after a restart of the USB bus the printer has the sensor's old name
        with self.assertRaisesRegex(FileNotFoundError, "gone from its USB socket"):
            bridge.find_port()

    def test_without_usb_details_the_configured_name_is_used(self) -> None:
        there = self.root / "port"
        there.write_text("")
        self.assertEqual(self.mod.Sds011Bridge(serial_port=str(there)).find_port(), str(there))
        with self.assertRaisesRegex(FileNotFoundError, "plugged in"):
            self.mod.Sds011Bridge(serial_port=str(self.root / "none")).find_port()

    def _pauses(self, results: list[Any], seconds_each: float) -> list[float]:
        bridge = self.mod.Sds011Bridge()
        clock, pauses = [0.0], []

        def poll() -> None:
            clock[0] += seconds_each
            result = results.pop(0)
            if isinstance(result, Exception):
                raise result

        def wait(seconds: float) -> None:
            pauses.append(seconds)
            if not results:
                bridge._stop.set()

        with mock.patch.object(bridge, "poll_once", side_effect=poll), mock.patch.object(self.mod.time, "monotonic", side_effect=lambda: clock[0]):
            with mock.patch.object(bridge._stop, "wait", side_effect=wait):
                bridge.start_background_loop()
                bridge._thread.join(10)
        return pauses

    def test_the_readings_keep_their_rhythm_and_a_missing_sensor_is_looked_for_sooner(self) -> None:
        self.assertEqual(self._pauses([None, FileNotFoundError("gone"), RuntimeError("no frames")], 35.0), [265.0, 10.0, 265.0])
        self.assertEqual(self._pauses([FileNotFoundError("gone")], 0.0), [30.0])

    def test_home_assistant_is_told_even_if_the_broker_came_later(self) -> None:
        bridge = self.mod.Sds011Bridge(mqtt_host="127.0.0.1")
        with mock.patch.object(self.mod, "mqtt_publish_direct", side_effect=OSError("refused")):
            bridge.publish_reading(5, 8)
        self.assertIn("refused", bridge.status()["last_publish_error"])
        with mock.patch.object(self.mod, "mqtt_publish_direct") as publish:
            bridge.publish_reading(5, 8)
            bridge.publish_reading(6, 9)
        topics = [c.args[4] for c in publish.call_args_list]
        self.assertEqual([t.split("/")[0] for t in topics], ["homeassistant", "homeassistant", "printfarm", "printfarm"])
        config, reading = json.loads(publish.call_args_list[0].args[5]), json.loads(publish.call_args.args[5])
        self.assertEqual((config["expire_after"], reading["interval_sec"]), (750, 300.0))
        self.assertEqual(bridge.status()["last_publish_error"], "")


class TestTuyaBridge(unittest.TestCase):
    def test_a_silent_broker_does_not_delay_the_answer_and_one_device_gets_one_call_at_a_time(self) -> None:
        mod = _load("tuya_local_bridge")
        release, inside, most = threading.Event(), [0], [0]
        self.addCleanup(release.set)

        def driver(_dev: Any, _action: str, dps: Any) -> dict[str, Any]:
            inside[0] += 1
            most[0] = max(most[0], inside[0])
            threading.Event().wait(0.02)
            inside[0] -= 1
            return {"dps": dps}

        with tempfile.TemporaryDirectory() as folder:
            bridge = mod.TuyaLocalBridge(Path(folder), mqtt_host="127.0.0.1", driver_fn=driver)
            bridge.register_device({"id": "plug", "ip": "127.0.0.1", "local_key": "k"})
            sent: list[Any] = []
            with mock.patch.object(bridge, "_publish_mqtt", side_effect=lambda _id, p: (release.wait(10), sent.append(p["dps"]["1"]))):
                callers = [threading.Thread(target=bridge.set_dps, args=("plug", {"1": i})) for i in range(4)]
                for c in callers:
                    c.start()
                for c in callers:
                    c.join(5)
                    self.assertFalse(c.is_alive())  # although the broker has not taken one message yet
                self.assertEqual((most[0], sent), (1, []))
                release.set()
                self.assertTrue(_wait_for(lambda: len(sent) == 4))


if __name__ == "__main__":
    unittest.main()
