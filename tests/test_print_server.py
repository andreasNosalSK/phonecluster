"""PrintFarm Hub: delivery of alerts, Home Assistant over MQTT, the status page's data and the HTTP server."""

from __future__ import annotations

import base64
import gzip
import http.client
import importlib.util
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from free_ports import free_port  # noqa: E402

HUB_FILE = Path(__file__).resolve().parent.parent / "scripts" / "apps" / "printfarm_hub.py"
_spec = importlib.util.spec_from_file_location("printfarm_hub_server", HUB_FILE)
assert _spec is not None and _spec.loader is not None
hub_mod = importlib.util.module_from_spec(_spec)
sys.modules["printfarm_hub_server"] = hub_mod
_spec.loader.exec_module(hub_mod)


def wait_for(check: Callable[[], Any], what: str, timeout: float = 15.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = check()
        if found:
            return found
        time.sleep(0.005)
    raise AssertionError(f"timed out waiting for {what}")


class Receiver:
    """Somebody who gets alerts by HTTP on loopback."""

    def __init__(self, test: unittest.TestCase) -> None:
        self.got: list[tuple[str, dict[str, str], bytes]] = []
        self.answers: list[int] = []  # for the next requests; then 200
        self.may_answer = threading.Event()
        self.may_answer.set()
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                pass

            def do_POST(self) -> None:  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                receiver.got.append((self.path, dict(self.headers.items()), body))
                receiver.may_answer.wait(10)
                self.send_response(receiver.answers.pop(0) if receiver.answers else 200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.01), daemon=True)
        thread.start()
        test.addCleanup(thread.join, 5)
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)
        test.addCleanup(self.may_answer.set)


class HubCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.data_dir = Path(folder.name)

    def make_hub(self, **settings: Any) -> Any:
        hub = hub_mod.PrintFarmHub(data_dir=self.data_dir, allow_loopback_urls=True, **settings)
        self.addCleanup(hub.stop_background_threads)
        return hub

    def add_printer(self, hub: Any, printer_id: str = "a", **more: Any) -> None:
        hub.upsert_printer({"id": printer_id, "driver": "moonraker", "host": "127.0.0.1", "port": 9, **more})


class TestAlertDelivery(HubCase):
    def setUp(self) -> None:
        super().setUp()
        self.receiver = Receiver(self)

    def test_a_slow_receiver_holds_up_nobody(self) -> None:
        hub = self.make_hub(alert_webhook_url=self.receiver.url + "/hook")
        self.receiver.may_answer.clear()
        done = threading.Event()
        threading.Thread(target=lambda: (hub._emit_alert("test", "hello"), done.set()), daemon=True).start()
        wait_for(lambda: self.receiver.got, "the alert to be sent")
        self.assertTrue(done.wait(5), "the caller waits for the receiver")
        self.assertEqual(hub.status()["integrations"]["alerts_waiting"], 1)
        self.receiver.may_answer.set()
        wait_for(lambda: not hub._outbox.waiting(), "the delivery")

    def test_a_generic_webhook_gets_the_same_json_as_before(self) -> None:
        hub = self.make_hub(alert_webhook_url=self.receiver.url + "/hook")
        hub._emit_alert("batch_complete", "Batch complete", {"safe_to_enter": None})
        _path, headers, body = wait_for(lambda: self.receiver.got, "the alert")[0]
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertEqual(json.loads(body), {"ts": mock.ANY, "kind": "batch_complete", "message": "Batch complete", "safe_to_enter": None})

    def test_a_stopped_hub_has_written_and_writes_no_more(self) -> None:
        hub = self.make_hub()
        writing, go_on, written = threading.Event(), threading.Event(), []

        def slow_write(_path: Any, state: dict[str, Any], **_mode: Any) -> None:
            writing.set()
            go_on.wait(20)
            written.append(len(state["alerts"]))

        with mock.patch.object(hub_mod, "_atomic_write_json", slow_write):
            hub._emit_alert("test", "hello")
            self.assertTrue(writing.wait(20))
            stopping = threading.Thread(target=hub.stop_background_threads, daemon=True)
            stopping.start()
            stopping.join(0.2)
            self.assertTrue(stopping.is_alive(), "it does not wait for the write")
            go_on.set()
            stopping.join(20)
            self.assertEqual(written, [1])
            hub._outbox._save()
            self.assertEqual(written, [1])

    def test_a_failed_delivery_is_tried_again(self) -> None:
        self.receiver.answers = [503, 429]
        hub = self.make_hub(alert_webhook_url=self.receiver.url + "/hook")
        with mock.patch.object(hub_mod, "ALERT_RETRY_SEC", (0.01,)):
            hub._emit_alert("print_failed", "one")
            wait_for(lambda: len(self.receiver.got) == 3 and not hub._outbox.waiting(), "the third try")
        self.assertEqual(hub.status()["integrations"]["alert_error"], "")

    def test_a_refused_alert_is_not_sent_for_ever_and_the_reason_is_shown(self) -> None:
        self.receiver.answers = [401]
        hub = self.make_hub(alert_webhook_url=self.receiver.url + "/hook")
        hub._emit_alert("print_failed", "one")
        wait_for(lambda: hub._outbox.last_error, "the reason")
        self.assertIn("HTTP 401", hub.status()["integrations"]["alert_error"])
        self.assertEqual((hub._outbox.waiting(), len(self.receiver.got)), (0, 1))

    def test_alerts_survive_a_restart_and_unsent_ones_are_sent_after_it(self) -> None:
        self.receiver.answers = [503]
        hub = self.make_hub(alert_webhook_url=self.receiver.url + "/hook")
        hub._emit_alert("print_failed", "it broke", {"printer_id": "a"})
        wait_for(lambda: hub._outbox.last_error, "the failure")
        hub.stop_background_threads()
        self.assertEqual((self.data_dir / "server_state.json").stat().st_mode & 0o777, 0o600)

        again = self.make_hub(alert_webhook_url=self.receiver.url + "/hook")
        self.assertEqual([a["message"] for a in again.status()["alerts"]], ["it broke"])
        again.start_background_threads()
        wait_for(lambda: len(self.receiver.got) == 2 and not again._outbox.waiting(), "the alert after the restart")
        again.stop_background_threads()
        third = self.make_hub(alert_webhook_url=self.receiver.url + "/hook")
        self.assertEqual(third._outbox.waiting(), 0, "it would be sent once more")

    def test_a_damaged_file_does_not_stop_the_start(self) -> None:
        for text in ("{", "[]", '{"alerts": [{"ts": NaN, "kind": "x", "message": "y"}]}', '{"alerts": 5, "unsent": [1, {"ts": "x"}]}'):
            with self.subTest(text=text):
                (self.data_dir / "server_state.json").write_text(text)
                self.assertEqual(self.make_hub(alert_webhook_url=self.receiver.url).status()["alerts"], [])

    def test_many_alerts_are_few_writes(self) -> None:
        hub = self.make_hub()
        with mock.patch.object(hub_mod, "_atomic_write_json", side_effect=hub_mod._atomic_write_json) as write:
            for number in range(40):
                hub._emit_alert("test", f"alert {number}")
            wait_for(lambda: write.called, "the first write")
            hub._emit_alert("test", "one more")
            hub.stop_background_threads()
        self.assertLessEqual(write.call_count, 2)
        self.assertEqual(len(json.loads((self.data_dir / "server_state.json").read_text())["alerts"]), 41)

    def test_the_same_alert_is_counted_and_not_sent_again(self) -> None:
        hub = self.make_hub(alert_webhook_url=self.receiver.url + "/hook")
        for score in (0.91, 0.87, 0.93):
            hub._emit_alert("print_failure_alert", f"[a] Print failure detected (score={score})", {"printer_id": "a"})
        hub._emit_alert("print_failure_alert", "[b] Print failure detected", {"printer_id": "b"})
        hub._emit_alert("print_finished", "one.gcode", {"printer_id": "a"})
        hub._emit_alert("print_finished", "two.gcode", {"printer_id": "a"})
        wait_for(lambda: not hub._outbox.waiting(), "the deliveries")
        sent = [json.loads(body)["message"] for _path, _headers, body in self.receiver.got]
        self.assertEqual([m.split(" (")[0] for m in sent],
                         ["[a] Print failure detected", "[b] Print failure detected", "one.gcode", "two.gcode"])
        listed = hub.status()["alerts"]
        self.assertEqual(len(listed), 4)
        self.assertEqual(listed[-1]["count"], 3)
        self.assertIn("0.93", listed[-1]["message"], "the newest text is kept")

    def test_ntfy_gets_a_readable_message(self) -> None:
        hub = self.make_hub(alert_webhook_url="http://127.0.0.1:8094/farm-topic")
        self.add_printer(hub, name="Drucker Küche №1")
        sent: list[Any] = []
        hub._http_call = lambda url, **request: (sent.append((url, request)), (True, 200, ""))[1]
        hub._emit_alert("print_finished", "vase.gcode took 2 h – ready", {"printer_id": "a"})
        hub._emit_alert("print_failed", "vase.gcode stopped", {"printer_id": "a"})
        wait_for(lambda: len(sent) == 2, "both messages")
        (url, good), (_, bad) = sent
        self.assertEqual(url, "http://127.0.0.1:8094/farm-topic")
        self.assertEqual(good["body"].decode("utf-8"), "vase.gcode took 2 h – ready")
        for value in good["headers"].values():
            self.assertTrue(value.isascii())
        packed = good["headers"]["Title"]
        self.assertTrue(packed.startswith("=?UTF-8?B?") and packed.endswith("?="))
        self.assertEqual(base64.b64decode(packed[10:-2]).decode("utf-8"), "Print finished: Drucker Küche №1")
        self.assertEqual((good["headers"]["Priority"], bad["headers"]["Priority"]), ("3", "5"))
        self.assertIn("rotating_light", bad["headers"]["Tags"])

    def test_each_end_of_a_print_is_friendly_or_urgent_as_it_should_be(self) -> None:
        hub = self.make_hub(alert_webhook_url="http://127.0.0.1:8094/farm")
        self.add_printer(hub, name="Voron")
        sent: list[dict[str, str]] = []
        hub._http_call = lambda _url, **request: (sent.append(request["headers"]), (True, 200, ""))[1]
        for number, (telemetry, title, priority) in enumerate((
            ({"state": "complete", "progress_pct": 100.0}, "Print finished: Voron", "3"),
            ({"state": "failed", "progress_pct": 40.0}, "Print failed: Voron", "5"),
            ({"state": "complete", "filename": "other.gcode"}, "Print ended, please check it: Voron", "4"),
        )):
            sent.clear()
            for answer in ({"state": "printing", "progress_pct": 40.0}, telemetry):
                telem = {"online": True, "filename": f"part{number}.gcode", **answer}
                with mock.patch.object(hub.drivers["moonraker"], "poll", lambda _printer, telem=telem: telem):
                    hub.poll_printer("a")
            wait_for(lambda: len(sent) == 2, "both messages")
            self.assertEqual((sent[0]["Title"], sent[0]["Priority"]), (title, priority))
            self.assertEqual((sent[1]["Title"], sent[1]["Priority"]), ("All prints are done", "2"), "no second sound")
            hub._outbox._recent.clear()

    def test_flapping_wifi_during_a_print_is_told_once(self) -> None:
        hub = self.make_hub(alert_webhook_url=self.receiver.url + "/hook")
        for progress in (41, 42, 43):
            hub._emit_alert("printer_offline_while_printing", f"a does not answer ({progress}%)", {"printer_id": "a", "print_id": "print-1"})
        for number in (1, 2):
            hub._emit_alert("print_failed", "x.gcode did not start", {"printer_id": "a", "print_id": f"print-{number}"})
        wait_for(lambda: not hub._outbox.waiting(), "the deliveries")
        self.assertEqual([json.loads(body)["kind"] for _p, _h, body in self.receiver.got],
                         ["printer_offline_while_printing", "print_failed", "print_failed"])

    def test_gotify_gets_its_own_format(self) -> None:
        url = self.receiver.url + "/message?token=Aabc"
        hub = self.make_hub(alert_webhook_url=url)
        hub._emit_alert("print_failed", "vase.gcode stopped")
        path, _headers, body = wait_for(lambda: self.receiver.got, "the message")[0]
        self.assertEqual(path, "/message?token=Aabc")
        self.assertEqual(json.loads(body), {"title": "Print failed", "message": "vase.gcode stopped", "priority": 9})
        self.assertNotIn("Aabc", json.dumps(hub.status()))

    def test_which_receiver_an_address_means(self) -> None:
        for url, channel in (
            ("https://ntfy.sh/pc-abc", "ntfy"), ("http://:tk_x@192.168.1.5:8094/topic", "ntfy"), ("http://ntfy.lan/topic/", "ntfy"),
            ("http://192.168.1.5:8070/message?token=A", "gotify"), ("https://gotify.lan/sub/message?token=A", "gotify"),
            ("http://ntfy.lan/", "webhook"), ("http://ntfy.lan/a/b", "webhook"), ("http://192.168.1.5:1880/print", "webhook"),
            ("http://192.168.1.5/message", "webhook"), ("http://192.168.1.5:x/", "webhook"),
        ):
            with self.subTest(url=url):
                self.assertEqual(hub_mod._alert_channel(url), channel)

    def test_a_late_message_says_when_it_was(self) -> None:
        rec = {"ts": 1000, "kind": "print_failed", "message": "stopped"}
        _headers, body = hub_mod._alert_request("http://ntfy.lan/t", rec, now=1010.0)
        self.assertEqual(body, b"stopped")
        _headers, body = hub_mod._alert_request("http://ntfy.lan/t", rec, now=5000.0)
        self.assertIn(b"It could not be sent then", body)

    def test_public_addresses_stay_blocked(self) -> None:
        hub = self.make_hub(alert_webhook_url="http://8.8.8.8/hook")
        hub._emit_alert("print_failed", "one")
        wait_for(lambda: hub._outbox.last_error, "the reason")
        self.assertIn("SSRF blocked", hub.status()["integrations"]["alert_error"])


class Broker:
    """A small MQTT broker on loopback that keeps retained messages, as a real one does."""

    def __init__(self, test: unittest.TestCase) -> None:
        self.retained: dict[str, bytes] = {}
        self.messages: list[tuple[str, bytes]] = []
        self.logins: list[dict[str, Any]] = []
        self.other_packets: list[int] = []
        self.refuse = 0
        self.silent = False
        self._conns: list[socket.socket] = []
        self._server = socket.create_server(("127.0.0.1", 0))
        self.port = self._server.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()
        test.addCleanup(self.close)

    def close(self) -> None:
        # shutdown() ends an accept() that waits; close() alone does not.
        try:
            self._server.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._server.close()
        self.drop_all()

    def drop_all(self) -> None:
        for conn in self._conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def json(self, topic: str) -> Any:
        return json.loads(self.retained[topic]) if topic in self.retained else None

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            self._conns.append(conn)
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        will: tuple[str, bytes] | None = None
        with conn, conn.makefile("rb") as stream:
            try:
                while True:
                    head = stream.read(1)
                    if not head:
                        break
                    size, shift = 0, 0
                    while True:
                        byte = stream.read(1)[0]
                        size |= (byte & 0x7F) << shift
                        shift += 7
                        if not byte & 0x80:
                            break
                    body = stream.read(size)
                    kind = head[0] >> 4
                    if kind == 1:
                        texts, pos = [], 10
                        while pos < len(body):
                            length = struct.unpack("!H", body[pos:pos + 2])[0]
                            texts.append(body[pos + 2:pos + 2 + length])
                            pos += 2 + length
                        will = (texts[1].decode(), texts[2])
                        self.logins.append({"flags": body[7], "login": texts[3:]})
                        conn.sendall(bytes([0x20, 2, 0, self.refuse]))
                        if self.refuse:
                            will = None
                            break
                    elif kind == 3:
                        length = struct.unpack("!H", body[:2])[0]
                        self._keep(body[2:2 + length].decode(), body[2 + length:], bool(head[0] & 1))
                    elif kind == 12:
                        if not self.silent:
                            conn.sendall(b"\xd0\x00")
                    elif kind == 14:
                        will = None
                        break
                    else:
                        self.other_packets.append(kind)
            except (OSError, IndexError):
                pass
        if will is not None:
            self._keep(will[0], will[1], True)

    def _keep(self, topic: str, payload: bytes, retain: bool) -> None:
        if retain and payload:
            self.retained[topic] = payload
        elif retain:
            self.retained.pop(topic, None)
        self.messages.append((topic, payload))


class TestHomeAssistant(HubCase):
    ONLINE = "phonecluster/printfarm/status"
    STATE = "phonecluster/printfarm/a/state"

    def setUp(self) -> None:
        super().setUp()
        self.broker = Broker(self)

    def connected_hub(self, **settings: Any) -> Any:
        hub = self.make_hub(mqtt_host="127.0.0.1", mqtt_port=self.broker.port, poll_interval_sec=3600, **settings)
        hub._mqtt.start()
        wait_for(lambda: hub._mqtt.connected, "the connection")
        return hub

    def report(self, hub: Any, printer_id: str = "a", **telemetry: Any) -> None:
        with mock.patch.object(hub.drivers["moonraker"], "poll", lambda _printer: {"online": True, "state": "printing", **telemetry}):
            hub._poll_and_tell(printer_id)

    def test_a_printer_becomes_a_device_with_sensors(self) -> None:
        hub = self.connected_hub(mqtt_username="phonecluster", mqtt_password="pw-very-secret")
        self.add_printer(hub, name="Küche", api_key="printer-secret")
        self.report(hub, nozzle_temp=209.6, bed_temp=60.1, progress_pct=41.7, remaining_sec=3601, filename="vase.gcode")
        wait_for(lambda: (self.broker.json(self.STATE) or {}).get("progress") == 41, "the state")
        self.assertEqual(self.broker.json(self.STATE), {
            "state": "printing", "online": True, "progress": 41, "time_left": 61, "nozzle_temp": 210, "bed_temp": 60, "file": "vase.gcode",
        })
        self.assertEqual(self.broker.retained[self.ONLINE], b"online")
        self.assertEqual(self.broker.logins[0]["login"], [b"phonecluster", b"pw-very-secret"])
        sensors = [t for t in self.broker.retained if t.startswith("homeassistant/")]
        self.assertEqual(sorted(t.split("/")[3] for t in sensors),
                         ["bed_temp", "file", "nozzle_temp", "online", "progress", "state", "time_left"])
        for topic in sensors:
            config = self.broker.json(topic)
            self.assertEqual((config["state_topic"], config["availability_topic"]), (self.STATE, self.ONLINE))
            self.assertEqual(config["device"]["name"], "Küche")
            self.assertNotIn("command_topic", config)
        everything = b"".join(payload for _topic, payload in self.broker.messages)
        self.assertNotIn(b"secret", everything)

    def test_only_changes_are_sent_over_one_connection(self) -> None:
        hub = self.connected_hub()
        self.add_printer(hub)
        self.report(hub, nozzle_temp=209.6, progress_pct=10.0)
        wait_for(lambda: self.broker.json(self.STATE), "the state")
        before = len(self.broker.messages)
        for noise in (209.9, 209.5, 210.2, 209.7):
            self.report(hub, nozzle_temp=noise, progress_pct=10.4)
        self.report(hub, nozzle_temp=215.0, progress_pct=10.4)
        wait_for(lambda: self.broker.json(self.STATE)["nozzle_temp"] == 215, "the change")
        self.assertEqual([t for t, _ in self.broker.messages[before:]], [self.STATE])
        self.assertEqual(len(self.broker.logins), 1)

    def test_a_removed_printer_disappears_also_when_the_broker_was_away(self) -> None:
        hub = self.connected_hub()
        self.add_printer(hub)
        self.add_printer(hub, "b")
        hub._mqtt.wake()
        wait_for(lambda: self.broker.json("phonecluster/printfarm/b/state"), "both printers")
        hub.delete_printer("a")
        hub._mqtt.wake()
        wait_for(lambda: not [t for t in self.broker.retained if "/a/" in t or "farm_a/" in t], "the removal of a")
        hub.stop_background_threads()
        hub.delete_printer("b")
        again = self.connected_hub()
        wait_for(lambda: set(self.broker.retained) == {self.ONLINE}, "the removal of b")
        self.add_printer(again)
        again._mqtt.wake()
        wait_for(lambda: "homeassistant/sensor/phonecluster_printfarm_a/state/config" in self.broker.retained, "a, added again")

    def test_switched_off_it_only_sends_alerts_and_cleans_up(self) -> None:
        hub = self.connected_hub()
        self.add_printer(hub)
        hub._mqtt.wake()
        wait_for(lambda: self.broker.json(self.STATE), "the printer")
        hub.stop_background_threads()
        again = self.connected_hub(ha_mqtt_discovery=False)
        wait_for(lambda: set(self.broker.retained) == {self.ONLINE}, "the removal")
        again._emit_alert("print_failed", "it broke")
        wait_for(lambda: "printfarm/hub/alert" in [t for t, _ in self.broker.messages], "the alert")

    def test_last_will_and_goodbye(self) -> None:
        hub = self.connected_hub()
        wait_for(lambda: self.broker.retained.get(self.ONLINE) == b"online", "online")
        hub.stop_background_threads()
        wait_for(lambda: self.broker.retained.get(self.ONLINE) == b"offline", "the goodbye")
        self.assertEqual(self.broker.logins[0]["flags"] & 0x24, 0x24, "a will that the broker keeps")

    def test_it_connects_again_and_loses_no_alert(self) -> None:
        hub = self.connected_hub()
        self.add_printer(hub)
        with mock.patch.object(hub_mod, "MQTT_RETRY_SEC", (0.05, 0.05)):
            hub._mqtt.wake()
            wait_for(lambda: self.broker.json(self.STATE), "the printer")
            self.broker.retained.clear()
            self.broker.silent = True  # takes messages and dies without having handled them
            hub._emit_alert("print_failed", "it broke")
            wait_for(lambda: "printfarm/hub/alert" in [t for t, _ in self.broker.messages], "the first try")
            self.broker.messages.clear()
            self.broker.silent = False
            self.broker.drop_all()
            wait_for(lambda: "printfarm/hub/alert" in [t for t, _ in self.broker.messages], "the alert again", 25)
        wait_for(lambda: self.broker.json(self.STATE), "the state again")
        wait_for(lambda: not hub._mqtt._alerts, "the confirmation")

    def test_a_refused_login_is_shown_and_not_repeated_quickly(self) -> None:
        self.broker.refuse = 5
        hub = self.make_hub(mqtt_host="127.0.0.1", mqtt_port=self.broker.port)
        with mock.patch.object(hub_mod, "MQTT_RETRY_SEC", (30.0, 30.0)):
            hub._mqtt.start()
            wait_for(lambda: hub._mqtt.error, "the reason")
            for number in range(5):
                hub._emit_alert("test", str(number))
        self.assertIn("refused the login", hub.status()["integrations"]["mqtt_error"])
        self.assertEqual(len(self.broker.logins), 1)

    def test_nothing_runs_without_a_broker(self) -> None:
        hub = self.make_hub()
        hub.start_background_threads()
        hub._emit_alert("test", "hello")
        self.assertIsNone(hub._mqtt._thread)

    def test_it_never_subscribes(self) -> None:
        hub = self.connected_hub()
        self.add_printer(hub)
        hub._emit_alert("test", "hello")
        wait_for(lambda: not hub._mqtt._alerts, "the alert")
        self.assertEqual(self.broker.other_packets, [])

    def test_the_password_is_in_no_command_line(self) -> None:
        hub = self.connected_hub(mqtt_username="me", mqtt_password="pw-very-secret")
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("a program was started")):
            hub._emit_alert("test", "hello")
            wait_for(lambda: not hub._mqtt._alerts, "the alert")
        self.assertEqual(self.broker.logins[0]["login"], [b"me", b"pw-very-secret"])

    def test_a_print_out_of_reach_does_not_look_finished(self) -> None:
        # Somebody may switch the power off when a printer no longer prints.
        hub = self.connected_hub()
        self.add_printer(hub)
        self.report(hub, progress_pct=41.0, remaining_sec=600, filename="vase.gcode")
        wait_for(lambda: (self.broker.json(self.STATE) or {}).get("progress") == 41, "the print")
        with mock.patch.object(hub.drivers["moonraker"], "poll", side_effect=OSError("no route to host")):
            hub._poll_and_tell("a")
        wait_for(lambda: self.broker.json(self.STATE)["online"] is False, "the lost connection")
        away = self.broker.json(self.STATE)
        self.assertEqual((away["state"], away["progress"], away["time_left"], away["file"]), ("printing", 41, None, "vase.gcode"))
        with mock.patch.object(hub.drivers["moonraker"], "poll", lambda _p: {"online": True, "state": "complete", "progress_pct": 100.0, "filename": "vase.gcode"}):
            hub._poll_and_tell("a")
        wait_for(lambda: self.broker.json(self.STATE)["state"] == "complete", "the end")


class ServerCase(HubCase):
    def serve(self, hub: Any) -> None:
        server = hub_mod._HardenedHTTPServer(("127.0.0.1", 0), hub_mod.make_handler(hub, "test-token"))
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
        thread.start()
        self.server, self.port = server, server.server_address[1]
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def ask(self, method: str, path: str, body: Any = None, **headers: str) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            conn.request(method, path, body=body, headers={k.replace("_", "-"): v for k, v in headers.items()},
                         encode_chunked="Transfer_Encoding" in headers)
            answer = conn.getresponse()
            return answer.status, {k.lower(): v for k, v in answer.getheaders()}, answer.read()
        finally:
            conn.close()


class TestStatusAnswer(ServerCase):
    def setUp(self) -> None:
        super().setUp()
        self.hub = self.make_hub()
        self.add_printer(self.hub)
        self.serve(self.hub)
        clock = mock.patch.object(hub_mod.time, "time", lambda: 1_800_000_010.0)
        clock.start()
        self.addCleanup(clock.stop)

    def telemetry(self, **values: Any) -> None:
        self.hub.printers["a"]["telemetry"] = {"online": True, "state": "idle", "error": "", **values}

    def test_only_what_a_person_sees_makes_a_new_answer(self) -> None:
        base = {"updated_at": 100, "nozzle_temp": 24.1, "bed_temp": 23.9, "remaining_sec": 605, "progress_pct": 10.1,
                "toolheads": [{"id": "T0", "temp": 24.1}]}
        self.telemetry(**base)
        _, headers, _ = self.ask("GET", "/api/status")
        for change, code in (
            ({"updated_at": 108}, 304), ({"nozzle_temp": 24.3, "toolheads": [{"id": "T0", "temp": 24.3}]}, 304), ({"remaining_sec": 601}, 304),
            ({"nozzle_temp": 26.0}, 200), ({"progress_pct": 10.2}, 200), ({"remaining_sec": 595}, 200), ({"error": "x"}, 200),
        ):
            with self.subTest(change=change):
                self.telemetry(**{**base, **change})
                self.assertEqual(self.ask("GET", "/api/status", If_None_Match=headers["etag"])[0], code)
        self.telemetry(**base)
        with mock.patch.object(hub_mod.time, "time", lambda: 1_800_000_075.0):
            self.assertEqual(self.ask("GET", "/api/status", If_None_Match=headers["etag"])[0], 200, "times in the page would get old")

    def test_the_page_gets_a_short_queue_and_the_rest_has_its_own_address(self) -> None:
        for number in range(32):
            self.hub._emit_alert("test", f"alert {number}")
        self.hub.ai_history.appendleft({"printer_id": "a", "score": 0.1})
        self.hub.queue.append({
            "id": "job-1", "printer_id": "a", "filename": "x.gcode", "status": "failed", "sha256": "f" * 64, "archived_path": "/secret/x.gcode",
            "size_bytes": 5, "new_field": 1, "metadata": {"slicer": "S" * 200, "filament_type": "PLA", "filament_grams": 3.5, "bed_temp": None},
            "driver_result": {"ok": False, "detail": "the printer is busy", "raw": "y" * 500},
        })
        brief = json.loads(self.ask("GET", "/api/status")[2])
        self.assertEqual(brief["queue"], [{
            "id": "job-1", "printer_id": "a", "filename": "x.gcode", "status": "failed", "size_bytes": 5, "new_field": 1, "has_thumbnail": False,
            "metadata": {"slicer": "S" * 60, "filament_type": "PLA", "filament_grams": 3.5}, "detail": "the printer is busy",
        }])
        self.assertEqual((len(brief["alerts"]), brief["alerts_total"], "ai_history" in brief), (30, 32, False))
        self.assertEqual(brief["alerts"][0]["message"], "alert 31")
        self.assertEqual(len(json.loads(self.ask("GET", "/api/alerts")[2])["alerts"]), 32)
        self.assertEqual(json.loads(self.ask("GET", "/api/ai/history")[2])["ai_history"], [{"printer_id": "a", "score": 0.1}])
        job = json.loads(self.ask("GET", "/api/queue")[2])["queue"][0]
        self.assertEqual((job["sha256"], job["driver_result"]["raw"]), ("f" * 64, "y" * 500))
        full = json.loads(self.ask("GET", "/api/status?full=1")[2])
        self.assertEqual((full["queue"], len(full["alerts"]), len(full["ai_history"])), ([job], 30, 1))
        for path in ("/api/status", "/api/status?full=1", "/api/queue"):
            self.assertNotIn(b"/secret/", self.ask("GET", path)[2])

    def test_the_page_is_packed_once(self) -> None:
        hub_mod._pack_once.cache_clear()
        with mock.patch.object(hub_mod.gzip, "compress", side_effect=gzip.compress) as pack:
            answers = {self.ask("GET", "/", Accept_Encoding="gzip")[2] for _ in range(3)}
        self.assertEqual(pack.call_count, 1)
        self.assertEqual(gzip.decompress(answers.pop()).decode("utf-8"), hub_mod._WEB_UI_HTML)


def upload_form(data: bytes, name: str = "cube.gcode", **fields: str) -> bytes:
    """What OrcaSlicer sends."""
    parts = [b'--B\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (k.encode(), v.encode()) for k, v in fields.items()]
    parts.append(b'--B\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\n' % name.encode())
    parts.append(b"Content-Type: application/octet-stream\r\n\r\n" + data + b"\r\n--B--\r\n")
    return b"".join(parts)


class TestUploads(ServerCase):
    FORM = {"X_Api_Key": "test-token", "Content_Type": "multipart/form-data; boundary=B"}
    TO = "/slicer/a/api/files/local"
    BIG = bytes(range(256)) * 4096 * 5 + b"end"  # 5 MB: larger than what stays in memory

    def setUp(self) -> None:
        super().setUp()
        self.hub = self.make_hub()
        self.add_printer(self.hub)
        self.sent: list[tuple[str, bytes, bool]] = []
        self.hub.drivers["moonraker"].poll = lambda _printer: {"online": True, "state": "idle"}
        self.hub.drivers["moonraker"].upload = self.take
        self.serve(self.hub)

    def take(self, _printer: Any, filename: str, data: bytes, *, start_print: bool = False) -> dict[str, Any]:
        self.assertIsInstance(data, bytes)
        self.sent.append((filename, data, start_print))
        return {"ok": True, "print_started": False, "detail": ""}  # else the hub would not start the next one on top of it

    def files(self) -> list[str]:
        return sorted(str(p.relative_to(self.data_dir)) for p in self.data_dir.rglob("*") if p.is_file() and "uploads" in p.parts)

    def test_a_large_file_arrives_whole_in_every_way_it_may_be_sent(self) -> None:
        form = upload_form(self.BIG, print="true")

        def pieces() -> Any:
            for at in range(0, len(form), 300_000):
                yield form[at:at + 300_000]

        self.assertEqual(self.ask("POST", self.TO, form, **self.FORM)[0], 201)
        self.assertEqual(self.ask("POST", self.TO, pieces(), **self.FORM, Transfer_Encoding="chunked")[0], 201)
        self.assertEqual(self.ask("POST", "/slicer/a/server/files/upload", form, **self.FORM)[0], 201)
        self.assertEqual(self.ask("POST", "/api/printers/a/upload?print=1&filename=cube.gcode", self.BIG, Authorization="Bearer test-token")[0], 201)
        self.assertEqual(self.sent, [("cube.gcode", self.BIG, True)] * 4)
        self.assertEqual(self.files(), ["uploads/a/cube.gcode"], "nothing else is left")

    def test_the_file_is_asked_for_only_with_a_token(self) -> None:
        form = upload_form(self.BIG)
        head = (f"POST {self.TO} HTTP/1.1\r\nHost: hub\r\nX-Api-Key: %s\r\nContent-Type: multipart/form-data; boundary=B\r\n"
                f"Expect: 100-continue\r\nContent-Length: {len(form)}\r\n\r\n")
        for token, first in (("wrong", b"HTTP/1.1 401"), ("test-token", b"HTTP/1.1 100")):
            with socket.create_connection(("127.0.0.1", self.port), timeout=20) as conn, conn.makefile("rb") as answer:
                conn.sendall((head % token).encode())
                self.assertTrue(answer.readline().startswith(first))
                if token == "test-token":
                    answer.readline()
                    conn.sendall(form)
                    self.assertTrue(answer.readline().startswith(b"HTTP/1.1 201"))
        self.assertEqual(len(self.sent), 1)

    def test_a_wrong_token_is_told_also_to_those_who_send_at_once(self) -> None:
        # The connection was closed under the browser, which then showed a network error.
        for _ in range(3):
            status, _, body = self.ask("POST", self.TO, bytes(20_000_000), X_Api_Key="wrong")
            self.assertEqual(status, 401)
            self.assertIn(b"unauthorized", body)

    def test_an_upload_that_trickles_is_given_up_and_leaves_nothing(self) -> None:
        with mock.patch.object(hub_mod, "CLIENT_STALL_SEC", 0.2), \
                socket.create_connection(("127.0.0.1", self.port), timeout=20) as conn:
            conn.sendall((f"POST {self.TO} HTTP/1.1\r\nHost: hub\r\nX-Api-Key: test-token\r\n"
                          "Content-Type: multipart/form-data; boundary=B\r\nContent-Length: 5000000\r\n\r\n--B\r\n").encode())
            conn.settimeout(0.02)
            answer = bytearray()

            def trickle() -> bool:
                try:
                    conn.sendall(b"x")
                    answer.extend(conn.recv(4096))
                except socket.timeout:
                    pass
                except OSError:
                    return True
                return bool(answer)

            wait_for(trickle, "the end of the patience")
        self.assertTrue(answer.startswith(b"HTTP/1.1 400"), bytes(answer))
        wait_for(lambda: not self.files(), "the removal of the half file")
        self.assertEqual(self.sent, [])


class TestConnections(ServerCase):
    def setUp(self) -> None:
        super().setUp()
        self.hub = self.make_hub()
        self.add_printer(self.hub)

    def test_one_connection_serves_many_requests(self) -> None:
        self.serve(self.hub)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        self.addCleanup(conn.close)
        tag = ""
        for method, path, body, want in (
            ("GET", "/health", None, 200), ("HEAD", "/", None, 200), ("GET", "/api/status", None, 200), ("GET", "/api/status", None, 304),
            ("DELETE", "/api/queue/none", None, 404), ("POST", "/api/materials/usage", b'{"grams": 5}', 200), ("GET", "/nowhere", None, 404),
        ):
            conn.request(method, path, body=body, headers={"If-None-Match": tag, "Authorization": "Bearer test-token"})
            answer = conn.getresponse()
            content = answer.read()
            self.assertEqual(answer.status, want, path)
            self.assertEqual(content == b"", method == "HEAD" or want == 304)
            if path == "/api/status":
                tag = answer.getheader("ETag") or ""
            self.assertIsNotNone(conn.sock, "the connection is kept")
        self.assertEqual(self.server.connections, 1)

    def test_a_body_nobody_read_is_not_taken_for_the_next_request(self) -> None:
        self.serve(self.hub)
        with socket.create_connection(("127.0.0.1", self.port), timeout=20) as conn:
            smuggled = b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n"
            conn.sendall(b"DELETE /api/queue/none HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer test-token\r\nContent-Length: %d\r\n\r\n" % len(smuggled) + smuggled)
            conn.shutdown(socket.SHUT_WR)
            with conn.makefile("rb") as stream:
                answer = stream.read()
        self.assertEqual(answer.count(b"HTTP/1.1"), 1)
        self.assertIn(b"404", answer.split(b"\r\n")[0])

    def test_a_client_that_sends_a_byte_now_and_then_is_dropped(self) -> None:
        with mock.patch.object(hub_mod, "CLIENT_STALL_SEC", 0.3):
            self.serve(self.hub)
            with socket.create_connection(("127.0.0.1", self.port), timeout=20) as conn:
                wait_for(lambda: self.server.connections == 1, "the connection")

                def trickle() -> bool:
                    try:
                        conn.sendall(b"G")
                    except OSError:
                        pass
                    time.sleep(0.02)
                    return self.server.connections == 0

                wait_for(trickle, "the end of the connection", 10)

    def test_too_many_connections_are_turned_away_and_the_rest_goes_on(self) -> None:
        with mock.patch.object(hub_mod, "MAX_CONNECTIONS", 3):
            self.serve(self.hub)
            idle = [socket.create_connection(("127.0.0.1", self.port), timeout=20) for _ in range(3)]
            wait_for(lambda: self.server.connections == 3, "three connections")
            self.assertEqual(self.ask("GET", "/health")[0], 503)
            for conn in idle:
                conn.close()
            wait_for(lambda: self.server.connections == 0, "their end")
            self.assertEqual(self.ask("GET", "/health")[0], 200)

    def test_connections_are_not_kept_while_there_are_many(self) -> None:
        with mock.patch.object(hub_mod, "BUSY_CONNECTIONS", 0):
            self.serve(self.hub)
            self.assertEqual(self.ask("GET", "/health")[1].get("connection"), "close")

    def test_a_closed_page_leaves_no_trace_in_the_log(self) -> None:
        self.serve(self.hub)
        with mock.patch.object(sys, "stderr") as log:
            for exc in (BrokenPipeError(), ConnectionResetError(), socket.timeout()):
                try:
                    raise exc
                except OSError:
                    self.server.handle_error(None, ("127.0.0.1", 1))
        log.write.assert_not_called()


class TestPollingPace(ServerCase):
    def setUp(self) -> None:
        super().setUp()
        self.hub = self.make_hub(poll_interval_sec=8.0)
        self.now = 1000.0
        self.clock = mock.patch.object(hub_mod.time, "monotonic", lambda: self.now)

    def polls(self, seconds: float, **states: str) -> dict[str, int]:
        """How often each printer is asked in that time, by running the loop's plan without waiting."""
        counts = dict.fromkeys(states, 0)
        for name, state in states.items():
            self.hub.printers[name]["telemetry"] = {"state": state, "online": state != "offline"}
        end = self.now + seconds
        with self.clock:
            while self.now < end:
                due, wait = self.hub._due_polls()
                for name in due:
                    counts[name] += 1
                self.now += wait
        return counts

    def test_resting_printers_are_asked_less_often_and_a_printing_one_is_not(self) -> None:
        for name in ("busy", "paused", "idle", "gone", "odd"):
            self.add_printer(self.hub, name)
        states = {"busy": "printing", "paused": "paused", "idle": "idle", "gone": "offline", "odd": "calibrating"}
        first = self.polls(300, **states)
        self.assertGreaterEqual(min(first.values()), 37)
        self.polls(1800, **states)
        later = self.polls(3600, **states)
        for name in ("busy", "paused", "odd"):
            self.assertGreaterEqual(later[name], 449, name)
        self.assertLessEqual(later["idle"], 130)
        self.assertGreaterEqual(later["idle"], 110, "a print started at the printer itself is noticed within 30 seconds")
        self.assertLessEqual(later["gone"], 65)

    def test_a_printer_that_starts_or_ends_a_print_is_watched_closely_again(self) -> None:
        self.add_printer(self.hub)
        self.polls(3600, a="idle")
        self.assertGreaterEqual(self.polls(60, a="printing")["a"], 6)
        self.assertGreaterEqual(self.polls(60, a="complete")["a"], 7)

    def test_an_open_page_and_a_command_end_the_rest(self) -> None:
        self.add_printer(self.hub)
        self.polls(3600, a="idle")
        self.hub._poll_wake.clear()
        with self.clock:
            self.hub._due_polls()  # one was due just now
            self.now += 9
            self.assertEqual(self.hub._due_polls()[0], [])
            self.hub.page_in_use()
            self.assertTrue(self.hub._poll_wake.is_set())
            self.assertEqual(self.hub._due_polls()[0], ["a"], "at once when the page is opened")
            self.hub._poll_wake.clear()
            self.hub.page_in_use()
            self.assertFalse(self.hub._poll_wake.is_set(), "not again for each refresh")
            self.hub.poll_soon("a")
            due, wait = self.hub._due_polls()
            self.assertEqual((due, round(wait, 3)), ([], hub_mod.POLL_AFTER_COMMAND_SEC))
            self.now += wait
            self.assertEqual(self.hub._due_polls()[0], ["a"])
        self.assertGreaterEqual(self.polls(120, a="idle")["a"], 14)

    def test_no_printers_no_wakeups_and_a_new_one_is_asked_at_once(self) -> None:
        with self.clock:
            self.assertEqual(self.hub._due_polls(), ([], 60.0))
        asked = threading.Event()
        with mock.patch.object(self.hub, "poll_printer", lambda _pid: asked.set()):
            self.hub.start_background_threads()
            self.add_printer(self.hub)
            self.assertTrue(asked.wait(10))

    def test_requests_wake_the_polling(self) -> None:
        self.add_printer(self.hub)
        self.hub.drivers["moonraker"].command = lambda *_args: {"ok": True}
        self.serve(self.hub)
        for method, path, body, soon in (
            ("GET", "/health", None, False), ("GET", "/api/status", None, False), ("POST", "/api/printers/a/command", b'{"action": "pause"}', True),
            ("POST", "/api/queue/job-1/start", b"", True), ("PUT", "/api/printers/a", b'{"driver": "moonraker"}', True),
            ("POST", "/api/materials/usage", b'{"grams": 1}', False),
        ):
            with self.subTest(path=path):
                self.hub._poll_soon.clear()
                self.ask(method, path, body, Authorization="Bearer test-token")
                if soon:
                    wait_for(lambda: "a" in self.hub._poll_soon, "the next poll to be planned")
                self.assertEqual("a" in self.hub._poll_soon, soon)
        self.assertGreater(self.hub._watched_until, 0)


@unittest.skipUnless(sys.platform == "linux", "reads /proc")
class TestStopping(unittest.TestCase):
    def test_no_thread_can_take_the_stop_signal_away(self) -> None:
        # A thread that polled a printer sometimes got it, and the hub went on until it was killed.
        port = free_port()
        boot = (
            "import runpy, socketserver, sys\n"
            "real = socketserver.TCPServer.server_bind\n"
            "def bind(self):\n"
            "    self.server_address = ('127.0.0.1', self.server_address[1])\n"
            "    real(self)\n"
            "socketserver.TCPServer.server_bind = bind\n"
            "runpy.run_path(sys.argv[1], run_name='__main__')\n"
        )
        with tempfile.TemporaryDirectory() as folder:
            env = {"PATH": os.environ.get("PATH", ""), "HOME": folder, "PORT": str(port), "DATA_DIR": folder, "APP_API_TOKEN": "t"}
            proc = subprocess.Popen([sys.executable, "-c", boot, str(HUB_FILE)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                def answers() -> bool:
                    try:
                        socket.create_connection(("127.0.0.1", port), timeout=1).close()
                        return True
                    except OSError:
                        return False

                wait_for(answers, "the start", 30)
                others = [t for t in Path(f"/proc/{proc.pid}/task").iterdir() if t.name != str(proc.pid)]  # the main one waits for it
                self.assertTrue(others)
                for task in others:
                    try:
                        blocked = re.search(r"^SigBlk:\s*(\w+)", (task / "status").read_text(), re.M)
                    except OSError:  # that thread has just ended
                        continue
                    assert blocked is not None
                    self.assertTrue(int(blocked.group(1), 16) & (1 << (signal.SIGTERM - 1)))
                proc.send_signal(signal.SIGTERM)
                self.assertEqual(proc.wait(10), 0)
            finally:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    unittest.main()
