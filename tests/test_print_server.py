"""PrintFarm Hub: delivery of alerts, Home Assistant over MQTT, the status page's data and the HTTP server."""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from unittest import mock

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


if __name__ == "__main__":
    unittest.main()
