"""PrintFarm Hub as a service that runs all day: printer connections, polling, memory and its web page."""

from __future__ import annotations

import gzip
import http.client
import importlib.util
import io
import json
import os
import socket
import tempfile
import threading
import time
import unittest
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

REPO = Path(__file__).resolve().parent.parent


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"bundled_{name}", REPO / "scripts" / "apps" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hub_mod = _load("printfarm_hub")
fleet_mod = _load("printfarm_fleet_ai")

FULL_REPORT = {
    "gcode_state": "RUNNING", "nozzle_temper": 215.0, "bed_temper": 60.0, "mc_percent": 42,
    "ams": {"ams": [{"id": "0", "tray": [
        {"id": "0", "tray_type": "PLA", "tray_color": "FF0000FF", "remain": 50},
        {"id": "1", "tray_type": "PETG", "tray_color": "00FF00FF", "remain": 70},
    ]}]},
}


def _packet(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + hub_mod.mqtt_encode_remaining_length(len(body)) + body


class PlainContext:
    """In place of TLS: the fake printer talks plain MQTT, so the tests need no certificate."""

    def __init__(self, *_args: Any) -> None:
        self.check_hostname = True
        self.verify_mode = None

    def wrap_socket(self, sock: socket.socket, server_hostname: str = "") -> socket.socket:
        return sock


class FakeBambu:
    """A printer that reports everything when asked ("pushall") and otherwise only what changed."""

    def __init__(self) -> None:
        self._server = socket.create_server(("127.0.0.1", 0))
        self.port = int(self._server.getsockname()[1])
        self.connections = 0
        self.pushalls = 0
        self.commands: list[dict[str, Any]] = []
        self.news: list[dict[str, Any]] = []
        self.closed = threading.Event()
        self._current: socket.socket | None = None
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            self.connections += 1
            self._current = conn
            threading.Thread(target=self._talk, args=(conn,), daemon=True).start()

    @staticmethod
    def _report(values: dict[str, Any]) -> bytes:
        return _packet(0x30, b"\x00\x12device/SER1/report" + json.dumps({"print": values}).encode())

    def _talk(self, conn: socket.socket) -> None:
        with conn, conn.makefile("rb") as stream:
            try:
                while True:
                    head = stream.read(1)
                    if not head:
                        break
                    size = shift = 0
                    while True:
                        digit = stream.read(1)[0]
                        size |= (digit & 127) << shift
                        shift += 7
                        if digit < 128:
                            break
                    body = stream.read(size)
                    if head[0] == 0x10:
                        conn.sendall(b"\x20\x02\x00\x00")
                    elif head[0] == 0x82:
                        conn.sendall(b"\x90\x03" + body[:2] + b"\x00")
                    elif head[0] >> 4 == 3:
                        topic_len = int.from_bytes(body[:2], "big")
                        message = json.loads(body[2 + topic_len:])
                        if "pushing" in message:
                            self.pushalls += 1
                            conn.sendall(self._report(FULL_REPORT))
                        else:
                            self.commands.append(message)
                    elif head[0] == 0xC0:
                        while self.news:
                            conn.sendall(self._report(self.news.pop(0)))
                        conn.sendall(b"\xd0\x00")
                    elif head[0] == 0xE0:
                        break
            except (OSError, IndexError):
                pass
        self.closed.set()

    def restart(self) -> None:
        assert self._current is not None
        self._current.shutdown(socket.SHUT_RDWR)

    def close(self) -> None:
        try:
            self._server.shutdown(socket.SHUT_RDWR)  # also ends the accept() that waits
        except OSError:
            pass
        self._server.close()


class TestBambuConnection(unittest.TestCase):
    def setUp(self) -> None:
        self.printer = FakeBambu()
        self.addCleanup(self.printer.close)
        patcher = mock.patch.object(hub_mod.ssl, "SSLContext", PlainContext)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.hub = hub_mod.PrintFarmHub(allow_loopback_urls=True)
        self._add()
        self.addCleanup(self.hub.delete_printer, "x1")

    def _add(self, **changes: Any) -> None:
        self.hub.upsert_printer({
            "id": "x1", "driver": "bambu_lan", "host": "127.0.0.1", "port": self.printer.port,
            "serial": "SER1", "access_code": "12345678", **changes,
        })

    def _poll(self) -> dict[str, Any]:
        result = self.hub.poll_printer("x1")
        self.assertTrue(result["ok"], result)
        return dict(result["telemetry"])

    def test_polls_share_one_connection_and_one_full_report(self) -> None:
        for _ in range(5):
            self.assertEqual(self._poll()["state"], "printing")
        self.assertEqual((self.printer.connections, self.printer.pushalls), (1, 1))
        with mock.patch.object(hub_mod, "BAMBU_PUSHALL_SEC", 0.0):
            self.hub.drivers["bambu_lan"]._sessions["x1"]._next_pushall = 0.0
            self._poll()
        self.assertEqual((self.printer.connections, self.printer.pushalls), (1, 2))

    def test_changed_values_are_added_to_what_is_known(self) -> None:
        self._poll()
        self.printer.news = [
            {"nozzle_temper": 220.5},
            {"ams": {"ams": [{"id": "0", "tray": [{"id": "0", "remain": 49}, {"id": "1"}]}]}},
        ]
        telemetry = self._poll()
        self.assertEqual((telemetry["state"], telemetry["nozzle_temp"], telemetry["bed_temp"]), ("printing", 220.5, 60.0))
        self.assertEqual(
            telemetry["ams_slots"], [{"slot": "AMS0-0", "material": "PLA", "color": "FF0000FF", "remain_pct": 49}],
            "the tray that was taken out is gone, the other one is updated",
        )
        self.printer.news = [{"gcode_state": "FINISH"}]
        self.assertEqual(self._poll()["state"], "complete")

    def test_a_restarted_printer_is_reached_again_in_the_same_poll(self) -> None:
        self._poll()
        self.printer.restart()
        self.assertEqual(self._poll()["state"], "printing")
        self.assertEqual((self.printer.connections, self.printer.pushalls), (2, 2))

    def test_a_printer_that_is_gone_is_shown_as_offline(self) -> None:
        self._poll()
        self.printer.close()
        self.printer.restart()
        self.assertFalse(self.hub.poll_printer("x1")["ok"])
        self.assertEqual(self.hub.get_printer("x1")["state"], "offline")

    def test_commands_reach_the_printer(self) -> None:
        self.assertTrue(self.hub.command_printer("x1", "pause")["ok"])
        self.assertTrue(self.printer.closed.wait(3))
        self.assertEqual(self.printer.commands[0]["print"]["command"], "pause")

    def test_removed_and_changed_printers_are_disconnected(self) -> None:
        self._poll()
        self._add(access_code="87654321")
        self._poll()
        self.assertTrue(self.printer.closed.wait(3), "the connection with the old access code is closed")
        self.assertEqual(self.printer.connections, 2)
        self.printer.closed.clear()
        self.hub.delete_printer("x1")
        self.assertTrue(self.printer.closed.wait(3))

    def test_an_endless_packet_does_not_fill_the_memory(self) -> None:
        self._poll()
        session = self.hub.drivers["bambu_lan"]._sessions["x1"]
        session._conn._buf = b"\x30\xff\xff\xff\x7f" + bytes(hub_mod.BAMBU_MAX_PACKET_BYTES)
        self.printer.news = [{"mc_percent": 43}]
        with self.assertRaisesRegex(OSError, "too large"):
            session._read_news(time.monotonic() + 3)


class TestPolling(unittest.TestCase):
    def test_a_printer_that_does_not_answer_holds_up_no_other(self) -> None:
        hub = hub_mod.PrintFarmHub(allow_loopback_urls=True, poll_interval_sec=1.0)
        hub.poll_interval_sec = 0.05
        for name in ("a-dead", "b", "c"):
            hub.upsert_printer({"id": name, "driver": "moonraker", "host": "127.0.0.1", "port": 9})
        release = threading.Event()
        done = threading.Event()
        calls: dict[str, int] = {"a-dead": 0, "b": 0, "c": 0}

        def poll(printer_id: str) -> None:
            calls[printer_id] += 1
            if printer_id == "a-dead":
                release.wait(10)
                raise OSError("no answer")
            if min(calls["b"], calls["c"]) >= 3:
                done.set()

        with mock.patch.object(hub, "poll_printer", poll):
            thread = threading.Thread(target=hub._poll_loop, daemon=True)
            thread.start()
            try:
                self.assertTrue(done.wait(10), calls)
                self.assertEqual(calls["a-dead"], 1, "no second check while the first one waits")
                release.set()
                deadline = time.monotonic() + 10
                while calls["a-dead"] < 2 and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertGreaterEqual(calls["a-dead"], 2, "a failed check is repeated")
            finally:
                release.set()
                hub.stop_background_threads()
                thread.join(5)

    def test_only_some_printers_are_asked_at_the_same_time(self) -> None:
        hub = hub_mod.PrintFarmHub()
        lock = threading.Lock()
        now = most = finished = 0
        busy: set[str] = set()

        def check(_printer_id: str) -> None:
            nonlocal now, most, finished
            with lock:
                now += 1
                most = max(most, now)
            time.sleep(0.01)
            with lock:
                now -= 1
                finished += 1

        hub._in_background([f"p{i}" for i in range(30)], busy, hub._poll_slots, check)
        deadline = time.monotonic() + 10
        while busy and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(finished, 30)
        self.assertLessEqual(most, hub_mod.PARALLEL_POLLS)

    def test_polling_goes_on_after_the_phone_had_no_room_for_another_thread(self) -> None:
        hub = hub_mod.PrintFarmHub(allow_loopback_urls=True)
        polled: list[str] = []
        busy: set[str] = set()
        with mock.patch.object(hub_mod.threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            hub._in_background(["a", "b"], busy, hub._poll_slots, polled.append)
        self.assertEqual((polled, busy), ([], set()))
        done = threading.Event()
        hub._in_background(["a"], busy, hub._poll_slots, lambda pid: (polled.append(pid), done.set()))
        self.assertTrue(done.wait(10))
        self.assertEqual(polled, ["a"])


class TestMemory(unittest.TestCase):
    def test_old_pictures_are_not_kept(self) -> None:
        picture = b"\xff\xd8" + bytes(range(256)) * 200
        hub = hub_mod.PrintFarmHub(
            allow_loopback_urls=True, http_bytes_fn=lambda *_args: (200, picture, "image/jpeg")
        )
        for name in ("a", "b"):
            hub.upsert_printer({
                "id": name, "driver": "moonraker", "host": "127.0.0.1", "port": 9, "camera_url": "http://127.0.0.1:9/snap",
            })
        hub.fetch_printer_snapshot("a")
        hub.fetch_printer_snapshot("b")
        self.assertEqual(set(hub._snapshot_cache), {"a", "b"})
        stored = hub._snapshot_cache["a"]
        hub._snapshot_cache["a"] = (stored[0] - 60, *stored[1:])
        hub.fetch_printer_snapshot("b", bypass_cache=True)
        self.assertEqual(set(hub._snapshot_cache), {"b"})
        hub.run_ai_check("a", image_bytes=picture)
        self.assertEqual(len(hub._prev_frames["a"]), hub_mod.FRAME_DIFF_BYTES)


class TestWebAnswers(unittest.TestCase):
    def setUp(self) -> None:
        self.hub = hub_mod.PrintFarmHub(allow_loopback_urls=True)
        self._add("a")
        server = ThreadingHTTPServer(("127.0.0.1", 0), hub_mod.make_handler(self.hub, "test-token"))
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
        thread.start()
        self.port = server.server_address[1]
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def _add(self, name: str) -> None:
        self.hub.upsert_printer({"id": name, "driver": "moonraker", "host": "127.0.0.1", "port": 9, "api_key": "very-secret"})

    def _get(self, path: str, **headers: str) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", path, headers={k.replace("_", "-"): v for k, v in headers.items()})
            answer = conn.getresponse()
            return answer.status, {k.lower(): v for k, v in answer.getheaders()}, answer.read()
        finally:
            conn.close()

    def test_compressed_only_for_those_who_accept_it(self) -> None:
        for path in ("/", "/api/status", "/api/presets"):
            with self.subTest(path=path):
                _, plain_headers, plain = self._get(path)
                self.assertNotIn("content-encoding", plain_headers)
                _, refused, body = self._get(path, Accept_Encoding="br, gzip;q=0")
                self.assertNotIn("content-encoding", refused)
                self.assertEqual(body, plain)
                status, headers, packed = self._get(path, Accept_Encoding="gzip, deflate, br")
                self.assertEqual((status, headers["content-encoding"]), (200, "gzip"))
                self.assertEqual(gzip.decompress(packed), plain)
                self.assertLess(len(packed), len(plain))
                self.assertEqual(headers["x-content-type-options"], "nosniff")
                self.assertNotIn(b"very-secret", plain)

    def test_a_camera_cannot_send_a_page_with_scripts_as_its_picture(self) -> None:
        for sent, served in (
            ("image/svg+xml", "image/jpeg"), ("IMAGE/SVG+XML", "image/jpeg"), ("text/html", "image/jpeg"),
            ("image/webp", "image/webp"), ("image/jpg", "image/jpg"),
        ):
            with self.subTest(sent=sent):
                self.hub._http_bytes_override = lambda *_args, kind=sent: (200, b"<svg onload='alert(1)'/>", kind)
                self.hub._snapshot_cache.clear()
                self.hub.printers["a"]["camera_url"] = "http://127.0.0.1:9/snap"
                status, headers, _ = self._get("/api/printers/a/snapshot")
                self.assertEqual((status, headers["content-type"]), (200, served))
                self.assertEqual(headers["x-content-type-options"], "nosniff")

    def test_nothing_is_sent_again_until_it_changes(self) -> None:
        _, headers, _ = self._get("/")
        self.assertIn("default-src 'self'", headers["content-security-policy"])
        status, headers, body = self._get("/", If_None_Match=headers["etag"])
        self.assertEqual((status, body), (304, b""))
        self.assertIn("default-src 'self'", headers["content-security-policy"])
        _, headers, _ = self._get("/api/status")
        self.assertEqual(self._get("/api/status", If_None_Match=headers["etag"])[0], 304)
        self._add("b")
        status, _, body = self._get("/api/status", If_None_Match=headers["etag"])
        self.assertEqual((status, [p["id"] for p in json.loads(body)["printers"]]), (200, ["a", "b"]))


class RecordingDriver:
    """In place of a printer: keeps what it was asked to print."""

    def __init__(self) -> None:
        self.prints: list[bytes] = []
        self.entered = threading.Event()
        self.may_go_on = threading.Event()
        self.may_go_on.set()
        self.state = "idle"

    def poll(self, printer: dict[str, Any]) -> dict[str, Any]:
        return {"online": True, "state": self.state, "progress_pct": 50.0}

    def upload(self, printer: dict[str, Any], filename: str, data: bytes, *, start_print: bool = False) -> dict[str, Any]:
        self.prints.append(data)
        self.entered.set()
        self.may_go_on.wait(10)
        return {"ok": True, "print_started": start_print, "detail": ""}


class TestUploads(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.data_dir = Path(folder.name)
        self.hub = hub_mod.PrintFarmHub(allow_loopback_urls=True, data_dir=self.data_dir)
        self.hub.upsert_printer({"id": "a", "driver": "moonraker", "host": "127.0.0.1", "port": 9})
        self.driver = RecordingDriver()
        self.hub.drivers["moonraker"] = self.driver

    def _let_it_print(self) -> None:
        for self.driver.state in ("printing", "complete"):
            self.hub.poll_printer("a")

    def test_half_an_upload_is_not_printed(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), hub_mod.make_handler(self.hub, "test-token"))
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        part = (
            b"--B\r\nContent-Disposition: form-data; name=\"print\"\r\n\r\ntrue\r\n"
            b"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"cube.gcode\"\r\n\r\nG28\nG1 X10\n"
        )
        whole = part + b"G1 X20\n\r\n--B--\r\n"
        for body in (part, whole):
            with socket.create_connection(server.server_address, timeout=10) as conn:
                conn.sendall(
                    b"POST /slicer/a/api/files/local HTTP/1.1\r\nHost: hub\r\nX-Api-Key: test-token\r\n"
                    b"Content-Type: multipart/form-data; boundary=B\r\nContent-Length: %d\r\n\r\n" % len(whole) + body
                )
                conn.shutdown(socket.SHUT_WR)  # the slicer was closed, or the Wi-Fi went away
                with conn.makefile("rb") as answer:
                    status = answer.readline()
            if body is part:
                self.assertEqual(self.driver.prints, [])
                self.assertIn(b"400", status)
        self.assertEqual(self.driver.prints, [b"G28\nG1 X10\nG1 X20\n"])

    def test_a_job_started_twice_at_once_is_printed_once(self) -> None:
        job = self.hub.handle_upload("a", "cube.gcode", b"G28\n", enqueue=True)["job"]["id"]
        self.driver.may_go_on.clear()
        first = threading.Thread(target=self.hub.start_queued_job, args=(job,))
        first.start()
        try:
            self.assertTrue(self.driver.entered.wait(10))
            with self.assertRaisesRegex(ValueError, "already being started"):
                self.hub.start_queued_job(job)
        finally:
            self.driver.may_go_on.set()
            first.join(10)
        self.assertEqual(len(self.driver.prints), 1)
        with self.assertRaisesRegex(ValueError, "already printing"):
            self.hub.start_queued_job(job)
        self._let_it_print()
        self.hub.start_queued_job(job)  # printing it again afterwards is fine
        self.assertEqual(len(self.driver.prints), 2)

    def test_a_damaged_project_file_gets_an_answer(self) -> None:
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("Metadata/plate_1.gcode", b"G1 X1 Y2\n" * 5000)
        good = packed.getvalue()
        flipped = bytearray(good)
        flipped[60:90] = b"\xff" * 30
        locked = bytearray(good)
        for mark, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            locked[locked.index(mark) + at] |= 1  # says: encrypted
        method = bytearray(good)
        for mark, at in ((b"PK\x03\x04", 8), (b"PK\x01\x02", 10)):
            method[method.index(mark) + at] = 99  # an unknown compression
        for name, data in (("flipped", flipped), ("locked", locked), ("method", method)):
            with self.subTest(name=name):
                answer = self.hub.handle_upload("a", f"{name}.3mf", bytes(data), enqueue=True)
                self.assertTrue(answer["ok"])

    def test_a_queue_full_of_printed_jobs_takes_new_ones(self) -> None:
        jobs = [self.hub.handle_upload("a", f"{n}.gcode", b"G28\n", enqueue=True)["job"]["id"] for n in range(3)]
        with mock.patch.object(hub_mod, "MAX_QUEUE_ITEMS", 3):
            with self.assertRaisesRegex(ValueError, "limit reached"):  # all of them still wait
                self.hub.handle_upload("a", "new.gcode", b"G28\n", enqueue=True)
            self.hub.start_queued_job(jobs[1])
            self._let_it_print()
            self.hub.handle_upload("a", "new.gcode", b"G28\n", enqueue=True)
            self.assertEqual([j["filename"] for j in self.hub.list_queue()], ["0.gcode", "2.gcode", "new.gcode"])
            self.hub.start_queued_job(jobs[0])
            self.hub.enqueue_job({"printer_id": "a", "filename": "1.gcode"})
            self.assertEqual([j["filename"] for j in self.hub.list_queue()], ["2.gcode", "new.gcode", "1.gcode"])

    def test_old_uploads_make_room_when_the_phone_is_nearly_full(self) -> None:
        folder = self.data_dir / "uploads" / "a"
        self.hub.handle_upload("a", "waiting.gcode", b"G28\n", enqueue=True)
        for name in ("old.gcode", "newer.gcode"):
            self.hub.handle_upload("a", name, b"G28\n")
        for age, name in ((300, "waiting.gcode"), (200, "old.gcode"), (100, "newer.gcode")):
            when = time.time() - age
            os.utime(folder / name, (when, when))
        (folder / ".half.gcode.x.tmp").write_bytes(b"G")  # being written by another upload right now
        free = [hub_mod.KEEP_FREE_BYTES - 1, hub_mod.KEEP_FREE_BYTES + 100]

        def disk_usage(_path: Any) -> Any:
            return mock.Mock(free=free.pop(0) if len(free) > 1 else free[0])

        with mock.patch.object(hub_mod.shutil, "disk_usage", disk_usage):
            self.hub.handle_upload("a", "next.gcode", b"G28\n")
        self.assertEqual(
            sorted(p.name for p in folder.iterdir()), [".half.gcode.x.tmp", "newer.gcode", "next.gcode", "waiting.gcode"]
        )
        with mock.patch.object(hub_mod.shutil, "disk_usage", return_value=mock.Mock(free=0)):
            self.hub.handle_upload("a", "last.gcode", b"G28\n")
        self.assertEqual(sorted(p.name for p in folder.iterdir()), [".half.gcode.x.tmp", "last.gcode", "waiting.gcode"])


class TestOddAnswersFromOtherServices(unittest.TestCase):
    """The AI phones and the air quality hub answer with numbers that are none."""

    def _hub(self, answer: str) -> Any:
        hub = hub_mod.PrintFarmHub(
            allow_loopback_urls=True, air_quality_hub_url="http://127.0.0.1:9", http_client_fn=lambda *_args: (200, answer)
        )
        hub.upsert_printer({"id": "a", "driver": "moonraker", "host": "127.0.0.1", "port": 9})
        return hub

    def _assert_a_browser_can_read(self, status: dict[str, Any]) -> None:
        def refuse(word: str) -> None:
            raise AssertionError(f"{word} is no JSON: the status page stays empty")

        json.loads(json.dumps(status), parse_constant=refuse)

    def test_an_ai_phone_does_not_break_the_status_page(self) -> None:
        for latency in ("NaN", "1e999", "1" + "0" * 400, "null", '"fast"'):
            with self.subTest(latency=latency[:9]):
                hub = self._hub(f'{{"score": 0.1, "latency_ms": {latency}}}')
                hub.register_ai_worker({"url": "http://127.0.0.1:9"})
                hub.run_ai_check("a", image_bytes=b"\xff\xd8" + bytes(5000))
                self.assertEqual(len(hub.status()["ai_history"]), 1)
                self._assert_a_browser_can_read(hub.status())

    def test_nonsense_from_an_ai_phone_is_replaced_by_the_hubs_own_check(self) -> None:
        for answer in ("[" * 30000, '{"score": 1' + "0" * 400 + "}"):
            with self.subTest(answer=answer[:12]):
                hub = self._hub(answer)
                hub.register_ai_worker({"url": "http://127.0.0.1:9"})
                self.assertIn("stdlib", hub.run_ai_check("a", image_bytes=b"\xff\xd8" + bytes(5000))["backend"])

    def test_the_batch_message_is_not_lost(self) -> None:
        for values in ('"severity": NaN', '"severity": null', '"target_pct": null', '"target_pct": 1e999'):
            for make in (
                self._hub,
                lambda answer: fleet_mod.PrintFarmFleetAI(
                    air_quality_hub_url="http://127.0.0.1:9", http_client_fn=lambda *_args: (200, answer)
                ),
            ):
                with self.subTest(values=values):
                    hub = make(f'{{"safe_to_enter": true, {values}}}')
                    alert = hub._check_batch_finished_air_safety()
                    self.assertIsNone(alert["safe_to_enter"])
                    self.assertIn("verify ventilation", alert["message"])
                    self._assert_a_browser_can_read(hub.status())

    def test_air_that_nobody_measured_is_not_called_clean(self) -> None:
        quiet = {"safe_to_enter": True, "target_pct": 0, "severity": 0.0}
        cases = (
            ({}, True, "is clean"),  # an air hub from before it had this answer
            ({"entry": {"answer": "yes", "why": "Dust is within the limits."}}, True, "is clean"),
            ({"entry": {"answer": "unknown", "why": "No air sensor has reported yet."}}, None, "No air sensor has reported yet."),
            ({"entry": {"answer": "no", "why": "ozone is armed"}}, False, "purging"),
        )
        for extra, clean, text in cases:
            answer = json.dumps({**quiet, **extra})
            fleet = fleet_mod.PrintFarmFleetAI(air_quality_hub_url="http://127.0.0.1:9", http_client_fn=lambda *_args, a=answer: (200, a))
            for hub in (self._hub(answer), fleet):
                with self.subTest(extra=extra, hub=type(hub).__name__):
                    alert = hub._check_batch_finished_air_safety()
                    self.assertIs(alert["safe_to_enter"], clean)
                    self.assertIn(text, alert["message"])


if __name__ == "__main__":
    unittest.main()
