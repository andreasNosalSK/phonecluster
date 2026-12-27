"""Printers, cameras, files and web pages that mean harm or are broken, against the PrintFarm Hub.

Everything runs on loopback; the simulated printers are those of test_print_drivers.py and test_print_jobs.py.
"""

from __future__ import annotations

import errno
import io
import json
import os
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import unittest.mock
import zipfile
from pathlib import Path
from typing import Any

from tests import test_print_drivers as drivers, test_print_jobs as jobs, test_print_server as server_tests

hub_mod = drivers.hub_mod
MB = 1024 * 1024
JPEG = b"\xff\xd8\xff\xe0" + b"x" * 200 + b"\xff\xd9"


class Trickler:
    """Sends the start of an answer and then one byte now and then, until the other side has had enough."""

    def __init__(self, start: bytes) -> None:
        self.start = start
        self.gone = threading.Event()
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = int(self._listener.getsockname()[1])
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        try:
            while True:
                conn, _addr = self._listener.accept()
                threading.Thread(target=self._trickle, args=(conn,), daemon=True).start()
        except OSError:
            pass

    def _trickle(self, conn: socket.socket) -> None:
        with conn:
            try:
                conn.recv(65536)
                conn.sendall(self.start)
                while True:
                    time.sleep(0.02)
                    conn.sendall(b"x")
            except OSError:
                self.gone.set()

    def close(self) -> None:
        self._listener.close()


class TestSlowDevices(unittest.TestCase):
    def test_an_answer_that_never_ends_is_given_up(self) -> None:
        hub = hub_mod.PrintFarmHub(allow_loopback_urls=True)
        for start in (b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n", b"HTTP/1.1 200 OK\r\nX-Long: "):
            device = Trickler(start)
            self.addCleanup(device.close)
            url = f"http://127.0.0.1:{device.port}/"
            for ask in (
                lambda: hub._http_call(url, timeout=0.3),
                lambda: hub._http_call(url, timeout=0.3, keep="p1"),
                lambda: hub._http_fetch_bytes(url, timeout=0.3),
            ):
                device.gone.clear()
                results: list[Any] = []

                def run() -> None:
                    try:
                        results.append(ask())
                    except (OSError, ValueError) as exc:
                        results.append(exc)

                thread = threading.Thread(target=run, daemon=True)
                thread.start()
                thread.join(8.0)
                self.assertTrue(results, f"still waiting after {start!r}")
                if isinstance(results[0], tuple):
                    self.assertFalse(results[0][0], results)
                self.assertTrue(device.gone.wait(8.0), "the connection stayed open")


class TestNobodyKnows(drivers.DriverTest):
    def test_an_answer_without_a_state_is_not_taken_for_a_free_printer(self) -> None:
        """Otherwise the running print would count as ended, and the next one could start on top of it."""
        for kind, spoil in (
            (drivers.FakeMoonraker, lambda f: f.objects.pop("print_stats")),
            (drivers.FakeOctoPrint, lambda f: setattr(f, "state", "")),
            (drivers.FakePrusaLink, lambda f: setattr(f, "state", "")),
            (drivers.FakeDuet, lambda f: setattr(f, "status", "")),
            (drivers.FakeSnapmaker, lambda f: f.status.pop("status")),
            (drivers.FakeElegoo, lambda f: (f.current.clear(), f.print_info.pop("Status"))),
            (drivers.FakeFlashForge, lambda f: setattr(f, "status", "")),
        ):
            with self.subTest(kind.__name__):
                fake = self.start(kind, api_key=drivers.FakePrusaLink.password)
                self.assertEqual(self.poll()["state"], "printing")
                spoil(fake)
                answer = self.hub.poll_printer("p1")
                self.assertFalse(answer["ok"])
                self.assertIn("did not say", answer["error"])
                self.assertEqual(self.hub.get_printer("p1")["telemetry"]["state"], "offline")
        with self.assertRaises(OSError):
            hub_mod.bambu_parse_report({"print": {"nozzle_temper": 210}})


class TestStopDuringTheStart(drivers.DriverTest):
    """A large file takes minutes to reach a printer. Who presses stop meanwhile must not get a print afterwards."""

    def begin(self, kind: Any, **printer: Any) -> Any:
        fake = self.start(kind, **printer)
        for free in (
            lambda: fake.objects["print_stats"].update(state="standby"),
            lambda: fake.status.update(status="IDLE"),
            lambda: (fake.current.__setitem__(0, 0), fake.print_info.update(Status=0)),
        ):
            try:
                free()
            except (AttributeError, KeyError):
                pass
        return fake

    def stop_when(self, fake: Any, received: int, action: str = "cancel") -> list[Any]:
        answers: list[Any] = []

        def slow(count: int) -> None:
            if count >= received and not answers:
                answers.append(None)  # only once
                answers[0] = self.hub.command_printer("p1", action)

        fake.slow = slow
        return answers

    def test_the_rest_of_the_file_and_the_start_are_not_sent(self) -> None:
        for kind, start in ((drivers.FakeMoonraker, ""), (drivers.FakeSnapmaker, "start_print"), (drivers.FakeElegoo, "")):
            with self.subTest(kind.__name__):
                fake = self.begin(kind)
                size = 3 * MB
                answers = self.stop_when(fake, 100_000)
                sent = self.hub.handle_upload("p1", "a.gcode", b"G" * size, start_print=True)
                self.assertFalse(sent["print_started"] or sent["ok"])
                self.assertIn("stopped", sent["driver_result"]["detail"])
                self.assertTrue(drivers.wait_until(lambda: answers[0] is not None))
                self.assertTrue(answers[0]["ok"], answers)
                self.assertFalse(start and any(start in path for path in fake.paths()), fake.paths())
                self.assertNotIn(128, getattr(fake, "commands", []))
                self.assertIsNone(self.hub.get_printer("p1")["current_print"])
                # and this was about that one start only
                fake.slow = None
                self.assertTrue(self.hub.handle_upload("p1", "a.gcode", b"G" * 100, start_print=True)["print_started"])

    def test_a_stop_after_the_last_byte_is_repeated_once_the_printer_has_started(self) -> None:
        fake = self.begin(drivers.FakeMoonraker)
        plain = fake.answer

        def answer(method: str, path: str, headers: dict[str, str], body: bytes) -> Any:
            if path == "/server/files/upload":
                self.hub.command_printer("p1", "estop")  # the printer has the file, but has not begun
            return plain(method, path, headers, body)

        fake.answer = answer
        sent = self.hub.handle_upload("p1", "a.gcode", b"G28", start_print=True)
        self.assertFalse(sent["print_started"])
        after = fake.paths()[fake.paths().index("/server/files/upload") + 1:]
        self.assertIn("/printer/emergency_stop", after)

    def test_a_stop_that_does_not_reach_the_printer_is_told(self) -> None:
        fake = self.begin(drivers.FakeSnapmaker)
        self.hub.poll_printer("p1")
        with self.assertRaisesRegex(OSError, "Stop it at the printer now"), unittest.mock.patch.object(
            self.hub.drivers["snapmaker_v1"], "command", side_effect=OSError("no route")
        ):
            plain = fake.answer

            def answer(method: str, path: str, headers: dict[str, str], body: bytes) -> Any:
                if "start_print" in path:
                    self.hub.command_printer("p1", "cancel")
                return plain(method, path, headers, body)

            fake.answer = answer
            self.hub.handle_upload("p1", "a.gcode", b"G28", start_print=True)


class TestBedAndDoubt(jobs.HubCase):
    def test_nothing_starts_on_a_printer_that_does_not_answer(self) -> None:
        job = self.queue()
        self.printer.telemetry = None
        with self.assertRaisesRegex(ValueError, "does not answer"):
            self.hub.start_queued_job(job)
        self.assertFalse(self.hub.handle_upload("a", "b.gcode", jobs.PLA_100G, start_print=True)["print_started"])
        self.assertEqual([start for _name, _data, start in self.printer.uploads], [False])
        self.printer.telemetry = {"state": "idle"}
        self.assertTrue(self.hub.start_queued_job(job)["print_started"])

    def test_a_slicer_cannot_print_on_a_bed_that_nobody_has_cleared(self) -> None:
        self.hub.upsert_printer({"id": "a", "host": "127.0.0.1", "port": 9, "auto_next": True})
        self.says("printing", 50)
        self.says("complete", 100)
        sent = self.hub.handle_upload("a", "b.gcode", jobs.PLA_100G, start_print=True, source="orcaslicer-octoprint")
        self.assertEqual((sent["ok"], sent["queued"], self.printer.uploads), (True, True, []))
        self.assertIn("bed_not_clear", self.kinds())
        self.assertTrue(self.hub.confirm_bed_clear("a")["started"])
        self.assertEqual([name for name, _data, start in self.printer.uploads if start], ["b.gcode"])
        self.says("printing", 50, "b.gcode")
        self.says("complete", 100, "b.gcode")
        self.assertTrue(self.hub.handle_upload("a", "c.gcode", jobs.PLA_100G, start_print=True, bed_clear=True)["print_started"])


class TestMemory(drivers.DriverTest):
    """Phones have little of it."""

    def peak(self, work: Any) -> int:
        tracemalloc.start()
        try:
            work()
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    def test_a_file_is_not_read_as_a_whole_to_be_printed(self) -> None:
        noise = os.urandom(MB) * 24
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as archive:
            archive.writestr("Metadata/plate_1.gcode", noise)
            archive.writestr("Metadata/slice_info.config", '<plate><metadata key="weight" value="12.5"/></plate>')
        fake = self.start(drivers.FakeMoonraker)
        fake.objects["print_stats"]["state"] = "standby"
        with tempfile.TemporaryDirectory() as folder:
            self.hub.data_dir = Path(folder)
            for name, data in (("big.gcode", noise), ("big.gcode.3mf", packed.getvalue())):
                with self.subTest(name):
                    def arrive(**how: Any) -> Any:
                        incoming = self.hub.receive_upload("application/octet-stream", len(data))
                        for at in range(0, len(data), 65536):
                            incoming.write(data[at:at + 65536])
                        incoming.finish()
                        return self.hub.handle_upload("p1", name, incoming, **how)

                    answers: list[Any] = []
                    self.assertLess(self.peak(lambda: answers.append(arrive(start_print=True))), 12 * MB)
                    self.assertTrue(answers[0]["print_started"], answers)
                    self.assertGreater(fake.body_size, len(data))
                    self.hub._end_print_locked("p1", "finished")
                    job = arrive(enqueue=True)["job"]
                    if name.endswith(".3mf"):
                        self.assertEqual(job["metadata"]["filament_grams"], 12.5)
                    fake.body_size = 0
                    self.assertLess(self.peak(lambda: self.hub.start_queued_job(job["id"])), 2 * MB)
                    self.assertGreater(fake.body_size, len(data))
                    self.hub._end_print_locked("p1", "finished")

    def test_an_archive_with_an_unusual_compression_is_not_unpacked(self) -> None:
        for method in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            with self.subTest(method):
                packed = io.BytesIO()
                with zipfile.ZipFile(packed, "w", method) as archive:
                    with archive.open("Metadata/plate_1.gcode", "w") as out:
                        for _ in range(100):
                            out.write(bytes(MB))
                self.assertLess(len(packed.getvalue()), MB)
                self.assertLess(self.peak(lambda: hub_mod.parse_gcode_metadata("a.3mf", packed.getvalue())), 4 * MB)
                self.assertLess(self.peak(lambda: hub_mod.extract_thumbnail("a.3mf", packed.getvalue())), 4 * MB)


class TestFullDisk(server_tests.ServerCase):
    def setUp(self) -> None:
        super().setUp()
        self.hub = self.make_hub()
        self.add_printer(self.hub)
        self.serve(self.hub)

    def send(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        code, _headers, raw = self.ask(method, path, body, Authorization="Bearer test-token")
        return code, json.loads(raw)

    def test_an_upload_that_does_not_fit_leaves_nothing_and_says_why(self) -> None:
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        resource.setrlimit(resource.RLIMIT_FSIZE, (300_000, hard))  # as if the disk ended here
        try:
            code, answer = self.send("POST", "/api/printers/a/upload?queue=1&filename=a.gcode", b"G" * 330_000)
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
        self.assertEqual(code, 400)
        self.assertIn("no free space", answer["error"])
        self.assertTrue(drivers.wait_until(lambda: not [p for p in (self.data_dir / "uploads").rglob("*") if p.is_file()]))
        self.assertEqual(self.hub.list_queue(), [])

    def test_what_could_not_be_saved_did_not_happen(self) -> None:
        for name in ("a", "b"):
            self.send("POST", f"/api/printers/a/upload?queue=1&filename={name}.gcode", b"G28")
        first, second = [job["id"] for job in self.hub.list_queue()]
        full = OSError(errno.ENOSPC, "No space left on device")
        with unittest.mock.patch.object(server_tests.hub_mod, "_atomic_write_json", side_effect=full):
            for method, path, body in (
                ("POST", "/api/printers/a/upload?queue=1&filename=a.gcode", b"G28"),
                ("POST", "/api/queue", b'{"printer_id": "a", "filename": "a.gcode"}'),
                ("POST", f"/api/queue/{first}/again", b""),
                ("POST", f"/api/queue/{second}/move", b'{"to": 0}'),
                ("DELETE", f"/api/queue/{first}", None),
                ("PUT", "/api/printers/a", b'{"host": "127.0.0.1", "name": "New"}'),
                ("DELETE", "/api/printers/a", None),
            ):
                with self.subTest(method=method, path=path):
                    code, answer = self.send(method, path, body)
                    self.assertEqual(code, 400)
                    self.assertIn("no free space", answer["error"])
                    self.assertEqual([job["id"] for job in self.hub.list_queue()], [first, second])
        self.assertNotEqual(self.hub.get_printer("a")["name"], "New")

    def test_a_print_that_began_is_no_error_because_the_disk_is_full(self) -> None:
        self.send("POST", "/api/printers/a/upload?queue=1&filename=a.gcode", b"; filament_type = PETG")
        self.hub.drivers["moonraker"] = printer = jobs.FakePrinter()
        real, full = printer.upload, OSError(errno.ENOSPC, "No space left on device")

        def upload(*args: Any, **more: Any) -> Any:
            patch = unittest.mock.patch.object(server_tests.hub_mod, "_atomic_write_json", side_effect=full)
            patch.start()
            self.addCleanup(patch.stop)
            return real(*args, **more)

        printer.upload = upload  # type: ignore[method-assign]
        job = self.hub.list_queue()[0]["id"]
        code, answer = self.send("POST", f"/api/queue/{job}/start")
        self.assertEqual((code, answer.get("print_started")), (200, True))
        self.assertEqual(self.hub.list_queue()[0]["status"], "printing")

    def test_a_body_that_is_nested_without_end_gets_an_answer(self) -> None:
        self.assertEqual(self.send("POST", "/api/queue", b"[" * 200_000)[0], 400)


class TestTwoHubs(unittest.TestCase):
    def test_a_second_hub_with_the_same_files_does_not_start(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            claim = hub_mod._claim_folder(Path(folder))
            code = (
                "import importlib.util, pathlib, sys\n"
                "spec = importlib.util.spec_from_file_location('hub', sys.argv[1])\n"
                "mod = importlib.util.module_from_spec(spec); sys.modules['hub'] = mod; spec.loader.exec_module(mod)\n"
                "mod._claim_folder(pathlib.Path(sys.argv[2]), float(sys.argv[3])); print('free')\n"
            )
            command = [sys.executable, "-c", code, hub_mod.__file__, folder]
            second = subprocess.run([*command, "0"], capture_output=True, text=True, timeout=60)
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("Another PrintFarm Hub already uses", second.stderr)
            waits = subprocess.Popen([*command, "60"], stdout=subprocess.PIPE, text=True)  # an update: the old one is still stopping
            self.addCleanup(waits.kill)
            os.close(claim)
            self.assertEqual(waits.communicate(timeout=60)[0].strip(), "free")


class TestSecrets(unittest.TestCase):
    def test_no_password_of_a_camera_is_shown(self) -> None:
        hub = hub_mod.PrintFarmHub(allow_loopback_urls=True)
        for address in (
            "http://10.0.0.9/snap.cgi?usr=admin&pwd=Geheim77", "http://10.0.0.9/snap?user=admin&loginpas=Geheim77", "http://10.0.0.9/a?psw=Geheim77&x=1",
            "http://admin:Geheim77@10.0.0.9/a.jpg", "rtsp://10.0.0.9:554/user=admin&password=Geheim77&channel=1", "http://10.0.0.9/a?key=Geheim77",
        ):
            with self.subTest(address):
                shown = hub.upsert_printer({"id": "p1", "host": "10.0.0.5", "camera_url": address})["camera_url"]
                self.assertNotIn("Geheim77", json.dumps([hub.status(), shown], default=str))
                self.assertIn("***REDACTED***", shown)  # by this the page knows that there is one
                # what the hub showed comes back when somebody changes something else
                hub.upsert_printer({"id": "p1", "host": "10.0.0.5", "camera_url": shown, "name": "New"})
                self.assertEqual(hub.printers["p1"]["camera_url"], address)
                with self.assertRaisesRegex(ValueError, "with its password"):
                    hub.upsert_printer({"id": "p1", "host": "10.0.0.5", "camera_url": shown.replace("10.0.0.9", "10.0.0.8")})

    def test_another_camera_does_not_get_the_password_of_the_printer(self) -> None:
        seen: list[tuple[str, dict[str, str]]] = []

        def fetch(_method: str, url: str, headers: dict[str, str], _body: bytes, _timeout: float) -> tuple[int, bytes, str]:
            seen.append((url, headers))
            return 200, JPEG, "image/jpeg"

        hub = hub_mod.PrintFarmHub(allow_loopback_urls=True, http_bytes_fn=fetch)
        for camera, gets_it in (("http://10.0.0.5/api/v1/cameras/snap", True), ("http://10.0.0.6/snap.jpg", False)):
            hub.upsert_printer({"id": "p1", "driver": "prusalink", "host": "10.0.0.5", "api_key": "maker-secret", "camera_url": camera})
            hub.fetch_printer_snapshot("p1", bypass_cache=True)
            self.assertEqual("maker-secret" in str(seen[-1][1]), gets_it, camera)


class TestForeignPages(server_tests.ServerCase):
    def test_a_page_whose_name_points_to_the_hub_cannot_read_along(self) -> None:
        with unittest.mock.patch.dict(os.environ, {"ALLOWED_HOSTS": "prints.example.org"}):
            self.hub = self.make_hub()
            self.add_printer(self.hub, camera_url="http://127.0.0.1:9/a.jpg")
            self.serve(self.hub)
        paths = ("/api/status", "/api/printers", "/api/printers/a", "/api/queue", "/api/history", "/api/history.csv", "/api/alerts",
                 "/api/printers/a/snapshot", "/slicer/a/api/version", "/slicer/a/printer/info", "/api/settings")
        for path in paths:
            for host in ("evil.example", "192.168.1.5.evil.example:8185", "evil.example."):
                code, _headers, raw = self.ask("GET", path, Host=host)
                self.assertEqual(code, 403, path)
                self.assertIn("IP address", json.loads(raw)["error"])
        for host in ("127.0.0.1:8185", "[fd00::5]:8185", "phone1", "hub.local:8185", "hub.fritz.box", "a.b.ts.net", "Prints.example.org"):
            self.assertEqual(self.ask("GET", "/api/status", Host=host)[0], 200, host)
        self.assertEqual(self.ask("GET", "/api/status", Host="evil.example", Authorization="Bearer test-token")[0], 200)
        self.assertEqual(self.ask("GET", "/", Host="evil.example")[0], 200)  # the page is there to say what is wrong

    def test_nothing_is_changed_without_the_token(self) -> None:
        """Every way of asking, as a form of another web page can do it too."""
        self.hub = self.make_hub()
        self.add_printer(self.hub)
        self.serve(self.hub)
        job = self.hub.handle_upload("a", "a.gcode", b"G28", enqueue=True)["job"]["id"]
        before = json.dumps([self.hub.list_printers(), self.hub.list_queue(), self.hub.settings], default=str)
        paths = (
            "/api/printers", "/api/printers/a", "/api/printers/a/command", "/api/printers/a/poll", "/api/printers/a/upload?print=1&filename=x.gcode",
            "/api/printers/a/bed-clear", "/api/printers/a/serviced", "/api/printers/a/ai-check", "/api/queue", f"/api/queue/{job}",
            f"/api/queue/{job}/start", f"/api/queue/{job}/move", f"/api/queue/{job}/again", "/api/settings", "/api/ai/workers", "/api/ai/briefing",
            "/api/materials/usage", "/slicer/a/api/files/local", "/slicer/a/server/files/upload", "/slicer/a/printer/gcode/script?script=G28",
        )
        for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
            for path in paths:
                for kind in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=B", "application/json"):
                    code = self.ask(method, path, b'{"action": "estop"}', Content_Type=kind, Origin="http://evil.example")[0]
                    self.assertIn(code, (401, 501), (method, path, kind))
        self.assertEqual(json.dumps([self.hub.list_printers(), self.hub.list_queue(), self.hub.settings], default=str), before)
        for path in paths:  # and a plain link changes nothing either
            self.ask("GET", path)
        self.assertEqual(self.hub.list_queue()[0]["status"], "queued")


class TestFileNames(jobs.HubCase):
    NAMES = (
        ("Würfel groß.gcode", "Wurfel gross.gcode"), ("Çalışma-Øre.3mf", "Calisma-Ore.3mf"), ("Ladder, 2 pieces & hook.bgcode", "Ladder_ 2 pieces _ hook.bgcode"),
        ("#3 [final].gcode.3mf", "3 _final.gcode.3mf"), ("plain (1).gcode", "plain (1).gcode"),
    )

    def test_names_of_every_language(self) -> None:
        for name, plain in self.NAMES:
            self.assertEqual((hub_mod.validate_upload_filename(name), hub_mod.printer_filename(name)), (name, plain))
        for name in ("кубик.gcode", "立方体 v2.gcode", "مكعب.gcode", "🐉.gcode", "Кубик №2.3mf"):
            self.assertEqual(hub_mod.validate_upload_filename(name), name)
            self.assertRegex(hub_mod.printer_filename(name), r"^[A-Za-z0-9][A-Za-z0-9 ._-]*\.(gcode|3mf)$")
            self.assertEqual(hub_mod.printer_filename(hub_mod.printer_filename(name)), hub_mod.printer_filename(name))
        self.assertNotEqual(hub_mod.printer_filename("кубик.gcode"), hub_mod.printer_filename("шарик.gcode"))
        self.assertEqual(hub_mod.validate_upload_filename("Wu\u0308rfel\u202e.gcode"), "Würfel.gcode")  # as macOS writes it; no text direction tricks

    def test_names_that_stay_refused(self) -> None:
        for name in ("../a.gcode", "a/b.gcode", "a\\b.gcode", "a\nb.gcode", "a\x00.gcode", ".hidden.gcode", "-rf.gcode", 'a"b.gcode', "a|b.gcode", "a`b.gcode",
                     "a<b>.gcode", "a.exe", "", "é" * 200 + ".gcode", "立" * 90 + ".gcode", "a\u2028b.gcode", "a\ud800.gcode"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "filename|extension"):
                hub_mod.validate_upload_filename(name)

    def test_a_print_with_such_a_name_is_followed(self) -> None:
        for name in ("Würfel groß.gcode", "кубик.gcode"):
            on_printer = hub_mod.printer_filename(name)
            job = self.queue(name)
            self.hub.start_queued_job(job)
            self.says("printing", 50, on_printer)
            self.assertEqual(self.hub.get_printer("a")["current_print"]["filename"], name)
            self.says("complete", 100, on_printer)
            self.assertEqual((self.status_of(job), self.results()[-1]), ("finished", (name, "finished")))
            self.hub.handle_upload("a", name, jobs.PLA_100G)  # sent only, and started at the printer
            self.says("printing", 5, "/sd/" + on_printer)
            self.assertEqual(self.hub.prints["a"]["grams"], 100.0)
            self.says("complete", 100, on_printer)


class TestFileNamesOverTheNetwork(drivers.DriverTest):
    def test_every_way_in_and_out(self) -> None:
        for kind in (drivers.FakeMoonraker, drivers.FakeOctoPrint, drivers.FakePrusaLink, drivers.FakeDuet, drivers.FakeSnapmaker, drivers.FakeElegoo):
            with self.subTest(kind.__name__):
                fake = self.start(kind, api_key=drivers.FakePrusaLink.password)
                self.assertTrue(self.upload("Würfel 立.gcode", b"G28", start_print=True)["ok"])
                self.assertNotIn(b"\xc3", fake.body)
                self.assertTrue(b"Wurfel" in fake.body or any("Wurfel" in path for path in fake.paths()), fake.paths())
        with tempfile.TemporaryDirectory() as folder:
            hub = hub_mod.PrintFarmHub(data_dir=Path(folder), allow_loopback_urls=True)
            self.addCleanup(hub.stop_background_threads)
            hub.upsert_printer({"id": "a", "host": "127.0.0.1", "port": 9})
            server = server_tests.ServerCase()
            self.addCleanup(server.doCleanups)
            with unittest.mock.patch.object(server_tests, "hub_mod", hub_mod):
                server.serve(hub)
            login = {"Authorization": "Bearer test-token"}
            form = b'--B\r\nContent-Disposition: form-data; name="file"; filename="%s"\r\n\r\nG28\r\n--B--\r\n' % "Würfel.gcode".encode()
            for path, body, more in (
                ("/api/printers/a/upload?queue=1", form, {"Content_Type": "multipart/form-data; boundary=B"}),
                ("/api/printers/a/upload?queue=1&filename=W%C3%BCrfel.gcode", b"G28", {}),
                ("/api/printers/a/upload?queue=1", b"G28", {"X_Filename": "Würfel.gcode".encode().decode("latin-1")}),
            ):
                code, _headers, raw = server.ask("POST", path, body, **login, **more)
                self.assertEqual((code, json.loads(raw).get("filename")), (201, "Würfel.gcode"))


class TestTalkativePrinters(unittest.TestCase):
    def test_a_bambu_printer_cannot_fill_the_memory(self) -> None:
        session = hub_mod._BambuSession(("h", 1, "S", "c", True), 60)

        def say(values: Any) -> None:
            session._take({"type": "PUBLISH", "topic": "device/S/report", "payload": json.dumps({"print": values}).encode()})

        for number in range(200):  # an honest one reports the same things again and again
            say({"gcode_state": "RUNNING", "mc_percent": number % 100, "text": "x" * 20_000})
        with self.assertRaisesRegex(OSError, "far more"):
            for number in range(1000):
                say({f"key{number}": "x" * 20_000})
        trays = [{"id": number, "tray_type": "PLA", "x": "y" * 900} for number in range(5000)]
        slots = hub_mod.bambu_parse_report({"print": {"gcode_state": "IDLE", "ams": {"ams": [{"id": "z" * 9000, "tray": trays}]}}})["ams_slots"]
        self.assertLess(len(json.dumps(slots)), 10_000)

    def flood(self, piece: bytes) -> tuple[Any, threading.Event]:
        gone = threading.Event()
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def serve() -> None:
            conn, _addr = listener.accept()
            with conn:
                try:
                    while True:
                        conn.sendall(piece)
                except OSError:
                    gone.set()

        threading.Thread(target=serve, daemon=True).start()
        return listener.getsockname()[1], gone

    def test_an_answer_without_an_end(self) -> None:
        port, gone = self.flood(b"no " * 5000)
        with self.assertRaisesRegex(OSError, "more than an answer"):
            hub_mod._tcp_command_session_live("127.0.0.1", port, ["~M119"])
        self.assertTrue(gone.wait(10))

        port, _gone = self.flood(b"220-" + b"x" * 80 + b"\r\n")
        ftp = hub_mod._ImplicitFTPTLS(timeout=10)
        self.addCleanup(ftp.close)
        with unittest.mock.patch.object(ftp, "context", PlainTls()), self.assertRaisesRegex(OSError, "more than an answer"):
            ftp.connect("127.0.0.1", port)


class PlainTls:
    """In place of a TLS context: the talk stays readable."""

    def wrap_socket(self, sock: socket.socket, **_more: Any) -> socket.socket:
        return sock


class TestSlicedForAnotherPrinter(jobs.HubCase):
    FILE = b"; printer_model = Snapmaker U1\n; filament_type = PLA\nG28\n"

    def test_the_hub_says_so(self) -> None:
        self.hub.upsert_printer({"id": "a", "host": "127.0.0.1", "port": 9, "preset_id": "sovol-sv08"})
        self.hub.handle_upload("a", "wrong.gcode", self.FILE, enqueue=True)
        self.hub.handle_upload("a", "right.gcode", self.FILE.replace(b"Snapmaker U1", b"Sovol SV08"), enqueue=True)
        self.hub.handle_upload("a", "unknown.gcode", self.FILE.replace(b"Snapmaker U1", b"My own printer"), enqueue=True)
        self.assertEqual({j["filename"]: j.get("made_for", "") for j in self.hub.list_queue()},
                         {"wrong.gcode": "Snapmaker U1", "right.gcode": "", "unknown.gcode": ""})
        self.assertTrue(self.hub.handle_upload("a", "now.gcode", self.FILE, start_print=True, bed_clear=True)["print_started"])
        self.assertEqual(self.kinds().count("other_model"), 1)

    def test_nothing_is_said_about_a_printer_whose_model_is_not_known(self) -> None:
        self.hub.handle_upload("a", "x.gcode", self.FILE, enqueue=True)
        self.assertNotIn("made_for", self.hub.list_queue()[0])


class TestTemperatures(unittest.TestCase):
    def test_gcode_by_hand_has_the_limits_of_the_heat_keys(self) -> None:
        for line in ("M104 S210", "m109 T1 S350", "M140 S140", "M190 R60", "M104 S0", "G1 X10 S400"):
            self.assertEqual(hub_mod.validate_gcode_line(line), line)
        for line in ("M104 S351", "M109 T0 S900", "M140 S141", "M190 R200", "m104 s999", "M104 S 999", "M104 S9e9", "M104 S-5", "M104 T0S400"):
            with self.subTest(line), self.assertRaisesRegex(ValueError, "temperature"):
                hub_mod.validate_gcode_line(line)


if __name__ == "__main__":
    unittest.main()
