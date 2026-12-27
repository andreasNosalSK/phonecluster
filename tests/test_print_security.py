"""Printers, cameras, files and web pages that mean harm or are broken, against the PrintFarm Hub.

Everything runs on loopback; the simulated printers are those of test_print_drivers.py and test_print_jobs.py.
"""

from __future__ import annotations

import io
import os
import socket
import tempfile
import threading
import time
import tracemalloc
import unittest
import unittest.mock
import zipfile
from pathlib import Path
from typing import Any

from tests import test_print_drivers as drivers, test_print_jobs as jobs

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


if __name__ == "__main__":
    unittest.main()
