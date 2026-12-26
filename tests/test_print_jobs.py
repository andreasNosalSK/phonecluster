"""PrintFarm Hub follows a print from its start to its end: queue, bookings, history and the next job."""

from __future__ import annotations

import base64
import csv
import http.client
import importlib.util
import io
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("print_jobs_hub", REPO / "scripts" / "apps" / "printfarm_hub.py")
assert _spec is not None and _spec.loader is not None
hub_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hub_mod)

PLA_100G = b"; filament_type = PLA\n; filament used [g] = 100\nG28\n"
PETG_50G = b"; filament_type = PETG\n; filament used [g] = 50\nG28\n"


class FakePrinter:
    """In place of a driver. `telemetry` is what the printer answers; None: it does not answer."""

    default_port = 80

    def __init__(self) -> None:
        self.telemetry: dict[str, Any] | None = {"state": "idle"}
        self.uploads: list[tuple[str, bytes, bool]] = []
        self.starts = True
        self.before_answer: Any = None

    def forget(self, _printer_id: str) -> None:
        pass

    def poll(self, _printer: dict[str, Any]) -> dict[str, Any]:
        telemetry = self.telemetry
        if self.before_answer is not None:
            self.before_answer()
        if telemetry is None:
            raise OSError("no route to host")
        return {"online": True, "progress_pct": 0.0, "filename": "", **telemetry}

    def command(self, _printer: dict[str, Any], action: str, _params: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "action": action}

    def upload(self, _printer: dict[str, Any], filename: str, data: bytes, *, start_print: bool = False) -> dict[str, Any]:
        self.uploads.append((filename, bytes(data), start_print))
        return {"ok": self.starts, "print_started": start_print and self.starts, "detail": "" if self.starts else "disk full"}


class HubCase(unittest.TestCase):
    options: dict[str, Any] = {}

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.data_dir = Path(folder.name)
        self.printer = FakePrinter()
        self.other = FakePrinter()
        self.hub = self.new_hub()
        self.hub.upsert_printer({"id": "a", "name": "Voron", "driver": "moonraker", "host": "127.0.0.1", "port": 9})

    def new_hub(self) -> Any:
        """Also what a restart of the hub is: only the files are left."""
        hub = hub_mod.PrintFarmHub(data_dir=self.data_dir, allow_loopback_urls=True, **self.options)
        hub.drivers["moonraker"] = self.printer
        hub.drivers["octoprint"] = self.other
        return hub

    def says(self, state: str | None, progress: float = 0.0, filename: str = "cube.gcode", **more: Any) -> Any:
        """The printer answers this at the next poll."""
        self.printer.telemetry = None if state is None else {"state": state, "progress_pct": progress, "filename": filename, **more}
        return self.hub.poll_printer("a")

    def queue(self, name: str = "cube.gcode", data: bytes = PLA_100G, printer: str = "a", **more: Any) -> str:
        return str(self.hub.handle_upload(printer, name, data, enqueue=True, **more)["job"]["id"])

    def kinds(self) -> list[str]:
        return [alert["kind"] for alert in reversed(self.hub.alerts)]

    def results(self) -> list[tuple[str, str]]:
        return [(rec["filename"], rec["result"]) for rec in self.hub.history]

    def status_of(self, job: str) -> str:
        return next(item["status"] for item in self.hub.list_queue() if item["id"] == job)

    def patch(self, **values: Any) -> None:
        for name, value in values.items():
            patcher = mock.patch.object(hub_mod, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def let_time_pass(self, seconds: float) -> None:
        """Everything the hub remembers happened that much earlier."""
        with self.hub._lock:
            for live in self.hub._live.values():
                for key in ("seen_at", "began_at", "offline_at", "idle_at"):
                    if key in live:
                        live[key] -= seconds
            for job in self.hub.prints.values():
                job["seen_at"] -= seconds
                job["started_at"] -= seconds


class TestLifeOfAPrint(HubCase):
    def test_a_lost_connection_is_not_a_finished_print(self) -> None:
        self.patch(OFFLINE_ALERT_SEC=100.0)
        self.says("printing", 10)
        self.says(None)
        self.assertEqual(self.hub.status()["fleet"]["printing_count"], 1)
        self.assertEqual(self.hub.status()["fleet"]["online_count"], 0)
        self.assertEqual(self.kinds(), [])
        self.let_time_pass(200)
        self.says(None)
        self.says(None)
        self.assertEqual(self.kinds(), ["printer_offline_while_printing"])
        self.says("printing", 60)
        self.says("complete", 100)
        self.assertEqual(self.kinds(), ["printer_offline_while_printing", "print_finished", "batch_complete"])
        self.assertEqual(self.results(), [("cube.gcode", "finished")])

    def test_a_print_that_ended_while_the_printer_was_away(self) -> None:
        for back, result in (("complete", "finished"), ("idle", "unknown"), ("failed", "failed")):
            with self.subTest(back=back):
                self.says("printing", 50)
                self.says(None)
                self.let_time_pass(3600)
                self.says(back)
                self.let_time_pass(60)
                self.says(back)
                self.assertEqual(self.results()[-1], ("cube.gcode", result))
                self.assertEqual(self.hub.prints, {})

    def test_a_printer_that_never_comes_back_does_not_print_forever(self) -> None:
        self.says("printing", 50, remaining_sec=7200)
        self.says(None)
        self.let_time_pass(25 * 3600)
        self.says(None)
        self.assertEqual(self.results(), [])
        self.let_time_pass(2 * 3600)
        self.says(None)
        self.assertEqual(self.results(), [("cube.gcode", "unknown")])
        self.assertEqual(self.hub.status()["fleet"]["printing_count"], 0)

    def test_a_pause_is_not_the_end_of_the_batch(self) -> None:
        self.says("printing", 10)
        self.says("paused", 10)
        self.assertEqual(self.kinds(), [])
        self.says("printing", 11)
        self.says("complete", 100)
        self.assertEqual(self.kinds(), ["print_finished", "batch_complete"])

    def test_idle_means_finished_or_cancelled(self) -> None:
        """OctoPrint, FlashForge, Duet and Snapmaker 2 say "idle" after both."""
        self.patch(IDLE_CONFIRM_SEC=0.0)
        for before, after, result in ((99.0, 100.0, "finished"), (98.0, 0.0, "finished"), (40.0, 0.0, "cancelled")):
            with self.subTest(before=before, after=after):
                self.says("printing", before)
                self.let_time_pass(20)
                self.says("idle", after)
                self.assertEqual(self.results()[-1][1], result)

    def test_a_moment_of_idle_during_a_tool_change_ends_nothing(self) -> None:
        self.says("printing", 40)
        self.says("idle", 40)
        self.says("printing", 41)
        self.assertEqual(self.results(), [])
        self.says("idle", 41)
        self.let_time_pass(10)
        self.says("idle", 41)
        self.assertEqual(self.results(), [("cube.gcode", "cancelled")])

    def test_homing_is_no_print(self) -> None:
        self.patch(IDLE_CONFIRM_SEC=0.0)
        self.says("printing", 0, "")
        self.says("idle", 0, "")
        self.assertEqual((self.results(), self.hub.prints), ([], {}))
        self.assertNotIn("print_cancelled", self.kinds())

    def test_a_cancelled_print_that_the_printer_calls_failed(self) -> None:
        self.says("printing", 40)
        self.hub.command_printer("a", "cancel")
        self.says("failed", 40)
        self.assertEqual(self.results(), [("cube.gcode", "cancelled")])
        self.assertIn("print_cancelled", self.kinds())

    def test_the_next_print_began_between_two_polls(self) -> None:
        self.says("printing", 40, "one.gcode")
        self.let_time_pass(1000)
        self.says("printing", 1, "two.gcode")
        self.let_time_pass(1000)
        self.says("printing", 60, "two.gcode", elapsed_sec=900)
        self.says("printing", 1, "two.gcode", elapsed_sec=5)
        self.assertEqual([name for name, _ in self.results()], ["one.gcode", "two.gcode"])
        self.assertEqual(self.hub.get_printer("a")["current_print"]["filename"], "two.gcode")

    def test_a_restart_in_mid_print_goes_on_with_the_same_print(self) -> None:
        job = self.queue()
        self.hub.start_queued_job(job)
        self.says("printing", 30)
        before = self.hub.get_printer("a")["current_print"]
        self.hub = self.new_hub()
        self.assertEqual(self.hub.get_printer("a")["current_print"], before)
        self.says("printing", 31)
        self.assertEqual(self.hub.get_printer("a")["current_print"], before)
        self.hub = self.new_hub()  # and it ends while the hub is off
        self.says("complete", 100)
        self.assertEqual(self.results(), [("cube.gcode", "finished")])
        self.assertEqual(self.status_of(job), "finished")
        self.assertEqual(self.hub.material_grams["PLA"], 100.0)
        self.assertEqual(self.kinds(), ["print_finished", "batch_complete"])

    def test_a_print_is_not_written_down_at_every_poll(self) -> None:
        self.says("printing", 0)
        writes: list[str] = []
        real = hub_mod._atomic_write_json

        def count(path: Path, data: Any, **more: Any) -> None:
            writes.append(path.name)
            real(path, data, **more)

        with mock.patch.object(hub_mod, "_atomic_write_json", count):
            for step in range(1000):
                self.says("printing", step / 10)
        self.assertLessEqual(len(writes), 10, writes)

    def test_a_late_answer_does_not_bring_an_ended_print_back(self) -> None:
        asked, answer = threading.Event(), threading.Event()
        self.says("printing", 99)

        def slow() -> None:
            asked.set()
            answer.wait(10)

        self.printer.before_answer = slow
        late = threading.Thread(target=self.hub.poll_printer, args=("a",))
        late.start()
        self.assertTrue(asked.wait(10))
        self.printer.before_answer = None
        self.says("complete", 100)
        answer.set()
        late.join(10)
        self.assertEqual(self.hub.prints, {})
        self.says("complete", 100)
        self.assertEqual(self.results(), [("cube.gcode", "finished")])

    def test_the_printer_shows_its_last_print_for_a_while(self) -> None:
        self.printer.telemetry = {"state": "complete", "progress_pct": 100, "filename": "old.gcode"}
        job = self.queue()
        self.hub.start_queued_job(job)
        self.says("complete", 100, "old.gcode")
        self.says("printing", 100, "old.gcode")
        self.says("printing", 0, "cube.gcode")
        self.says("printing", 50, "cube.gcode")
        self.assertEqual((self.results(), self.status_of(job)), ([], "printing"))
        self.says("complete", 100, "cube.gcode")
        self.assertEqual((self.results(), self.status_of(job)), ([("cube.gcode", "finished")], "finished"))

    def test_a_print_that_never_begins_is_told(self) -> None:
        job = self.queue()
        self.hub.start_queued_job(job)
        self.let_time_pass(1000)
        self.says("idle")
        self.assertEqual(self.status_of(job), "failed")
        self.assertEqual(self.kinds(), ["print_failed"])
        self.assertIn("did not start", self.hub.alerts[0]["message"])
        self.assertEqual(self.hub.material_grams["PLA"], 0.0)
        self.assertEqual(self.hub.get_printer("a")["stats"]["prints"], 0)

    def test_a_sent_file_that_is_started_at_the_printer(self) -> None:
        self.hub.handle_upload("a", "cube.gcode", PLA_100G)  # "upload" in the slicer, not "upload and print"
        self.says("printing", 1, "/sd/CUBE.gcode")
        self.assertEqual(self.hub.prints["a"]["grams"], 0.0)  # another name: a phone tells them apart
        self.says("complete", 100, "/sd/CUBE.gcode")
        self.says("printing", 1, "/sd/cube")
        self.says("complete", 100, "/sd/cube")
        self.assertEqual(self.hub.material_grams["PLA"], 100.0)

    def test_a_removed_printer_leaves_no_open_print(self) -> None:
        self.says("printing", 50)
        self.hub.delete_printer("a")
        self.assertEqual((self.hub.prints, self.results()), ({}, [("cube.gcode", "unknown")]))


class SpoolmanFake:
    """Spoolman with one spool. It can be off, or take a booking and then lose the answer."""

    def __init__(self) -> None:
        self.used = 200.0
        self.on = True
        self.lose_answers = 0
        self.status = 200

    def __call__(self, method: str, url: str, _headers: dict[str, str], body: bytes, _timeout: float) -> tuple[int, str]:
        if not self.on:
            raise OSError("connection refused")
        if self.status != 200:
            return self.status, "{}"
        if method == "PUT" and url.endswith("/api/v1/spool/5/use"):
            self.used += json.loads(body)["use_weight"]
            if self.lose_answers:
                self.lose_answers -= 1
                raise OSError("timed out")
        return 200, json.dumps({"id": 5, "used_weight": self.used})


class TestFilament(HubCase):
    def setUp(self) -> None:
        self.spoolman = SpoolmanFake()
        self.options = {"spoolman_url": "http://127.0.0.1:9", "http_client_fn": self.spoolman}
        super().setUp()
        self.hub.upsert_printer({"id": "a", "host": "127.0.0.1", "port": 9, "spool_id": 5})

    def print_until(self, progress: float, state: str, **more: Any) -> None:
        self.hub.start_queued_job(self.queue())
        self.says("printing", progress, **more)
        if state == "cancelled":
            self.hub.command_printer("a", "cancel")
        self.says("idle" if state == "cancelled" else state, 0.0, **more)

    def booked(self) -> tuple[float, float]:
        return self.hub.material_grams["PLA"], round(self.spoolman.used - 200.0, 2)

    def test_what_was_used_is_booked_at_the_end(self) -> None:
        self.hub.start_queued_job(self.queue())
        self.says("printing", 1)
        self.assertEqual(self.booked(), (0.0, 0.0))
        self.says("complete", 100)
        self.assertEqual(self.booked(), (100.0, 100.0))

    def test_a_cancelled_print_uses_only_its_share(self) -> None:
        self.print_until(20.0, "cancelled")
        self.assertEqual(self.booked(), (20.0, 20.0))
        self.print_until(50.0, "failed")
        self.assertEqual(self.booked(), (70.0, 70.0))

    def test_the_used_length_is_better_than_the_progress(self) -> None:
        self.print_until(50.0, "cancelled", filament_used_mm=1000.0)
        self.assertAlmostEqual(self.booked()[0], 2.98, places=2)
        self.assertEqual(self.booked()[0], self.booked()[1])

    def test_spoolman_is_off_for_a_while(self) -> None:
        self.spoolman.on = False
        self.print_until(100.0, "complete")
        self.print_until(100.0, "complete")
        self.hub = self.new_hub()  # nothing is lost over a restart
        self.spoolman.on = True
        self.says("idle")
        self.assertEqual(self.booked(), (200.0, 200.0))
        self.hub = self.new_hub()
        self.says("idle")
        self.assertEqual(self.booked(), (200.0, 200.0))
        self.assertEqual(self.hub.spool_bookings, [])

    def test_a_lost_answer_does_not_book_twice(self) -> None:
        self.spoolman.lose_answers = 1
        self.print_until(100.0, "complete")
        self.assertEqual(len(self.hub.spool_bookings), 1)
        self.hub = self.new_hub()
        self.says("idle")
        self.assertEqual(self.booked(), (100.0, 100.0))
        self.assertEqual(self.hub.spool_bookings, [])

    def test_a_spool_that_is_gone_is_not_tried_forever(self) -> None:
        self.spoolman.status = 404
        self.print_until(100.0, "complete")
        self.assertEqual(self.hub.spool_bookings, [])

    def test_a_power_cut_between_history_and_booking_books_once(self) -> None:
        self.hub.start_queued_job(self.queue())
        self.says("printing", 90)
        with mock.patch.object(hub_mod, "_atomic_write_json", side_effect=OSError("power cut")):
            self.says("complete", 100)
        self.spoolman.used = 200.0  # as if that never happened either
        self.hub = self.new_hub()
        self.says("complete", 100)
        self.assertEqual(self.booked(), (100.0, 100.0))
        self.assertEqual(self.results(), [("cube.gcode", "finished")])
        self.assertEqual(self.hub.get_printer("a")["stats"]["prints"], 1)


class TestQueue(HubCase):
    def names(self) -> list[str]:
        return [item["filename"] for item in self.hub.list_queue()]

    def test_a_job_can_be_moved(self) -> None:
        jobs = [self.queue(f"{n}.gcode") for n in range(4)]
        self.hub.move_job(jobs[3], 0)
        self.assertEqual(self.names(), ["3.gcode", "0.gcode", "1.gcode", "2.gcode"])
        self.hub.move_job(jobs[3], 99)
        self.hub.move_job(jobs[0], 1)
        self.assertEqual(self.names(), ["1.gcode", "0.gcode", "2.gcode", "3.gcode"])
        self.hub = self.new_hub()
        self.assertEqual(self.names(), ["1.gcode", "0.gcode", "2.gcode", "3.gcode"])
        for wrong in (None, "1", True, 1.5):
            with self.assertRaises(ValueError):
                self.hub.move_job(jobs[0], wrong)
        with self.assertRaises(KeyError):
            self.hub.move_job("job-none", 0)

    def test_a_job_can_be_printed_again(self) -> None:
        job = self.queue()
        self.hub.start_queued_job(job)
        copy = self.hub.repeat_job(job)["job"]
        self.assertEqual((copy["status"], copy["filename"], copy["printer_id"]), ("queued", "cube.gcode", "a"))
        self.assertNotEqual(copy["id"], job)
        self.assertEqual(self.status_of(job), "printing")
        (self.data_dir / "uploads" / "a" / "cube.gcode").unlink()
        with self.assertRaisesRegex(ValueError, "no longer on the hub"):
            self.hub.repeat_job(job)

    def test_nothing_is_started_on_a_printer_that_prints(self) -> None:
        first, second = self.queue("one.gcode"), self.queue("two.gcode")
        self.printer.telemetry = {"state": "printing", "filename": "at_the_printer.gcode"}  # and no poll has seen it yet
        with self.assertRaisesRegex(ValueError, "at_the_printer"):
            self.hub.start_queued_job(first)
        sent = self.hub.handle_upload("a", "three.gcode", PLA_100G, start_print=True)
        self.assertEqual((sent["ok"], sent["print_started"]), (True, False))
        self.assertIn("not started", sent["driver_result"]["detail"])
        self.assertEqual(self.printer.uploads, [("three.gcode", PLA_100G, False)])
        self.says("complete", 100, "at_the_printer.gcode")
        self.hub.start_queued_job(second)
        with self.assertRaisesRegex(ValueError, "still works on two.gcode"):  # it is only warming up
            self.hub.start_queued_job(first)

    def test_a_job_for_any_printer(self) -> None:
        self.hub.upsert_printer({"id": "b", "driver": "octoprint", "host": "127.0.0.1", "port": 9, "material": "PETG", "model": "MK3S"})
        self.hub.poll_printer("a")
        self.hub.poll_printer("b")
        job = self.queue("ring.gcode", PETG_50G, "any")
        self.assertEqual(self.hub.list_queue()[0]["needs"], {"material": "PETG", "model": ""})
        with self.assertRaisesRegex(ValueError, "does not have what this job needs"):
            self.hub.start_queued_job(job, "a")
        self.assertEqual(self.hub.start_queued_job(job)["printer_id"], "b")  # the only one that fits
        self.assertEqual([name for name, _, _ in self.other.uploads], ["ring.gcode"])
        self.assertEqual(self.hub.repeat_job(job)["job"]["printer_id"], "any")

    def test_a_job_for_any_printer_asks_which_one(self) -> None:
        self.hub.upsert_printer({"id": "b", "driver": "octoprint", "host": "127.0.0.1", "port": 9, "model": "MK3S"})
        self.hub.poll_printer("a")
        self.hub.poll_printer("b")
        job = self.queue("ring.gcode", PLA_100G, "any")
        with self.assertRaisesRegex(ValueError, "Choose a printer for this job: a, b"):
            self.hub.start_queued_job(job)
        model = self.queue("ring.gcode", PLA_100G, "any", needs={"material": "PLA+", "model": "mk3s"})
        self.assertEqual(self.hub.start_queued_job(model)["printer_id"], "b")
        with self.assertRaisesRegex(ValueError, "Choose a printer"):
            self.hub.handle_upload("any", "ring.gcode", PLA_100G, start_print=True)
        with self.assertRaisesRegex(ValueError, "cannot be 'any'"):
            self.hub.upsert_printer({"id": "any", "host": "127.0.0.1"})

    def test_a_job_whose_start_was_lost_is_known_again(self) -> None:
        """The hub stops right after the printer got the file: the job must not be started a second time."""
        job = self.queue()
        with mock.patch.object(self.printer, "upload", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.hub.start_queued_job(job)
        self.hub = self.new_hub()
        self.assertEqual(self.status_of(job), "queued")
        self.says("printing", 5)
        self.assertEqual(self.status_of(job), "printing")

    def test_a_queue_of_the_last_version(self) -> None:
        job = self.queue()
        path = self.data_dir / "queue.json"
        old = json.loads(path.read_text())
        old[0]["status"] = "printing"  # and it stayed that way forever
        path.write_text(json.dumps(old))
        self.hub = self.new_hub()
        self.assertEqual(self.status_of(job), "unknown")


class TestNextJob(HubCase):
    def setUp(self) -> None:
        super().setUp()
        self.hub.upsert_printer({"id": "a", "host": "127.0.0.1", "port": 9, "auto_next": True})
        self.jobs = [self.queue(f"{n}.gcode") for n in range(3)]

    def started(self) -> list[str]:
        return [name for name, _, start in self.printer.uploads if start]

    def bed_clear(self) -> bool:
        return bool(self.hub.get_printer("a")["bed_clear"])

    def print_first(self) -> None:
        self.hub.start_queued_job(self.jobs[0])
        self.says("printing", 50, "0.gcode")
        self.says("complete", 100, "0.gcode")

    def test_the_next_job_waits_for_a_person(self) -> None:
        self.print_first()
        for _ in range(3):
            self.says("complete", 100, "0.gcode")
        self.assertEqual((self.started(), self.bed_clear()), (["0.gcode"], False))
        answer = self.hub.confirm_bed_clear("a")
        self.assertEqual((answer["started"], answer["job_id"]), (True, self.jobs[1]))
        self.assertEqual((self.started(), self.bed_clear()), (["0.gcode", "1.gcode"], True))

    def test_one_confirmation_starts_one_job(self) -> None:
        self.print_first()
        self.assertTrue(self.hub.confirm_bed_clear("a")["started"])
        self.assertFalse(self.hub.confirm_bed_clear("a")["started"])  # the second click
        self.says("printing", 50, "1.gcode")
        self.assertFalse(self.hub.confirm_bed_clear("a")["started"])
        self.assertEqual(self.started(), ["0.gcode", "1.gcode"])

    def test_two_pages_confirm_at_the_same_moment(self) -> None:
        self.print_first()
        both = threading.Barrier(2)
        answers: list[dict[str, Any]] = []

        def confirm() -> None:
            both.wait(10)
            answers.append(self.hub.confirm_bed_clear("a"))

        pages = [threading.Thread(target=confirm) for _ in range(2)]
        for page in pages:
            page.start()
        for page in pages:
            page.join(10)
        self.assertEqual(sorted(answer["started"] for answer in answers), [False, True])
        self.assertEqual(self.started(), ["0.gcode", "1.gcode"])

    def test_a_page_from_before_the_last_print(self) -> None:
        self.print_first()
        old = self.hub.get_printer("a")["last_print_id"]
        self.hub.confirm_bed_clear("a", old)
        self.says("printing", 50, "1.gcode")
        self.says("complete", 100, "1.gcode")
        with self.assertRaisesRegex(ValueError, "look at the bed again"):
            self.hub.confirm_bed_clear("a", old)
        self.assertEqual((self.started(), self.bed_clear()), (["0.gcode", "1.gcode"], False))

    def test_the_print_ends_while_the_page_asks(self) -> None:
        """The click was for the empty bed before this print, not for the part that lies there now."""
        self.print_first()
        self.says("printing", 50, "by_hand.gcode")
        with self.hub._lock:
            self.hub._printer_state_locked("a")["bed_clear"] = False
        self.printer.telemetry = {"state": "complete", "progress_pct": 100, "filename": "by_hand.gcode"}
        self.assertFalse(self.hub.confirm_bed_clear("a")["started"])
        self.assertEqual((self.started(), self.bed_clear()), (["0.gcode"], False))

    def test_nothing_starts_on_a_printer_that_is_not_free(self) -> None:
        self.print_first()
        for telemetry in (None, {"state": "failed"}, {"state": "paused", "filename": "x.gcode"}, {"state": "printing", "filename": "x.gcode"}):
            with self.subTest(telemetry=telemetry):
                self.printer.telemetry = telemetry
                answer = self.hub.confirm_bed_clear("a")
                self.assertFalse(answer["started"])
                self.assertTrue(answer["reason"])
        self.assertEqual(self.started(), ["0.gcode"])

    def test_after_a_failed_start_nothing_else_starts(self) -> None:
        self.print_first()
        self.printer.starts = False
        self.assertFalse(self.hub.confirm_bed_clear("a")["started"])
        self.printer.starts = True
        for _ in range(3):
            self.assertFalse(self.hub.confirm_bed_clear("a")["started"])
            self.says("idle")
        self.assertEqual([self.status_of(job) for job in self.jobs], ["finished", "failed", "queued"])
        self.assertEqual(self.started(), ["0.gcode", "1.gcode"])
        self.assertIn("print_failed", self.kinds())

    def test_a_driver_that_breaks_during_the_start(self) -> None:
        self.print_first()
        with mock.patch.object(self.printer, "upload", side_effect=OSError("connection reset")):
            answer = self.hub.confirm_bed_clear("a")
        self.assertFalse(answer["started"])
        self.assertEqual(self.status_of(self.jobs[1]), "failed")
        self.assertFalse(self.hub.confirm_bed_clear("a")["started"])

    def test_without_auto_next_nothing_starts(self) -> None:
        self.hub.upsert_printer({"id": "a", "host": "127.0.0.1", "port": 9, "auto_next": False})
        self.print_first()
        self.assertTrue(self.bed_clear())
        self.assertFalse(self.hub.confirm_bed_clear("a")["started"])
        self.hub.upsert_printer({"id": "a", "host": "127.0.0.1", "port": 9, "auto_next": True})
        self.assertFalse(self.bed_clear())  # nobody has looked at it yet
        self.assertEqual(self.started(), ["0.gcode"])

    def test_the_unconfirmed_bed_survives_a_restart(self) -> None:
        self.print_first()
        self.hub = self.new_hub()
        self.assertFalse(self.bed_clear())

    def test_the_first_job_that_fits(self) -> None:
        self.print_first()
        for job in self.jobs[1:]:
            self.hub.delete_queued_job(job)
        self.queue("petg.gcode", PETG_50G, "any")
        self.queue("foreign.gcode", b"; printer_model = Bambu Lab X1 Carbon\n" + PLA_100G, "any")
        self.queue("fits.gcode", PLA_100G, "any")
        self.assertTrue(self.hub.confirm_bed_clear("a")["started"])
        self.assertEqual(self.started(), ["0.gcode", "fits.gcode"])

    def test_no_job_fits(self) -> None:
        self.print_first()
        for job in self.jobs[1:]:
            self.hub.delete_queued_job(job)
        self.assertFalse(self.hub.confirm_bed_clear("a")["started"])
        self.assertTrue(self.bed_clear())
        self.queue("later.gcode")
        self.says("complete", 100, "0.gcode")
        self.assertEqual(self.started(), ["0.gcode"])


if __name__ == "__main__":
    unittest.main()
