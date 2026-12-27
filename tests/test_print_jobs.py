"""PrintFarm Hub follows a print from its start to its end: queue, bookings, history and the next job."""

from __future__ import annotations

import csv
import hashlib
import http.client
import importlib.util
import io
import json
import os
import tempfile
import threading
import time
import tracemalloc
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
        self.addCleanup(hub.stop_background_threads)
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

    def test_the_printers_own_word_for_its_state(self) -> None:
        for driver, raw, away, result in (
            ("moonraker", "cancelled", 0, "cancelled"), ("moonraker", "cancelled", 9000, "cancelled"),
            ("prusalink", "stopped", 0, "cancelled"), ("octoprint", "operational", 0, "cancelled"),
            ("snapmaker_v1", "stopped", 0, None), ("moonraker", "standby", 9000, None),
        ):
            with self.subTest(driver=driver, raw=raw, away=away):
                self.hub.drivers[driver] = self.printer
                self.hub.upsert_printer({"id": "a", "driver": driver, "host": "127.0.0.1", "port": 9})
                self.says("printing", 98, raw_state="printing")
                self.let_time_pass(away)
                ended = len(self.results())
                self.says("idle", 0, raw_state=raw)
                self.assertEqual(self.results()[ended:], [("cube.gcode", result)] if result else [])
                self.let_time_pass(10)
                self.says("idle", 0, raw_state=raw)
                self.assertEqual(len(self.results()), ended + 1)
        self.assertEqual([result for _, result in self.results()][-2:], ["finished", "unknown"])

    def test_a_printer_that_does_not_say_how_it_ended(self) -> None:
        self.patch(IDLE_CONFIRM_SEC=0.0)
        self.hub.drivers["duet_rrf"] = self.printer
        self.hub.upsert_printer({"id": "a", "driver": "duet_rrf", "host": "127.0.0.1", "port": 9})
        self.says("printing", 40, raw_state="processing")
        for word in ("changingtool", "busy", "resuming"):
            self.says("idle", 0, "", raw_state=word)
        self.assertEqual(self.results(), [])
        self.says("idle", 0, "", raw_state="idle")
        self.assertEqual(self.results(), [("cube.gcode", "unknown")])

    def test_an_offline_printer_shows_no_time_left(self) -> None:
        self.says("printing", 40, remaining_sec=600, time_remaining_sec=600, raw_state="printing")
        telemetry = self.says(None)["printer"]["telemetry"]
        self.assertEqual((telemetry["remaining_sec"], telemetry["time_remaining_sec"], telemetry["progress_pct"]), (None, None, 40))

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
                # Klipper reports now the progress of the slicer, now that of the file: they differ.
                self.says("printing", max(0.0, step / 10 - 4 * (step % 2)))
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
        self.assertEqual(self.status_of(job), "unknown")
        self.says("printing", 5)
        self.assertEqual(self.status_of(job), "printing")

    def test_a_job_whose_start_was_lost_does_not_start_by_itself_again(self) -> None:
        """The phone was off until the print had ended, and nobody can say any more whether it was this job."""
        self.hub.upsert_printer({"id": "a", "host": "127.0.0.1", "port": 9, "auto_next": True})
        job = self.queue()
        with mock.patch.object(self.printer, "upload", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.hub.start_queued_job(job)
        self.hub = self.new_hub()
        self.says("printing", 40, "at_the_printer.gcode")
        self.says("complete", 100, "at_the_printer.gcode")
        self.assertFalse(self.hub.confirm_bed_clear("a")["started"])
        self.assertEqual((self.status_of(job), self.printer.uploads), ("unknown", []))

    def test_a_lost_start_is_known_again_long_after(self) -> None:
        job = self.queue()
        with mock.patch.object(self.printer, "upload", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.hub.start_queued_job(job)
        self.hub = self.new_hub()
        for item in self.hub.queue:
            item["tried_at"] -= 7200
        self.says("printing", 60, print_duration_sec=7100)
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
        for telemetry in (None, {"state": "failed"}, {"state": "idle", "raw_state": "busy"}, {"state": "idle", "raw_state": "?"}, {"state": "paused", "filename": "x.gcode"}, {"state": "printing", "filename": "x.gcode"}):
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

    def test_only_the_job_that_the_person_saw_starts(self) -> None:
        self.print_first()
        seen = self.hub.get_printer("a")["next_job_id"]
        self.assertEqual(seen, self.jobs[1])
        self.hub.move_job(self.jobs[2], 0)
        for other in (seen, ""):
            answer = self.hub.confirm_bed_clear("a", job_id=other)
            self.assertFalse(answer["started"])
            self.assertIn("queue has changed", answer["reason"])
        self.assertEqual((self.started(), self.bed_clear()), (["0.gcode"], False))
        now = self.hub.get_printer("a")["next_job_id"]
        self.assertEqual(self.hub.confirm_bed_clear("a", job_id=now)["job_id"], self.jobs[2])

    def test_a_file_for_one_model_still_needs_its_own_material(self) -> None:
        self.hub.handle_upload("any", "petg.gcode", PETG_50G, enqueue=True, needs={"model": "X"})
        self.assertEqual(self.hub.list_queue()[-1]["needs"], {"material": "PETG", "model": "X"})

    def test_no_job_fits(self) -> None:
        self.print_first()
        for job in self.jobs[1:]:
            self.hub.delete_queued_job(job)
        self.assertFalse(self.hub.confirm_bed_clear("a")["started"])
        self.assertTrue(self.bed_clear())
        self.queue("later.gcode")
        self.says("complete", 100, "0.gcode")
        self.assertEqual(self.started(), ["0.gcode"])


class TestHistory(HubCase):
    def print_one(self, name: str = "cube.gcode", hours: float = 2.0, data: bytes = PLA_100G) -> None:
        self.hub.start_queued_job(self.queue(name, data))
        self.says("printing", 50, name)
        self.let_time_pass(hours * 3600)
        self.says("complete", 100, name)

    def test_what_a_print_cost(self) -> None:
        self.hub.update_settings({"currency": "€", "price_per_kg": {"PLA": 20}, "price_per_kwh": 0.25})
        self.hub.upsert_printer({"id": "a", "name": "Voron", "host": "127.0.0.1", "port": 9, "watts": 200})
        self.hub.start_queued_job(self.queue())
        self.says("printing", 50, remaining_sec=0)
        with self.hub._lock:
            self.hub.prints["a"]["started_at"] -= 2 * 3600
        self.says("complete", 100)
        answer = self.hub.list_history()
        item = answer["items"][0]
        self.assertEqual(
            set(item),
            {"id", "printer_id", "printer_name", "filename", "started_at", "ended_at", "duration_sec", "result", "material",
             "filament_grams", "cost", "source", "has_thumbnail"},
        )
        self.assertAlmostEqual(item["duration_sec"], 7200, delta=5)
        self.assertEqual((item["cost"], item["filament_grams"], item["material"]), (2.1, 100.0, "PLA"))  # 100 g and 0.4 kWh
        self.assertEqual(
            answer["totals"],
            {"prints": 1, "finished": 1, "failed": 0, "cancelled": 0, "hours": 2.0, "filament_grams": 100.0, "cost": 2.1},
        )
        self.assertEqual(self.new_hub().list_history(), answer)
        self.assertEqual(self.new_hub().get_settings()["price_per_kg"]["PLA"], 20.0)

    def test_the_list_is_short_and_the_totals_are_not(self) -> None:
        self.hub.upsert_printer({"id": "b", "driver": "octoprint", "host": "127.0.0.1", "port": 9})
        for n in range(5):
            self.print_one(f"{n}.gcode")
        answer = self.hub.list_history(limit=2)
        self.assertEqual([item["filename"] for item in answer["items"]], ["4.gcode", "3.gcode"])
        self.assertEqual(answer["totals"]["prints"], 5)
        self.assertEqual(self.hub.list_history(printer_id="b")["items"], [])

    def test_the_file_stays_small_and_is_appended(self) -> None:
        self.patch(HISTORY_SPARE_LINES=5, MAX_HISTORY_ITEMS=10)
        path = self.data_dir / "history.jsonl"
        self.hub = self.new_hub()
        sizes = []
        for n in range(40):
            self.print_one(f"{n}.gcode")
            sizes.append(len(path.read_bytes().splitlines()))
        self.assertEqual(max(sizes), 15)
        self.assertEqual(self.results()[-1], ("39.gcode", "finished"))
        self.assertEqual(self.new_hub().history, self.hub.history)

    def test_a_damaged_history(self) -> None:
        self.print_one("one.gcode")
        path = self.data_dir / "history.jsonl"
        good = path.read_bytes()
        path.write_bytes(good[:40])  # the power went away while this line was written
        self.hub = self.new_hub()
        self.assertEqual(self.results(), [])
        self.print_one("two.gcode")
        path.write_bytes(b"\xff\x00\n" + good + b'[1]\n{"id": "x", "duration_sec": "long", "result": 7, "cost": 1e999}\n' + path.read_bytes())
        self.hub = self.new_hub()
        self.assertEqual(self.results(), [("one.gcode", "finished"), ("", "unknown"), ("two.gcode", "finished")])
        self.assertTrue((self.data_dir / "history.jsonl.damaged").is_file())
        json.loads(json.dumps(self.hub.list_history()), parse_constant=self.fail)
        self.hub = self.new_hub()
        self.assertEqual(len(self.results()), 3)

    def test_other_damaged_values_do_not_stop_the_start(self) -> None:
        path = self.data_dir / "hub_state.json"
        for prints, state, bookings in (
            ([], 5, {}),
            ({"a": {"id": "p", "progress": "x", "started_at": None, "remaining": "soon"}}, {"a": {"hours": "x", "prints": -4}}, [1, {"spool_id": "5"}]),
            ({"a": 1, "gone": {"id": "p"}}, {"a": None}, [{"spool_id": 5, "grams": 1e999}]),
        ):
            with self.subTest(prints=prints):
                path.write_text(json.dumps({"prints": prints, "printer_state": state, "spool_bookings": bookings, "material_grams": {"PLA": 7}}))
                self.hub = self.new_hub()
                self.assertEqual(self.hub.material_grams["PLA"], 7.0)
                self.says("printing", 5)
                self.says("complete", 100)
                self.assertEqual(self.results()[-1], ("cube.gcode", "finished"))

    def test_a_spreadsheet_runs_no_name_as_a_formula(self) -> None:
        self.hub.upsert_printer({"id": "a", "name": "@SUM(A1)", "host": "127.0.0.1", "port": 9})
        for name in ("=HYPERLINK(1).gcode", "+1.gcode", "-1.gcode", " =1, 2.gcode", "Tlačiareň.gcode"):
            self.says("printing", 50, name)
            self.says("complete", 100, name)
        raw = self.hub.history_csv()
        rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
        self.assertEqual(
            [row["filename"] for row in rows], ["Tlačiareň.gcode", "'=1, 2.gcode", "'-1.gcode", "'+1.gcode", "'=HYPERLINK(1).gcode"]
        )
        self.assertEqual({row["printer_name"] for row in rows}, {"'@SUM(A1)"})
        self.assertRegex(rows[0]["started_at_utc"], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")

    def test_wrong_settings_are_refused(self) -> None:
        before = self.hub.get_settings()
        for wrong in (
            [], {"currency": "x" * 9}, {"currency": "a\nb"}, {"price_per_kwh": -1}, {"price_per_kwh": "NaN"}, {"price_per_kwh": True},
            {"price_per_kg": {"PLA": "cheap"}}, {"price_per_kg": {"GOLD": 1}}, {"price_per_kg": 5},
        ):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                self.hub.update_settings(wrong)
        for wrong in ({"watts": -1}, {"watts": "x"}, {"service_every_hours": True}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                self.hub.upsert_printer({"id": "a", "host": "127.0.0.1", "port": 9, **wrong})
        self.assertEqual(self.hub.get_settings(), before)

    def test_a_printer_asks_for_its_service_once(self) -> None:
        self.hub.upsert_printer({"id": "a", "host": "127.0.0.1", "port": 9, "service_every_hours": 3})
        for _ in range(3):
            self.says("printing", 50, elapsed_sec=2 * 3600)
            self.says("complete", 100)
        self.assertEqual(self.kinds().count("service_due"), 1)
        self.hub = self.new_hub()
        self.assertEqual(self.hub.get_printer("a")["stats"], {"prints": 3, "hours": 6.0, "hours_since_service": 6.0})
        self.assertEqual(self.hub.mark_serviced("a")["printer"]["stats"]["hours_since_service"], 0.0)
        for _ in range(2):
            self.says("printing", 50, elapsed_sec=2 * 3600)
            self.says("complete", 100)
        self.assertEqual(self.kinds().count("service_due"), 1)  # the first hub had the other one


class TestWebInterface(HubCase):
    def setUp(self) -> None:
        super().setUp()
        server = ThreadingHTTPServer(("127.0.0.1", 0), hub_mod.make_handler(self.hub, "test-token"))
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_address[1]

    def ask(self, method: str, path: str, body: Any = None, token: str = "test-token", **headers: str) -> tuple[int, Any]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        self.addCleanup(conn.close)
        data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        conn.request(method, path, data, {"Authorization": f"Bearer {token}", **headers})
        answer = conn.getresponse()
        raw = answer.read()
        self.answer = answer
        return answer.status, json.loads(raw) if answer.headers["Content-Type"] == "application/json" else raw

    def test_the_whole_way(self) -> None:
        job = self.ask("POST", "/api/printers/a/upload?queue=1&filename=cube.gcode", PLA_100G)[1]["job"]["id"]
        code, copy = self.ask("POST", f"/api/queue/{job}/again")
        self.assertEqual((code, copy["job"]["status"]), (201, "queued"))
        self.assertEqual(self.ask("POST", f"/api/queue/{copy['job']['id']}/move", {"to": 0})[0], 200)
        self.assertEqual(self.ask("GET", "/api/queue")[1]["queue"][1]["id"], job)
        self.assertEqual(self.ask("POST", f"/api/queue/{job}/start")[0], 200)
        self.assertEqual(self.ask("POST", f"/api/queue/{job}/start")[0], 400)
        self.says("printing", 50)
        self.says("complete", 100)
        code, history = self.ask("GET", "/api/history?limit=1&printer_id=a")
        self.assertEqual((code, history["items"][0]["filename"], history["items"][0]["source"]), (200, "cube.gcode", "hub-upload"))
        code, table = self.ask("GET", "/api/history.csv")
        self.assertEqual((code, table.count(b"\r\n")), (200, 2))
        self.assertIn("print-history.csv", self.answer.headers["Content-Disposition"])
        self.assertEqual(self.ask("GET", "/api/history?limit=many")[0], 400)
        self.assertEqual(self.ask("POST", "/api/settings", {"price_per_kg": {"PLA": 20}})[1]["price_per_kg"]["PLA"], 20)
        self.assertEqual(self.ask("GET", "/api/settings")[1]["price_per_kg"]["PLA"], 20)
        self.assertEqual(self.ask("POST", "/api/printers/a/serviced")[0], 200)
        self.assertFalse(self.ask("POST", "/api/printers/a/bed-clear")[1]["started"])

    def test_changes_need_the_token(self) -> None:
        for path in ("/api/settings", "/api/printers/a/bed-clear", "/api/printers/a/serviced", "/api/queue/x/move", "/api/queue/x/again"):
            with self.subTest(path=path):
                self.assertEqual(self.ask("POST", path, {}, token="wrong")[0], 401)
        self.assertEqual(self.ask("POST", "/api/queue/x/again")[0], 404)

    def upload(self, body: bytes, boundary: str = "B", path: str = "/slicer/a/api/files/local") -> tuple[int, Any]:
        return self.ask("POST", path, body, **{"Content-Type": f"multipart/form-data; boundary={boundary}"})

    def test_a_large_file_does_not_fill_the_memory(self) -> None:
        size = 24 * 1024 * 1024
        head, tail = (
            b'--B\r\nContent-Disposition: form-data; name="queue"\r\n\r\ntrue\r\n'
            b'--B\r\nContent-Disposition: form-data; name="file"; filename="big.gcode"\r\n\r\n; filament used [g] = 7\n',
            b"\n; estimated printing time (normal mode) = 1h 2m\n\r\n--B--\r\n",
        )
        piece = b"G1 X10 Y10 E1.0\n" * 4096
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        self.addCleanup(conn.close)
        conn.putrequest("POST", "/slicer/a/api/files/local")
        for name, value in (("X-Api-Key", "test-token"), ("Content-Type", "multipart/form-data; boundary=B"),
                            ("Content-Length", str(len(head) + size + len(tail)))):
            conn.putheader(name, value)
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        conn.endheaders(head)
        for _ in range(size // len(piece)):
            conn.send(piece)
        conn.send(tail)
        answer = conn.getresponse()
        job = json.loads(answer.read())["hub"]["job"]
        peak = tracemalloc.get_traced_memory()[1]
        self.assertLess(peak, size // 2)
        stored = (self.data_dir / "uploads" / "a" / "big.gcode").read_bytes()
        self.assertEqual((len(stored), job["size_bytes"]), (job["size_bytes"], len(stored)))
        self.assertEqual(job["sha256"], hashlib.sha256(stored).hexdigest())
        self.assertEqual((job["metadata"]["filament_grams"], job["metadata"]["estimated_time_sec"]), (7.0, 3720))
        self.assertEqual(list((self.data_dir / "uploads" / "_incoming").iterdir()), [])

    def test_an_upload_that_fails_leaves_nothing_behind(self) -> None:
        good = b'--B\r\nContent-Disposition: form-data; name="file"; filename="cube.gcode"\r\n\r\nG28\n\r\n--B--\r\n'
        for body in (
            good.replace(b"--B--", b""), good.replace(b"cube.gcode", b"../x.gcode"), good.replace(b"G28\n", b""),
            good.replace(b"filename", b"filenam"), b"", b"--B" + b"x" * 5000, good.replace(b"\r\n\r\n", b"x" * 20000),
            good.replace(b'filename="cube.gcode"\r\n\r\nG28\n', b"\r\n\r\n" + b"x" * 70000),
        ):
            with self.subTest(body=body[:120]):
                self.assertEqual(self.upload(body)[0], 400)
        self.assertEqual(self.upload(good, path="/slicer/nobody/api/files/local")[0], 404)
        left = [Path()]
        until = time.monotonic() + 10
        while left and time.monotonic() < until:  # the answer goes out a moment before the file is deleted
            left = [p for p in (self.data_dir / "uploads").rglob("*") if p.is_file()]
            time.sleep(0.01)
        self.assertEqual(left, [])
        self.assertEqual(self.upload(good)[0], 201)

    def test_half_an_upload_from_before_a_power_cut_is_deleted(self) -> None:
        folder = self.data_dir / "uploads" / "_incoming"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / ".upload.abc.tmp").write_bytes(b"G28")
        hub_mod.PrintFarmHub(data_dir=self.data_dir)
        self.assertEqual(list(folder.iterdir()), [])

    def test_the_picture_of_a_job(self) -> None:
        def picture(_filename: str, data: bytes) -> tuple[bytes, str] | None:
            if b"broken" in data:
                raise IndexError("x")
            return (b"\x89PNG" + data[:3], "image/png") if b"pic" in data else ((b"<svg/>", "image/svg+xml") if b"svg" in data else None)

        with mock.patch.object(hub_mod, "extract_thumbnail", picture, create=True):
            with_picture = self.queue("a.gcode", b"pic\n" + PLA_100G)
            others = [self.queue(f"{n}.gcode", data) for n, data in enumerate((b"broken", b"svg", b"G28\n"))]
        jobs = {job["id"]: job["has_thumbnail"] for job in self.ask("GET", "/api/queue")[1]["queue"]}
        self.assertEqual(jobs, {with_picture: True, **{job: False for job in others}})
        self.assertEqual(self.ask("GET", f"/api/queue/{with_picture}/thumbnail"), (200, b"\x89PNGpic"))
        self.assertEqual(self.answer.headers["Content-Type"], "image/png")
        self.assertEqual(self.ask("GET", f"/api/queue/{others[0]}/thumbnail")[0], 404)
        self.hub.start_queued_job(with_picture)
        self.says("printing", 50, "a.gcode")
        self.says("complete", 100, "a.gcode")
        item = self.ask("GET", "/api/history")[1]["items"][0]
        self.assertTrue(item["has_thumbnail"])
        self.assertEqual(self.ask("GET", f"/api/history/{item['id']}/thumbnail"), (200, b"\x89PNGpic"))


class TestUploadParts(unittest.TestCase):
    def test_wherever_the_body_is_cut(self) -> None:
        """The pieces of the network end anywhere, also within a mark between two parts."""
        data = b"G28\r\n--\n--B\r--Bound\r\n\r\n--Boun"
        body = (
            b'preamble\r\n--Bound\r\nContent-Disposition: form-data; name="print"\r\n\r\ntrue\r\n'
            b'--Bound\r\nContent-Disposition: form-data; name="other"; filename="no.gcode"\r\n\r\nno\r\n'
            b'--Bound\r\nContent-Disposition: form-data; name="file"; filename="a b.gcode"\r\nContent-Type: x/y\r\n\r\n'
            + data + b'\r\n--Bound\r\nContent-Disposition: form-data; name="empty"\r\n\r\n\r\n--Bound--\r\nrest'
        )
        with tempfile.TemporaryDirectory() as folder:
            for size in range(1, len(body) + 1):
                upload = hub_mod._UploadToDisk(Path(folder), "multipart/form-data; boundary=Bound")
                for at in range(0, len(body), size):
                    upload.write(body[at : at + size])
                upload.finish()
                self.assertEqual((upload.path.read_bytes(), upload.filename), (data, "a b.gcode"), size)
                self.assertEqual((upload.fields, upload.size), ({"print": "true", "empty": ""}, len(data)))
                self.assertEqual(upload.sha256, hashlib.sha256(data).hexdigest())
                upload.discard()
            self.assertEqual(os.listdir(folder), [])


if __name__ == "__main__":
    unittest.main()
