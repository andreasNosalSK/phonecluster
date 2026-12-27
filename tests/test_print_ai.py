"""Checking print pictures: what the programs see in them, when they look and what they tell a person."""

from __future__ import annotations

import ast
import base64
import contextlib
import functools
import http.client
import importlib.util
import json
import random
import socket
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable
from unittest import mock

REPO = Path(__file__).resolve().parent.parent


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"print_ai_{name}", REPO / "scripts" / "apps" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hub_mod = _load("printfarm_hub")
node_mod = _load("printfarm_ai_node")
fleet_mod = _load("printfarm_fleet_ai")


# ---------------------------------------------------------------------------
# Pictures: a small JPEG writer (grey, usual tables) and a camera in front of a printer
# ---------------------------------------------------------------------------


def _codes(spec: bytes) -> dict[int, tuple[int, int]]:
    out, code, at = {}, 0, 16
    for length in range(1, 17):
        for symbol in spec[at:at + spec[length - 1]]:
            out[symbol] = (code, length)
            code += 1
        at += spec[length - 1]
        code <<= 1
    return out


_TABLES = hub_mod._jpeg_tables(hub_mod._JPEG_USUAL_TABLES)
_DC, _AC = _codes(_TABLES[0]), _codes(_TABLES[16])


def _number(value: int) -> str:
    size = abs(value).bit_length()
    return f"{value if value > 0 else value + (1 << size) - 1:0{size}b}" if size else ""


@functools.lru_cache(maxsize=None)
def _average(step: int) -> str:
    return "{:0{}b}".format(*_DC[abs(step).bit_length()]) + _number(step)


@functools.lru_cache(maxsize=None)
def _details(count: int) -> str:
    numbers = ("{:0{}b}".format(*_AC[2]) + _number(3 if i % 3 else -2) for i in range(count))
    return "".join(numbers) + ("{:0{}b}".format(*_AC[0]) if count < 63 else "")


def _jpeg(cols: int, rows: int, block: Callable[[int, int], tuple[int, int]], *, tables: bool = False) -> bytes:
    """`block(x, y)` gives the brightness (0-255) and the detail (0-63 other numbers) of each 8x8 block."""
    bits = []
    last = 0
    for y in range(rows):
        for x in range(cols):
            light, detail = block(x, y)
            step, last = light - 128 - last, light - 128
            bits += _average(step), _details(detail)
    text = "".join(bits)
    text += "1" * (-len(text) % 8)
    body = int(text, 2).to_bytes(len(text) // 8, "big").replace(b"\xff", b"\xff\x00")

    def part(marker: int, content: bytes) -> bytes:
        return bytes([255, marker]) + (len(content) + 2).to_bytes(2, "big") + content

    size = (rows * 8).to_bytes(2, "big") + (cols * 8).to_bytes(2, "big")
    return (
        b"\xff\xd8" + part(0xDB, b"\0" + bytes([8] * 64)) + part(0xC0, b"\x08" + size + b"\x01\x01\x11\x00")
        + (part(0xC4, hub_mod._JPEG_USUAL_TABLES) if tables else b"") + part(0xDA, b"\x01\x01\x00\x00\x3f\x00") + body + b"\xff\xd9"
    )


class Scene:
    """A printer seen by a camera: 40 x 30 blocks, a wall, a bed, a growing object, a moving head."""

    def __init__(self, seed: int = 1) -> None:
        self.random = random.Random(seed)
        self.light = 1.0
        self.shift = 0
        self.height = 1.0
        self.tangle: set[tuple[int, int]] = set()
        self.wall = {(x, y): self.random.randrange(60, 150) for x in range(-4, 11) for y in range(7)}

    def picture(self, *, head: str = "prints", growth: float = 0.05, person: bool = False) -> bytes:
        self.height += growth
        top = 24 - int(self.height)
        middle = 4 if head == "parked" else self.random.randrange(14, 27)
        above = 6 if head == "parked" else top - 5
        noise = self.random.choices((-1, 0, 1), k=1200)

        def block(x: int, y: int) -> tuple[int, int]:
            x += self.shift
            light, detail = self.wall[(x // 4, y // 4)] if y < 24 else 50, 2
            if 14 <= x < 27 and top <= y < 25:
                light, detail = 190, 9
            if (x, y) in self.tangle:
                light, detail = (light + 190) // 2, 24
            if abs(x - middle) < 3 and above <= y < above + 5:
                light, detail = 30, 5
            if person and 6 <= x < 34:
                light, detail = 90, 4
            return min(255, max(0, round(light * self.light))), max(0, round(detail * min(1.0, self.light * 1.5)) + noise.pop())

        return _jpeg(40, 30, block)

    def tangle_grows(self, blocks: int = 12) -> None:
        for _ in range(blocks):
            self.tangle.add((min(38, max(1, round(self.random.gauss(20, 8)))), self.random.randrange(12, 25)))


# 160 x 90, left bright and right dark, the lower half at half the light: written by libjpeg.
_OTHER_KINDS = {
    "colour": (
        "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDABALDA4MChAODQ4SERATGCgaGBYWGDEjJR0oOjM9PDkzODdASFxOQERXRTc4UG1RV19iZ2hnPk1xeXBk"
        "eFxlZ2P/2wBDARESEhgVGC8aGi9jQjhCY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2P/wAARCABaAKAD"
        "ASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKB"
        "kaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZ"
        "mqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQF"
        "BgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5"
        "OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX"
        "2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDpKKKKACiiigAooooAKKKKACiiigDy+iiigAooooAKKKKACiiigAooooA9QooooAKK"
        "KKACiiigAooooAKKKKAPL6KKKACiiigAooooAKKKKACiiigD1Cisz+3Lb+5N+Q/xo/ty2/uTfkP8aANOisz+3Lb+5N+Q/wAaP7ctv7k35D/GgDTo"
        "rM/ty2/uTfkP8aP7ctv7k35D/GgDTorM/ty2/uTfkP8AGj+3Lb+5N+Q/xoA06KzP7ctv7k35D/Gj+3Lb+5N+Q/xoA4Kio/OX0NHnL6GgCSio/OX0"
        "NHnL6GgCSio/OX0NHnL6GgCSio/OX0NHnL6GgCSio/OX0NHnL6GgDoqKKKACiiigAooooAKKKKACiiigDl6KKKACiiigAooooAKKKKACiiigDqKK"
        "KKACiiigAooooAKKKKACiiigDl6KKKACiiigAooooAKKKKACiiigDqKKKKACiiigAooooAKKKKACiiigDl6KKKACiiigAooooAKKKKACiiigD//Z"
    ),
    "restart marks and own tables": (
        "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDABALDA4MChAODQ4SERATGCgaGBYWGDEjJR0oOjM9PDkzODdASFxOQERXRTc4UG1RV19iZ2hnPk1xeXBk"
        "eFxlZ2P/2wBDARESEhgVGC8aGi9jQjhCY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2P/wAARCABaAKAD"
        "ASIAAhEBAxEB/8QAGQABAQADAQAAAAAAAAAAAAAAAAYDBAUH/8QAHhABAAECBwAAAAAAAAAAAAAAAAECAwQTFVFSkdH/xAAUAQEAAAAAAAAAAAAA"
        "AAAAAAAA/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/dAAQAA//aAAwDAQACEQMRAD8ApAAAAAAf/9CkAAAB5eAD/9GTAAAAAB//0pMAHqAAAAP/06QA"
        "AAAAH//UkwAAAAAf/9WTAAAB6gOZrmG4Xuo9Ncw3C91HoP/WpBzNcw3C91HprmG4Xuo9B0xzNcw3C91HprmG4Xuo9B0xzNcw3C91HprmG4Xuo9B/"
        "/9ekHM1zDcL3UemuYbhe6j0EEMedTtJnU7SDIMedTtJnU7SD/9CTGPOp2kzqdpBkGPOp2kzqdpBkGPOp2kzqdpB//9HRAAAAAB//0tEAAAEuAD//"
        "04kAAAAAH//UiQAVAAAAP//V0QAAAAAf/9aJAAAAAB//14kAAAFQAD//0NEAAAAAH//R0QAS4AAAP//SiQAAAAAf/9k="
    ),
    "progressive": (
        "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDABALDA4MChAODQ4SERATGCgaGBYWGDEjJR0oOjM9PDkzODdASFxOQERXRTc4UG1RV19iZ2hnPk1xeXBk"
        "eFxlZ2P/2wBDARESEhgVGC8aGi9jQjhCY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2P/wgARCABaAKAD"
        "ASIAAhEBAxEB/8QAGAABAAMBAAAAAAAAAAAAAAAAAAIEBQb/xAAUAQEAAAAAAAAAAAAAAAAAAAAA/9oADAMBAAIQAxAAAAHSAAAABy4AAAAOoAAA"
        "ABy4AAAAOoVRaVRaVRaVRaVRgoiSIkiJIiSI0QAAAAZYAAAANQAAAAGWAAAADUAAAABlgAAAA//EABgQAAMBAQAAAAAAAAAAAAAAAAACERNg/9oA"
        "CAEBAAEFAuk3U3U3U3U3U3U3U3U3U3UpSlKUpSl7n//EABQRAQAAAAAAAAAAAAAAAAAAAFD/2gAIAQMBAT8Bc//EABQRAQAAAAAAAAAAAAAAAAAA"
        "AFD/2gAIAQIBAT8Bc//EABcQAQEBAQAAAAAAAAAAAAAAAEEAYHD/2gAIAQEABj8C0jMzMzMzwP8A/8QAFxABAQEBAAAAAAAAAAAAAAAAABFhYP/a"
        "AAgBAQABPyHpMHBwcHBwcHBwcGUpSlKUpT3P/9oADAMBAAIAAwAAABAAAAAAAAAAAAAAAAAAAAAwwwwwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAD/xAAUEQEAAAAAAAAAAAAAAAAAAABQ/9oACAEDAQE/EHP/xAAUEQEAAAAAAAAAAAAAAAAAAABQ/9oACAECAQE/EHP/xAAZEAACAwEAAAAAAAAA"
        "AAAAAAAAAWHR8WD/2gAIAQEAAT8Q6TGVmMrMZWYysxlZjKzGVmMrMZWYysgZAyBkDIGQMgZAyBkD7n//2Q=="
    ),
}


def _wait_for(what: Callable[[], Any], seconds: float = 10.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if what():
            return True
        time.sleep(0.005)
    return bool(what())


def _hub(*names: str, **options: Any) -> Any:
    hub = hub_mod.PrintFarmHub(allow_loopback_urls=True, **options)
    for name in names or ("a",):
        hub.upsert_printer({
            "id": name, "driver": "moonraker", "host": "127.0.0.1", "port": 9, "camera_url": f"http://127.0.0.1:9/{name}",
        })
    return hub


class _Turns(dict):
    """Counts who asked for a picture so far."""

    asked = 0

    def setdefault(self, *args: Any) -> Any:
        self.asked += 1  # the hub holds its lock here
        return super().setdefault(*args)


class TestSnapshots(unittest.TestCase):
    def _ask_at_once(self, answer: Callable[[], Any], askers: int = 4) -> tuple[Any, list[Any], list[int]]:
        """The camera answers only after everybody asked."""
        fetches: list[int] = []
        got: list[Any] = []

        def camera(*_args: Any) -> tuple[int, bytes, str]:
            fetches.append(1)
            _wait_for(lambda: hub._snapshot_turns.asked >= askers)
            return answer()

        def ask() -> None:
            try:
                got.append(hub.fetch_printer_snapshot("a")[0])
            except OSError as exc:
                got.append(str(exc))

        hub = _hub(http_bytes_fn=camera)
        hub._snapshot_turns = _Turns()
        threads = [threading.Thread(target=ask, daemon=True) for _ in range(askers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        return hub, got, fetches

    def test_the_page_and_the_check_share_one_fetch(self) -> None:
        _hub_, got, fetches = self._ask_at_once(lambda: (200, b"\xff\xd8picture", "image/jpeg"))
        self.assertEqual((got, len(fetches)), ([b"\xff\xd8picture"] * 4, 1))

    def test_a_dead_camera_is_waited_for_once(self) -> None:
        def answer() -> Any:
            raise OSError("timed out")

        hub, got, fetches = self._ask_at_once(answer)
        self.assertEqual((got, len(fetches)), (["timed out"] * 4, 1))
        with self.assertRaisesRegex(OSError, "timed out"):
            hub.fetch_printer_snapshot("a")
        self.assertEqual(len(fetches), 2, "asked later: the camera gets another try")


class TestReadingPictures(unittest.TestCase):
    def test_brightness_and_detail_of_each_area(self) -> None:
        for tables in (False, True):  # many cameras leave the usual tables out
            with self.subTest(tables=tables):
                light, detail = hub_mod.picture_areas(_jpeg(64, 36, lambda x, y: (x * 4, 63 if y < 18 else y % 5), tables=tables))
                self.assertEqual((len(light), len(detail)), (576, 576))
                for col in range(32):
                    self.assertAlmostEqual(light[col], col * 8 + 2)
                    self.assertAlmostEqual(light[17 * 32 + col], col * 8 + 2)
                self.assertGreater(min(detail[:9 * 32]), 200)
                self.assertLess(max(detail[9 * 32:]), 30)

    def test_the_kinds_of_jpeg_that_cameras_send(self) -> None:
        for name, text in _OTHER_KINDS.items():
            with self.subTest(kind=name):
                light, _detail = hub_mod.picture_areas(base64.b64decode(text))
                for row, col, want in ((2, 5, 200), (2, 26, 40), (15, 5, 100), (15, 26, 20)):
                    self.assertAlmostEqual(light[row * 32 + col], want, delta=3)

    def test_damaged_pictures_are_refused_and_never_judged(self) -> None:
        good = Scene().picture()
        watch = hub_mod.PictureWatch()
        rng = random.Random(5)
        for bad in (b"", b"\xff\xd8", good[:len(good) // 2], good[:300], b"\x89PNG\r\n\x1a\n" + bytes(99), b"\xff\xd8" + bytes(5000)):
            seen = watch.look("p", bad)
            self.assertEqual((seen["label"], seen["is_failure"]), ("not_checked", False))
            self.assertTrue(seen["reason"])
        for _ in range(300):
            broken = bytearray(good)
            for _ in range(rng.randrange(1, 6)):
                broken[rng.randrange(len(broken))] = rng.randrange(256)
            self.assertFalse(watch.look("q", bytes(broken))["is_failure"])

    def test_a_huge_picture_costs_nothing(self) -> None:
        head = bytearray(_jpeg(2, 2, lambda x, y: (9, 0)))
        at = head.index(b"\xff\xc0")
        head[at + 5:at + 9] = b"\xff\xff\xff\xff"
        with self.assertRaisesRegex(ValueError, "megapixels"):
            hub_mod.picture_areas(bytes(head))


class TestPictureWatch(unittest.TestCase):
    def _alarms(self, scene: Scene, looks: int, each: Callable[[int], dict[str, Any]], watch: Any = None) -> list[int]:
        watch = watch or hub_mod.PictureWatch()
        return [i for i in range(looks) if watch.look("p", scene.picture(**each(i)))["is_failure"]]

    def test_what_happens_around_a_good_print_is_no_alarm(self) -> None:
        def light(scene: Scene, i: int) -> dict[str, Any]:
            scene.light = 0.4 if 25 <= i < 45 else 1.0
            return {}

        def restart(scene: Scene, i: int) -> dict[str, Any]:
            scene.light = 0.03 if i in (30, 31) else 1.6 if i == 32 else 1.0
            return {}

        def knock(scene: Scene, i: int) -> dict[str, Any]:
            scene.shift = 1 if i >= 30 else 0
            return {}

        for name, each in {
            "nothing special": lambda scene, i: {},
            "one odd picture": lambda scene, i: {"person": i % 20 == 19},
            "somebody in front of it": lambda scene, i: {"person": i in (30, 31)},
            "lamp off and on": light,
            "camera restart": restart,
            "a knock against the camera": knock,
            "heating first": lambda scene, i: {"head": "parked", "growth": 0} if i < 20 else {},
            "the head parks at the end": lambda scene, i: {"head": "parked", "growth": 0} if i >= 50 else {},
            "a filament change": lambda scene, i: {"head": "parked", "growth": 0} if 25 <= i < 40 else {},
        }.items():
            for seed in range(2):
                with self.subTest(name=name, seed=seed):
                    scene = Scene(seed)
                    self.assertEqual(self._alarms(scene, 60, lambda i: each(scene, i)), [])

    def test_a_growing_tangle_is_noticed_and_described_as_what_it_is(self) -> None:
        for seed in range(2):
            scene, watch = Scene(seed), hub_mod.PictureWatch()
            self.assertEqual(self._alarms(scene, 30, lambda i: {}, watch), [])
            seen: dict[str, Any] = {}
            for looks in range(20):
                scene.tangle_grows()
                seen = watch.look("p", scene.picture(growth=0))
                if seen["is_failure"]:
                    break
            self.assertEqual((seen["is_failure"], seen["label"], seen["confidence"]), (True, "looks_different", 0.0))
            self.assertIn("% of the picture", seen["reason"])
            self.assertNotIn("spaghetti", json.dumps(seen))

    def test_a_dark_camera_is_dark_and_no_failure(self) -> None:
        scene, watch = Scene(), hub_mod.PictureWatch()
        self._alarms(scene, 20, lambda i: {}, watch)
        scene.light = 0.03
        self.assertEqual(watch.look("p", scene.picture())["label"], "dark")
        scene.light = 1.0
        self.assertEqual(watch.look("p", scene.picture())["label"], "learning")

    def test_the_next_print_is_learned_from_the_start(self) -> None:
        scene, watch = Scene(), hub_mod.PictureWatch()
        for _ in range(20):
            seen = watch.look("p", scene.picture(), print_id="one")
        self.assertEqual(seen["label"], "ok")
        self.assertEqual(watch.look("p", scene.picture(), print_id="two")["label"], "learning")

    def test_it_remembers_little_and_only_so_many_printers(self) -> None:
        watch, picture = hub_mod.PictureWatch(), Scene().picture()
        for i in range(hub_mod.WATCH_MAX_PRINTERS + 5):
            watch.look(f"p{i}", picture)
        self.assertEqual(len(watch._seen), hub_mod.WATCH_MAX_PRINTERS)
        self.assertLess(sum(len(v) * v.itemsize for v in watch._seen["p9"].values() if hasattr(v, "itemsize")), 16_000)


def _printing(hub: Any, name: str = "a", print_id: str = "print-1") -> None:
    hub.printers[name]["telemetry"]["state"] = "printing"
    hub.prints[name] = {"id": print_id}


def _verdict(**fields: Any) -> dict[str, Any]:
    return {
        "score": 0.0, "is_failure": False, "label": "ok", "reason": "", "confidence": 0.9,
        "worker_url": "http://ai", "backend": "vlm-ollama", "latency_ms": 5.0, **fields,
    }


class TestWhenToLook(unittest.TestCase):
    def setUp(self) -> None:
        self.pictures = 0
        self.answer: Any = None
        self.verdict = _verdict()
        self.hub = _hub(http_bytes_fn=self._camera)
        self.hub._infer_with_distributed_workers = lambda *_args: dict(self.verdict)
        _printing(self.hub)

    def _camera(self, *_args: Any) -> tuple[int, bytes, str]:
        self.pictures += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return 200, self.answer or b"\xff\xd8%d" % self.pictures, "image/jpeg"

    def _look(self) -> float:
        """One scheduled check; returns the seconds until the next one."""
        self.hub._snapshot_cache.clear()
        self.hub._scheduled_ai_check("a")
        return round(self.hub._ai_checks["a"].due - time.monotonic())

    def _told(self) -> list[str]:
        return [a["kind"] for a in reversed(self.hub.alerts)]

    def test_less_often_while_all_is_calm_and_at_once_after_a_suspicion(self) -> None:
        waits = [self._look() for _ in range(40)]
        self.assertEqual((waits[0], waits[15], max(waits), waits[-1]), (15, 30, 60, 60))
        self.verdict = _verdict(score=0.4)
        self.assertEqual(self._look(), 15)
        self.hub.ai_check_interval_sec = 300.0  # chosen by the user: never more often, never much less often
        self.verdict = _verdict()
        self.assertEqual({self._look() for _ in range(30)}, {300})

    def test_large_pictures_do_not_keep_a_slow_phone_busy(self) -> None:
        for latency, wait in ((100.0, 15), (2000.0, 40), (9000.0, 60)):
            self.verdict = _verdict(latency_ms=latency, worker_url="local")
            self.assertEqual(self._look(), wait)

    def test_only_printing_printers_with_a_camera_are_looked_at(self) -> None:
        self.assertEqual(self.hub._ai_checks_due(), ["a"])
        self._look()
        self.assertEqual(self.hub._ai_checks_due(), [])
        self.hub._ai_checks.clear()
        self.hub.printers["a"]["camera_url"] = ""
        self.assertEqual(self.hub._ai_checks_due(), [])
        self.hub.printers["a"]["camera_url"] = "http://127.0.0.1:9/a"
        for state in ("idle", "paused", "complete", "offline"):
            self.hub.printers["a"]["telemetry"]["state"] = state
            self.assertEqual(self.hub._ai_checks_due(), [])

    def test_the_picture_on_the_page_is_not_fetched_again(self) -> None:
        self.hub.fetch_printer_snapshot("a")
        self.hub._scheduled_ai_check("a")
        self.assertEqual(self.pictures, 1)

    def test_the_same_picture_is_judged_once_and_a_frozen_camera_told_once(self) -> None:
        self.answer = b"\xff\xd8same"
        self.verdict = _verdict(score=0.9, is_failure=True, label="spaghetti")
        with mock.patch.object(self.hub, "_infer_with_distributed_workers", return_value=self.verdict) as judge:
            for _ in range(6):
                self._look()
            self.assertEqual(judge.call_count, 1)
        self.assertEqual(self.hub.printers["a"]["ai"]["failure_streak"], 1, "one picture is one detection")
        self.assertEqual(self._told(), [], "not yet: some cameras are just slow")
        self.hub._ai_checks["a"].same_since -= hub_mod.FROZEN_AFTER_SEC
        self.assertEqual((self._look(), self._look()), (60, 60))
        self.assertEqual((self._told(), self.hub.printers["a"]["ai"]["camera"]), (["camera_problem"], "frozen"))
        self.answer = None
        self._look()
        self.assertEqual(self.hub.printers["a"]["ai"]["camera"], "ok")

    def test_a_dark_camera_is_told_once_for_each_print(self) -> None:
        self.verdict = _verdict(label="dark", reason="the camera picture is dark or shows nothing")
        self._look(), self._look()
        self.assertEqual(self._told(), [])
        for _ in range(5):
            self._look()
        self.assertEqual(self._told(), ["camera_problem"])
        self.assertIn("dark", self.hub.alerts[0]["message"])
        _printing(self.hub, print_id="print-2")
        for _ in range(5):
            self._look()
        self.assertEqual(self._told(), ["camera_problem"] * 2)

    def test_a_camera_that_is_gone_is_asked_less_often(self) -> None:
        self._look()
        self.answer = OSError("timed out")
        self.assertEqual([self._look() for _ in range(7)], [30, 60, 120, 240, 300, 300, 300])
        self.assertEqual(self._told(), ["camera_problem"])
        self.answer = None
        self.assertEqual(self._look(), 15)

    def test_a_printer_that_never_had_a_picture_gives_no_messages(self) -> None:
        self.answer = OSError("refused")  # many presets only guess the address of a camera
        for _ in range(6):
            self._look()
        self.assertEqual(self._told(), [])

    def test_a_new_print_does_not_inherit_the_detections_of_the_last_one(self) -> None:
        self.verdict = _verdict(score=0.9, is_failure=True, label="spaghetti")
        self._look(), self._look()
        _printing(self.hub, print_id="print-2")
        self._look()
        self.assertEqual((self.hub.printers["a"]["ai"]["failure_streak"], self._told()), (1, []))

    def test_one_message_for_a_failure_that_comes_and_goes(self) -> None:
        for _ in range(4):
            self.verdict = _verdict(score=0.9, is_failure=True, label="spaghetti")
            self._look(), self._look(), self._look()
            self.verdict = _verdict()
            self._look()
        self.assertEqual(self._told(), ["print_failure_alert"])
        self.hub._ai_checks["a"].alerted_at -= hub_mod.ALERT_AGAIN_SEC
        self.hub._outbox._recent.clear()  # that was half an hour ago
        self.verdict = _verdict(score=0.9, is_failure=True, label="spaghetti")
        self._look(), self._look(), self._look()
        self.assertEqual(self._told(), ["print_failure_alert"] * 2)

    def test_pausing_needs_both_switches_and_the_message_says_what_was_seen(self) -> None:
        for everywhere, here, paused in ((False, False, 0), (True, False, 0), (False, True, 0), (True, True, 1)):
            with self.subTest(everywhere=everywhere, here=here):
                self.setUp()
                self.hub.auto_pause, self.hub.printers["a"]["auto_pause"] = everywhere, here
                self.verdict = _verdict(
                    score=0.9, is_failure=True, label="looks_different", reason="9% of the picture changed", backend="stdlib-picture-watch"
                )
                with mock.patch.object(self.hub, "command_printer", return_value={"ok": True}) as command:
                    for _ in range(5):
                        self._look()
                self.assertEqual(command.call_count, paused)
                self.assertEqual(self._told(), ["print_failure_pause" if paused else "print_failure_alert"])
                message = self.hub.alerts[0]["message"]
                self.assertIn("9% of the picture changed", message)
                self.assertIn("cannot tell whether the print failed", message)

    def test_no_hub_lock_is_held_while_a_picture_is_judged(self) -> None:
        free: list[bool] = []

        def judge(*_args: Any) -> dict[str, Any]:
            def try_it() -> None:
                free.append(self.hub._lock.acquire(timeout=5))
                self.hub._lock.release()

            other = threading.Thread(target=try_it)
            other.start()
            other.join(10)
            return dict(self.verdict)

        self.hub._infer_with_distributed_workers = judge
        self._look()
        self.assertEqual(free, [True])


class TestAiPhones(unittest.TestCase):
    PICTURE = Scene().picture()

    def _farm(self, answer: Callable[..., Any], *phones: str, printers: str = "ab", kind: str = "printfarm-ai-node") -> Any:
        hub = _hub(*printers, http_client_fn=answer)
        for name in phones:
            hub.register_ai_worker({"id": name, "url": f"http://127.0.0.1:9/{name}", "kind": kind})
        return hub

    def _judge(self, hub: Any, printer: str = "a") -> dict[str, Any]:
        return hub.run_ai_check(printer, image_bytes=self.PICTURE)

    def test_the_picture_is_sent_as_it_is(self) -> None:
        asked: list[Any] = []
        hub = self._farm(lambda *args: (asked.append(args), (200, '{"score": 0.1}'))[1], "one")
        hub.printers["a"]["model"] = "Mk\u010d\r\nX-Evil: 1"
        hub.prints["a"] = {"id": "print-7"}
        self._judge(hub)
        _method, url, headers, body, timeout = asked[0]
        self.assertEqual((url, body), ("http://127.0.0.1:9/one/api/infer", self.PICTURE))
        self.assertEqual((headers["X-Printer-Id"], headers["X-Print-Id"]), ("a", "print-7"))
        self.assertEqual(headers["X-Printer-Model"], "Mk X-Evil: 1")
        self.assertGreater(timeout, 60, "a vision model may take as long as the AI phone allows it")

    def test_a_phone_that_fails_rests_longer_each_time(self) -> None:
        calls: list[int] = []
        hub = self._farm(lambda *_args: (calls.append(1), (500, "broken"))[1], "one")
        rests = []
        for _ in range(8):
            self.assertEqual(self._judge(hub)["worker_url"], "local")
            self._judge(hub)  # while it rests nobody asks it
            link = hub._ai_links["one"]
            rests.append(round(link.rest_until - time.monotonic()))
            link.rest_until = 0.0
        self.assertEqual((rests, len(calls)), ([30, 60, 120, 240, 480, 600, 600, 600], 8))
        self.assertFalse(hub.list_ai_workers()[0]["healthy"])
        hub.register_ai_worker({"id": "one", "url": "http://127.0.0.1:9/one"})
        hub._http_client_override = lambda *_args: (200, '{"score": 0.1}')
        self.assertEqual(self._judge(hub)["backend"], "remote-ai-node", "saved again: tried at once")

    def test_a_phone_that_is_off_costs_no_long_wait(self) -> None:
        hub = self._farm(None, "one")  # real connections: nothing listens there
        with mock.patch.object(hub, "_http_call", side_effect=AssertionError("must not be asked")):
            self.assertEqual(self._judge(hub)["worker_url"], "local")
        self.assertIn("does not answer", hub.list_ai_workers()[0]["last_error"])

    def test_each_printer_keeps_its_phone_and_the_other_one_steps_in(self) -> None:
        broken: set[str] = set()

        def answer(_method: str, url: str, *_args: Any) -> tuple[int, str]:
            name = url.split("/")[3]
            return (500, "") if name in broken else (200, json.dumps({"score": 0.1, "backend": name}))

        hub = self._farm(answer, "one", "two")
        self.assertEqual([self._judge(hub, p)["backend"] for p in "abab"], ["one", "two", "one", "two"])
        broken.add("one")
        self.assertEqual([self._judge(hub, p)["backend"] for p in "abab"], ["two"] * 4)
        broken.clear()
        hub._ai_links["one"].rest_until = 0.0
        self.assertEqual(self._judge(hub, "a")["backend"], "one", "a phone that works again gets its printer back")

    def test_a_slow_phone_holds_up_no_other_and_gets_one_picture_at_a_time(self) -> None:
        release = threading.Event()
        lock = threading.Lock()
        now: dict[str, int] = {"one": 0, "two": 0}
        most = dict(now)

        def answer(_method: str, url: str, *_args: Any) -> tuple[int, str]:
            name = url.split("/")[3]
            with lock:
                now[name] += 1
                most[name] = max(most[name], now[name])
            if name == "one" and slow.is_set():
                release.wait(20)
            with lock:
                now[name] -= 1
            return 200, json.dumps({"score": 0.1, "backend": name})

        slow = threading.Event()
        hub = self._farm(answer, "one", "two", printers="abcd")
        self._judge(hub, "a"), self._judge(hub, "b")
        slow.set()
        waiting = threading.Thread(target=self._judge, args=(hub, "a"), daemon=True)
        waiting.start()
        self.assertTrue(_wait_for(lambda: now["one"] == 1))
        self.assertEqual([self._judge(hub, p)["backend"] for p in "bcd"], ["two"] * 3)  # c would belong to the slow one
        release.set()
        waiting.join(10)
        self.assertEqual(most, {"one": 1, "two": 1})

    def test_nonsense_is_never_a_failure(self) -> None:
        nonsense = (
            "{}", "[]", '{"error": "model not found"}', '{"score": "high"}', '{"score": true, "is_failure": true}', '{"score": 85, "is_failure": true}',
            '{"score": -1}', '{"score": NaN, "is_failure": true}', '{"score": 0.9, "is_failure": "false"}', '{"confidence": 0.95, "label": "ok"}',
            '{"score": 0.9, "is_failure": true, "label": "ok"}',
        )
        for text in nonsense:
            with self.subTest(text=text):
                seen = self._judge(self._farm(lambda *_args: (200, text), "one"))
                self.assertEqual((seen["is_failure"], seen["worker_url"]), (False, "local"))
        only_models = (
            "It looks like spaghetti!", '{"score": 0.9}', '{"score": 0.1, "is_failure": true, "label": "spaghetti"}',
            '{"score": 0.9, "is_failure": false, "label": "ok"}', '{"score": 0.9, "is_failure": true, "label": "a cat"}',
        )
        for text in nonsense + only_models:
            with self.subTest(model=text):
                wrapped = json.dumps({"choices": [{"message": {"content": text}}]})
                seen = self._judge(self._farm(lambda *_args: (200, wrapped), "one", kind="openai-vlm"))
                self.assertEqual((seen["is_failure"], seen["worker_url"]), (False, "local"))

    def test_a_model_is_bound_to_the_answer_format_if_it_can_be(self) -> None:
        asked: list[dict[str, Any]] = []

        def answer(*args: Any) -> tuple[int, str]:
            asked.append(json.loads(args[3]))
            if "response_format" in asked[-1]:
                return 400, "unknown field response_format"
            verdict = '{"label": "spaghetti", "score": 0.9, "is_failure": true, "reason": "loose strands"}'
            return 200, json.dumps({"choices": [{"message": {"content": f"```json\n{verdict}\n```"}}]})

        hub = self._farm(answer, "one", kind="openai-vlm")
        for _ in range(2):
            seen = self._judge(hub)
            self.assertEqual((seen["is_failure"], seen["label"], seen["reason"]), (True, "spaghetti", "loose strands"))
        self.assertEqual(["response_format" in a for a in asked], [True, False, False])
        schema = asked[0]["response_format"]["json_schema"]["schema"]
        self.assertEqual(schema["required"], ["label", "score", "is_failure"])

    def test_a_model_is_not_asked_about_a_black_picture(self) -> None:
        hub = self._farm(mock.Mock(side_effect=AssertionError("must not be asked")), "one", kind="openai-vlm")
        self.assertEqual(hub.run_ai_check("a", image_bytes=_jpeg(40, 30, lambda x, y: (3, 1)))["label"], "dark")


class TestSameTextInAllPrograms(unittest.TestCase):
    def test_the_copies_do_not_drift_apart(self) -> None:
        """Each program is copied alone to a phone, so they cannot share a module."""
        blocks = []
        for name in ("printfarm_hub", "printfarm_ai_node", "printfarm_fleet_ai"):
            text = (REPO / "scripts" / "apps" / f"{name}.py").read_text(encoding="utf-8")
            blocks.append(text[text.index("# --- picture watch: the same text"):text.index("# --- picture watch: end")])
        self.assertGreater(len(blocks[0]), 5000)
        self.assertEqual(blocks[0], blocks[1])
        self.assertEqual(blocks[0], blocks[2])
        for name in ("VISION_QUESTION", "VISION_ANSWER", "VISION_LABELS"):
            self.assertEqual(getattr(hub_mod, name), getattr(node_mod, name))

    def test_neither_do_the_guards_against_slow_devices_and_foreign_pages(self) -> None:
        names = ("_LimitedReader", "_LimitedResponse", "_LimitedAnswers", "_DeviceHTTPHandler", "_DeviceHTTPSHandler", "is_home_address")
        found: dict[str, set[str]] = {name: set() for name in (*names, "_HOME_NAMES")}
        for program in ("printfarm_hub", "printfarm_ai_node", "printfarm_fleet_ai", "air_quality_hub"):
            text = (REPO / "scripts" / "apps" / f"{program}.py").read_text(encoding="utf-8")
            for node in ast.parse(text).body:
                name = getattr(node, "name", "") or getattr(getattr(node, "targets", [None])[0], "id", "")
                if name in found:
                    found[name].add(ast.unparse(node))
        self.assertEqual({name: len(texts) for name, texts in found.items()}, dict.fromkeys(found, 1))


class TestNetwork(unittest.TestCase):
    def _trickling(self, answer: bytes) -> str:
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def serve() -> None:
            with contextlib.suppress(OSError):
                conn, _addr = listener.accept()
                with conn:
                    conn.recv(65536)
                    conn.sendall(answer)
                    while True:
                        time.sleep(0.02)
                        conn.sendall(b"x")

        threading.Thread(target=serve, daemon=True).start()
        return f"http://127.0.0.1:{listener.getsockname()[1]}/"

    def test_a_camera_or_model_that_trickles_its_answer_is_given_up(self) -> None:
        """The watcher has one thread: it would never look at a print again."""
        watcher = fleet_mod.PrintFarmFleetAI()
        node = node_mod.PrintVisionEngine(allow_loopback_urls=True)
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"
        stream = b"HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace;boundary=b\r\n\r\n"
        for ask, answer in ((watcher._fetch_picture, head), (watcher._fetch_picture, stream), (lambda url: node._http_call(url, timeout=8.0), head)):
            done: list[Any] = []

            def run() -> None:
                try:
                    done.append(ask(self._trickling(answer)))
                except (OSError, ValueError) as exc:
                    done.append(exc)

            with mock.patch.object(fleet_mod, "is_url_safe", lambda *_a, **_k: (True, "")), \
                    mock.patch.object(fleet_mod, "SLOW_ANSWER_FACTOR", 0.05, create=True), \
                    mock.patch.object(node_mod, "SLOW_ANSWER_FACTOR", 0.05, create=True):
                thread = threading.Thread(target=run, daemon=True)
                thread.start()
                thread.join(20)
            self.assertRegex(str(done), "too slowly|timed out")

    def test_foreign_web_pages_cannot_read_along(self) -> None:
        for module, thing in ((node_mod, node_mod.PrintVisionEngine()), (fleet_mod, fleet_mod.PrintFarmFleetAI())):
            srv = module._HardenedHTTPServer(("127.0.0.1", 0), module.make_handler(thing, api_token="t"))
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            for path in ("/", "/api/status"):
                for host, token, expected in (("evil.example", "", 403), ("evil.example", "Bearer t", 200), ("192.168.1.5:8180", "", 200), ("phone1", "", 200)):
                    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
                    with contextlib.closing(conn):
                        conn.request("GET", path, headers={"Host": host, "Authorization": token})
                        self.assertEqual(conn.getresponse().status, expected, (module.__name__, path, host))


class TestAiNode(unittest.TestCase):
    PICTURE = Scene().picture()

    def _node(self, answer: Callable[..., Any], url: str = "http://127.0.0.1:11434") -> Any:
        return node_mod.PrintVisionEngine(enable_vlm=True, vlm_url=url, allow_loopback_urls=True, http_client_fn=answer)

    def test_only_complete_answers_that_agree_with_themselves_count(self) -> None:
        good = '{"label": "spaghetti", "score": 0.9, "is_failure": true, "reason": "loose strands"}'
        for text, failed in (
            (good, True), (f"Sure! ```json\n{good}\n```", True), ('{"label": "ok", "score": 0.1, "is_failure": false}', False),
        ):
            for wrapped in ({"response": text}, {"choices": [{"message": {"content": text}}]}):
                seen = self._node(lambda *_args: (200, json.dumps(wrapped))).infer_bytes(self.PICTURE)
                self.assertEqual((seen["is_failure"], seen["backend"]), (failed, "vlm-ollama"))
        for text in (
            "spaghetti!", '{"score": 0.9}', '{"score": 95, "is_failure": true, "label": "spaghetti"}',
            '{"score": 0.9, "is_failure": "true", "label": "spaghetti"}', '{"score": 0.0, "is_failure": true, "label": "spaghetti"}',
            '{"score": 0.9, "is_failure": true, "label": "ok"}', '{"score": 0.9, "is_failure": true, "label": "cat"}',
            '{"score": 0.9, "is_failure": false, "label": "spaghetti"}', '{"score": NaN, "is_failure": true, "label": "blob"}',
        ):
            with self.subTest(text=text):
                seen = self._node(lambda *_args: (200, json.dumps({"response": text}))).infer_bytes(self.PICTURE)
                self.assertEqual((seen["is_failure"], seen["backend"]), (False, "stdlib-picture-watch"))
                self.assertTrue(seen["vlm_fallback_reason"])

    def test_the_model_is_bound_to_the_answer_format_if_it_can_be(self) -> None:
        for url, key in (("http://127.0.0.1:11434", "format"), ("http://127.0.0.1:8081", "response_format")):
            asked: list[Any] = []

            def answer(*args: Any) -> tuple[int, str]:
                asked.append(json.loads(args[3]).get(key))
                return (400, "") if isinstance(asked[-1], dict) else (200, '{"response": "{}"}')

            node = self._node(answer, url)
            node.infer_bytes(self.PICTURE), node.infer_bytes(self.PICTURE)
            self.assertEqual([isinstance(a, dict) for a in asked], [True, False, False])

    def test_a_model_server_that_is_off_is_not_asked_every_time(self) -> None:
        calls: list[int] = []

        def answer(*_args: Any) -> tuple[int, str]:
            calls.append(1)
            raise OSError("no route")

        node = self._node(answer)
        rests = []
        for _ in range(7):
            node.infer_bytes(self.PICTURE), node.infer_bytes(self.PICTURE)
            rests.append(round(node._vlm_rest_until - time.monotonic()))
            node._vlm_rest_until = 0.0
        self.assertEqual((rests, len(calls)), ([30, 60, 120, 240, 480, 600, 600], 7))

    def test_a_black_picture_is_dark_and_the_model_is_not_asked(self) -> None:
        node = self._node(mock.Mock(side_effect=AssertionError("must not be asked")))
        seen = node.infer_bytes(_jpeg(40, 30, lambda x, y: (3, 1)))
        self.assertEqual((seen["label"], seen["is_failure"]), ("dark", False))

    def test_a_detector_with_boxes_is_not_taken_for_a_classifier(self) -> None:
        """The first two numbers of a list of boxes are places in the picture, not chances."""
        class Array(list):
            size = property(len)

        class Session:
            output: list[float] = []

            def __init__(self, *_args: Any, **_kw: Any) -> None:
                pass

            def get_inputs(self) -> list[Any]:
                return [mock.Mock(shape=[4])]

            def run(self, *_args: Any) -> list[Any]:
                return [Array(self.output)]

        numpy = mock.MagicMock(prod=lambda _shape: 4, ravel=lambda values: values)
        engine = node_mod.PrintVisionEngine(model_path=__file__)
        with mock.patch.dict("sys.modules", {"numpy": numpy, "onnxruntime": mock.Mock(InferenceSession=Session)}):
            for output, score in (([0.9], 0.9), ([0.2, 0.8], 0.8), ([3.0], None), ([0.1, 0.9, 0.5], None), ([300.0, 310.0] * 40, None)):
                with self.subTest(output=output[:3]):
                    Session.output = output
                    found = engine._try_onnx_infer(b"\0\1\2\3", 0.65)
                    self.assertEqual(found and found["score"], score)


class TestFleetWatcher(unittest.TestCase):
    def setUp(self) -> None:
        self.state = "printing"
        self.pictures = 0
        self.picture: Any = None
        self.watcher = fleet_mod.PrintFarmFleetAI(
            camera_url="http://127.0.0.1:9/cam", moonraker_url="http://127.0.0.1:9", http_client_fn=self._printer
        )
        self.watcher._fetch_picture = self._camera

    def _printer(self, _method: str, url: str, *_args: Any) -> tuple[int, str]:
        return (200, json.dumps({"result": {"status": {"print_stats": {"state": self.state}}}})) if "print_stats" in url else (200, "{}")

    def _camera(self, _url: str) -> bytes:
        self.pictures += 1
        if isinstance(self.picture, Exception):
            raise self.picture
        return self.picture or b"\xff\xd8%d" % self.pictures

    def _told(self) -> list[str]:
        return [a["kind"] for a in reversed(self.watcher.alerts)]

    def test_no_picture_is_fetched_while_nothing_is_printed(self) -> None:
        self.state = "standby"
        self.assertEqual({self.watcher.check_camera() for _ in range(5)}, {30.0})
        self.assertEqual(self.pictures, 0)
        self.state = "printing"
        self.watcher.check_camera()
        self.assertEqual(self.pictures, 1)

    def test_less_often_while_calm(self) -> None:
        looks = {"score": 0.0, "is_failure": False, "label": "ok", "reason": ""}
        self.watcher._watch.look = lambda *_args, **_kw: dict(looks)
        waits = [self.watcher.check_camera() for _ in range(30)]
        self.assertEqual((waits[0], waits[15], waits[-1]), (15.0, 30.0, 60.0))
        looks["score"] = 0.5
        self.assertEqual(self.watcher.check_camera(), 15.0)

    def test_a_dark_frozen_or_missing_camera_is_told_once_and_only_while_printing(self) -> None:
        for name, picture in (("dark", None), ("frozen", b"\xff\xd8same"), ("no_answer", OSError("timed out"))):
            for state, told in (("printing", ["camera_problem"]), ("standby", [])):
                with self.subTest(name=name, state=state):
                    self.setUp()
                    self.state, self.picture = state, picture
                    if name == "dark":
                        self.watcher._watch.look = lambda *_args, **_kw: {"score": 0.0, "is_failure": False, "label": "dark", "reason": ""}
                    for _ in range(3):
                        self.watcher.check_camera()
                    self.watcher._same_since -= fleet_mod.FROZEN_AFTER_SEC
                    for _ in range(4):
                        self.watcher.check_camera()
                    self.assertEqual(self._told(), told)
                    self.assertEqual(self.watcher.failure_streak, 0)
                    if told:
                        self.assertEqual(self.watcher.status()["camera"], name)

    def test_a_detection_is_told_even_if_nothing_is_paused(self) -> None:
        self.watcher._watch.look = lambda *_args, **_kw: {
            "score": 0.9, "is_failure": True, "label": "looks_different", "reason": "9% of the picture changed"
        }
        for _ in range(5):
            self.watcher.check_camera()
        self.assertEqual((self._told(), self.watcher.pause_triggered_count), (["print_failure_alert"], 0))
        self.assertIn("cannot tell whether the print failed", self.watcher.alerts[0]["message"])

    def test_a_picture_from_the_hub_never_pauses_the_printer_of_the_watcher(self) -> None:
        self.watcher.auto_pause = True
        with mock.patch.object(fleet_mod.PictureWatch, "look", return_value={"score": 0.9, "is_failure": True, "label": "looks_different"}):
            for _ in range(5):
                self.assertTrue(self.watcher.judge_picture(b"x", printer_id="another")["is_failure"])
        self.assertEqual((self.watcher.pause_triggered_count, self._told(), self.watcher.failure_streak), (0, [], 0))

    def test_one_picture_of_a_live_stream_is_enough(self) -> None:
        class Stream:
            sent = 0

            def read(self, count: int) -> bytes:
                self.sent += 1
                return (b"--frame\r\n\xff\xd8" + b"a" * 9000 + b"\xff" if self.sent == 1 else b"\xd9\r\n--frame" + b"b" * count)

        stream = Stream()
        self.assertEqual(self.watcher._first_picture(stream), b"\xff\xd8" + b"a" * 9000 + b"\xff\xd9")
        self.assertEqual(stream.sent, 2)


if __name__ == "__main__":
    unittest.main()
