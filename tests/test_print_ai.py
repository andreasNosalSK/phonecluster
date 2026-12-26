"""Checking print pictures: what the programs see in them, when they look and what they tell a person."""

from __future__ import annotations

import base64
import functools
import importlib.util
import json
import random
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


if __name__ == "__main__":
    unittest.main()
