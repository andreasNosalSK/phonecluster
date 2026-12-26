"""The bundled programs after a power cut: a damaged file is kept for a rescue, and never stops the program."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable
from unittest import mock

APPS_DIR = Path(__file__).resolve().parent.parent / "scripts" / "apps"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"{name}_damaged_test", APPS_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


HUB, FLEET, AIR, TUYA = (_load(n) for n in ("printfarm_hub", "printfarm_fleet_ai", "air_quality_hub", "tuya_local_bridge"))
PRINTER = {"id": "new", "driver": "moonraker", "host": "127.0.0.1", "port": 9}


def _air(folder: Path) -> Any:
    return AIR.AirQualityHub(folder / "air.db")


# Program, its file, and what makes it write that file again.
CASES: list[tuple[Any, str, Callable[[Path], Any], Callable[[Any], Any]]] = [
    (HUB, "printers.json", lambda d: HUB.PrintFarmHub(data_dir=d, allow_loopback_urls=True), lambda h: h.upsert_printer(PRINTER)),
    (HUB, "queue.json", lambda d: HUB.PrintFarmHub(data_dir=d), lambda h: h._save_queue_locked()),
    (HUB, "ai_workers.json", lambda d: HUB.PrintFarmHub(data_dir=d), lambda h: h._save_workers_locked()),
    (HUB, "hub_state.json", lambda d: HUB.PrintFarmHub(data_dir=d), lambda h: h.record_material_usage("PLA", 5)),
    (FLEET, "printers.json", lambda d: FLEET.PrintFarmFleetAI(data_dir=d), lambda f: f.update_printer({"id": "new"})),
    (FLEET, "fleet_state.json", lambda d: FLEET.PrintFarmFleetAI(data_dir=d), lambda f: f.update_printer({"id": "new"})),
    (AIR, "devices.json", _air, lambda a: a._save_devices()),
    (AIR, "config.json", _air, lambda a: a._save_config()),
    (TUYA, "tuya_devices.json", lambda d: TUYA.TuyaLocalBridge(data_dir=d), lambda t: t._save_devices_locked()),
]


class TestDamagedFiles(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def _start(self, make: Callable[[Path], Any], folder: Path) -> tuple[Any, str]:
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            program = make(folder)
        if hasattr(program, "close"):
            self.addCleanup(program.close)
        return program, said.getvalue()

    def test_what_is_left_of_a_damaged_file_is_not_overwritten(self) -> None:
        rest = b'{"old": {"host": "192.168.1.5", "access_code": "12345678"'
        for module, name, make, save in CASES:
            with self.subTest(program=module.__name__, file=name):
                folder = self.folder / f"{module.__name__}-{name}"
                folder.mkdir()
                (folder / name).write_bytes(rest)
                (folder / name).chmod(0o600)
                program, said = self._start(make, folder)
                save(program)
                kept = folder / f"{name}.damaged"
                self.assertEqual(kept.read_bytes(), rest)
                self.assertEqual(stat.S_IMODE(kept.stat().st_mode), 0o600)
                self.assertTrue((folder / name).is_file())
                self.assertIn(f"{name} is damaged", said)
                self.assertNotIn("12345678", said)

    def test_files_are_on_the_disk_before_they_replace_the_old_ones(self) -> None:
        for module in (HUB, FLEET, AIR, TUYA):
            writers = [(module._atomic_write_json, {"a": 1})]
            if module is HUB:
                writers.append((module._atomic_write_bytes, b"G28\n"))
            for write, data in writers:
                with self.subTest(program=module.__name__, writer=write.__name__):
                    steps: list[str] = []
                    real_sync, real_replace = os.fsync, os.replace

                    def sync(fd: int) -> None:
                        steps.append(f"sync {os.fstat(fd).st_size > 0}")
                        real_sync(fd)

                    def replace(src: Any, dst: Any) -> None:
                        steps.append("replace")
                        real_replace(src, dst)

                    with mock.patch.object(module.os, "fsync", sync), mock.patch.object(module.os, "replace", replace):
                        write(self.folder / "file", data)
                    self.assertEqual(steps, ["sync True", "replace"])

    def test_the_air_hub_works_without_its_history(self) -> None:
        for name, content in (("garbage", b"garbage" * 1000), ("half", b"SQLite format 3\0" + b"\xff" * 4000)):
            with self.subTest(name=name):
                folder = self.folder / name
                folder.mkdir()
                (folder / "air.db").write_bytes(content)
                hub, said = self._start(_air, folder)
                self.assertIn("air.db is damaged", said)
                self.assertEqual((folder / "air.db.damaged").read_bytes(), content)
                hub.ingest({"source": "s", "pm25": 5})
                self.assertIsNotNone(hub._conn)
        (self.folder / "air.db").mkdir()  # cannot be opened at all, like on a broken memory card
        hub, said = self._start(_air, self.folder)
        self.assertIn("only in memory", said)
        self.assertTrue((self.folder / "air.db").is_dir())
        hub.ingest({"source": "s", "pm25": 5})
        self.assertEqual(len(hub._recent_rows), 1)


if __name__ == "__main__":
    unittest.main()
