"""The air hub in a room with 3D printers: fan control, what it says about entering, MQTT, and the two sensor bridges."""

from __future__ import annotations

import importlib.util
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

APPS_DIR = Path(__file__).resolve().parent.parent / "scripts" / "apps"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"{name}_print_air_test", APPS_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


AIR = _load("air_quality_hub")
MINUTE, HOUR = 60.0, 3600.0


class _HubCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.now = 1_700_000_000.0
        self.sent: list[tuple[str, str]] = []

    def _hub(self, **kwargs: Any) -> Any:
        kwargs.setdefault("mqtt_publish_fn", lambda topic, payload, _retain: self.sent.append((topic, payload)))
        hub = AIR.AirQualityHub(self.folder / "air.db", clock=lambda: self.now, logging_enabled=False, mqtt_host="127.0.0.1", **kwargs)
        self.addCleanup(hub.close)
        return hub

    def _print(self, hub: Any, *materials: str, online: int = 1, count: int | None = None, **more: Any) -> dict[str, Any]:
        return hub.set_fleet_state({
            "online_count": online, "printing_count": len(materials) if count is None else count, "active_materials": list(materials), **more,
        })

    def _later(self, hub: Any, seconds: float, **reading: Any) -> dict[str, Any]:
        """Let time pass as in the real program, with a reading or a tick every 15 seconds."""
        end = self.now + seconds
        while self.now < end:
            self.now = min(end, self.now + 15)
            snap = hub.ingest(reading) if reading else hub.tick()
        return snap


class TestFanControl(_HubCase):
    def test_the_room_is_aired_after_a_print(self) -> None:
        for material, speed, last in (("ABS", 40, 60), ("PLA", 20, 15)):
            with self.subTest(material=material):
                hub = self._hub()
                self.assertEqual(self._print(hub, material)["target_pct"], speed)
                self._later(hub, HOUR)
                self.assertEqual(self._print(hub)["target_pct"], speed)
                snap = self._later(hub, (last - 1) * MINUTE)
                self.assertEqual(snap["target_pct"], speed)
                self.assertIn("Airing after a print", snap["advisory"])
                self.assertEqual(self._later(hub, 7 * MINUTE)["target_pct"], 0)

    def test_abs_ends_while_pla_goes_on(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS", "PLA")
        self.assertEqual(self._print(hub, "PLA")["target_pct"], 40)
        self.assertEqual(self._later(hub, 70 * MINUTE)["target_pct"], 20)

    def test_filled_and_branded_materials_count_as_fumes(self) -> None:
        for name in ("ABS-CF", "ASA CF", "PA6-GF", "PAHT-CF", "PC BLEND", "GENERIC ABS+", "PA12", "PLA,ABS"):
            self.assertTrue(AIR.gives_off_fumes(name), name)
        for name in ("PLA", "PETG-CF", "TPU", "PCTG", "PLA+", "SPACE", ""):
            self.assertFalse(AIR.gives_off_fumes(name), name)

    def test_noise_does_not_make_the_fan_jump(self) -> None:
        hub, rng, changes, last = self._hub(), random.Random(7), 0, None
        for _ in range(4 * 360):  # six hours around the border between two speeds
            self.now += 15
            speed = hub.ingest({"tvoc_ppb": 260 * rng.gauss(1, 0.15)})["target_pct"]
            changes += last is not None and speed != last
            last = speed
        self.assertLess(changes, 24)  # it was more than 400

    def test_the_fan_speeds_up_at_once_and_goes_down_after_five_quiet_minutes(self) -> None:
        hub = self._hub()
        self.assertEqual(hub.ingest({"tvoc_ppb": 600})["target_pct"], 100)
        self.assertEqual(self._later(hub, 4 * MINUTE, tvoc_ppb=100)["target_pct"], 100)
        self.assertEqual(self._later(hub, 2 * MINUTE, tvoc_ppb=100)["target_pct"], 20)
        self.assertEqual(hub.ingest({"tvoc_ppb": 600})["target_pct"], 100)

    def test_a_hold_by_hand_does_not_jump_around_the_limit(self) -> None:
        hub = self._hub()
        hub.set_manual_override(20, minutes=60)
        speeds = set()
        for i in range(20):
            self.now += 15
            speeds.add(hub.ingest({"tvoc_ppb": 505 if i % 2 == 0 else 495})["target_pct"])
        self.assertEqual(speeds, {100})
        self.assertEqual(self._later(hub, 6 * MINUTE, tvoc_ppb=50)["target_pct"], 20)  # then the hold counts again

    def test_a_slow_dust_sensor_is_not_silent_between_its_readings(self) -> None:
        hub = self._hub()
        for _ in range(4):
            hub.ingest({"zone": "dust", "pm2_5": 40, "interval_sec": 300})
            self.assertEqual(self._later(hub, 310)["target_pct"], 100)
            self.assertEqual(hub.status()["stale_sources"], [])

    def test_a_sensor_that_falls_silent_in_bad_air_does_not_stop_the_fan(self) -> None:
        hub = self._hub()
        hub.ingest({"zone": "lab", "tvoc_ppb": 700})
        snap = self._later(hub, 30 * MINUTE)
        self.assertEqual((snap["target_pct"], snap["safe_to_enter"], snap["severity"]), (100, False, 0.0))
        self.assertIn("lab fell silent", snap["advisory"])
        snap = self._later(hub, 45 * MINUTE)
        self.assertEqual((snap["target_pct"], snap["safe_to_enter"]), (0, False))  # nobody measured that it is better
        self.assertTrue(hub.ingest({"zone": "lab", "tvoc_ppb": 50})["safe_to_enter"])

    def test_a_silent_sensor_counts_as_long_as_the_print_goes_on(self) -> None:
        hub = self._hub()
        self._print(hub, "PLA")
        hub.ingest({"tvoc_ppb": 420})
        self.assertEqual(self._later(hub, 5 * HOUR)["target_pct"], 80)

    def test_a_restart_during_a_print_keeps_the_fan_running(self) -> None:
        self._print(self._hub(), "ABS")
        self.sent.clear()
        hub = self._hub()
        hub.tick()
        self.assertEqual([json.loads(p)["fan_duty_pct"] for t, p in self.sent if t == "printfarm/fan/cmd"], [40])
        self.assertEqual(self._print(hub)["target_pct"], 40)  # the print ended meanwhile: airing
        self._later(hub, 50 * MINUTE)
        self.assertEqual(self._later(self._hub(), 50 * MINUTE)["target_pct"], 40)  # a restart begins the airing anew

    def test_the_print_state_is_written_only_when_it_changes(self) -> None:
        hub = self._hub()
        with mock.patch.object(AIR, "_atomic_write_json", wraps=AIR._atomic_write_json) as write:
            self._print(hub, "ABS", repeat_sec=300)
            for _ in range(24):
                self._later(hub, 5 * MINUTE, tvoc_ppb=80)
                self._print(hub, "ABS", repeat_sec=300)
            self._print(hub)
            self._later(hub, 2 * HOUR)
        self.assertEqual(write.call_count, 3)

    def test_a_damaged_print_state_is_put_aside(self) -> None:
        for damage in ("", "[]", '{"printing_count": "many"}', '{"printing_count": 1e999, "active_materials": [], "airing": ""}'):
            with self.subTest(damage=damage), mock.patch("builtins.print"):
                (self.folder / "print_state.json").write_text(damage, encoding="utf-8")
                self.assertEqual(self._hub().tick()["target_pct"], 0)
                self.assertTrue((self.folder / "print_state.json.damaged").exists())

    def test_a_silent_print_hub_does_not_end_the_print(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS", repeat_sec=300)
        self.assertFalse(self._later(hub, 10 * MINUTE)["print_hub_silent"])
        snap = self._later(hub, 10 * HOUR)
        self.assertEqual((snap["target_pct"], snap["print_hub_silent"]), (40, True))
        self.assertEqual(self._later(hub, 4 * HOUR)["target_pct"], 0)

    def test_an_older_print_hub_that_reports_only_changes_is_believed(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS")
        snap = self._later(hub, 20 * HOUR)
        self.assertEqual((snap["target_pct"], snap["print_hub_silent"]), (40, False))

    def test_a_printer_that_goes_offline_is_expected_to_print_on(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS", online=2)
        self._print(hub, online=1)
        self.assertEqual(self._later(hub, 110 * MINUTE)["target_pct"], 40)
        self.assertEqual(hub.status()["airing_after_print_sec"], 0)
        self._print(hub, online=2)  # back, and not printing: now the airing begins
        self.assertEqual(hub.status()["airing_after_print_sec"], 3600)

    def test_a_measured_warm_enclosure_keeps_its_warmth_while_the_air_is_good(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS")
        self.assertEqual(self._later(hub, 10 * MINUTE, enclosure_temp_c=50)["target_pct"], 40)  # nothing measures the fumes
        self.assertEqual(self._later(hub, 10 * MINUTE, enclosure_temp_c=50, tvoc_ppb=60)["target_pct"], 20)
        self.assertEqual(hub.ingest({"enclosure_temp_c": 50, "tvoc_ppb": 320})["target_pct"], 60)
        self._later(hub, 10 * MINUTE, enclosure_temp_c=50, tvoc_ppb=60)
        self.assertEqual(self._print(hub)["target_pct"], 40)

    def test_reading_the_status_changes_nothing(self) -> None:
        hub = self._hub()
        self._print(hub, "ABS")
        hub.ingest({"tvoc_ppb": 600})
        before = (hub._auto, dict(hub._airing_until), dict(hub._zones), len(self.sent))
        self.now += 2 * 86400
        hub.status()
        self.assertEqual((hub._auto, dict(hub._airing_until), dict(hub._zones), len(self.sent)), before)


if __name__ == "__main__":
    unittest.main()
