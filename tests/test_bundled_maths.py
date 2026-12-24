"""The faster signal and picture maths of the bundled services gives the results of the plain formulas."""

from __future__ import annotations

import cmath
import importlib.util
import json
import math
import random
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

APPS_DIR = Path(__file__).resolve().parent.parent / "scripts" / "apps"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"{name}_maths_test", APPS_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestVibration(unittest.TestCase):
    def test_spectrum_matches_the_definition_of_the_fourier_transform(self) -> None:
        mod, rng = _load("vibration_fft_service"), random.Random(1)
        for count in (8, 13, 64, 100):
            samples = [rng.uniform(-5, 5) for _ in range(count)]
            with mock.patch.dict(sys.modules, {"numpy": None}):
                freqs, mags = mod.compute_rfft_magnitude(samples, 1000.0)
            size = mod._next_pow2(count)
            mean = sum(samples) / count
            shaped = [(v - mean) * (0.5 - 0.5 * math.cos(2 * math.pi * i / (count - 1))) for i, v in enumerate(samples)]
            self.assertEqual((len(freqs), len(mags)), (size // 2 + 1, size // 2 + 1))
            for k, mag in enumerate(mags):
                want = abs(sum(v * cmath.exp(-2j * math.pi * k * i / size) for i, v in enumerate(shaped))) * 2 / count
                self.assertAlmostEqual(mag, want, places=5)
                self.assertAlmostEqual(freqs[k], k * 1000 / size, places=2)

    def test_a_burst_still_finds_the_resonances(self) -> None:
        mod = _load("vibration_fft_service")
        burst = {"sample_rate_hz": 3200}
        for axis, freq in (("x", 50.0), ("y", 75.0)):
            burst[axis] = [math.sin(2 * math.pi * freq * i / 3200) for i in range(4096)]
        with mock.patch.dict(sys.modules, {"numpy": None}):
            result = mod.analyze_vibration_burst(burst)
        self.assertEqual(result["klipper_suggestion"]["shaper_freq_x"], 50.0)
        self.assertEqual(result["klipper_suggestion"]["shaper_freq_y"], 75.0)
        # The graph has fewer points than the spectrum, but must still show the peak.
        self.assertAlmostEqual(max(result["spectrum"]["magnitudes"]), result["top_peaks"][0]["magnitude"], places=4)


class TestFilters(unittest.TestCase):
    def test_filters_match_the_difference_equation(self) -> None:
        mod, rng = _load("dsp_workbench"), random.Random(2)
        for spec in ({"filter_type": "fir", "num_taps": 31}, {"filter_type": "iir"}):
            for count in (0, 1, 2, 200):
                signal = [rng.uniform(-3, 3) for _ in range(count)]
                result = mod.design_filter({**spec, "signal": signal})
                b, a = result["b"], result["a"]
                want: list[float] = []
                for n in range(count):
                    acc = sum(bk * signal[n - k] for k, bk in enumerate(b) if n >= k)
                    acc -= sum(a[k] * want[n - k] for k in range(1, len(a)) if n >= k)
                    want.append(round(acc, 6))
                self.assertEqual(len(result["filtered_signal"]), count)
                for got, exp in zip(result["filtered_signal"], want):
                    self.assertAlmostEqual(got, exp, places=5)

    def test_frequency_response_matches_its_definition(self) -> None:
        mod = _load("dsp_workbench")
        b, a = [0.2, -0.3, 0.7, 0.1], [1.0, -0.4, 0.2]
        response = mod.compute_freq_response(b, a, 1000.0, num_points=16)
        for freq, mag in zip(response["freqs_hz"], response["mag_db"]):
            w = 2 * math.pi * freq / 1000
            num = sum(v * cmath.exp(-1j * w * k) for k, v in enumerate(b))
            den = sum(v * cmath.exp(-1j * w * k) for k, v in enumerate(a))
            self.assertAlmostEqual(mag, 20 * math.log10(abs(num / den)), places=2)


class TestPictures(unittest.TestCase):
    def test_picture_measures_match_their_definition(self) -> None:
        rng = random.Random(3)
        cur, prev = (bytes(rng.randrange(256) for _ in range(n)) for n in (5000, 4999))
        edge = sum(abs(cur[i] - cur[i - 1]) for i in range(1, len(cur))) / ((len(cur) - 1) * 255.0)
        diff = sum(abs(a - b) for a, b in zip(cur, prev)) / (len(prev) * 255.0)
        for name, diff_fn in (("printfarm_hub", "_frame_diff_ratio"), ("printfarm_fleet_ai", "_frame_diff_ratio"),
                              ("printfarm_ai_node", "_signature_diff")):
            mod = _load(name)
            self.assertEqual(mod._edge_variation(cur), edge)
            self.assertEqual(getattr(mod, diff_fn)(cur, prev), diff)
            self.assertEqual(getattr(mod, diff_fn)(cur, None), 0.0)

    def test_the_vision_node_writes_its_counters_rarely_and_when_it_stops(self) -> None:
        mod = _load("printfarm_ai_node")
        with tempfile.TemporaryDirectory() as td:
            engine = mod.PrintVisionEngine(data_dir=Path(td))
            saved = lambda: json.loads((Path(td) / "vision_metrics.json").read_text())["frames_analyzed"]  # noqa: E731
            with mock.patch.object(mod, "_atomic_write_json", wraps=mod._atomic_write_json) as write:
                for _ in range(20):
                    engine.infer_bytes(b"frame" * 100, printer_id="p1")
                self.assertEqual((write.call_count, saved()), (1, 1))
                engine.save_unsaved_state()
                engine.save_unsaved_state()
                self.assertEqual((write.call_count, saved()), (2, 20))
                engine._next_save_at = 0.0
                engine.infer_bytes(b"frame" * 100, printer_id="p1")
                self.assertEqual(saved(), 21)
            self.assertEqual(mod.PrintVisionEngine(data_dir=Path(td)).frames_analyzed, 21)


if __name__ == "__main__":
    unittest.main()
