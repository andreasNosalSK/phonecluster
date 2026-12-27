"""Tests for Engineering, Print-Farm AI, FRI UNIZA, Mechatronics, Materials, Electrical & IT
Profile Expansion Pack, 5 Custom Edge Services, 7 Simulation Templates, and Catalog Category Filtering.
"""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import math
import os
import random
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from fake_verdicts import failure_is
from phonecluster.apps import (
    VALID_APP_CATEGORIES,
    VALID_APP_MODES,
    AppCatalog,
    validate_profile,
)
from phonecluster.auth import build_auth_headers
from phonecluster.cli import main as cli_main
from phonecluster.config import ClusterConfig, NodeConfig, save_config
from phonecluster.dashboard import DASHBOARD_HTML, DashboardHTTPServer
from phonecluster.gateway import GATEWAY_PRESETS
from phonecluster.master import MasterController
from phonecluster.supervisor import parse_script_requires

REPO_ROOT = Path(__file__).resolve().parent.parent
APPS_DIR = REPO_ROOT / "apps"
EDGE_DIR = REPO_ROOT / "scripts" / "apps"
SIM_DIR = REPO_ROOT / "examples" / "simulations"


def _load_script_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _http_req(
    url: str,
    *,
    method: str = "GET",
    body: dict | bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str]:
    hdrs = dict(headers or {})
    raw: bytes | None = None
    if isinstance(body, dict):
        raw = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
    req = urllib.request.Request(url, data=raw, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            return int(exc.code), exc.read().decode("utf-8", errors="replace")
        finally:
            exc.close()


class TestExpansionPackCatalog(unittest.TestCase):
    def test_full_catalog_integrity_zero_port_collisions_and_security(self) -> None:
        json_files = sorted(APPS_DIR.glob("*.json"))
        self.assertGreaterEqual(len(json_files), 40, f"Expected full expansion catalog, found {len(json_files)}")

        reserved_ports = {8080, 8765, 8766, 8767, 8888}
        seen_exposed: dict[tuple[str, int], str] = {}
        profiles_by_name: dict[str, dict] = {}

        for p in json_files:
            raw = json.loads(p.read_text(encoding="utf-8"))
            clean = validate_profile(raw)
            self.assertEqual(clean["name"], p.stem, f"Filename {p.name} must match manifest name {clean['name']}")
            self.assertIn(clean["category"], VALID_APP_CATEGORIES, f"Invalid category in {p.name}")
            if clean["type"] == "app":
                self.assertIn(clean["mode"], VALID_APP_MODES, f"Invalid mode in {p.name}")
                self.assertIsNotNone(clean["max_cpus"], f"App {p.name} should set max_cpus so :8765 isn't starved")
                for port_spec in clean["ports"]:
                    ex_port = int(port_spec.get("expose") or port_spec["internal"])
                    proto = port_spec["proto"]
                    self.assertNotIn(
                        ex_port,
                        reserved_ports,
                        f"{p.name} exposes reserved PhoneCluster port {ex_port}",
                    )
                    key = (proto, ex_port)
                    self.assertNotIn(
                        key,
                        seen_exposed,
                        f"Port collision {proto}:{ex_port} between {seen_exposed.get(key)} and {p.name}",
                    )
                    seen_exposed[key] = clean["name"]

                # Every referenced install_script must exist in scripts/
                for ad_cfg in clean["adapters"].values():
                    if ad_cfg.get("install_script"):
                        script_p = REPO_ROOT / ad_cfg["install_script"]
                        self.assertTrue(script_p.is_file(), f"Missing install_script {ad_cfg['install_script']} in {p.name}")
            profiles_by_name[clean["name"]] = clean

        # Verify every stack references existing non-stack app profiles
        stacks = [pr for pr in profiles_by_name.values() if pr["type"] == "stack"]
        self.assertGreaterEqual(len(stacks), 6)
        for st in stacks:
            for step in st["services"]:
                ref = step["app"]
                self.assertIn(ref, profiles_by_name, f"Stack '{st['name']}' references missing app '{ref}'")
                self.assertEqual(profiles_by_name[ref]["type"], "app")

        # Heavy solvers, AI & build toolchains must enable thermal_pausable
        for heavy in (
            "embedded-arm-ci-lab",
            "vhdl-fpga-lab",
            "cpp-distcc-sanitizer-farm",
            "reliability-sim-lab",
            "printfarm-ai-watcher",
            "gcode-slicer-farm",
            "engineering-jupyter-lab",
            "fea-calculix-solver",
            "cfd-openfoam-mpi",
            "materials-lammps-mpi",
            "spice-circuit-lab",
            "powergrid-pandapower",
            "verilog-fpga-sim",
            "llama-server",
        ):
            self.assertIn(heavy, profiles_by_name)
            self.assertTrue(profiles_by_name[heavy]["thermal_pausable"], f"{heavy} must be thermal_pausable")

        # Verify Gateway Tab 5 new presets exist
        self.assertIn("ghcr_codeberg", GATEWAY_PRESETS)
        self.assertIn("ghcr.io", GATEWAY_PRESETS["ghcr_codeberg"]["domains"])
        self.assertIn("codeberg.org", GATEWAY_PRESETS["ghcr_codeberg"]["domains"])
        self.assertIn("pypi_science", GATEWAY_PRESETS)
        self.assertIn("huggingface.co", GATEWAY_PRESETS["pypi_science"]["domains"])


class TestCustomEdgeServices(unittest.TestCase):
    def test_printfarm_ai_watcher_calm_vs_chaos_streak_and_autopause_safety(self) -> None:
        mod = _load_script_module("printfarm_ai_watcher", EDGE_DIR / "printfarm_ai_watcher.py")
        # SSRF guard blocks metadata IP
        ok_meta, _ = mod.is_url_safe("http://169.254.169.254/latest/meta-data", allow_public=False)
        self.assertFalse(ok_meta)

        # Calm low-entropy frame vs chaotic high-entropy synthetic frame
        calm_frame = bytes([120, 121] * 2048)
        rng = random.Random(12345)
        chaos_frame = bytes(rng.randrange(0, 256) for _ in range(4096))

        watcher = mod.PrintFarmWatcher(
            moonraker_url="http://127.0.0.1:7125",
            auto_pause=False,
            streak_threshold=3,
        )
        watcher._watch.look = failure_is(chaos_frame)
        r_calm = watcher.evaluate_frame(calm_frame)
        self.assertFalse(r_calm["is_failure"])
        self.assertEqual(r_calm["failure_streak"], 0)

        # 3 chaotic frames with AUTO_PAUSE=FALSE -> streak hits 3, alert-only, pause NOT triggered!
        for i in range(1, 4):
            r_bad = watcher.evaluate_frame(chaos_frame)
            self.assertTrue(r_bad["is_failure"])
            self.assertEqual(r_bad["failure_streak"], i)
            self.assertFalse(r_bad["pause_triggered"])
        self.assertEqual(watcher.pause_triggered_count, 0)

        # Live HTTP smoke test
        srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.make_handler(watcher, api_token="watcher-test-token"))
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        try:
            c1, html_body = _http_req(f"http://127.0.0.1:{port}/")
            self.assertEqual(c1, 200)
            self.assertIn("Print Farm AI Failure Watcher", html_body)
            c_anon, _ = _http_req(
                f"http://127.0.0.1:{port}/api/analyze",
                method="POST",
                body={"image_b64": base64.b64encode(calm_frame).decode("ascii")},
            )
            self.assertEqual(c_anon, 401)
            c2, res_txt = _http_req(
                f"http://127.0.0.1:{port}/api/analyze",
                method="POST",
                body={"image_b64": base64.b64encode(calm_frame).decode("ascii")},
                headers={"Authorization": "Bearer watcher-test-token"},
            )
            self.assertEqual(c2, 200)
            self.assertFalse(json.loads(res_txt)["is_failure"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_air_quality_guardian_sqlite_ewma_zscore_forecast_and_fan_duty(self) -> None:
        mod = _load_script_module("air_quality_guardian", EDGE_DIR / "air_quality_guardian.py")
        with tempfile.TemporaryDirectory() as td:
            guardian = mod.AirQualityGuardian(Path(td) / "air_quality.db")
            srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.make_handler(guardian, api_token="hub-test-token"))
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            try:
                base_ts = 1700000000.0
                # Feed 6 nominal baseline readings -> fan duty 0%
                for i in range(6):
                    st = guardian.ingest(
                        {
                            "ts": base_ts + i * 60.0,
                            "voc_index": 100.0 + (i % 2),
                            "pm25": 4.0,
                            "co2_ppm": 500.0,
                            "temp_c": 24.0,
                            "humidity_pct": 45.0,
                            "source": "enclosure-1",
                        }
                    )
                self.assertEqual(st["recommended_fan_duty_pct"], 0)
                self.assertFalse(st["anomaly_detected"])

                # Inject sudden VOC + PM2.5 fume spike -> Z-score anomaly + rising 10m forecast + 100% fan!
                c_in, raw_in = _http_req(
                    f"http://127.0.0.1:{port}/api/ingest",
                    method="POST",
                    headers={"Authorization": "Bearer hub-test-token"},
                    body={
                        "ts": base_ts + 420.0,
                        "voc_index": 380.0,
                        "pm25": 62.0,
                        "co2_ppm": 900.0,
                        "temp_c": 27.0,
                        "humidity_pct": 44.0,
                        "source": "enclosure-1",
                    },
                )
                self.assertEqual(c_in, 200)
                st_hot = json.loads(raw_in)
                self.assertTrue(st_hot["anomaly_detected"])
                self.assertGreater(st_hot["forecast_10m"]["voc_index"], 380.0)
                self.assertEqual(st_hot["recommended_fan_duty_pct"], 100)

                c_html, html_txt = _http_req(f"http://127.0.0.1:{port}/")
                self.assertEqual(c_html, 200)
                self.assertIn("<svg", html_txt)
            finally:
                srv.shutdown()
                srv.server_close()
                guardian.close()

    def test_vibration_fft_service_pure_python_45hz_peak_detection(self) -> None:
        mod = _load_script_module("vibration_fft_service", EDGE_DIR / "vibration_fft_service.py")
        fs = 512.0
        n = 512
        # Pure 45 Hz sine wave on X axis + 52 Hz on Y axis
        x_sig = [math.sin(2.0 * math.pi * 45.0 * i / fs) for i in range(n)]
        y_sig = [0.5 * math.sin(2.0 * math.pi * 52.0 * i / fs) for i in range(n)]

        # Force pure-Python radix-2 FFT path by blocking numpy import briefly
        with mock.patch.dict(sys.modules, {"numpy": None}):
            res = mod.analyze_vibration_burst({"sample_rate_hz": fs, "x": x_sig, "y": y_sig})
        dom_x = res["axes"]["x"]["dominant_hz"]
        self.assertLessEqual(abs(dom_x - 45.0), 1.0, f"Expected ~45 Hz peak, got {dom_x}")
        self.assertLessEqual(abs(res["klipper_suggestion"]["shaper_freq_x"] - 45.0), 1.0)

        state = mod.VibrationAnalyzerState()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.make_handler(state, api_token="vib-test-token"))
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        try:
            c_post, body_p = _http_req(
                f"http://127.0.0.1:{port}/api/ingest",
                method="POST",
                body={"sample_rate_hz": fs, "x": x_sig},
                headers={"Authorization": "Bearer vib-test-token"},
            )
            self.assertEqual(c_post, 200)
            self.assertLessEqual(abs(json.loads(body_p)["top_peaks"][0]["freq_hz"] - 45.0), 1.0)
            c_html, html_txt = _http_req(f"http://127.0.0.1:{port}/")
            self.assertEqual(c_html, 200)
            self.assertIn("[input_shaper]", html_txt)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_canbus_signal_rules_survive_a_restart(self) -> None:
        mod = _load_script_module("canbus_analyzer", EDGE_DIR / "canbus_analyzer.py")
        with tempfile.TemporaryDirectory() as td:
            file = Path(td) / "signal_rules.json"
            first = mod.CanBusAnalyzer(rules_file=file)
            first.register_signal({"id_hex": "123", "name": "rpm", "bit_len": 16})
            rule = first.register_signal({"id_hex": "0x123", "name": "rpm", "bit_len": 16, "scale": 0.25, "unit": "rpm"})
            first.register_signal({"id_hex": "7FF", "name": "temp", "signed": True})
            written = file.stat().st_ino
            first.register_signal(dict(rule))
            self.assertEqual(file.stat().st_ino, written, "the same rule again needs no write")

            second = mod.CanBusAnalyzer(rules_file=file)
            self.assertEqual(second.signals, first.signals)
            self.assertEqual(second.ingest("can0 123#A00F")["decoded"], {"rpm": 1000.0})
            self.assertEqual([p.name for p in Path(td).iterdir()], [file.name])

            file.write_text('[{"id_hex": "xyz"}, {"id_hex": "1", "name": "ok"}]', encoding="utf-8")
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(list(mod.CanBusAnalyzer(rules_file=file).signals), ["001"])
                file.write_text("half a fi", encoding="utf-8")
                self.assertEqual(mod.CanBusAnalyzer(rules_file=file).signals, {})
                mod.CanBusAnalyzer(rules_file=Path(td) / "gone" / "x.json").register_signal(rule)
            self.assertEqual(out.getvalue().count("WARN"), 3)

    def test_canbus_analyzer_candump_bitfield_decoding_and_ring_buffer(self) -> None:
        mod = _load_script_module("canbus_analyzer", EDGE_DIR / "canbus_analyzer.py")
        analyzer = mod.CanBusAnalyzer(max_frames=1000)
        # Register EngineRPM (16-bit little-endian at bit 0, scale 0.25) and CoolantTemp (8-bit at bit 16, offset -40)
        analyzer.register_signal({"id_hex": "123", "name": "EngineRPM", "start_bit": 0, "bit_len": 16, "scale": 0.25, "offset": 0.0, "unit": "rpm"})
        analyzer.register_signal({"id_hex": "123", "name": "CoolantTemp", "start_bit": 16, "bit_len": 8, "scale": 1.0, "offset": -40.0, "unit": "C"})

        # Payload: 0x1F40 = 8000 (little-endian bytes 40 1F) -> 8000 * 0.25 = 2000.0 rpm; byte 2 = 0x82 (130) -> 130 - 40 = 90.0 C
        res = analyzer.ingest("(1700000000.100) vcan0 123#401F8200")
        self.assertEqual(res["decoded"]["EngineRPM"], 2000.0)
        self.assertEqual(res["decoded"]["CoolantTemp"], 90.0)

        # Ring-buffer cap: ingest 1050 frames -> retains at most 1000
        batch1 = [f"(1700000001.{i:03d}) vcan0 200#AABBCCDD" for i in range(600)]
        batch2 = [f"(1700000002.{i:03d}) vcan0 200#AABBCCDD" for i in range(450)]
        analyzer.ingest({"lines": batch1})
        analyzer.ingest({"lines": batch2})
        snap = analyzer.snapshot()
        self.assertEqual(snap["buffered_frames"], 1000)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.make_handler(analyzer))
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        try:
            c1, txt1 = _http_req(f"http://127.0.0.1:{port}/api/frames")
            self.assertEqual(c1, 200)
            self.assertEqual(json.loads(txt1)["decoded_signals"]["EngineRPM"]["value"], 2000.0)
            c2, html_txt = _http_req(f"http://127.0.0.1:{port}/")
            self.assertEqual(c2, 200)
            self.assertIn("EngineRPM", html_txt)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_dsp_workbench_fir_and_iir_passband_and_stopband(self) -> None:
        mod = _load_script_module("dsp_workbench", EDGE_DIR / "dsp_workbench.py")
        # Low-pass FIR: DC ~0 dB, Nyquist < -20 dB
        fir = mod.design_filter(
            {
                "filter_type": "fir",
                "mode": "lowpass",
                "sample_rate_hz": 1000.0,
                "cutoff_hz": 120.0,
                "num_taps": 51,
                "window": "hamming",
                "signal": [1.0] * 60,
            }
        )
        self.assertAlmostEqual(fir["response"]["mag_db"][0], 0.0, delta=0.5)
        self.assertLess(fir["response"]["mag_db"][-1], -20.0)
        self.assertEqual(len(fir["filtered_signal"]), 60)

        # Low-pass IIR Butterworth biquad: DC ~0 dB, Nyquist < -20 dB
        iir = mod.design_filter(
            {
                "filter_type": "iir",
                "mode": "lowpass",
                "sample_rate_hz": 1000.0,
                "cutoff_hz": 120.0,
            }
        )
        self.assertAlmostEqual(iir["response"]["mag_db"][0], 0.0, delta=0.5)
        self.assertLess(iir["response"]["mag_db"][-1], -20.0)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        try:
            c1, html_txt = _http_req(f"http://127.0.0.1:{port}/")
            self.assertEqual(c1, 200)
            self.assertIn("<svg", html_txt)
            c2, body = _http_req(
                f"http://127.0.0.1:{port}/api/design",
                method="POST",
                body={"filter_type": "fir", "mode": "lowpass", "sample_rate_hz": 1000, "cutoff_hz": 150, "num_taps": 41},
            )
            self.assertEqual(c2, 200)
            self.assertLess(json.loads(body)["response"]["mag_db"][-1], -20.0)
        finally:
            srv.shutdown()
            srv.server_close()


class TestSimulationTemplatesAndCategoryFilters(unittest.TestCase):
    def test_pure_python_simulation_templates_and_pc_requires_headers(self) -> None:
        # 1. reliability_tmr_mc.py: TMR > Simplex at short mission times
        p_tmr = subprocess.run(
            [sys.executable, str(SIM_DIR / "reliability_tmr_mc.py"), "--lambda-rate", "0.0005", "--hours", "500", "--trials", "3000", "--seed", "7"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(p_tmr.returncode, 0, p_tmr.stderr)
        tmr_data = json.loads(p_tmr.stdout)
        mc = tmr_data["monte_carlo_reliability"]
        self.assertGreater(mc["2oo3_tmr"], mc["simplex"])
        self.assertGreater(mc["1oo2"], mc["2oo3_tmr"])

        # 2. discrete_event_queue.py: more servers (c=3 vs c=2) -> strictly shorter avg wait time
        p_q2 = subprocess.run(
            [sys.executable, str(SIM_DIR / "discrete_event_queue.py"), "--arrival-rate", "4.0", "--service-rate", "2.5", "--servers", "2", "--customers", "2000", "--seed", "9"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        p_q3 = subprocess.run(
            [sys.executable, str(SIM_DIR / "discrete_event_queue.py"), "--arrival-rate", "4.0", "--service-rate", "2.5", "--servers", "3", "--customers", "2000", "--seed", "9"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(p_q2.returncode, 0, p_q2.stderr)
        self.assertEqual(p_q3.returncode, 0, p_q3.stderr)
        q2 = json.loads(p_q2.stdout)
        q3 = json.loads(p_q3.stdout)
        self.assertLess(q3["metrics"]["avg_wait_time"], q2["metrics"]["avg_wait_time"])
        self.assertTrue(q2["metrics"]["stable"])

        # 3. solar_microgrid_sweep.py runs cleanly even without numpy & returns sane self-sufficiency
        p_sol = subprocess.run(
            [sys.executable, str(SIM_DIR / "solar_microgrid_sweep.py"), "--solar-kwp", "6.0", "--battery-kwh", "10.0"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(p_sol.returncode, 0, p_sol.stderr)
        sol = json.loads(p_sol.stdout)
        self.assertGreater(sol["self_sufficiency_pct"], 50.0)

        # 4. Verify `# pc-requires:` directives parse cleanly across the tool-dependent simulation scripts
        # (fea_cantilever_sweep.py has none: Debian 13 has no ccx package, the toolchain installs it)
        expected_reqs = {
            "vhdl_regression_sweep.py": ("apt", "ghdl"),
            "spice_monte_carlo.py": ("apt", "ngspice"),
            "solar_microgrid_sweep.py": ("pip", "numpy"),
            "lammps_sweep.py": ("apt", "lammps"),
        }
        for fname, (mgr, pkg) in expected_reqs.items():
            txt = (SIM_DIR / fname).read_text(encoding="utf-8")
            reqs = parse_script_requires(txt)
            self.assertIn(pkg, reqs[mgr], f"{fname} missing # pc-requires: {mgr}={pkg}")

    def test_cli_app_catalog_and_dashboard_category_search_filters(self) -> None:
        def _run_cli(argv: list[str]) -> tuple[int, str, str]:
            out_b, err_b = io.StringIO(), io.StringIO()
            with redirect_stdout(out_b), redirect_stderr(err_b):
                rc = cli_main(argv)
            return rc, out_b.getvalue(), err_b.getvalue()

        # pc app catalog --category embedded --json: the old name still lists its profiles, now under "engineering"
        rc, out, err = _run_cli(["app", "catalog", "--category", "embedded", "--json"])
        self.assertEqual(rc, 0, err)
        emb = json.loads(out)["profiles"]
        emb_names = {p["name"] for p in emb}
        self.assertTrue({"embedded-arm-ci-lab", "vhdl-fpga-lab", "canbus-automotive-lab", "dsp-signal-workbench", "fri-student-devkit-stack"}.issubset(emb_names))
        self.assertTrue(all(p["category"] == "engineering" for p in emb))

        # pc app catalog --category printfarm --json
        rc, out, err = _run_cli(["app", "catalog", "--category", "printfarm", "--json"])
        self.assertEqual(rc, 0, err)
        pf_names = {p["name"] for p in json.loads(out)["profiles"]}
        self.assertTrue({"spoolman", "printfarm-ai-watcher", "air-quality-ai-guardian", "printfarm-ai-stack", "gcode-slicer-farm"}.issubset(pf_names))

        # pc app catalog --search vhdl (human grouped output & JSON)
        rc, out_txt, err = _run_cli(["app", "catalog", "--search", "vhdl"])
        self.assertEqual(rc, 0, err)
        self.assertIn("vhdl-fpga-lab", out_txt)
        self.assertIn("toolchain", out_txt)
        self.assertIn("TH-PAUSE", out_txt)

        # Dashboard GET /api/apps/catalog?category=embedded&search=vhdl
        token = "cat-filter-test-token-1234567890"
        with tempfile.TemporaryDirectory() as td:
            cfg_p = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="cat-test",
                auth_token=token,
                nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master", auth_token=token)],
            )
            save_config(cfg, cfg_p)
            ctrl = MasterController(cfg)
            srv = DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl,
                config_path=cfg_p,
                enable_pairing_beacon=False,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
            )
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            try:
                hdrs = build_auth_headers(token)
                code, raw = _http_req(f"http://127.0.0.1:{port}/api/apps/catalog?category=embedded", headers=hdrs)
                self.assertEqual(code, 200)
                data = json.loads(raw)
                self.assertTrue(len(data["profiles"]) >= 7)
                self.assertTrue(all(p["category"] == "engineering" for p in data["profiles"]))  # old name, new home

                code2, raw2 = _http_req(f"http://127.0.0.1:{port}/api/apps/catalog?category=embedded&search=vhdl", headers=hdrs)
                self.assertEqual(code2, 200)
                self.assertEqual([p["name"] for p in json.loads(raw2)["profiles"]], ["chip-design-stack", "vhdl-fpga-lab"])

                # UI XSS-safe DOM rendering & filter controls present
                self.assertIn('id="apps-category-pills"', DASHBOARD_HTML)
                self.assertIn('id="apps-catalog-search"', DASHBOARD_HTML)
                self.assertIn("desc.textContent = p.description", DASHBOARD_HTML)
                self.assertIn("hw.textContent = 'Hardware: ' + p.hardware_notes", DASHBOARD_HTML)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
