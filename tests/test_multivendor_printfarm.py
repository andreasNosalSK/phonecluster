"""Tests for the Multi-Vendor 3D Print Farm Hub, Distributed AI Vision Node & 3D-Printing Profiles Pack."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
import random
import stat
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile
from phonecluster.appsecrets import BUNDLED_APP_TOKEN_LABELS, SECRET_REF_RE
from phonecluster.state_vault import collect_code_only_files, is_code_only_relpath

REPO = Path(__file__).resolve().parents[1]
APPS = REPO / "apps"
EDGE_DIR = REPO / "scripts" / "apps"

PRINTFARM_NEW_APPS: dict[str, tuple[str, ...]] = {
    "printfarm-hub": (
        "APP_API_TOKEN",
        "AI_VISION_TOKEN",
        "AI_WATCHER_TOKEN",
        "AIR_QUALITY_HUB_TOKEN",
        "GO2RTC_PASSWORD",
        "MQTT_PASSWORD",
    ),
    "printfarm-ai-node": ("APP_API_TOKEN",),
    "orcaslicer": ("PASSWORD",),
    "freecad-web": ("PASSWORD",),
    "cura": ("PASSWORD",),
    "inkscape": ("PASSWORD",),
    "blender": ("PASSWORD",),
    "bambustudio": ("PASSWORD",),
    "fluidd": (),
    "mainsail": (),
    "octoprint": (),
    "manyfold": ("SECRET_KEY_BASE",),
    "printguard": (),
    "bambuddy": (),
}

PRINTFARM_NEW_STACKS: dict[str, list[str]] = {
    "unified-printfarm-stack": ["go2rtc-camera-hub", "spoolman", "printfarm-ai-node", "printfarm-hub"],
    "printfarm-slicer-studio-stack": ["manyfold", "orcaslicer"],  # add-on: never redeploys the farm's apps
    "printfarm-starter-stack": ["go2rtc-camera-hub", "spoolman", "printfarm-hub"],
    "klipper-fleet-stack": ["fluidd", "mainsail", "go2rtc-camera-hub", "spoolman", "printguard"],
    "bambu-local-farm-stack": ["go2rtc-camera-hub", "spoolman", "bambuddy", "printguard", "printfarm-hub"],
}

ALL_CAPS = {
    "AUDIT_WRITE",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "MKNOD",
    "NET_BIND_SERVICE",
    "NET_RAW",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
}

PRINTFARM_KEEPS_CAPS: dict[str, set[str]] = {
    "orcaslicer": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"},
    "freecad-web": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"},
    "cura": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"},
    "inkscape": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"},
    "blender": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"},
    "bambustudio": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"},
    "octoprint": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL", "NET_BIND_SERVICE"},
    "manyfold": {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"},
    "bambuddy": {"NET_BIND_SERVICE"},
}

# Stateless unprivileged nginx SPAs (mounts=[]) run as their image's built-in non-root nginx user (uid 101)
IMAGE_NONROOT_STATELESS = {"fluidd", "mainsail"}


def _raw(name: str) -> dict[str, Any]:
    return json.loads((APPS / f"{name}.json").read_text(encoding="utf-8"))


def _load_script(mod_name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _http_req(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, str, dict[str, str]]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10.0) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.read().decode("utf-8", "replace"), dict((exc.headers or {}).items())
        finally:
            exc.close()


class TestPrintFarmCatalogProfiles(unittest.TestCase):
    def test_all_new_profiles_valid_hardened_pinned_and_unique_ports(self) -> None:
        reserved = {8080, 8765, 8766, 8767, 8888, 9443}
        seen_ports: dict[tuple[str, int], str] = {}
        for path in sorted(APPS.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw.get("type") == "stack":
                continue
            for p in raw.get("ports") or []:
                expose = int(p.get("expose") or p["internal"])
                key = (p.get("proto", "tcp"), expose)
                self.assertNotIn(key, seen_ports, f"{raw['name']} collides on {key} with {seen_ports.get(key)}")
                if raw["name"] in PRINTFARM_NEW_APPS:
                    self.assertNotIn(expose, reserved, f"{raw['name']} uses reserved port {expose}")
                seen_ports[key] = raw["name"]

        for name, secret_keys in PRINTFARM_NEW_APPS.items():
            with self.subTest(name):
                raw = _raw(name)
                self.assertEqual(raw["category"], "printfarm")
                self.assertLessEqual(len(raw["hardware_notes"]), 240)
                prof = validate_profile(raw)
                self.assertTrue(analyze_profile_security(raw)["valid"])
                dk = prof["adapters"]["tier3_docker"]
                ref = dk["image"].split("@sha256:", 1)[1] if "@sha256:" in dk["image"] else dk["image"].rsplit(":", 1)[1]
                self.assertRegex(ref, r"\d")
                self.assertNotIn(ref, {"latest", "stable"})
                self.assertTrue(dk["no_new_privileges"])
                self.assertFalse(dk.get("cap_add"))
                kept = set() if dk["cap_drop"] == ["ALL"] else ALL_CAPS - set(dk["cap_drop"])
                self.assertEqual(kept, PRINTFARM_KEEPS_CAPS.get(name, set()))
                if name not in PRINTFARM_KEEPS_CAPS and name not in IMAGE_NONROOT_STATELESS:
                    self.assertTrue(dk.get("run_as_worker_user"), name)
                for m in dk["mounts"]:
                    self.assertNotIn("host", m)
                env = prof["env_defaults"]
                for key in secret_keys:
                    self.assertTrue(SECRET_REF_RE.fullmatch(env[key]), f"{name}.{key} must be generated")
                for key, value in env.items():
                    if key.endswith(("_PATH", "_ENABLED", "_USERS", "_USERNAME")):
                        continue
                    if any(w in key for w in ("PASS", "SECRET", "TOKEN", "API_KEY", "APIKEY", "_KEY")):
                        self.assertTrue(SECRET_REF_RE.fullmatch(value), f"{name}.{key} looks like a secret")
                if name in {"bambustudio", "cura"}:  # upstream images are amd64-only: PC workers
                    self.assertEqual(prof["arches"], ["amd64"])
                else:
                    self.assertIn("arm64", prof["arches"])
                    self.assertIn("amd64", prof["arches"])
                if not secret_keys:
                    notes = raw["hardware_notes"].lower()
                    self.assertTrue(
                        any(w in notes for w in ("allow-from", "first visit", "setup wizard", "first-visit", "lan")),
                        notes,
                    )

    def test_stacks_token_labels_and_autoupdate_allowlist(self) -> None:
        cat = AppCatalog()
        for name, members in PRINTFARM_NEW_STACKS.items():
            with self.subTest(name):
                stack = cat.get_profile(name)
                self.assertEqual(stack["category"], "printfarm")
                self.assertEqual([s["app"] for s in stack["services"]], members)
                for member in members:
                    cat.get_profile(member)
                self.assertLessEqual(len(_raw(name)["hardware_notes"]), 240)
        self.assertEqual(BUNDLED_APP_TOKEN_LABELS.get("printfarm-hub"), "printfarm-hub")
        self.assertEqual(BUNDLED_APP_TOKEN_LABELS.get("printfarm-ai-node"), "printfarm-ai-node")
        code_files = collect_code_only_files(REPO)
        for rel in ("scripts/apps/printfarm_hub.py", "scripts/apps/printfarm_ai_node.py"):
            self.assertTrue(is_code_only_relpath(rel))
            self.assertIn(rel, code_files)
            self.assertTrue((REPO / rel).stat().st_mode & stat.S_IXUSR, f"{rel} should be executable")

    def test_every_new_app_has_container_spec(self) -> None:
        import tests.container_apps as ca

        for name in PRINTFARM_NEW_APPS:
            self.assertIn(name, ca.SPECS, name)
            self.assertIsNotNone(ca.SPECS[name].check, name)


class TestPrintFarmAINode(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_script("printfarm_ai_node_test", EDGE_DIR / "printfarm_ai_node.py")

    def test_zero_innerhtml_and_calm_vs_spaghetti_scoring(self) -> None:
        src = (EDGE_DIR / "printfarm_ai_node.py").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", src)
        with tempfile.TemporaryDirectory() as td:
            eng = self.mod.PrintVisionEngine(data_dir=Path(td))
            calm = bytes([120, 121, 120, 121] * 2048)
            r_calm = eng.infer_bytes(calm, printer_id="snapmaker-u1")
            self.assertFalse(r_calm["is_failure"])
            self.assertEqual(r_calm["label"], "ok")
            self.assertLess(r_calm["score"], 0.35)
            self.assertEqual(r_calm["backend"], "stdlib-vision-cv")

            rng = random.Random(7)
            chaos = bytes(rng.randrange(0, 256) for _ in range(8192))
            r_fail = eng.infer_bytes(chaos, printer_id="snapmaker-u1")
            self.assertTrue(r_fail["is_failure"])
            self.assertGreaterEqual(r_fail["score"], 0.65)
            self.assertTrue(len(r_fail["hotspots"]) > 0)

            reset = eng.reset_baseline("snapmaker-u1")
            self.assertTrue(reset["ok"])

    def test_vlm_integration_and_ssrf_and_fail_closed_auth(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_http(method: str, url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, str]:
            calls.append((method, url))
            return 200, json.dumps({
                "choices": [{"message": {"content": '{"score": 0.91, "is_failure": true, "label": "spaghetti", "reason": "loose strands"}'}}]
            })

        with tempfile.TemporaryDirectory() as td:
            eng = self.mod.PrintVisionEngine(
                data_dir=Path(td),
                enable_vlm=True,
                vlm_url="http://192.168.1.55:11434",
                vlm_model="moondream",
                http_client_fn=fake_http,
            )
            res = eng.infer_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 512, printer_id="bambu-x1c")
            self.assertTrue(res["is_failure"])
            self.assertEqual(res["label"], "spaghetti")
            self.assertGreaterEqual(res["score"], 0.9)
            self.assertTrue(any("192.168.1.55:11434" in u for _, u in calls))

            # SSRF guard blocks metadata & public IPs
            self.assertFalse(self.mod.is_url_safe("http://169.254.169.254/latest/meta-data")[0])
            self.assertFalse(self.mod.is_url_safe("http://8.8.8.8/frame.jpg")[0])

            # Auth fail-closed HTTP test
            srv = self.mod._HardenedHTTPServer(("127.0.0.1", 0), self.mod.make_handler(eng, api_token="ai-secret-token"))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                c_h, b_h, _ = _http_req(f"http://127.0.0.1:{port}/api/health")
                self.assertEqual(c_h, 200)
                self.assertTrue(json.loads(b_h)["ok"])

                c_unauth, _, _ = _http_req(
                    f"http://127.0.0.1:{port}/api/infer",
                    method="POST",
                    headers={"Content-Type": "application/json"},
                    body=b'{"printer_id":"p1","image_b64":"AAAA"}',
                )
                self.assertEqual(c_unauth, 401)
            finally:
                srv.shutdown()
                srv.server_close()


class TestMultiVendorPrintFarmHub(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.hub_mod = _load_script("printfarm_hub_test", EDGE_DIR / "printfarm_hub.py")
        cls.ai_mod = _load_script("printfarm_ai_node_for_hub", EDGE_DIR / "printfarm_ai_node.py")

    def test_presets_cover_all_major_brands_and_zero_innerhtml(self) -> None:
        src = (EDGE_DIR / "printfarm_hub.py").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", src)
        presets = self.hub_mod.PRINTER_PRESETS
        self.assertGreaterEqual(len(presets), 35)
        required = {
            "snapmaker-u1",
            "snapmaker-j1",
            "snapmaker-artisan",
            "prusa-core-one",
            "prusa-mk4s",
            "prusa-xl",
            "prusa-mini",
            "prusa-mk3s",
            "bambu-x1c",
            "bambu-p1s",
            "bambu-a1",
            "bambu-h2d",
            "elegoo-centauri-carbon",
            "elegoo-neptune-4",
            "elegoo-orangestorm-giga",
            "elegoo-neptune-3",
            "sovol-sv08",
            "sovol-sv06-ace",
            "sovol-zero",
            "sovol-sv07",
            "sovol-sv06",
            "creality-k2-plus",
            "creality-k1",
            "creality-ender3-v3",
            "voron-klipper",
            "qidi-plus4",
            "flashforge-ad5m",
            "anycubic-kobra-3",
            "duet-rrf",
        }
        self.assertTrue(required.issubset(set(presets.keys())))
        u1 = presets["snapmaker-u1"]
        self.assertEqual(u1["driver"], "moonraker")
        self.assertEqual(u1["default_port"], 7125)
        self.assertEqual(u1["toolheads"], 4)

    def test_protocol_helpers_mqtt_ws_metadata_and_ssrf(self) -> None:
        m = self.hub_mod
        # MQTT 3.1.1 encode/decode round-trip
        pkt = m.mqtt_encode_publish("device/01P00A/report", b'{"print":{"mc_percent":42}}')
        decoded, rem = m.mqtt_decode_packets(pkt)
        self.assertEqual(rem, b"")
        self.assertEqual(len(decoded), 1)
        self.assertEqual(decoded[0]["topic"], "device/01P00A/report")
        parsed_bambu = m.bambu_parse_report({
            "print": {
                "gcode_state": "RUNNING",
                "nozzle_temper": 220.5,
                "nozzle_target_temper": 220.0,
                "bed_temper": 60.0,
                "bed_target_temper": 60.0,
                "chamber_temper": 38.0,
                "mc_percent": 42,
                "layer_num": 50,
                "total_layer_num": 120,
                "subtask_name": "benchy.gcode.3mf",
            }
        })
        self.assertEqual(parsed_bambu["state"], "printing")
        self.assertEqual(parsed_bambu["progress_pct"], 42.0)

        # RFC 6455 WebSocket frame decode & Elegoo SDCP v3 command builder
        sdcp_cmd = m.sdcp_build_command(129, {}, "MAINBOARD123")
        self.assertEqual(sdcp_cmd["Data"]["Cmd"], 129)
        self.assertEqual(sdcp_cmd["Data"]["MainboardID"], "MAINBOARD123")
        raw_ws = bytes([0x81, 0x05]) + b"hello"
        frame, rest = m.ws_decode_frame(raw_ws)
        self.assertIsNotNone(frame)
        self.assertEqual(frame["payload"], b"hello")
        self.assertEqual(rest, b"")

        # OrcaSlicer .gcode and .3mf metadata parser
        gcode = (
            b"; generated by OrcaSlicer 2.3.0\n"
            b"; filament_type = PETG\n"
            b"; filament used [g] = 48.25\n"
            b"; estimated printing time (normal mode) = 2h 15m 30s\n"
            b"; nozzle_temperature = 240\n"
            b"; bed_temperature = 80\n"
            b"G28\n"
        )
        meta = m.parse_gcode_metadata("bracket.gcode", gcode)
        self.assertIn("OrcaSlicer", meta["slicer"])
        self.assertEqual(meta["filament_type"], "PETG")
        self.assertAlmostEqual(meta["filament_grams"], 48.25, places=2)
        self.assertEqual(meta["estimated_time_sec"], 2 * 3600 + 15 * 60 + 30)

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Metadata/plate_1.gcode", gcode)
        meta_3mf = m.parse_gcode_metadata("bracket.gcode.3mf", buf.getvalue())
        self.assertEqual(meta_3mf["filament_type"], "PETG")

        # Filename traversal & bad G-code rejected
        with self.assertRaises(ValueError):
            m.validate_upload_filename("../../etc/passwd.gcode")
        with self.assertRaises(ValueError):
            m.validate_upload_filename("malware.exe")
        with self.assertRaises(ValueError):
            m.validate_gcode_line("G28\nM112")
        self.assertEqual(m.validate_gcode_line("G28"), "G28")

        # SSRF blocks metadata, loopback (by default), and public IPs
        self.assertFalse(m.is_url_safe("http://169.254.169.254/latest")[0])
        self.assertFalse(m.is_url_safe("http://127.0.0.1:8765/health")[0])
        self.assertFalse(m.is_url_safe("http://8.8.8.8:7125")[0])
        self.assertTrue(m.is_url_safe("http://192.168.1.120:7125")[0])

    def test_all_eight_drivers_poll_command_and_upload(self) -> None:
        m = self.hub_mod
        http_log: list[tuple[str, str]] = []
        bambu_mqtt_log: list[str] = []
        bambu_ftps_log: list[str] = []
        sdcp_ws_log: list[int] = []
        tcp_log: list[list[str]] = []

        def mock_http(method: str, url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, str]:
            http_log.append((method, url))
            if "/printer/objects/query" in url:
                return 200, json.dumps({
                    "result": {
                        "status": {
                            "print_stats": {"state": "printing", "filename": "u1_part.gcode", "print_duration": 300},
                            "extruder": {"temperature": 215.0, "target": 215.0},
                            "extruder1": {"temperature": 190.0, "target": 0.0},
                            "heater_bed": {"temperature": 60.0, "target": 60.0},
                            "display_status": {"progress": 0.5},
                        }
                    }
                })
            if "/api/v1/status" in url and ":8080" not in url:
                return 200, json.dumps({"printer": {"state": "PRINTING", "temp_nozzle": 210, "temp_bed": 60}, "job": {"id": 7, "progress": 33}})
            if "/api/v1/job" in url and method == "GET":
                return 200, json.dumps({"id": 7, "progress": 33, "file": {"name": "coreone.bgcode"}})
            if "/api/printer" in url:
                return 200, json.dumps({"state": {"text": "Printing"}, "temperature": {"tool0": {"actual": 205, "target": 210}, "bed": {"actual": 60, "target": 60}}})
            if "/api/job" in url and method == "GET":
                return 200, json.dumps({"state": "Printing", "progress": {"completion": 25.0}, "job": {"file": {"name": "mk3.gcode"}}})
            if "/api/v1/connect" in url:
                return 200, json.dumps({"token": "snap-tok-1"})
            if "/api/v1/status" in url and ":8080" in url:
                return 200, json.dumps({"status": "RUNNING", "nozzleTemperature": 210, "heatedBedTemperature": 60, "progress": 0.6})
            if "/rr_model" in url:
                return 200, json.dumps({"state": {"status": "processing"}, "heat": {"heaters": [{"current": 60, "active": 60}, {"current": 215, "active": 215}]}, "job": {"file": {"fileName": "duet.gcode"}}})
            if "/uploadFile/upload" in url:
                return 200, json.dumps({"code": "000000", "success": True})
            if "/uploadGcode" in url:
                return 200, json.dumps({"code": 0, "message": "ok"})
            return 200, '{"ok":true}'

        def mock_bambu_mqtt(printer: dict, op: str, params: dict) -> dict:
            cmd_name = (params.get("payload") or {}).get("print", {}).get("command") or op
            bambu_mqtt_log.append(str(cmd_name))
            if op == "poll":
                return {"print": {"gcode_state": "RUNNING", "nozzle_temper": 220.0, "bed_temper": 60.0, "mc_percent": 55}}
            return {"ok": True, "action": cmd_name}

        def mock_bambu_ftps(printer: dict, filename: str, data: bytes) -> dict:
            bambu_ftps_log.append(filename)
            return {"ok": True, "remote_path": f"/{filename}"}

        def mock_sdcp_ws(printer: dict, payload: dict) -> dict:
            cmd = int(payload["Data"]["Cmd"])
            sdcp_ws_log.append(cmd)
            if cmd == 0:
                return {"Topic": "sdcp/status/MB01", "Status": {"CurrentStatus": [1], "TempOfNozzle": 215.0, "TempOfHotbed": 60.0, "PrintInfo": {"Progress": 40, "Filename": "cc.gcode"}}}
            return {"Topic": "sdcp/response/MB01", "Data": {"Cmd": cmd, "Data": {"Ack": 0}}}

        def mock_tcp(host: str, port: int, commands: list[str], timeout: float) -> list[str]:
            tcp_log.append(list(commands))
            if "~M105" in commands:
                return [
                    "CMD M601 Received.\nok\n",
                    "T0:210 /210 B:60 /60\nok\n",
                    "SD printing byte 50/100\nok\n",
                    "MachineStatus: BUILDING_FROM_SD\nCurrentFile: ad5m.gcode\nok\n",
                ]
            return ["CMD Received.\nok\n" for _ in commands]

        with tempfile.TemporaryDirectory() as td:
            hub = m.PrintFarmHub(
                data_dir=Path(td),
                http_client_fn=mock_http,
                bambu_mqtt_fn=mock_bambu_mqtt,
                bambu_ftps_fn=mock_bambu_ftps,
                sdcp_ws_fn=mock_sdcp_ws,
                tcp_line_fn=mock_tcp,
            )
            fleet_defs = [
                {"id": "u1", "preset": "snapmaker-u1", "host": "192.168.1.101"},
                {"id": "mk3", "preset": "prusa-mk3s", "host": "192.168.1.102", "api_key": "octo-secret"},
                {"id": "core1", "preset": "prusa-core-one", "host": "192.168.1.103", "api_key": "prusa-secret"},
                {"id": "x1c", "preset": "bambu-x1c", "host": "192.168.1.104", "serial": "01P00A001", "access_code": "12345678"},
                {"id": "cc1", "preset": "elegoo-centauri-carbon", "host": "192.168.1.105", "mainboard_id": "MB01"},
                {"id": "j1", "preset": "snapmaker-j1", "host": "192.168.1.106"},
                {"id": "ad5m", "preset": "flashforge-ad5m", "host": "192.168.1.107"},
                {"id": "duet1", "preset": "duet-rrf", "host": "192.168.1.108"},
            ]
            for d in fleet_defs:
                reg = hub.upsert_printer(d)
                self.assertEqual(reg["id"], d["id"])
            # Secrets redacted & printers.json stored 0600
            self.assertEqual(stat.S_IMODE((Path(td) / "printers.json").stat().st_mode), 0o600)
            status_dump = json.dumps(hub.status())
            for secret in ("octo-secret", "prusa-secret", "12345678"):
                self.assertNotIn(secret, status_dump)

            for d in fleet_defs:
                pid = d["id"]
                with self.subTest(driver=pid):
                    polled = hub.poll_printer(pid)
                    self.assertTrue(polled["ok"], polled)
                    paused = hub.command_printer(pid, "pause")
                    self.assertTrue(paused["ok"], paused)
                    uploaded = hub.handle_upload(pid, "test_part.gcode", b"; filament used [g] = 12.5\nG28\n", start_print=True)
                    self.assertTrue(uploaded["ok"], uploaded)

            self.assertIn("pause", bambu_mqtt_log)
            self.assertIn("test_part.gcode", bambu_ftps_log)
            self.assertIn(129, sdcp_ws_log)
            self.assertTrue(len(tcp_log) > 0)

    def test_end_to_end_orcaslicer_gateway_and_distributed_ai_phone(self) -> None:
        """Live localhost HTTP test: OrcaSlicer upload + PrintFarm Hub offloading AI vision to PrintFarm AI Node."""
        with tempfile.TemporaryDirectory() as td:
            ai_dir = Path(td) / "ai"
            hub_dir = Path(td) / "hub"
            shared_ai_token = "cluster-ai-node-secret"
            hub_token = "cluster-hub-secret"

            # Start Phone #2 (Distributed AI Vision Node)
            ai_engine = self.ai_mod.PrintVisionEngine(data_dir=ai_dir)
            ai_srv = self.ai_mod._HardenedHTTPServer(("127.0.0.1", 0), self.ai_mod.make_handler(ai_engine, api_token=shared_ai_token))
            ai_port = ai_srv.server_address[1]
            threading.Thread(target=ai_srv.serve_forever, daemon=True).start()

            # Start Phone #1 (Unified Print Farm Hub) auto-wired to Phone #2 via $PHONECLUSTER_SERVICES
            paused_calls: list[str] = []
            uploaded_calls: list[str] = []

            def fake_printer_http(method: str, url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, str]:
                if "/printer/print/pause" in url:
                    paused_calls.append(url)
                    return 200, '{"result":"ok"}'
                if "/server/files/upload" in url:
                    uploaded_calls.append(url)
                    return 201, '{"item":{"path":"cube.gcode"}}'
                # Forward real localhost AI vision requests to our live AI server!
                if f"127.0.0.1:{ai_port}" in url:
                    c, b, _ = _http_req(url, method=method, headers=headers, body=body)
                    return c, b
                return 200, '{"ok":true}'

            hub = self.hub_mod.PrintFarmHub(
                data_dir=hub_dir,
                auto_pause=True,
                streak_threshold=2,
                allow_loopback_urls=True,
                ai_vision_token=shared_ai_token,
                services_env=json.dumps({"printfarm-ai-node": f"http://127.0.0.1:{ai_port}"}),
                http_client_fn=fake_printer_http,
            )
            hub_srv = self.hub_mod._HardenedHTTPServer(("127.0.0.1", 0), self.hub_mod.make_handler(hub, api_token=hub_token))
            hub_port = hub_srv.server_address[1]
            threading.Thread(target=hub_srv.serve_forever, daemon=True).start()

            try:
                # 1. Register Snapmaker U1 with per-printer auto_pause enabled
                c, b, _ = _http_req(
                    f"http://127.0.0.1:{hub_port}/api/printers",
                    method="POST",
                    headers={"Authorization": f"Bearer {hub_token}", "Content-Type": "application/json"},
                    body=json.dumps({
                        "id": "snapmaker-u1",
                        "preset": "snapmaker-u1",
                        "host": "192.168.1.201",
                        "auto_pause": True,
                    }).encode("utf-8"),
                )
                self.assertEqual(c, 200, b)

                # 2. OrcaSlicer handshake (OctoPrint + Moonraker endpoints) & multipart upload using X-Api-Key
                c_ver, b_ver, _ = _http_req(f"http://127.0.0.1:{hub_port}/slicer/snapmaker-u1/api/version")
                self.assertEqual(c_ver, 200)
                self.assertIn("OrcaSlicer", b_ver)

                c_info, b_info, _ = _http_req(f"http://127.0.0.1:{hub_port}/slicer/snapmaker-u1/server/info")
                self.assertEqual(c_info, 200)
                self.assertTrue(json.loads(b_info)["result"]["klippy_connected"])

                mp_ct, mp_body = self.hub_mod.build_multipart_form_data(
                    {"print": "true", "select": "true"},
                    [("file", "cube.gcode", b"; generated by OrcaSlicer 2.3.0\n; filament_type = PLA\n; filament used [g] = 18.4\nG28\n", "application/octet-stream")],
                )
                # Missing key rejected
                c_noauth, _, _ = _http_req(
                    f"http://127.0.0.1:{hub_port}/slicer/snapmaker-u1/api/files/local",
                    method="POST",
                    headers={"Content-Type": mp_ct},
                    body=mp_body,
                )
                self.assertEqual(c_noauth, 401)

                # Valid OrcaSlicer X-Api-Key succeeds and forwards to Snapmaker U1 Moonraker
                c_up, b_up, _ = _http_req(
                    f"http://127.0.0.1:{hub_port}/slicer/snapmaker-u1/api/files/local",
                    method="POST",
                    headers={"Content-Type": mp_ct, "X-Api-Key": hub_token},
                    body=mp_body,
                )
                self.assertIn(c_up, (200, 201), b_up)
                self.assertTrue(any("/server/files/upload" in u for u in uploaded_calls))

                # 3. Distributed AI inference: send 2 chaotic frames -> offloaded to Phone #2 -> triggers native pause on streak 2!
                rng = random.Random(99)
                chaos_b64 = base64.b64encode(bytes(rng.randrange(0, 256) for _ in range(8192))).decode("ascii")
                for expected_streak in (1, 2):
                    c_ai, b_ai, _ = _http_req(
                        f"http://127.0.0.1:{hub_port}/api/printers/snapmaker-u1/ai-check",
                        method="POST",
                        headers={"Authorization": f"Bearer {hub_token}", "Content-Type": "application/json"},
                        body=json.dumps({"image_b64": chaos_b64}).encode("utf-8"),
                    )
                    self.assertEqual(c_ai, 200, b_ai)
                    parsed = json.loads(b_ai)
                    self.assertTrue(parsed["is_failure"])
                    self.assertEqual(parsed["failure_streak"], expected_streak)
                    self.assertIn(f"127.0.0.1:{ai_port}", parsed["worker_url"])
                self.assertEqual(len(paused_calls), 1)
                self.assertGreaterEqual(ai_engine.health()["frames_analyzed"], 2)
            finally:
                hub_srv.shutdown()
                hub_srv.server_close()
                ai_srv.shutdown()
                ai_srv.server_close()


class TestAuditHardeningRegressions(unittest.TestCase):
    """Regression suite covering all 18 adversarial audit fixes across supervisor, hub, and AI node."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.hub_mod = _load_script("printfarm_hub_audit_test", EDGE_DIR / "printfarm_hub.py")
        cls.ai_mod = _load_script("printfarm_ai_node_audit_test", EDGE_DIR / "printfarm_ai_node.py")

    def test_tier2_supervisor_streams_large_script_via_stdin_without_e2big(self) -> None:
        import subprocess
        from unittest import mock

        from phonecluster.supervisor import ManagedService, RollingLogFile, ServiceSupervisor

        captured: list[dict[str, Any]] = []

        def fake_runner(argv, **kwargs):
            captured.append({"argv": list(argv), "input": kwargs.get("input")})
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            chroot = td_p / "debian"
            chroot.mkdir()
            worker = type("_W", (), {"node_id": "usb1"})()
            sup = ServiceSupervisor(worker, state_dir=td_p / "state", docker_data_root=td_p / "docker", load_persisted=False, cmd_runner=fake_runner)
            big_script = "#!/usr/bin/env python3\n" + ("# pad\n" * 45000)  # ~270 KB (> 128 KiB MAX_ARG_STRLEN)
            prof = _raw("printfarm-hub")
            svc = ManagedService(
                name="printfarm-hub",
                adapter="tier2_debian",
                chroot_path=str(chroot),
                manifest={
                    **prof,
                    "_install_script_name": "printfarm_hub.py",
                    "_install_script_content": big_script,
                },
                env={"PORT": "8185"},
            )
            logger = RollingLogFile(td_p / "state" / "logs" / "printfarm-hub.log")
            # Simulate non-root worker getting PermissionError on direct host write into chroot
            with mock.patch("phonecluster.supervisor._stage_script_atomically", side_effect=PermissionError("root-owned chroot")):
                ok, err = sup._bootstrap_local_service(svc, logger)
            self.assertTrue(ok, err)
            stage_calls = [c for c in captured if c["input"] == big_script]
            self.assertEqual(len(stage_calls), 1, "large script must be streamed on stdin, not passed in argv")
            self.assertLess(sum(len(a) for a in stage_calls[0]["argv"]), 4096)
            self.assertNotIn("python3", " ".join(stage_calls[0]["argv"]))

    def test_protocol_aware_ai_workers_go2rtc_basic_auth_and_spoolman(self) -> None:
        m = self.hub_mod
        calls: list[tuple[str, str, dict[str, str], bytes]] = []

        def fake_http(method: str, url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, str]:
            calls.append((method, url, dict(headers), body))
            if url.endswith("/api/analyze"):
                return 200, json.dumps({"score": 0.12, "is_failure": False, "backend": "watcher"})
            if "/api/v1/spool/5/use" in url:
                return 200, json.dumps({"id": 5, "remaining_weight": 850.0})
            if url.endswith("/api/v1/spool"):
                return 200, json.dumps([{"id": 5, "filament": {"material": "PLA"}}])
            if "/server/files/upload" in url:
                return 201, '{"item":{"path":"box.gcode"}}'
            if "/printer/objects/query" in url:
                return 200, json.dumps({"result": {"status": {"print_stats": {"state": u1_state[0], "filename": "box.gcode"}}}})
            return 200, '{"ok":true}'

        u1_state = ["standby"]
        fetch_calls: list[tuple[str, dict[str, str]]] = []

        def fake_bytes(method: str, url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, bytes, str]:
            fetch_calls.append((url, dict(headers)))
            # Simulate infinite multipart/x-mixed-replace MJPEG stream with complete JPEG frame!
            mjpeg = b"--frame\r\nContent-Type: image/jpeg\r\n\r\n\xff\xd8\xff\xe0MOCKJPEG\xff\xd9\r\n--frame\r\n"
            return 200, mjpeg, "multipart/x-mixed-replace; boundary=frame"

        with tempfile.TemporaryDirectory() as td:
            hub = m.PrintFarmHub(
                data_dir=Path(td),
                ai_vision_token="ai-node-tok",
                ai_watcher_token="ai-watcher-tok",
                go2rtc_username="phonecluster",
                go2rtc_password="go2rtc-secret-pw",
                services_env=json.dumps({
                    "printguard": "http://192.168.1.90:8187",
                    "printfarm-ai-watcher": "http://192.168.1.91:8180",
                    "go2rtc-camera-hub": "http://192.168.1.92:1984",
                    "spoolman": "http://192.168.1.93:7912",
                }),
                http_client_fn=fake_http,
                http_bytes_fn=fake_bytes,
            )
            # printguard MUST NOT be auto-registered as an incompatible /api/infer worker
            workers = hub.list_ai_workers()
            self.assertEqual(len(workers), 1)
            self.assertEqual(workers[0]["kind"], "printfarm-ai-watcher")

            # Register Bambu X1C (RTSPS camera) + Snapmaker U1 (spool_id=5)
            hub.upsert_printer({"id": "x1c", "preset": "bambu-x1c", "host": "192.168.1.104", "serial": "01P", "access_code": "12345678"})
            hub.upsert_printer({"id": "u1", "preset": "snapmaker-u1", "host": "192.168.1.101", "spool_id": 5})

            # go2rtc snapshot auto-injects Basic auth AND extracts first JPEG from MJPEG stream
            raw_jpg, ctype = hub.fetch_printer_snapshot("x1c", bypass_cache=True)
            self.assertEqual(ctype, "image/jpeg")
            self.assertTrue(raw_jpg.startswith(b"\xff\xd8") and raw_jpg.endswith(b"\xff\xd9"))
            self.assertTrue(fetch_calls[0][1].get("Authorization", "").startswith("Basic "))

            # AI check dispatches to printfarm-ai-watcher /api/analyze with AI_WATCHER_TOKEN
            res_ai = hub.run_ai_check("u1", image_bytes=b"\xff\xd8\x00\x01\xff\xd9")
            self.assertFalse(res_ai["is_failure"])
            analyze_calls = [c for c in calls if c[1].endswith("/api/analyze")]
            self.assertEqual(len(analyze_calls), 1)
            self.assertEqual(analyze_calls[0][2].get("Authorization"), "Bearer ai-watcher-tok")

            # A finished print notifies Spoolman PUT /api/v1/spool/5/use (not its start: it may be cancelled) & lists spools
            up = hub.handle_upload("u1", "box.gcode", b"; filament used [g] = 25.0\nG28\n", start_print=True)
            self.assertTrue(up["ok"])
            u1_state[0] = "printing"
            hub.poll_printer("u1")
            self.assertFalse(any("/api/v1/spool/5/use" in c[1] for c in calls))
            u1_state[0] = "complete"
            hub.poll_printer("u1")
            self.assertTrue(any("/api/v1/spool/5/use" in c[1] and c[0] == "PUT" for c in calls))
            ok_sp, spools = hub.list_spoolman_spools()
            self.assertTrue(ok_sp)
            self.assertEqual(spools["spools"][0]["id"], 5)

    def test_orcaslicer_honest_502_path_normalization_and_negative_chunked_blocked(self) -> None:
        import socket

        m = self.hub_mod

        def failing_upload_http(method: str, url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, str]:
            return 500, "printer disk full"

        with tempfile.TemporaryDirectory() as td:
            hub = m.PrintFarmHub(data_dir=Path(td), http_client_fn=failing_upload_http)
            hub.upsert_printer({"id": "u1", "preset": "snapmaker-u1", "host": "192.168.1.101"})
            srv = m._HardenedHTTPServer(("127.0.0.1", 0), m.make_handler(hub, api_token="tok"))
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                # Double & trailing slashes normalized on OrcaSlicer Test
                c_norm, b_norm, _ = _http_req(f"http://127.0.0.1:{port}/slicer/u1//api/version/")
                self.assertEqual(c_norm, 200, b_norm)

                # Failed driver upload returns 502 Bad Gateway (NOT 201 Created!)
                mp_ct, mp_body = m.build_multipart_form_data(
                    {"print": "true"},
                    [("file", "fail.gcode", b"G28\n", "application/octet-stream")],
                )
                c_fail, b_fail, _ = _http_req(
                    f"http://127.0.0.1:{port}/slicer/u1/api/files/local",
                    method="POST",
                    headers={"Content-Type": mp_ct, "X-Api-Key": "tok"},
                    body=mp_body,
                )
                self.assertEqual(c_fail, 502, b_fail)

                # Negative chunked Transfer-Encoding rejected with 400 (no OOM read(-1)!)
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    sock.sendall(
                        b"POST /api/printers HTTP/1.1\r\n"
                        b"Host: 127.0.0.1\r\n"
                        b"Authorization: Bearer tok\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n"
                        b"-1\r\nabcd\r\n0\r\n\r\n"
                    )
                    resp_raw = sock.recv(4096).decode("utf-8", "replace")
                self.assertIn("400", resp_raw.splitlines()[0], resp_raw)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_bambu_a1_sdcard_url_prusalink_digest_duet_cancel_and_ai_node_ssrf(self) -> None:
        m = self.hub_mod
        # Bambu A1 uses file:///sdcard/<file>, X1C uses ftp:///<file>, P1/A1 don't default to RTSPS :322
        _, a1_payload = m.bambu_build_mqtt_command("project_file", {"filename": "part.3mf", "preset_id": "bambu-a1"}, "03919A")
        self.assertEqual(a1_payload["print"]["url"], "file:///sdcard/part.3mf")
        _, x1_payload = m.bambu_build_mqtt_command("project_file", {"filename": "part.3mf", "preset_id": "bambu-x1c"}, "01P00A")
        self.assertEqual(x1_payload["print"]["url"], "ftp:///part.3mf")
        self.assertEqual(m.PRINTER_PRESETS["bambu-p1s"]["camera_template"], "")
        self.assertEqual(m.PRINTER_PRESETS["bambu-a1"]["camera_template"], "")

        # PrusaLink RFC 7616 Digest header builder (SHA-256 & MD5)
        chal = 'Digest realm="Printer", nonce="abc123", qop="auth", algorithm=SHA-256'
        hdr = m.build_digest_auth_header("GET", "/api/v1/status", "maker", "secretpass", chal)
        self.assertTrue(hdr.startswith("Digest "))
        self.assertIn('username="maker"', hdr)
        self.assertIn("algorithm=SHA-256", hdr)

        # Duet RRF cancel sends M25 before M0 and connects session when api_key is set
        duet_urls: list[str] = []

        def fake_duet_http(method: str, url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, str]:
            duet_urls.append(url)
            if "/rr_connect" in url:
                return 200, json.dumps({"err": 0, "sessionKey": "duet-sess-1"})
            return 200, '{"err":0}'

        with tempfile.TemporaryDirectory() as td:
            hub = m.PrintFarmHub(data_dir=Path(td), http_client_fn=fake_duet_http)
            hub.upsert_printer({"id": "d1", "preset": "duet-rrf", "host": "192.168.1.150", "api_key": "duetpw"})
            res = hub.command_printer("d1", "cancel")
            self.assertTrue(res["ok"])
            self.assertTrue(any("/rr_connect" in u for u in duet_urls))
            gcode_urls = [u for u in duet_urls if "/rr_gcode" in u]
            self.assertGreaterEqual(len(gcode_urls), 2)
            self.assertIn("M25", gcode_urls[0])
            self.assertIn("M0", gcode_urls[1])

        # AI Node SSRF blocks loopback by default & allows 4 MiB base64 body (6 MiB cap)
        self.assertFalse(self.ai_mod.is_url_safe("http://127.0.0.1:8765/health")[0])
        self.assertFalse(self.ai_mod.is_url_safe("http://[::1]:8765/health")[0])
        self.assertTrue(self.ai_mod.is_url_safe("http://127.0.0.1:8765/health", allow_loopback=True)[0])
        self.assertGreaterEqual(self.ai_mod.MAX_BODY_BYTES, 6 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()


class TestPrintFarmChoices(unittest.TestCase):
    """One farm stack to start with, alternatives, and add-ons that never redeploy the farm's apps."""

    ROLES = {
        "unified-printfarm-stack": "START HERE",
        "printfarm-starter-stack": "ONE PHONE",
        "printlab-complete-stack": "ALL IN ONE",
        "klipper-fleet-stack": "ALTERNATIVE",
        "bambu-local-farm-stack": "ALTERNATIVE",
        "fdm-monster": "ALTERNATIVE",
        "printfarm-slicer-studio-stack": "ADD-ON",
        "printlab-smart-home-stack": "ADD-ON",
        "printfarm-cad-addon-stack": "ADD-ON",
        "printfarm-ai-stack": "STANDALONE",
    }

    def test_every_choice_says_its_role(self) -> None:
        cat = AppCatalog()
        for name, role in self.ROLES.items():
            with self.subTest(name):
                self.assertTrue(cat.get_profile(name)["description"].startswith(role))

    def test_add_ons_share_no_apps_with_any_farm(self) -> None:
        cat = AppCatalog()
        farms = ("unified-printfarm-stack", "printfarm-starter-stack", "klipper-fleet-stack", "bambu-local-farm-stack")
        farm_apps = {s["app"] for f in farms for s in cat.get_profile(f)["services"]}
        for addon in ("printfarm-slicer-studio-stack", "printlab-smart-home-stack", "printfarm-cad-addon-stack"):
            with self.subTest(addon):
                overlap = {s["app"] for s in cat.get_profile(addon)["services"]} & farm_apps
                self.assertEqual(overlap, set(), "deploying an add-on must not redeploy (or move) a farm app")

    def test_the_hub_reaches_its_partners_after_they_moved_to_another_phone(self) -> None:
        """The automatic search knows only the phones on which the apps ran when the hub was deployed."""
        needs = {"SPOOLMAN_URL": "spoolman", "GO2RTC_URL": "go2rtc-camera-hub", "AIR_QUALITY_HUB_URL": "air-quality-ai-guardian"}
        cat = AppCatalog()
        for path in sorted((Path(__file__).resolve().parent.parent / "apps").glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw["type"] != "stack":
                continue
            services = {s["app"]: s.get("env") or {} for s in cat.get_profile(raw["name"])["services"]}
            for key, app in needs.items():
                if "printfarm-hub" in services and app in services:
                    with self.subTest(stack=raw["name"], app=app):
                        self.assertEqual(services["printfarm-hub"].get(key), f"http://{{{{service:{app}}}}}")

    def test_catalog_lists_roles_first(self) -> None:
        from phonecluster.dashboard import DASHBOARD_HTML

        self.assertIn("['START HERE', 0]", DASHBOARD_HTML)
        self.assertIn("roleRank(a) - roleRank(b)", DASHBOARD_HTML)
