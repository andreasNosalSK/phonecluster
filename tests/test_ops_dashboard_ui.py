"""Tests for Track 2B: Web Dashboard Ops Pack (Storage Volumes, Self-Test, Hardware Sensors & Quick Benchmark)."""

from __future__ import annotations

import ast
import json
import re
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from phonecluster.config import ClusterConfig, NodeConfig, create_default_config
from phonecluster.dashboard import DASHBOARD_HTML, DashboardHTTPServer
from phonecluster.master import MasterController, NodeSnapshot
from tests.test_ui_upgrades import _extract_dashboard_script, _tokenize_js

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestOpsDashboardApi(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg: ClusterConfig = create_default_config(
            master_host="127.0.0.1",
            worker_hosts=["192.168.1.51", "192.168.1.52"],
        )
        self.cfg.dashboard_require_auth = True
        self.cfg.auth_token = "master-super-secret-token-0123456789abcdef"
        self.cfg.app_secret_key = "app-secret-key-topsecret-9876543210fedcba"
        self.cfg.nodes[1].auth_token = "worker1-secret-token-abcdef0123456789"
        self.cfg.nodes[1].usb_host = "10.77.1.2"
        self.cfg.nodes[1].wifi_host = "192.168.1.51"
        self.token = self.cfg.auth_token
        self.ctrl = MasterController(self.cfg)
        self.dash = DashboardHTTPServer(
            ("127.0.0.1", 0),
            self.ctrl,
            enable_pairing_beacon=False,
            enable_usb_watchdog=False,
            enable_transport_prober=False,
            enable_ingress=False,
            enable_alerts=False,
        )
        self.port = self.dash.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.thread = threading.Thread(target=self.dash.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.dash.shutdown()
        self.dash.server_close()
        self.thread.join(timeout=2.0)

    def _req(
        self,
        path: str,
        *,
        body: dict | None = None,
        token: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        data = None
        method = "GET"
        if body is not None:
            method = "POST"
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=8.0) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            with exc:
                raw = exc.read().decode("utf-8", errors="replace")
                return exc.code, json.loads(raw) if raw else {}

    def _wait_until_done(self, path: str, *, timeout: float = 5.0) -> dict:
        deadline = time.monotonic() + timeout
        last: dict = {}
        while time.monotonic() < deadline:
            code, data = self._req(path, token=self.token)
            self.assertEqual(code, 200, data)
            last = data
            if not data.get("running"):
                return data
            time.sleep(0.03)
        self.fail(f"{path} did not finish within {timeout}s; last={last}")

    # --- 1. GET /api/storage/volumes -------------------------------------------------------
    def test_storage_volumes_auth_csrf_validation_and_graceful_fallback(self) -> None:
        # Unauthenticated rejected (even when login is off)
        self.cfg.dashboard_require_auth = False
        code, _ = self._req("/api/storage/volumes")
        self.assertEqual(code, 401)
        self.cfg.dashboard_require_auth = True
        self.dash.rate_limiter.record_success("127.0.0.1")

        # Cross-site GET blocked with 403
        code, _ = self._req(
            "/api/storage/volumes",
            token=self.token,
            extra_headers={"Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(code, 403)

        # Invalid quota_mb query parameters rejected with 400 even in fallback mode
        for bad in ("-10", "0", "abc", "nan", "inf", ""):
            code, data = self._req(f"/api/storage/volumes?quota_mb={bad}", token=self.token)
            self.assertEqual(code, 400, f"Expected 400 for quota_mb={bad!r}, got {code} {data}")
        code, _ = self._req("/api/storage/volumes?quota_mb=100&quota_mb=200", token=self.token)
        self.assertEqual(code, 400)

        # Clean fallback when collect_app_volume_usage is not present on controller
        had_attr = hasattr(self.ctrl, "collect_app_volume_usage")
        if had_attr:
            orig = self.ctrl.collect_app_volume_usage
            delattr(self.ctrl, "collect_app_volume_usage")
        try:
            code, data = self._req("/api/storage/volumes?quota_mb=512", token=self.token)
            self.assertEqual(code, 200)
            self.assertEqual(
                data,
                {
                    "volumes": [],
                    "nodes_checked": [],
                    "nodes_skipped": [],
                    "warnings": [],
                    "total_bytes": 0,
                    "total_mb": 0.0,
                    "supported": False,
                },
            )
        finally:
            if had_attr:
                self.ctrl.collect_app_volume_usage = orig  # type: ignore[attr-defined]

    def test_storage_volumes_delegates_to_controller_and_redacts_secrets(self) -> None:
        seen_quota: list[float | None] = []

        def _fake_collect(*, quota_mb: float | None = None) -> dict:
            seen_quota.append(quota_mb)
            return {
                "timestamp": 1735150000,
                "volumes": [
                    {
                        "app": "vaultwarden",
                        "node_id": "node1",
                        "bytes": 268435456,
                        "mb": 256.0,
                        "file_count": 120,
                        "truncated": False,
                        "mount_free_mb": 2048.0,
                        "mount_total_mb": 4096.0,
                        "mount_used_pct": 50.0,
                        "quota_mb": quota_mb or 200.0,
                        "quota_pct": 128.0,
                        "status": "over_quota",
                        "env": {"ADMIN_TOKEN": "should-never-leak"},
                        "api_token": "leak-me-not",
                    }
                ],
                "nodes_checked": ["node1"],
                "nodes_skipped": [{"node_id": "node2", "error": f"Bearer {self.token}"}],
                "warnings": [f"https://admin:hunter2@192.168.1.51/vol token={self.cfg.app_secret_key}"],
                "total_bytes": 268435456,
                "total_mb": 256.0,
            }

        self.ctrl.collect_app_volume_usage = _fake_collect  # type: ignore[attr-defined]
        code, data = self._req("/api/storage/volumes?quota_mb=200.5", token=self.token)
        self.assertEqual(code, 200, data)
        self.assertEqual(seen_quota, [200.5])
        self.assertTrue(data["supported"])
        self.assertEqual(len(data["volumes"]), 1)
        vol = data["volumes"][0]
        self.assertEqual(vol["app"], "vaultwarden")
        self.assertEqual(vol["status"], "over_quota")
        self.assertNotIn("env", vol)
        self.assertNotIn("api_token", vol)

        serialized = json.dumps(data)
        for secret in (self.token, self.cfg.app_secret_key, "hunter2", "should-never-leak", "leak-me-not"):
            self.assertNotIn(secret, serialized)

    # --- 2. GET /api/selftest & POST /api/selftest -----------------------------------------
    def test_selftest_auth_csrf_lockout_validation_and_409_conflict(self) -> None:
        # Unauthenticated GET & POST -> 401
        code, _ = self._req("/api/selftest")
        self.assertEqual(code, 401)
        code, _ = self._req("/api/selftest", body={"dry_run": True})
        self.assertEqual(code, 401)
        self.dash.rate_limiter.record_success("127.0.0.1")

        # Cross-origin POST -> 403
        code, _ = self._req(
            "/api/selftest",
            body={"dry_run": True},
            token=self.token,
            extra_headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(code, 403)

        # Lockout when dashboard_require_auth=False -> 403
        self.cfg.dashboard_require_auth = False
        code, data = self._req("/api/selftest", body={"dry_run": True}, token=self.token)
        self.assertEqual(code, 403, data)
        self.cfg.dashboard_require_auth = True

        # Input validation
        code, _ = self._req("/api/selftest", body={"dry_run": "false"}, token=self.token)
        self.assertEqual(code, 400)
        code, _ = self._req("/api/selftest", body={"node": "../bad"}, token=self.token)
        self.assertEqual(code, 400)
        code, _ = self._req("/api/selftest", body={"node": "ghost99"}, token=self.token)
        self.assertEqual(code, 404)

        # Concurrent run returns 409 Conflict without blocking
        started_evt = threading.Event()
        release_evt = threading.Event()
        captured_calls: list[dict] = []

        def _blocking_selftest(_ctrl: object, *, dry_run: bool, node: str | None, config_path: object) -> dict:
            captured_calls.append({"dry_run": dry_run, "node": node})
            started_evt.set()
            release_evt.wait(timeout=5.0)
            return {
                "ok": False,
                "counts": {"PASS": 1, "FAIL": 1, "SKIP": 1},
                "results": [
                    {"step": "Node answers", "status": "PASS", "node": "node1", "detail": "pinned TLS, 2 ms", "fix": ""},
                    {
                        "step": "Backups writable",
                        "status": "FAIL",
                        "node": "node1",
                        "detail": f"failed with Bearer {self.token}",
                        "fix": f"Run `pc sync --node node1` (secret={self.cfg.app_secret_key})",
                    },
                    {"step": "Job round trip", "status": "SKIP", "node": "node1", "detail": "Dry run", "fix": ""},
                ],
            }

        with mock.patch("phonecluster.selftest.run_selftest", side_effect=_blocking_selftest, create=True):
            # Default dry_run is True when omitted
            code1, d1 = self._req("/api/selftest", body={"node": "node1"}, token=self.token)
            self.assertEqual(code1, 202, d1)
            self.assertTrue(d1["running"])
            self.assertTrue(d1["dry_run"])
            self.assertEqual(d1["node"], "node1")
            self.assertTrue(started_evt.wait(timeout=3.0))

            # Second concurrent POST -> 409
            code2, d2 = self._req("/api/selftest", body={"dry_run": False}, token=self.token)
            self.assertEqual(code2, 409, d2)

            # GET while running returns running=True immediately
            code_g, dg = self._req("/api/selftest", token=self.token)
            self.assertEqual(code_g, 200)
            self.assertTrue(dg["running"])

            release_evt.set()
            done = self._wait_until_done("/api/selftest")

        self.assertEqual(captured_calls, [{"dry_run": True, "node": "node1"}])
        self.assertFalse(done["running"])
        self.assertFalse(done["ok"])
        self.assertEqual(done["passed"], 1)
        self.assertEqual(done["failed"], 1)
        self.assertEqual(done["skipped"], 1)
        self.assertEqual(len(done["steps"]), 3)
        self.assertIsNotNone(done["finished_at"])
        dumped = json.dumps(done)
        self.assertNotIn(self.token, dumped)
        self.assertNotIn(self.cfg.app_secret_key, dumped)

    def test_selftest_real_selftest_class_path_and_exception_handling(self) -> None:
        # Exercise the default SelfTest(ClusterOps(...)) path without monkeypatching run_selftest
        fake_report = {
            "ok": True,
            "dry_run": False,
            "counts": {"PASS": 2, "FAIL": 0, "SKIP": 0},
            "results": [
                {"step": "Node answers", "status": "PASS", "node": "node1", "detail": "ok", "fix": ""},
                {"step": "Backups writable", "status": "PASS", "node": "master", "detail": "ok", "fix": ""},
            ],
        }
        with mock.patch("phonecluster.selftest.SelfTest.run", return_value=fake_report):
            code, start = self._req("/api/selftest", body={"dry_run": False}, token=self.token)
            self.assertEqual(code, 202, start)
            self.assertFalse(start["dry_run"])
            done = self._wait_until_done("/api/selftest")
        self.assertTrue(done["ok"])
        self.assertEqual(done["passed"], 2)
        self.assertEqual(done["failed"], 0)

        # Exception inside runner records redacted error and unlocks slot
        with mock.patch(
            "phonecluster.selftest.run_selftest",
            side_effect=RuntimeError(f"boom Bearer {self.token}"),
            create=True,
        ):
            code, _ = self._req("/api/selftest", body={"dry_run": True}, token=self.token)
            self.assertEqual(code, 202)
            done = self._wait_until_done("/api/selftest")
        self.assertFalse(done["running"])
        self.assertFalse(done["ok"])
        self.assertIn("boom", done["error"])
        self.assertNotIn(self.token, done["error"])

    # --- 3. GET /api/sensors ---------------------------------------------------------------
    def test_sensors_endpoint_auth_validation_and_strict_redaction(self) -> None:
        code, _ = self._req("/api/sensors")
        self.assertEqual(code, 401)
        self.dash.rate_limiter.record_success("127.0.0.1")

        code, _ = self._req("/api/sensors?node_id=../bad", token=self.token)
        self.assertEqual(code, 400)
        code, _ = self._req("/api/sensors?node_id=unknown99", token=self.token)
        self.assertEqual(code, 404)

        # Configure camera + imu bridges with sensitive options & simulate live running OLED service
        self.ctrl.phone_sensors.configure_bridge(
            "node1",
            "camera",
            target_url="rtsp://192.168.1.50:8555/stream/secret-path?token=leaked-query",
            enabled=True,
            options={"mode": "rtsp", "source": "auto", "fps": 12, "resolution": "640x480"},
        )
        self.ctrl.phone_sensors.configure_bridge(
            "node1",
            "imu",
            target_url="http://192.168.1.50:8099/api/imu?api_key=leaked-imu",
            enabled=True,
            options={"source": "synthetic", "sample_rate_hz": 50, "token_env": "MY_SECRET_IMU_TOKEN"},
        )
        # Inject secret into runtime last_error to verify redaction
        with self.ctrl.phone_sensors._lock:
            self.ctrl.phone_sensors._runtime_state[("node1", "camera")] = {
                "state": "running",
                "updated_at": 1735150000,
                "last_error": f"https://u:p@192.168.1.50:8555 err token={self.token}",
            }
        self.dash.latest_live = {
            "summary": {
                "nodes": [
                    {
                        "id": "node1",
                        "online": True,
                        "health": {
                            "managed_services": [{"name": "pc-sensor-oled", "status": "running"}],
                        },
                    }
                ]
            }
        }

        code, data = self._req("/api/sensors?node_id=node1", token=self.token)
        self.assertEqual(code, 200, data)
        self.assertEqual(data["kinds"], ["camera", "imu", "oled"])
        self.assertEqual(len(data["nodes"]), 1)
        n1 = data["nodes"][0]
        self.assertEqual(n1["node_id"], "node1")
        self.assertTrue(n1["online"])

        cam = n1["sensors"]["camera"]
        self.assertTrue(cam["running"])
        self.assertEqual(cam["target"], "rtsp://192.168.1.50:8555")
        self.assertEqual(cam["target_host"], "192.168.1.50")
        self.assertEqual(cam["target_port"], 8555)

        imu = n1["sensors"]["imu"]
        self.assertEqual(imu["target"], "http://192.168.1.50:8099")
        self.assertNotIn("token_env", imu["options"])

        oled = n1["sensors"]["oled"]
        self.assertTrue(oled["running"])

        dumped = json.dumps(data)
        for forbidden in (
            "secret-path",
            "leaked-query",
            "leaked-imu",
            "MY_SECRET_IMU_TOKEN",
            "token_env",
            "scripts_dir",
            self.token,
            "u:p@",
        ):
            self.assertNotIn(forbidden, dumped)

    # --- 4. GET /api/bench & POST /api/bench -----------------------------------------------
    def test_bench_auth_csrf_lockout_validation_409_and_all_three_modes(self) -> None:
        code, _ = self._req("/api/bench")
        self.assertEqual(code, 401)
        code, _ = self._req("/api/bench", body={"mode": "cpu"})
        self.assertEqual(code, 401)
        self.dash.rate_limiter.record_success("127.0.0.1")

        # Cross-origin POST -> 403
        code, _ = self._req(
            "/api/bench",
            body={"mode": "cpu"},
            token=self.token,
            extra_headers={"Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(code, 403)

        # Lockout when dashboard_require_auth=False -> 403
        self.cfg.dashboard_require_auth = False
        code, _ = self._req("/api/bench", body={"mode": "cpu"}, token=self.token)
        self.assertEqual(code, 403)
        self.cfg.dashboard_require_auth = True

        # Reject unsafe/unknown modes (NEVER soak or flash_io via HTTP!)
        for bad_mode in ("soak", "thermal_soak", "flash_io", "", 123):
            code, _ = self._req("/api/bench", body={"mode": bad_mode}, token=self.token)
            self.assertEqual(code, 400, f"Expected 400 for mode={bad_mode!r}")
        code, _ = self._req("/api/bench", body={"mode": "ping", "node": "../bad"}, token=self.token)
        self.assertEqual(code, 400)
        code, _ = self._req("/api/bench", body={"mode": "ping", "node": "ghost99"}, token=self.token)
        self.assertEqual(code, 404)

        # 409 Conflict while running + CPU mode
        started_evt = threading.Event()
        release_evt = threading.Event()

        def _fake_cpu(duration_sec: float = 0.5, *, workers: int = 1) -> dict:
            started_evt.set()
            release_evt.wait(timeout=5.0)
            return {
                "ok": True,
                "workers": workers,
                "cpu_count": 4,
                "duration_sec": duration_sec,
                "ops": 5000,
                "ops_per_sec": 10000.0,
                "mb_per_sec": 40.0,
                "score": 100.0,
            }

        with mock.patch("phonecluster.bench.run_cpu_bench", side_effect=_fake_cpu):
            code1, b1 = self._req("/api/bench", body={"mode": "cpu"}, token=self.token)
            self.assertEqual(code1, 202, b1)
            self.assertTrue(b1["running"])
            self.assertTrue(started_evt.wait(timeout=3.0))

            code2, _ = self._req("/api/bench", body={"mode": "ping"}, token=self.token)
            self.assertEqual(code2, 409)

            release_evt.set()
            done_cpu = self._wait_until_done("/api/bench")
        self.assertTrue(done_cpu["ok"])
        self.assertEqual(done_cpu["mode"], "cpu")
        self.assertEqual(done_cpu["results"]["kind"], "cpu")
        self.assertEqual(done_cpu["results"]["cpu"]["score"], 100.0)

        # Ping mode with redacted offline error
        def _fake_health(node: NodeConfig) -> NodeSnapshot:
            if node.id == "node1":
                return NodeSnapshot(node=node, online=True, latency_ms=2.5, health={})
            return NodeSnapshot(node=node, online=False, error=f"timeout Bearer {self.token}", health={})

        with mock.patch.object(self.ctrl, "check_node_health", side_effect=_fake_health):
            code, _ = self._req("/api/bench", body={"mode": "ping"}, token=self.token)
            self.assertEqual(code, 202)
            done_ping = self._wait_until_done("/api/bench")
        self.assertTrue(done_ping["ok"])
        self.assertEqual(done_ping["results"]["kind"], "ping")
        self.assertNotIn(self.token, json.dumps(done_ping))

        # USB vs Wi-Fi mode
        fake_tr = {
            "ok": True,
            "node_id": "node1",
            "planes": {
                "usb": {"configured": True, "available": True, "avg_ms": 1.2, "p95_ms": 1.5, "loss_pct": 0.0, "last_error": ""},
                "wifi": {"configured": True, "available": True, "avg_ms": 6.0, "p95_ms": 8.0, "loss_pct": 0.0, "last_error": f"secret={self.cfg.app_secret_key}"},
            },
            "comparison": {"faster_plane": "usb", "latency_delta_ms": 4.8, "usb_speedup_vs_wifi": 5.0},
        }
        with mock.patch("phonecluster.bench.run_transport_bench", return_value=fake_tr):
            code, _ = self._req("/api/bench", body={"mode": "usb_vs_wifi", "node": "node1"}, token=self.token)
            self.assertEqual(code, 202)
            done_tr = self._wait_until_done("/api/bench")
        self.assertTrue(done_tr["ok"])
        self.assertEqual(done_tr["results"]["kind"], "usb_vs_wifi")
        self.assertIn("USB 5.0x faster", done_tr["results"]["rows"][0]["value"])
        self.assertNotIn(self.cfg.app_secret_key, json.dumps(done_tr))


class TestOpsDashboardFrontendAndSyntaxContracts(unittest.TestCase):
    def test_required_ops_dom_ids_and_all_js_id_refs_exist(self) -> None:
        html = DASHBOARD_HTML
        script = _extract_dashboard_script()
        for dom_id in (
            "ops-volumes-card",
            "ops-volumes-list",
            "btn-volumes-refresh",
            "ops-selftest-card",
            "btn-selftest-dry",
            "btn-selftest-full",
            "ops-selftest-results",
            "ops-sensors-list",
            "btn-bench-run",
            "ops-bench-results",
        ):
            self.assertIn(f'id="{dom_id}"', html, f"Missing required DOM id: {dom_id}")

        ids = set(re.findall(r'id=["\']([a-zA-Z0-9_-]+)["\']', html))
        refs = set(re.findall(r"getElementById\('([a-zA-Z0-9_-]+)'\)", script))
        self.assertEqual(sorted(refs - ids), [], "JS references undefined DOM IDs")

    def test_js_lexer_balanced_syntax_and_zero_duplicate_top_level_decls(self) -> None:
        script = _extract_dashboard_script()
        tokens = _tokenize_js(script)

        stack: list[tuple[str, int]] = []
        pairs = {"{": "}", "(": ")", "[": "]"}
        close_to_open = {v: k for k, v in pairs.items()}
        for kind, val, ln in tokens:
            if kind != "punct":
                continue
            if val in pairs:
                stack.append((val, ln))
            elif val in close_to_open:
                self.assertTrue(stack and stack[-1][0] == close_to_open[val], f"Unmatched {val} at script line {ln}")
                stack.pop()
        self.assertEqual(stack, [], f"Unclosed delimiters: {stack}")

        non_comment = [(k, v, ln) for k, v, ln in tokens if k != "comment"]
        depth = 0
        paren_depth = 0
        top_decls: dict[str, tuple[str, int]] = {}
        dups: list[tuple[str, tuple[str, int], tuple[str, int]]] = []
        for idx, (kind, val, ln) in enumerate(non_comment):
            if kind == "punct":
                if val == "{":
                    depth += 1
                elif val == "}":
                    depth -= 1
                elif val == "(":
                    paren_depth += 1
                elif val == ")":
                    paren_depth -= 1
            elif depth == 0 and paren_depth == 0 and kind == "ident" and val in ("let", "const", "function", "var", "class"):
                nxt = non_comment[idx + 1] if idx + 1 < len(non_comment) else None
                if nxt and nxt[0] == "ident":
                    ident = nxt[1]
                    if ident in top_decls:
                        dups.append((ident, top_decls[ident], (val, ln)))
                    else:
                        top_decls[ident] = (val, ln)
        self.assertEqual(dups, [], f"Duplicate top-level declarations: {dups}")

    def test_zero_inner_html_in_ops_renderers_and_after_usbh_el(self) -> None:
        script = _extract_dashboard_script()
        pos = script.find("function _usbhEl(")
        self.assertGreater(pos, 0)
        for line in script[pos:].splitlines():
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            self.assertNotIn("innerHTML", line, f"innerHTML regression after _usbhEl: {stripped}")

        for fn_name in (
            "renderAppVolumes",
            "loadAppVolumes",
            "renderSelfTestResults",
            "loadSelfTestStatus",
            "startSelfTestUi",
            "renderSensorsList",
            "loadSensorsStatus",
            "renderBenchResults",
            "loadBenchStatus",
            "startBenchUi",
        ):
            m = re.search(rf"(?:async )?function {fn_name}\([^\n]*\n[\s\S]*?\n\}}", script)
            self.assertIsNotNone(m, f"Missing JS function: {fn_name}")
            self.assertNotIn("innerHTML", m.group(0), f"innerHTML forbidden in {fn_name}")

    def test_async_fetches_guarded_and_copy_text_wired(self) -> None:
        script = _extract_dashboard_script()
        for fn_name in (
            "loadAppVolumes",
            "loadSelfTestStatus",
            "startSelfTestUi",
            "loadSensorsStatus",
            "loadBenchStatus",
            "startBenchUi",
        ):
            m = re.search(rf"async function {fn_name}\([^\n]*\n[\s\S]*?\n\}}", script)
            self.assertIsNotNone(m, fn_name)
            self.assertIn("appRequestGuard()", m.group(0), f"{fn_name} missing appRequestGuard()")

        st_render = re.search(r"function renderSelfTestResults\([^\n]*\n[\s\S]*?\n\}", script)
        self.assertIsNotNone(st_render)
        self.assertIn("copyText(", st_render.group(0))

    def test_scrub_sensitive_dom_and_command_palette_entries(self) -> None:
        script = _extract_dashboard_script()
        scrub = re.search(r"function scrubSensitiveDom\([^\n]*\n[\s\S]*?\n\}", script)
        self.assertIsNotNone(scrub)
        body = scrub.group(0)
        for needle in (
            "_selftestPollTimer",
            "_benchPollTimer",
            "ops-volumes-list",
            "ops-selftest-results",
            "ops-sensors-list",
            "ops-bench-results",
        ):
            self.assertIn(needle, body, f"scrubSensitiveDom missing {needle}")

        idx_fn = re.search(r"function _buildSearchIndex\([^\n]*\n[\s\S]*?\n\}", script)
        self.assertIsNotNone(idx_fn)
        idx_body = idx_fn.group(0)
        for label in ("App storage & volumes", "Cluster self-test", "Hardware sensors", "Benchmark"):
            self.assertIn(label, idx_body, f"_buildSearchIndex missing {label}")

    def test_check_dashboard_actions_vm_extractors_and_py39_ast(self) -> None:
        html = DASHBOARD_HTML
        for name in ("formatJobOutput", "runParallelMap", "downloadLastMapJson", "workloadAction"):
            m = re.search(rf"^(?:async )?function {name}\([^\n]*\n[\s\S]*?^\}}", html, re.M)
            self.assertIsNotNone(m, f"VM extractor failed for {name}")

        for rel in ("phonecluster/dashboard.py", "tests/check_dashboard_controls.py", "tests/test_ops_dashboard_ui.py"):
            src = (REPO_ROOT / rel).read_text(encoding="utf-8")
            ast.parse(src, filename=rel, feature_version=(3, 9))


if __name__ == "__main__":
    unittest.main()
