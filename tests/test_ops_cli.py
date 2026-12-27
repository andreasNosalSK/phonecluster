"""Offline-safe unit tests for Wave 1 Ops & CLI modules:
- phonecluster.log_stream
- phonecluster.power
- phonecluster.ssh_helper
- phonecluster.bench
- phonecluster.backup_verify
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from phonecluster import cli
from phonecluster.backup_verify import (
    sync_backups_offsite,
    verify_backup_archive,
    verify_vault_backups,
)
from phonecluster.bench import (
    BENCH_HISTORY_LIMIT,
    MAX_FLASH_BENCH_KB,
    format_bench_markdown,
    load_bench_summary,
    parse_duration_sec,
    run_cpu_bench,
    run_flash_io_bench,
    run_thermal_soak,
    run_transport_bench,
    save_bench_summary,
)
from phonecluster.config import (
    ClusterConfig,
    NodeConfig,
    SafetyConfig,
    TransportConfig,
    create_default_config,
    save_config,
)
from phonecluster.log_stream import (
    ClusterLogStream,
    SSEClientLimiter,
    classify_log_level,
    format_log_line,
    redact_log_line,
    stream_sse_response,
)
from phonecluster.power import (
    PowerTracker,
    estimate_cluster_power,
    extract_node_power,
    fetch_smart_plug_watts,
    parse_smart_plug_watts,
    validate_smart_plug_url,
)
from phonecluster.ssh_helper import (
    build_ssh_command,
    render_ssh_config,
    validate_chroot_dir,
    validate_ssh_alias,
    validate_ssh_host,
    validate_ssh_port,
    validate_ssh_user,
    validate_via_master,
    write_ssh_config,
)
from phonecluster.state_vault import encrypt_vault_bytes, sha256_bytes, sha256_file
from phonecluster.transport import TransportManager


class _FakeSSEHandler:
    """Minimal HTTP handler stub capturing status, headers, and streamed SSE chunks."""

    def __init__(self, *, fail_after_writes: int | None = None, fail_exc: type[Exception] = BrokenPipeError) -> None:
        self.status: int | None = None
        self.headers_sent: dict[str, str] = {}
        self.ended = False
        self._response_sent = False
        self._writes = 0
        self._fail_after = fail_after_writes
        self._fail_exc = fail_exc
        self.chunks: list[bytes] = []
        self.wfile = self

    def send_response(self, code: int) -> None:
        self.status = int(code)

    def send_header(self, key: str, value: str) -> None:
        self.headers_sent[key] = value

    def end_headers(self) -> None:
        self.ended = True

    def write(self, data: bytes) -> int:
        self._writes += 1
        if self._fail_after is not None and self._writes > self._fail_after:
            raise self._fail_exc("client disconnected")
        self.chunks.append(bytes(data))
        return len(data)

    def flush(self) -> None:
        return None

    @property
    def body_text(self) -> str:
        return b"".join(self.chunks).decode("utf-8", errors="replace")


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._buf = io.BytesIO(body)
        self.status = status

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *args: Any) -> None:
        self._buf.close()


class _FakeOpener:
    def __init__(self, body_obj: Any, status: int = 200) -> None:
        self.body_bytes = json.dumps(body_obj).encode("utf-8")
        self.status = status
        self.last_request: Any = None

    def open(self, req: Any, timeout: float = 3.0) -> _FakeHTTPResponse:
        self.last_request = req
        return _FakeHTTPResponse(self.body_bytes, status=self.status)


def _make_dual_plane_controller() -> Any:
    master = NodeConfig(
        id="master",
        host="192.168.1.10",
        role="master",
        ssh_port=22,
        ssh_user="pi",
        tier=2,
    )
    w1 = NodeConfig(
        id="worker1",
        host="10.77.1.2",
        role="worker",
        worker_port=8765,
        ssh_port=8022,
        ssh_user="u0_a101",
        tier=2,
        usb_host="10.77.1.2",
        wifi_host="192.168.1.201",
        usb_ssh_port=8022,
        chroot_path="/data/local/linux/debian13",
        tags=["usb-mode:rndis"],
    )
    w2 = NodeConfig(
        id="worker2",
        host="192.168.1.202",
        role="worker",
        worker_port=8765,
        ssh_port=8022,
        ssh_user="phone",
        tier=1,
    )
    cfg = ClusterConfig(
        cluster_name="test-cluster",
        auth_token="test-token-1234567890",
        nodes=[master, w1, w2],
        safety=SafetyConfig(),
        transport=TransportConfig(mode="dual_plane", auto_failover=True),
    )
    ctrl = SimpleNamespace(
        config=cfg,
        config_lock=threading.RLock(),
        _headers_for=lambda node, method, path: {},
    )
    ctrl.transport = TransportManager(ctrl)
    return ctrl


# ===========================================================================
# 1. ClusterLogStream & SSE Tests
# ===========================================================================


class TestLogStream(unittest.TestCase):
    def test_merge_sort_filter_dedup_and_redaction(self) -> None:
        catalog_profiles = {
            "homestack": {
                "name": "homestack",
                "type": "stack",
                "services": [{"app": "pihole"}, {"app": "caddy"}],
            },
            "pihole": {"name": "pihole", "type": "app"},
            "caddy": {"name": "caddy", "type": "app"},
            "jellyfin": {"name": "jellyfin", "type": "app"},
        }
        fake_catalog = SimpleNamespace(get_profile=lambda name: catalog_profiles[name])
        deployed = [
            {"node_id": "worker1", "name": "pihole"},
            {"node_id": "worker2", "name": "caddy"},
            {"node_id": "worker2", "name": "jellyfin"},
        ]

        poll_round = {"n": 0}

        def fake_fetch(app_name: str, *, node_id: str, tail: int = 100) -> dict[str, Any]:
            r = poll_round["n"]
            if app_name == "pihole" and node_id == "worker1":
                lines = [
                    "2026-12-06T10:00:02Z INFO auth header Authorization: Bearer supersecret_tok_999",
                    "2026-12-06T10:00:05Z ERROR failed db connect postgres://admin:hunter2@10.0.0.9:5432/app",
                ]
                if r >= 1:
                    lines.append("2026-12-06T10:00:07Z WARN retry token=abc12345 password=my_pw secret=topsec")
                return {"ok": True, "logs": "\n".join(lines)}
            if app_name == "caddy" and node_id == "worker2":
                return {
                    "ok": True,
                    "logs": "\n".join(
                        [
                            "2026-12-06T10:00:01Z DEBUG proxy startup",
                            "2026-12-06T10:00:04Z WARN upstream slow",
                        ]
                    ),
                }
            return {"ok": True, "logs": "2026-12-06T10:00:03Z INFO jellyfin ready"}

        fake_apps = SimpleNamespace(
            catalog=fake_catalog,
            list_deployed=lambda node_ids=None: [
                d for d in deployed if node_ids is None or d["node_id"] in node_ids
            ],
            get_logs=fake_fetch,
        )
        ctrl = SimpleNamespace(apps=fake_apps)
        stream = ClusterLogStream(ctrl, maxlen=50)

        snap = stream.snapshot(stack="homestack")
        self.assertEqual(len(snap), 4)
        # Verify strict chronological sort across worker1 & worker2
        self.assertEqual([e["app"] for e in snap], ["caddy", "pihole", "caddy", "pihole"])
        self.assertNotIn("jellyfin", [e["app"] for e in snap])

        # Verify secret redaction
        joined = "\n".join(e["message"] for e in snap)
        self.assertNotIn("supersecret_tok_999", joined)
        self.assertNotIn("hunter2", joined)
        self.assertIn("Bearer [REDACTED]", joined)
        self.assertIn("postgres://[REDACTED]@10.0.0.9:5432/app", joined)

        # Level filter (warn includes warn + error)
        warn_only = stream.snapshot(stack="homestack", level="warn", poll=False)
        self.assertEqual([e["level"] for e in warn_only], ["warn", "error"])
        err_only = stream.snapshot(stack="homestack", level="error", poll=False)
        self.assertEqual(len(err_only), 1)
        self.assertEqual(err_only[0]["node_id"], "worker1")

        # Node filter
        w2_only = stream.snapshot(node_id="worker2", poll=False)
        self.assertTrue(all(e["node_id"] == "worker2" for e in w2_only))

        # Dedup on repeat poll: no duplicates when unchanged, 1 new redacted line when appended
        dup_check = stream.poll_once(stack="homestack")
        self.assertEqual(dup_check, [])
        poll_round["n"] = 1
        new_lines = stream.poll_once(stack="homestack")
        self.assertEqual(len(new_lines), 1)
        msg = new_lines[0]["message"]
        self.assertNotIn("abc12345", msg)
        self.assertNotIn("my_pw", msg)
        self.assertNotIn("topsec", msg)
        self.assertIn("token=[REDACTED]", msg)
        self.assertIn("password=[REDACTED]", msg)
        self.assertIn("secret=[REDACTED]", msg)
        self.assertIn("[worker1/pihole]", format_log_line(new_lines[0]))

    def test_ring_buffer_bound_and_redact_helpers(self) -> None:
        self.assertEqual(classify_log_level("[ERR] disk full"), "error")
        self.assertEqual(classify_log_level("WARNING: high temp"), "warn")
        self.assertEqual(classify_log_level("debug trace ok"), "debug")
        self.assertEqual(classify_log_level("normal message"), "info")
        self.assertEqual(
            redact_log_line('{"api_key": "k_live_999", "url": "https://u:p@192.168.1.5/x"}'),
            '{"api_key": "[REDACTED]", "url": "https://[REDACTED]@192.168.1.5/x"}',
        )

        lines = [f"2026-12-06T10:00:{i:02d}Z INFO line {i}" for i in range(15)]
        stream = ClusterLogStream(
            list_fn=lambda **kw: [{"node_id": "w1", "name": "app1"}],
            fetch_fn=lambda app, node_id, tail: {"ok": True, "logs": "\n".join(lines)},
            maxlen=5,
        )
        out = stream.snapshot()
        self.assertEqual(len(out), 5)
        self.assertTrue(out[-1]["message"].endswith("line 14"))

        # Verify service_logs fallback (matches real AppManager.service_logs signature)
        apps_svc_logs = SimpleNamespace(
            list_deployed=lambda **kw: [{"node_id": "w1", "name": "pihole"}],
            service_logs=lambda app_name, *, node_id=None, tail=200: {
                "ok": True,
                "logs": "2026-12-06T10:00:00Z INFO first\n2026-12-06T10:00:01Z INFO first",
            },
        )
        s_fb = ClusterLogStream(SimpleNamespace(apps=apps_svc_logs))
        out_fb = s_fb.snapshot()
        self.assertEqual(len(out_fb), 2)

    def test_sse_max_4_cap_stop_event_and_broken_pipe_cleanup(self) -> None:
        stream = ClusterLogStream(
            list_fn=lambda **kw: [{"node_id": "w1", "name": "pihole"}],
            fetch_fn=lambda app, node_id, tail: {"ok": True, "logs": "2026-12-06T10:00:00Z INFO hello"},
        )
        limiter = SSEClientLimiter(max_clients=4)
        stop_evt = threading.Event()
        handlers = [_FakeSSEHandler() for _ in range(4)]
        threads: list[threading.Thread] = []

        for h in handlers:
            t = threading.Thread(
                target=stream_sse_response,
                args=(h, stream),
                kwargs={"stop_event": stop_evt, "limiter": limiter, "poll_interval": 0.02},
            )
            t.start()
            threads.append(t)

        # Wait briefly until all 4 clients hold slots
        deadline = time.monotonic() + 20.0
        while limiter.active_count < 4 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(limiter.active_count, 4)

        # 5th client must be rejected immediately with HTTP 429 JSON
        fifth = _FakeSSEHandler()
        started = stream_sse_response(fifth, stream, stop_event=stop_evt, limiter=limiter, poll_interval=0.2)
        self.assertFalse(started)
        self.assertEqual(fifth.status, 429)
        self.assertIn("max_clients", fifth.body_text)

        # A connected viewer has a slot before its first line is sent, so wait for that too
        while not all("event: log" in h.body_text for h in handlers) and time.monotonic() < deadline + 3.0:
            time.sleep(0.01)

        # Setting stop_event exits all 4 SSE threads immediately (no hang)
        t0 = time.monotonic()
        stop_evt.set()
        for t in threads:
            t.join(timeout=20.0)
            self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - t0, 15)
        self.assertEqual(limiter.active_count, 0)
        self.assertIn("event: log", handlers[0].body_text)

        # BrokenPipeError cleans up limiter slot cleanly
        broken_h = _FakeSSEHandler(fail_after_writes=1, fail_exc=BrokenPipeError)
        live_stop = threading.Event()
        ok = stream_sse_response(broken_h, stream, stop_event=live_stop, limiter=limiter, poll_interval=0.1)
        self.assertTrue(ok)
        self.assertEqual(limiter.active_count, 0)

    def test_iter_follow_immediate_stop(self) -> None:
        stream = ClusterLogStream(
            list_fn=lambda **kw: [{"node_id": "w1", "name": "pihole"}],
            fetch_fn=lambda app, node_id, tail: {"ok": True, "logs": "2026-12-06T10:00:00Z INFO tick"},
        )
        stop_evt = threading.Event()
        seen: list[dict[str, Any]] = []
        for entry in stream.iter_follow(stop_event=stop_evt, poll_interval=5.0):
            seen.append(entry)
            stop_evt.set()
        self.assertEqual(len(seen), 1)


# ===========================================================================
# 2. Power Telemetry & Smart-Plug SSRF Guard Tests
# ===========================================================================


class TestPowerTelemetry(unittest.TestCase):
    def test_extract_node_power_sign_normalization_and_fallback(self) -> None:
        # Charging positive current: 4100 mV * 500 mA = 2.05 W
        p_pos = extract_node_power(
            "worker1",
            {
                "battery_pct": 80,
                "battery_details": {
                    "voltage_mv": 4100,
                    "current_ma": 500,
                    "status": "Charging",
                    "temp_c": 34.5,
                },
            },
        )
        self.assertTrue(p_pos["available"])
        self.assertEqual(p_pos["watts"], 2.05)
        self.assertEqual(p_pos["status"], "CHARGING")

        # Discharging negative current: 3800 mV * -400 mA = 1.52 W (abs normalized)
        p_neg = extract_node_power(
            "worker2",
            {
                "battery_pct": 65,
                "battery_details": {
                    "voltage_mv": 3800,
                    "current_ma": -400,
                    "status": "Discharging",
                },
            },
        )
        self.assertTrue(p_neg["available"])
        self.assertEqual(p_neg["watts"], 1.52)

        # Non-battery x86 / Termux fallback
        p_x86 = extract_node_power("master", {"cpu_pct": 12.0, "ram_used_mb": 512})
        self.assertFalse(p_x86["available"])
        self.assertIsNone(p_x86["watts"])
        self.assertEqual(p_x86["status"], "unavailable")

    def test_smart_plug_parsers(self) -> None:
        # Shelly Gen1 /status
        self.assertEqual(parse_smart_plug_watts("shelly", {"meters": [{"power": 11.45}]}), 11.45)
        # Shelly Gen2+ /rpc/Switch.GetStatus?id=0
        self.assertEqual(parse_smart_plug_watts("shelly", {"id": 0, "apower": 9.876}), 9.876)
        # Tasmota /cm?cmnd=Status%208
        self.assertEqual(
            parse_smart_plug_watts("tasmota", {"StatusSNS": {"ENERGY": {"Power": 14.2}}}),
            14.2,
        )
        # Home Assistant /api/states/<entity>
        self.assertEqual(
            parse_smart_plug_watts("home_assistant", {"entity_id": "sensor.cluster_w", "state": "16.5"}),
            16.5,
        )
        self.assertIsNone(
            parse_smart_plug_watts("home_assistant", {"entity_id": "sensor.cluster_w", "state": "unavailable"})
        )

    def test_smart_plug_ssrf_guard(self) -> None:
        # Allowed RFC1918 LAN targets
        self.assertEqual(
            validate_smart_plug_url("http://192.168.1.50/rpc/Switch.GetStatus?id=0", resolve_dns=False),
            "http://192.168.1.50/rpc/Switch.GetStatus?id=0",
        )
        self.assertEqual(
            validate_smart_plug_url("http://10.0.0.12/status", resolve_dns=False),
            "http://10.0.0.12/status",
        )

        # Blocked SSRF / metadata / non-HTTP / userinfo / public / loopback targets
        blocked = [
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]/status",
            "http://[::ffff:169.254.169.254]/latest",
            "file:///etc/passwd",
            "ftp://192.168.1.50/status",
            "http://admin:secret@192.168.1.50/status",
            "http://8.8.8.8/status",
            "http://224.0.0.1/status",
            "http://0.0.0.0/status",
            "http://127.0.0.1:8123/api/states/sensor.power",
            "http://localhost:8123/api/states/sensor.power",
        ]
        for bad_url in blocked:
            with self.assertRaises(ValueError, msg=f"Should have blocked {bad_url}"):
                validate_smart_plug_url(bad_url, resolve_dns=False)

        # Loopback explicitly permitted when allow_loopback=True (for testing)
        self.assertEqual(
            validate_smart_plug_url(
                "http://127.0.0.1:8123/api/states/sensor.power",
                allow_loopback=True,
                resolve_dns=False,
            ),
            "http://127.0.0.1:8123/api/states/sensor.power",
        )

    def test_fetch_smart_plug_ha_token_never_leaked(self) -> None:
        env_key = "PC_TEST_HA_TOKEN_OPS_CLI"
        os.environ[env_key] = "ha_super_secret_bearer_999"
        try:
            opener = _FakeOpener({"state": "12.5"})
            res = fetch_smart_plug_watts(
                {
                    "type": "home_assistant",
                    "url": "http://192.168.1.25:8123",
                    "entity_id": "sensor.cluster_watts",
                    "token_env": env_key,
                },
                opener=opener,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["watts"], 12.5)
            self.assertEqual(opener.last_request.get_header("Authorization"), "Bearer ha_super_secret_bearer_999")
            self.assertNotIn("ha_super_secret_bearer_999", json.dumps(res))
        finally:
            os.environ.pop(env_key, None)

    def test_power_tracker_wh_per_day_cost_and_watts_per_service(self) -> None:
        tracker = PowerTracker(maxlen=10, kwh_rate=0.25)
        snaps = [
            {
                "node_id": "worker1",
                "online": True,
                "health": {"battery_pct": 80, "battery_details": {"voltage_mv": 4000, "current_ma": 1000}},
            },
            {
                "node_id": "worker2",
                "online": True,
                "health": {"battery_pct": 70, "battery_details": {"voltage_mv": 4000, "current_ma": -500}},
            },
            {"node_id": "master", "online": True, "health": {}},
        ]
        svcs = {"worker1": ["pihole", "caddy"], "worker2": ["jellyfin"]}
        r1 = tracker.sample(snaps, active_services_by_node=svcs, now=1000.0)
        # 4.0 W + 2.0 W = 6.0 W
        self.assertEqual(r1["total_watts"], 6.0)
        self.assertEqual(r1["wh_per_day"], 144.0)
        self.assertEqual(r1["kwh_per_day"], 0.144)
        self.assertEqual(r1["kwh_per_month"], 4.32)
        self.assertEqual(r1["estimated_monthly_cost"], 1.08)
        self.assertEqual(r1["watts_per_service"]["pihole"]["estimated_watts"], 2.0)
        self.assertEqual(r1["watts_per_service"]["jellyfin"]["estimated_watts"], 2.0)
        self.assertEqual(r1["avg_watts_per_service"], 2.0)

        # Second sample 1h later at 10W via smart plug -> avg 8W -> 192 Wh/day
        r2 = tracker.sample(snaps, smart_plug_watts=10.0, active_services_by_node=svcs, now=4600.0)
        self.assertEqual(r2["measurement_source"], "smart_plug")
        self.assertEqual(r2["wh_per_day"], 192.0)

        # Convenience entry point
        fake_ctrl = SimpleNamespace(
            poll_health=lambda: snaps,
            apps=SimpleNamespace(list_deployed=lambda: [{"node_id": "worker1", "name": "pihole", "status": "running"}]),
        )
        est = estimate_cluster_power(fake_ctrl, kwh_rate=0.20)
        self.assertEqual(est["total_watts"], 6.0)
        self.assertIn("pihole", est["watts_per_service"])

        # Reject non-tmpfs cache path (MicroSD protection)
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                PowerTracker(runtime_cache_path=Path(td) / "power.json")


# ===========================================================================
# 3. SSH Helper & Chroot Tests
# ===========================================================================


class TestSSHHelper(unittest.TestCase):
    def test_usb_vs_wifi_failover_and_via_master_no_self_jump(self) -> None:
        ctrl = _make_dual_plane_controller()

        # Default active control plane for dual-plane worker1 is USB (10.77.1.2)
        cmd_usb = build_ssh_command(ctrl, "worker1")
        self.assertIn("u0_a101@10.77.1.2", cmd_usb)
        self.assertIn("8022", cmd_usb)
        self.assertNotIn("-J", cmd_usb)

        # Failover worker1 to Wi-Fi -> control_ssh_endpoint resolves 192.168.1.201
        ctrl.transport.force_failover("worker1", "wifi")
        cmd_wifi = build_ssh_command(ctrl, "worker1")
        self.assertIn("u0_a101@192.168.1.201", cmd_wifi)

        # Explicit --via-master emits -J for workers, NEVER for master (no self-jump loop)
        cmd_jump = build_ssh_command(ctrl, "worker1", via_master="pi@192.168.1.10")
        self.assertIn("-J", cmd_jump)
        self.assertIn("pi@192.168.1.10", cmd_jump)

        cmd_master = build_ssh_command(ctrl, "master", via_master="pi@192.168.1.10")
        self.assertNotIn("-J", cmd_master)

        # Rendered SSH config has ProxyJump ONLY when via_master is given and NEVER on master
        cfg_direct = render_ssh_config(ctrl)
        self.assertNotIn("ProxyJump", cfg_direct)
        self.assertIn("Host pc-worker1", cfg_direct)
        self.assertIn("HostName 192.168.1.201", cfg_direct)

        cfg_via = render_ssh_config(ctrl, via_master="pi@192.168.1.10:22")
        self.assertIn("ProxyJump pi@192.168.1.10:22", cfg_via)
        master_block = cfg_via.split("Host pc-master", 1)[1].split("Host ", 1)[0]
        self.assertNotIn("ProxyJump", master_block)

    def test_chroot_pty_and_no_sudo(self) -> None:
        ctrl = _make_dual_plane_controller()
        cmd = build_ssh_command(ctrl, "worker1", chroot=True)
        self.assertIn("-t", cmd)
        remote = cmd[-1]
        self.assertIn("/data/local/linux/debian13", remote)
        self.assertNotIn("sudo", remote)
        self.assertIn("chroot", remote)

    def test_the_ssh_config_command_says_what_it_wrote(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            save_config(create_default_config(master_host="192.0.2.10", worker_hosts=["192.0.2.11"]), Path(tmp) / "cluster.json")
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"HOME": tmp}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["--config", str(Path(tmp) / "cluster.json"), "ssh", "--write-ssh-config"]), 0)
            self.assertRegex(out.getvalue(), r"Wrote SSH config \(\d host\(s\)\) to .*config\.d/phonecluster")

    def test_write_ssh_config_perms_include_warning_and_symlink_rejection(self) -> None:
        ctrl = _make_dual_plane_controller()
        with tempfile.TemporaryDirectory() as td:
            ssh_dir = Path(td) / ".ssh"
            res = write_ssh_config(ctrl, ssh_dir=ssh_dir)
            self.assertTrue(res["ok"])
            self.assertFalse(res["include_configured"])
            self.assertIn("Include config.d/*", res["warning"])
            out_file = Path(res["path"])
            self.assertTrue(out_file.is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)

            # Adding Include config.d/* clears warning
            (ssh_dir / "config").write_text("Include config.d/*\n", encoding="utf-8")
            res2 = write_ssh_config(ctrl, ssh_dir=ssh_dir)
            self.assertTrue(res2["include_configured"])
            self.assertEqual(res2["warning"], "")

            # Symlink target must be rejected
            evil_target = Path(td) / "evil.txt"
            evil_target.write_text("orig", encoding="utf-8")
            out_file.unlink()
            out_file.symlink_to(evil_target)
            with self.assertRaises(ValueError):
                write_ssh_config(ctrl, ssh_dir=ssh_dir)

    def test_ssh_injection_rejection(self) -> None:
        for bad_alias in ("-oProxyCommand=id", "foo bar", "foo\nProxyCommand id", "a%h", 'a"b', ""):
            with self.assertRaises(ValueError):
                validate_ssh_alias(bad_alias)
        for bad_user in ("-root", "u\nProxyCommand id", "u name", "u'x"):
            with self.assertRaises(ValueError):
                validate_ssh_user(bad_user)
        for bad_host in ("-oProxyCommand=id", "1.2.3.4\nHost *", "bad host", "fe80::1%eth0"):
            with self.assertRaises(ValueError):
                validate_ssh_host(bad_host)
        for bad_port in (0, -1, 70000, True, "abc"):
            with self.assertRaises(ValueError):
                validate_ssh_port(bad_port)
        for bad_via in (
            "pi@1.2.3.4 -oProxyCommand=id",
            "pi@1.2.3.4\nProxyCommand id",
            "-pi@1.2.3.4",
            "pi@-badhost",
            "pi@1.2.3.4:99999",
            "pi@1.2.3.4%h",
        ):
            with self.assertRaises(ValueError):
                validate_via_master(bad_via)
        for bad_chroot in ("/", "/data/../etc", "/data/bad path", "/data/ok\nid", "relative/path"):
            with self.assertRaises(ValueError):
                validate_chroot_dir(bad_chroot)


# ===========================================================================
# 4. Hardware Benchmark & Thermal Soak Tests
# ===========================================================================


class TestBenchSuite(unittest.TestCase):
    def test_duration_parser_and_cpu_bench(self) -> None:
        self.assertEqual(parse_duration_sec("30s"), 30.0)
        self.assertEqual(parse_duration_sec("10m"), 600.0)
        self.assertEqual(parse_duration_sec("1h"), 3600.0)
        for bad in ("0s", "2h", "-5s", "abc", True):
            with self.assertRaises(ValueError):
                parse_duration_sec(bad)  # type: ignore[arg-type]

        cpu = run_cpu_bench(duration_sec=0.05, workers=1)
        self.assertTrue(cpu["ok"])
        self.assertGreater(cpu["ops"], 0)
        self.assertGreater(cpu["ops_per_sec"], 0.0)
        self.assertGreater(cpu["score"], 0.0)

    def test_flash_io_cap_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = run_flash_io_bench(work_dir=td, total_kb=4096, block_kb=4)
            self.assertTrue(res["ok"])
            self.assertTrue(res["capped"])
            self.assertEqual(res["total_kb"], MAX_FLASH_BENCH_KB)
            self.assertTrue(res["temp_dir_cleaned"])
            self.assertFalse(Path(res["temp_dir"]).exists())
            self.assertGreater(res["write_iops"], 0.0)
            self.assertGreater(res["read_iops"], 0.0)

    def test_transport_bench_usb_vs_wifi(self) -> None:
        ctrl = _make_dual_plane_controller()

        def fake_probe(node: Any, plane: str, host: str, port: int) -> dict[str, Any]:
            if plane == "usb":
                return {"ok": True, "latency_ms": 1.5, "throughput_mbps": 280.0}
            return {"ok": True, "latency_ms": 9.0, "throughput_mbps": 95.0}

        res = run_transport_bench(ctrl, "worker1", samples=3, probe_fn=fake_probe)
        self.assertTrue(res["ok"])
        self.assertEqual(res["comparison"]["faster_plane"], "usb")
        self.assertEqual(res["comparison"]["latency_delta_ms"], 7.5)
        self.assertEqual(res["comparison"]["usb_speedup_vs_wifi"], 6.0)
        self.assertEqual(res["planes"]["usb"]["avg_throughput_mbps"], 280.0)

    def test_thermal_soak_rise_rate_and_abort(self) -> None:
        ctrl = _make_dual_plane_controller()
        # Controlled rise: 35.0 -> 38.0 -> 41.0 over 10s = +36.0 C/min (no abort at 45C)
        temps_ok = iter([35.0, 38.0, 41.0])
        res_ok = run_thermal_soak(
            ctrl,
            "worker1",
            duration_sec=10.0,
            sample_interval_sec=5.0,
            abort_temp_c=45.0,
            health_fn=lambda nid: {"temp_c": next(temps_ok)},
            sleep_fn=lambda s: None,
        )
        self.assertTrue(res_ok["ok"])
        self.assertFalse(res_ok["aborted"])
        self.assertEqual(res_ok["peak_temp_c"], 41.0)
        self.assertEqual(res_ok["deg_c_per_min"], 36.0)

        # Exceeding ceiling aborts immediately
        temps_hot = iter([36.0, 45.5, 50.0])
        slept: list[float] = []
        res_abort = run_thermal_soak(
            ctrl,
            "worker1",
            duration_sec=60.0,
            sample_interval_sec=5.0,
            abort_temp_c=45.0,
            health_fn=lambda nid: {"temp_c": next(temps_hot)},
            sleep_fn=slept.append,
        )
        self.assertFalse(res_abort["ok"])
        self.assertTrue(res_abort["aborted"])
        self.assertEqual(res_abort["peak_temp_c"], 45.5)
        self.assertEqual(len(slept), 1)

    def test_save_load_bench_summary_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            summary = {
                "node_id": "worker1",
                "cpu": {"workers": 1, "ops_per_sec": 1200.0, "mb_per_sec": 4.8, "score": 12.0},
                "flash_io": {
                    "total_kb": 256,
                    "block_kb": 4,
                    "write_iops": 500.0,
                    "write_mb_s": 2.0,
                    "read_iops": 1500.0,
                    "read_mb_s": 6.0,
                },
                "thermal_soak": {
                    "elapsed_sec": 60.0,
                    "start_temp_c": 34.0,
                    "peak_temp_c": 39.5,
                    "deg_c_per_min": 5.5,
                    "aborted": False,
                },
            }
            for i in range(BENCH_HISTORY_LIMIT + 5):
                p = save_bench_summary(state_dir, {**summary, "run": i})
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            loaded = load_bench_summary(state_dir)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(len(loaded["history"]), BENCH_HISTORY_LIMIT)
            self.assertEqual(loaded["latest"]["run"], BENCH_HISTORY_LIMIT + 4)

            md = format_bench_markdown(summary)
            self.assertIn("CPU Benchmark", md)
            self.assertIn("Flash I/O Benchmark", md)
            self.assertIn("Thermal Soak", md)


# ===========================================================================
# 5. Backup Integrity Verification & Off-Site Sync Tests
# ===========================================================================


def _make_valid_sqlite_bytes() -> bytes:
    with tempfile.TemporaryDirectory() as td:
        db_p = Path(td) / "sample.db"
        conn = sqlite3.connect(str(db_p))
        try:
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
            conn.execute("INSERT INTO items (name) VALUES ('ok')")
            conn.commit()
        finally:
            conn.close()
        return db_p.read_bytes()


def _build_tar_gz_bytes(
    entries: dict[str, bytes],
    *,
    include_manifest: bool = True,
    extra_members: list[tarfile.TarInfo] | None = None,
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        if include_manifest:
            manifest = {
                "schema_version": 1,
                "files": {k: sha256_bytes(v) for k, v in entries.items()},
            }
            m_bytes = json.dumps(manifest).encode("utf-8")
            ti = tarfile.TarInfo("manifest.json")
            ti.size = len(m_bytes)
            tf.addfile(ti, io.BytesIO(m_bytes))
        for name, raw in entries.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
        for extra in extra_members or ():
            tf.addfile(extra)
    return buf.getvalue()


class TestBackupVerifyAndSync(unittest.TestCase):
    def test_valid_archive_with_sqlite_and_manifest(self) -> None:
        db_bytes = _make_valid_sqlite_bytes()
        raw_tar = _build_tar_gz_bytes({"data/app.db": db_bytes, "config/cluster.json": b"{}"})
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "snap-20261206-master.tar.gz"
            arc.write_bytes(raw_tar)
            digest = sha256_file(arc)

            res = verify_backup_archive(arc, expected_sha256=digest)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["sha256"], digest)
            self.assertEqual(res["file_count"], 2)
            self.assertTrue(res["manifest_verified"])
            self.assertEqual(res["sqlite_checked"], ["data/app.db"])
            self.assertEqual(res["sqlite_errors"], [])
            self.assertEqual(res["path_errors"], [])

            # Wrong expected sha256 fails
            bad_sha = verify_backup_archive(arc, expected_sha256="0" * 64)
            self.assertFalse(bad_sha["ok"])

            # Vault directory check
            vault_res = verify_vault_backups(Path(td))
            self.assertTrue(vault_res["ok"])
            self.assertEqual(vault_res["checked_count"], 1)
            self.assertEqual(vault_res["passed_count"], 1)

    def test_corrupt_sqlite_fails_integrity_check(self) -> None:
        corrupt_db = b"SQLite format 3\x00" + b"\xff" * 4096
        raw_tar = _build_tar_gz_bytes({"data/broken.sqlite3": corrupt_db})
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "corrupt.tar.gz"
            arc.write_bytes(raw_tar)
            res = verify_backup_archive(arc)
            self.assertFalse(res["ok"])
            self.assertEqual(res["sqlite_checked"], ["data/broken.sqlite3"])
            self.assertTrue(len(res["sqlite_errors"]) >= 1)

    def test_path_traversal_and_symlink_escape_rejected(self) -> None:
        sym = tarfile.TarInfo("escape_link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"

        hard = tarfile.TarInfo("hard_link")
        hard.type = tarfile.LNKTYPE
        hard.linkname = "other"

        fifo = tarfile.TarInfo("named_pipe")
        fifo.type = tarfile.FIFOTYPE

        bad_tar = _build_tar_gz_bytes(
            {"../evil.txt": b"pwn", "/etc/shadow": b"no"},
            include_manifest=False,
            extra_members=[sym, hard, fifo],
        )
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "malicious.tar.gz"
            arc.write_bytes(bad_tar)
            res = verify_backup_archive(arc)
            self.assertFalse(res["ok"])
            self.assertGreaterEqual(len(res["path_errors"]), 5)

            # Plain uncompressed .tar with valid SQLite also verifies cleanly
            plain_tar = Path(td) / "plain.tar"
            db_bytes = _make_valid_sqlite_bytes()
            with tarfile.open(plain_tar, "w") as tf:
                ti = tarfile.TarInfo("db/app.sqlite")
                ti.size = len(db_bytes)
                tf.addfile(ti, io.BytesIO(db_bytes))
            plain_res = verify_backup_archive(plain_tar)
            self.assertTrue(plain_res["ok"], plain_res)
            self.assertEqual(plain_res["sqlite_checked"], ["db/app.sqlite"])

    def test_encrypted_pcenc1_archive_verification(self) -> None:
        if not shutil.which("openssl"):
            self.skipTest("openssl binary not installed")
        key = b"K" * 32
        db_bytes = _make_valid_sqlite_bytes()
        plain_tar = _build_tar_gz_bytes({"state/app.sqlite": db_bytes})
        enc_bytes = encrypt_vault_bytes(plain_tar, key)

        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "snap-enc.tar.gz.pcenc"
            arc.write_bytes(enc_bytes)

            # Missing key fails
            res_nokey = verify_backup_archive(arc)
            self.assertFalse(res_nokey["ok"])
            self.assertTrue(res_nokey["encrypted"])

            # Wrong key fails HMAC check
            res_badkey = verify_backup_archive(arc, key_bytes=b"W" * 32)
            self.assertFalse(res_badkey["ok"])

            # Valid key passes decryption, manifest, and SQLite PRAGMA integrity_check
            res_ok = verify_backup_archive(arc, key_bytes=key)
            self.assertTrue(res_ok["ok"], res_ok)
            self.assertTrue(res_ok["encrypted"])
            self.assertEqual(res_ok["sqlite_checked"], ["state/app.sqlite"])

    def test_offsite_sync_rclone_and_sftp_shell_false_and_no_secret_in_argv(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "vault"
            src.mkdir()
            (src / "snap-1.tar.gz").write_bytes(b"abc")
            cfg_file = Path(td) / "rclone.conf"
            cfg_file.write_text("[remote]\ntype = s3\n", encoding="utf-8")
            os.chmod(str(cfg_file), 0o600)

            captured: dict[str, Any] = {}

            def fake_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                captured["argv"] = argv
                captured["kwargs"] = kwargs
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    stdout="synced with RCLONE_CONFIG_PASS=super_secret_env_val",
                    stderr="",
                )

            res = sync_backups_offsite(
                src,
                backend="rclone",
                destination="myremote:backups/cluster",
                config_file=cfg_file,
                env_secrets={"RCLONE_CONFIG_PASS": "super_secret_env_val"},
                dry_run=True,
                runner=fake_runner,
            )
            self.assertTrue(res["ok"])
            self.assertFalse(captured["kwargs"]["shell"])
            self.assertIn("--dry-run", captured["argv"])
            self.assertIn("--config", captured["argv"])
            self.assertEqual(captured["kwargs"]["env"]["RCLONE_CONFIG_PASS"], "super_secret_env_val")
            self.assertNotIn("super_secret_env_val", " ".join(captured["argv"]))
            self.assertNotIn("super_secret_env_val", res["stdout"])
            self.assertNotIn("super_secret_env_val", " ".join(res["command_preview"]))

            # SFTP backend check
            key_file = Path(td) / "id_ed25519"
            key_file.write_text("PRIVATE KEY", encoding="utf-8")
            os.chmod(str(key_file), 0o600)
            sftp_res = sync_backups_offsite(
                src,
                backend="sftp",
                destination="backup@192.168.1.99:/srv/backups",
                config_file=key_file,
                dry_run=False,
                runner=fake_runner,
            )
            self.assertTrue(sftp_res["ok"])
            self.assertFalse(captured["kwargs"]["shell"])
            self.assertIn("-i", captured["argv"])
            self.assertIn("backup@192.168.1.99", captured["argv"])
            self.assertIn('put "', captured["kwargs"]["input"])

            # World-readable config file rejected on POSIX
            if os.name != "nt":
                os.chmod(str(cfg_file), 0o644)
                with self.assertRaises(ValueError):
                    sync_backups_offsite(
                        src,
                        backend="rclone",
                        destination="myremote:backups",
                        config_file=cfg_file,
                        runner=fake_runner,
                    )

            # Destination option injection rejected
            for bad_dest in ("-oProxyCommand=id", "remote:bad\npath", "remote:bad path", "remote:../escape"):
                with self.assertRaises(ValueError):
                    sync_backups_offsite(src, backend="rclone", destination=bad_dest, runner=fake_runner)


if __name__ == "__main__":
    unittest.main()
