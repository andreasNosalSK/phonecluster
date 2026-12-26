"""Unit tests for per-app volume scanning, quota evaluation, worker /storage/volumes, Master fan-out, attention & CLI."""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import attention, cli
from phonecluster.auth import build_signed_auth_headers
from phonecluster.config import ClusterConfig, GatewayConfig, NodeConfig, SafetyConfig, save_config
from phonecluster.master import MasterController
from phonecluster.storage_guard import (
    DEFAULT_MIN_FREE_MB,
    evaluate_volume_quotas,
    scan_app_volumes,
)
from phonecluster.worker import WORKER_CAPABILITIES, WorkerHTTPServer, WorkerState

TOKEN = "volume-test-token-0123456789abcdef0123456789"


def _write_bytes(path: Path, size: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)


def _start_worker_server(
    node_id: str,
    root: Path,
    *,
    chroot_path: str = "",
    token: str = TOKEN,
) -> tuple[WorkerHTTPServer, WorkerState, int]:
    state = WorkerState(
        node_id=node_id,
        role="worker",
        auth_token=token,
        safety=SafetyConfig(),
        workdir=root,
        supervisor_dir=root / "state",
        chroot_path=chroot_path,
        load_persisted_supervisor=False,
    )
    state.supervisor.docker_data_root = (root / "docker-data").resolve()
    srv = WorkerHTTPServer(("127.0.0.1", 0), state)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return srv, state, int(srv.server_address[1])


def _start_legacy_404_server() -> tuple[http.server.ThreadingHTTPServer, int]:
    class _LegacyHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps({"error": "not found"}).encode("utf-8")
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LegacyHandler)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return srv, int(srv.server_address[1])


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ScanAppVolumesTests(unittest.TestCase):
    def test_multi_root_scan_merges_duplicates_skips_hidden_and_invalid_and_sorts_largest_first(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            docker_root = base / "docker-data"
            tier1_root = base / "services"
            tier2_root = base / "srv" / "phonecluster"

            _write_bytes(docker_root / "nextcloud" / "data" / "photo.bin", 6000)
            _write_bytes(tier1_root / "nextcloud" / "cache.db", 1500)
            _write_bytes(docker_root / "pihole" / "gravity.db", 2000)
            _write_bytes(tier2_root / "mosquitto" / "store.db", 9000)

            # Hidden dot-dirs, invalid names, and plain files in root must be skipped
            _write_bytes(docker_root / ".phonecluster-env" / "secret.env", 4096)
            _write_bytes(docker_root / ".tmp" / "scratch.bin", 4096)
            _write_bytes(docker_root / ".cache" / "blob.bin", 4096)
            _write_bytes(docker_root / "Invalid Name" / "file.bin", 4096)
            _write_bytes(docker_root / "UPPERCASE" / "file.bin", 4096)
            _write_bytes(docker_root / "stray-file.txt", 4096)

            res = scan_app_volumes([docker_root, tier1_root, tier2_root, base / "missing-root"])
            self.assertFalse(res["truncated"])
            self.assertEqual(len(res["roots_scanned"]), 3)

            vols = res["volumes"]
            self.assertEqual([v["app"] for v in vols], ["mosquitto", "nextcloud", "pihole"])

            by_app = {v["app"]: v for v in vols}
            self.assertEqual(by_app["mosquitto"]["bytes"], 9000)
            self.assertEqual(by_app["mosquitto"]["file_count"], 1)
            self.assertEqual(by_app["nextcloud"]["bytes"], 7500)
            self.assertEqual(by_app["nextcloud"]["file_count"], 2)
            self.assertEqual(len(by_app["nextcloud"]["paths"]), 2)
            self.assertEqual(by_app["pihole"]["bytes"], 2000)
            self.assertEqual(res["total_bytes"], 18500)
            for v in vols:
                self.assertIn("mount_free_mb", v)
                self.assertIn("mount_total_mb", v)
                self.assertIn("mount_used_pct", v)
                self.assertGreater(v["mount_total_mb"], 0.0)
                self.assertFalse(v["truncated"])

    def test_strict_symlink_refusal_root_app_and_nested(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            outside = base / "outside"
            _write_bytes(outside / "huge.bin", 250_000)

            real_root = base / "docker-data"
            real_root.mkdir()
            symlink_root = base / "linked-root"
            symlink_root.symlink_to(outside)

            # Symlinked app directory inside real_root
            (real_root / "evil-app").symlink_to(outside)

            # Real app containing a symlinked file, a symlinked external dir, and a self-cycle symlink
            app_dir = real_root / "good-app"
            _write_bytes(app_dir / "real.dat", 1234)
            (app_dir / "linked-file.bin").symlink_to(outside / "huge.bin")
            (app_dir / "linked-dir").symlink_to(outside)
            (app_dir / "self-loop").symlink_to(app_dir)

            res = scan_app_volumes([symlink_root, real_root])
            self.assertEqual(res["roots_scanned"], [str(real_root)])
            self.assertEqual([v["app"] for v in res["volumes"]], ["good-app"])
            vol = res["volumes"][0]
            self.assertEqual(vol["bytes"], 1234)
            self.assertEqual(vol["file_count"], 1)
            self.assertGreaterEqual(len(res["skipped_symlinks"]), 4)

    def test_hardlinks_not_double_counted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "docker-data"
            f1 = root / "app1" / "blob.bin"
            _write_bytes(f1, 4096)
            os.link(f1, root / "app1" / "blob-hardlink.bin")

            res = scan_app_volumes([root])
            self.assertEqual(res["volumes"][0]["bytes"], 4096)
            self.assertEqual(res["volumes"][0]["file_count"], 1)

    def test_max_entries_and_max_sec_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "docker-data"
            for i in range(25):
                _write_bytes(root / "bigapp" / f"f{i:02d}.bin", 100)

            res = scan_app_volumes([root], max_entries=8)
            self.assertTrue(res["truncated"])
            self.assertLessEqual(res["entries_scanned"], 8)
            self.assertEqual(len(res["volumes"]), 1)
            vol = res["volumes"][0]
            self.assertTrue(vol["truncated"])
            self.assertLessEqual(vol["file_count"], 8)

            # Time-budget truncation via monotonic clock mock
            ticks = iter([100.0, 100.0, 100.1, 105.0, 105.0, 105.0])
            with mock.patch("phonecluster.storage_guard.time.monotonic", side_effect=lambda: next(ticks, 105.0)):
                res_t = scan_app_volumes([root], max_entries=50000, max_sec=1.0)
            self.assertTrue(res_t["truncated"])
            self.assertTrue(res_t["volumes"][0]["truncated"])

    def test_invalid_scan_parameters_raise(self) -> None:
        with self.assertRaises(ValueError):
            scan_app_volumes([], max_entries=0)
        with self.assertRaises(ValueError):
            scan_app_volumes([], max_entries=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            scan_app_volumes([], max_sec=0.0)
        with self.assertRaises(ValueError):
            scan_app_volumes([], max_sec=float("nan"))


class EvaluateVolumeQuotasTests(unittest.TestCase):
    def test_ok_warn_over_quota_and_disk_low_statuses(self) -> None:
        sample = [
            {"app": "ok-app", "bytes": 40 * 1024 * 1024, "mb": 40.0, "mount_free_mb": 4096.0, "mount_total_mb": 8192.0, "mount_used_pct": 50.0},
            {"app": "warn-app", "bytes": 90 * 1024 * 1024, "mb": 90.0, "mount_free_mb": 4096.0, "mount_total_mb": 8192.0, "mount_used_pct": 50.0},
            {"app": "over-app", "bytes": 120 * 1024 * 1024, "mb": 120.0, "mount_free_mb": 4096.0, "mount_total_mb": 8192.0, "mount_used_pct": 50.0},
            {"app": "low-pct-app", "bytes": 10 * 1024 * 1024, "mb": 10.0, "mount_free_mb": 1000.0, "mount_total_mb": 10000.0, "mount_used_pct": 90.0},
            {"app": "low-mb-app", "bytes": 10 * 1024 * 1024, "mb": 10.0, "mount_free_mb": DEFAULT_MIN_FREE_MB - 10.0, "mount_total_mb": 2000.0, "mount_used_pct": 70.0},
            {"app": "custom-exempt", "bytes": 500 * 1024 * 1024, "mb": 500.0, "mount_free_mb": 4096.0, "mount_total_mb": 8192.0, "mount_used_pct": 50.0},
            {"app": "custom-tight", "bytes": 30 * 1024 * 1024, "mb": 30.0, "mount_free_mb": 4096.0, "mount_total_mb": 8192.0, "mount_used_pct": 50.0},
        ]
        out = evaluate_volume_quotas(
            sample,
            default_quota_mb=100.0,
            per_app_quotas={"custom-exempt": 0.0, "custom-tight": 25.0},
            warn_pct=85.0,
        )
        # Input dicts must not be mutated
        self.assertNotIn("status", sample[0])

        by_app = {v["app"]: v for v in out}
        self.assertEqual((by_app["ok-app"]["status"], by_app["ok-app"]["quota_pct"]), ("ok", 40.0))
        self.assertEqual((by_app["warn-app"]["status"], by_app["warn-app"]["quota_pct"]), ("warn", 90.0))
        self.assertEqual((by_app["over-app"]["status"], by_app["over-app"]["quota_pct"]), ("over_quota", 120.0))
        self.assertEqual(by_app["low-pct-app"]["status"], "disk_low")
        self.assertEqual(by_app["low-mb-app"]["status"], "disk_low")
        self.assertEqual((by_app["custom-exempt"]["status"], by_app["custom-exempt"]["quota_mb"], by_app["custom-exempt"]["quota_pct"]), ("ok", 0.0, None))
        self.assertEqual((by_app["custom-tight"]["status"], by_app["custom-tight"]["quota_mb"], by_app["custom-tight"]["quota_pct"]), ("over_quota", 25.0, 120.0))

    def test_precedence_and_validation(self) -> None:
        vols = [
            {"app": "both", "mb": 110.0, "mount_free_mb": 50.0, "mount_total_mb": 1000.0, "mount_used_pct": 95.0},
            {"app": "disk-beats-warn", "mb": 90.0, "mount_free_mb": 100.0, "mount_total_mb": 1000.0, "mount_used_pct": 90.0},
        ]
        out = evaluate_volume_quotas(vols, default_quota_mb=100.0, warn_pct=85.0)
        self.assertEqual(out[0]["status"], "over_quota")
        self.assertEqual(out[1]["status"], "disk_low")

        with self.assertRaises(ValueError):
            evaluate_volume_quotas([], default_quota_mb=-1.0)
        with self.assertRaises(ValueError):
            evaluate_volume_quotas([], warn_pct=0.0)
        with self.assertRaises(ValueError):
            evaluate_volume_quotas([], warn_pct=101.0)


class WorkerStorageVolumesEndpointTests(unittest.TestCase):
    def test_worker_storage_volumes_auth_headers_and_real_roots(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            chroot_dir = root / "debian"
            _write_bytes(root / "docker-data" / "vaultwarden" / "db.sqlite3", 65_536)
            _write_bytes(root / "docker-data" / ".phonecluster-env" / "vaultwarden.env", 2048)
            _write_bytes(root / "state" / "services" / "llama-api" / "config.json", 4096)
            _write_bytes(chroot_dir / "srv" / "phonecluster" / "zigbee2mqtt" / "state.json", 8192)
            # Symlink inside docker-data must never be counted
            ext = root / "external.bin"
            _write_bytes(ext, 500_000)
            (root / "docker-data" / "vaultwarden" / "leak.bin").symlink_to(ext)

            srv, _state, port = _start_worker_server("phone1", root, chroot_path=str(chroot_dir))
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            url = f"http://127.0.0.1:{port}/storage/volumes"
            try:
                # 1. Missing auth -> 401
                with self.assertRaises(urllib.error.HTTPError) as ctx_unauth:
                    opener.open(urllib.request.Request(url, method="GET"), timeout=5)
                self.assertEqual(ctx_unauth.exception.code, 401)
                ctx_unauth.exception.close()

                # 2. Browser Origin header -> 403
                with self.assertRaises(urllib.error.HTTPError) as ctx_csrf:
                    opener.open(
                        urllib.request.Request(
                            url,
                            headers={"Authorization": f"Bearer {TOKEN}", "Origin": "https://evil.example"},
                            method="GET",
                        ),
                        timeout=5,
                    )
                self.assertEqual(ctx_csrf.exception.code, 403)
                ctx_csrf.exception.close()

                # 3. Signed HMAC auth -> 200 with exact volumes across Tier 3, Tier 2, Tier 1
                hdrs = build_signed_auth_headers(TOKEN, method="GET", path="/storage/volumes")
                with opener.open(urllib.request.Request(url, headers=hdrs, method="GET"), timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    body = json.loads(resp.read().decode("utf-8"))

                self.assertEqual(body["node_id"], "phone1")
                self.assertIsInstance(body["timestamp"], int)
                self.assertGreaterEqual(len(body["roots_scanned"]), 3)
                by_app = {v["app"]: v for v in body["volumes"]}
                self.assertEqual(set(by_app), {"vaultwarden", "zigbee2mqtt", "llama-api"})
                self.assertEqual(by_app["vaultwarden"]["bytes"], 65_536)
                self.assertEqual(by_app["zigbee2mqtt"]["bytes"], 8192)
                self.assertEqual(by_app["llama-api"]["bytes"], 4096)
                self.assertEqual(body["total_bytes"], 65_536 + 8192 + 4096)
                self.assertIn("storage_volumes", WORKER_CAPABILITIES)
            finally:
                srv.shutdown()
                srv.server_close()


class MasterCollectAppVolumeUsageTests(unittest.TestCase):
    def test_parallel_collection_graceful_404_offline_quarantine_and_quotas(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            srv1, _st1, port1 = _start_worker_server("w1", base / "w1")
            srv2, _st2, port2 = _start_worker_server("w2", base / "w2")
            legacy_srv, legacy_port = _start_legacy_404_server()
            dead_port = _unused_port()

            _write_bytes(base / "w1" / "docker-data" / "nextcloud" / "blob.bin", 2 * 1024 * 1024)
            _write_bytes(base / "w1" / "docker-data" / "pihole" / "db.bin", 128 * 1024)
            _write_bytes(base / "w2" / "docker-data" / "jellyfin" / "cache.bin", 512 * 1024)

            try:
                cfg = ClusterConfig(
                    cluster_name="vol-test",
                    auth_token=TOKEN,
                    gateway=GatewayConfig(quarantined_nodes=["w-quar"]),
                    nodes=[
                        NodeConfig(id="w1", host="127.0.0.1", worker_port=port1, role="worker"),
                        NodeConfig(id="w2", host="127.0.0.1", worker_port=port2, role="worker"),
                        NodeConfig(id="w-legacy", host="127.0.0.1", worker_port=legacy_port, role="worker"),
                        NodeConfig(id="w-offline", host="127.0.0.1", worker_port=dead_port, role="worker"),
                        NodeConfig(id="w-quar", host="127.0.0.1", worker_port=dead_port, role="worker"),
                    ],
                )
                ctrl = MasterController(cfg)

                rep = ctrl.collect_app_volume_usage(quota_mb=1.0, timeout_sec=3.0)
                self.assertEqual(rep["nodes_checked"], ["w1", "w2"])
                self.assertEqual(set(rep["nodes_skipped"]), {"w-legacy", "w-offline", "w-quar"})
                self.assertIn("404", rep["skipped_details"]["w-legacy"])
                self.assertEqual(rep["skipped_details"]["w-quar"], "quarantined")
                self.assertTrue(rep["supported"])

                vols = rep["volumes"]
                self.assertEqual([(v["node_id"], v["app"]) for v in vols], [
                    ("w1", "nextcloud"),
                    ("w2", "jellyfin"),
                    ("w1", "pihole"),
                ])
                by_key = {(v["node_id"], v["app"]): v for v in vols}
                self.assertEqual(by_key[("w1", "nextcloud")]["status"], "over_quota")
                self.assertEqual(by_key[("w2", "jellyfin")]["status"], "ok")
                self.assertEqual(by_key[("w1", "pihole")]["status"], "ok")
                self.assertEqual(rep["total_bytes"], (2 * 1024 * 1024) + (512 * 1024) + (128 * 1024))
                self.assertTrue(any("nextcloud" in w and "over quota" in w for w in rep["warnings"]))

                # Cached on controller for zero-latency attention.gather()
                self.assertIs(ctrl._last_volume_report, rep)

                # Subset node_ids filter
                sub = ctrl.collect_app_volume_usage(node_ids=["w2"], quota_mb=0.25, timeout_sec=3.0)
                self.assertEqual(sub["nodes_checked"], ["w2"])
                self.assertEqual(sub["nodes_skipped"], [])
                self.assertEqual(len(sub["volumes"]), 1)
                self.assertEqual(sub["volumes"][0]["status"], "over_quota")

                # Per-app max_disk_mb from deployed app state + config default override
                with mock.patch.object(
                    ctrl.apps,
                    "load_apps_state",
                    return_value={"jellyfin": {"max_disk_mb": 0.2}},
                ):
                    per_app_rep = ctrl.collect_app_volume_usage(node_ids=["w1", "w2"], quota_mb=10.0, timeout_sec=3.0)
                by_app = {(v["node_id"], v["app"]): v for v in per_app_rep["volumes"]}
                self.assertEqual(by_app[("w2", "jellyfin")]["quota_mb"], 0.2)
                self.assertEqual(by_app[("w2", "jellyfin")]["status"], "over_quota")
                self.assertEqual(by_app[("w1", "nextcloud")]["quota_mb"], 10.0)
                self.assertEqual(by_app[("w1", "nextcloud")]["status"], "ok")
            finally:
                srv1.shutdown()
                srv1.server_close()
                srv2.shutdown()
                srv2.server_close()
                legacy_srv.shutdown()
                legacy_srv.server_close()


class AttentionVolumeIntegrationTests(unittest.TestCase):
    def test_collect_and_gather_emit_over_quota_and_disk_low_items(self) -> None:
        # Backward compatibility when volume_report is omitted
        self.assertEqual(attention.collect(login_required=True, now=1_800_000_000.0), [])

        vol_report = {
            "volumes": [
                {"node_id": "pixel", "app": "jellyfin", "mb": 1200.0, "quota_mb": 1000.0, "quota_pct": 120.0, "status": "over_quota"},
                {"node_id": "redmi", "app": "nextcloud", "mb": 300.0, "quota_mb": 0.0, "quota_pct": None, "mount_free_mb": 120.0, "mount_used_pct": 96.0, "status": "disk_low"},
                {"node_id": "moto", "app": "pihole", "mb": 20.0, "quota_mb": 0.0, "quota_pct": None, "mount_free_mb": 600.0, "mount_used_pct": 88.0, "status": "disk_low"},
                {"node_id": "ok1", "app": "redis", "mb": 88.0, "quota_mb": 100.0, "quota_pct": 88.0, "status": "warn"},
                {"node_id": "ok2", "app": "caddy", "mb": 5.0, "quota_mb": 100.0, "quota_pct": 5.0, "status": "ok"},
            ]
        }
        items = attention.collect(login_required=True, volume_report=vol_report, now=1_800_000_000.0)
        by_id = {i["id"]: i for i in items}
        self.assertEqual(sorted(by_id), [
            "volume-disk:moto:pihole",
            "volume-disk:redmi:nextcloud",
            "volume-quota:pixel:jellyfin",
        ])
        self.assertEqual(by_id["volume-quota:pixel:jellyfin"]["severity"], "bad")
        self.assertEqual(by_id["volume-quota:pixel:jellyfin"]["command"], "pc storage-audit --volumes")
        self.assertEqual(by_id["volume-quota:pixel:jellyfin"]["fix"], "pc storage-audit --volumes")
        self.assertEqual(by_id["volume-quota:pixel:jellyfin"]["tab"], "apps")
        self.assertEqual(by_id["volume-disk:redmi:nextcloud"]["severity"], "bad")
        self.assertEqual(by_id["volume-disk:moto:pihole"]["severity"], "warn")

        # gather() reads cached controller._last_volume_report without network calls
        ctrl = SimpleNamespace(
            config=SimpleNamespace(dashboard_require_auth=True),
            _last_volume_report=vol_report,
        )
        gathered = attention.gather(ctrl, radios_view=lambda _c: {}, remote_view=lambda _c: {})
        self.assertEqual(sorted(i["id"] for i in gathered), sorted(by_id))


class CliStorageAuditVolumesTests(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(argv)
            except SystemExit as exc:
                rc = int(exc.code or 0)
        return rc, out.getvalue(), err.getvalue()

    def test_cli_storage_audit_volumes_json_text_and_quota_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            srv, _state, port = _start_worker_server("node1", base / "w1")
            _write_bytes(base / "w1" / "docker-data" / "homeassistant" / "ha.db", 256 * 1024)
            cfg_path = base / "cluster.json"
            save_config(
                ClusterConfig(
                    cluster_name="cli-vol",
                    auth_token=TOKEN,
                    nodes=[NodeConfig(id="node1", host="127.0.0.1", worker_port=port, role="worker")],
                ),
                cfg_path,
            )
            try:
                # Over quota -> exit 1 + JSON parity
                rc_over, out_over, err_over = self._run_cli(
                    ["-c", str(cfg_path), "storage-audit", "--volumes", "--quota-mb", "0.1", "--json"]
                )
                self.assertEqual(err_over, "")
                self.assertEqual(rc_over, 1)
                parsed = json.loads(out_over)
                self.assertIn("volumes", parsed)
                self.assertIn("volume_report", parsed)
                self.assertEqual(parsed["volumes"][0]["app"], "homeassistant")
                self.assertEqual(parsed["volumes"][0]["status"], "over_quota")

                # Under quota + human-readable table output -> exit 0 (if host disk isn't failing)
                rc_ok, out_ok, err_ok = self._run_cli(
                    ["-c", str(cfg_path), "storage-audit", "--volumes", "--quota-mb", "500"]
                )
                self.assertEqual(err_ok, "")
                self.assertIn("Master Storage & MicroSD Wear Guard:", out_ok)
                self.assertIn("Fleet App Volumes:", out_ok)
                self.assertIn("homeassistant", out_ok)
                self.assertIn("node1", out_ok)
                self.assertIn("OK", out_ok)
                if "FAIL" not in out_ok.splitlines()[0]:
                    self.assertEqual(rc_ok, 0)

                # Negative quota rejected with exit code 2
                rc_bad, _out_bad, err_bad = self._run_cli(
                    ["-c", str(cfg_path), "storage-audit", "--volumes", "--quota-mb", "-5"]
                )
                self.assertEqual(rc_bad, 2)
                self.assertIn("--quota-mb", err_bad)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
