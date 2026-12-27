"""End-to-end integration tests for Phase 2.5 CLI & Dashboard wiring."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from phonecluster.cli import main as cli_main
from phonecluster.config import (
    ClusterConfig,
    IngressRouteConfig,
    NodeConfig,
    save_config,
)
from phonecluster.dashboard import DASHBOARD_HTML, DashboardHTTPServer
from phonecluster.master import MasterController

_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_call(
    url: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str]:
    hdrs = dict(headers or {})
    raw: bytes | None = None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=raw, headers=hdrs, method=method)
    try:
        with _DIRECT_OPENER.open(req, timeout=8.0) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            return int(exc.code), exc.read().decode("utf-8", errors="replace")
        finally:
            exc.close()


def _make_cfg(*, require_auth: bool = False) -> ClusterConfig:
    return ClusterConfig(
        cluster_name="phase2-int",
        auth_token="phase2-master-token-0123456789abcdef",
        dashboard_require_auth=require_auth,
        nodes=[
            NodeConfig(id="node0", role="master", host="192.168.1.200", tier=3, pool="docker", auth_token="tok-n0-" + "a" * 24),
            NodeConfig(
                id="node1",
                role="worker",
                host="192.168.1.201",
                tier=3,
                pool="docker",
                auth_token="tok-n1-" + "b" * 24,
                tls_fingerprint="c" * 64,
            ),
        ],
        ingress_routes=[
            IngressRouteConfig(
                listen_port=8096,
                target_node="node1",
                target_port=8096,
                proto="tcp",
                app_name="beszel-hub",
                enabled=True,
                tls=False,
            )
        ],
    )


class Phase2CliAndDashboardIntegrationTests(unittest.TestCase):
    def test_cli_phase2_subcommands_json_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            ca_dir = root / "ca"
            save_config(_make_cfg(), cfg_path)

            def _run_cli(argv: list[str]) -> tuple[int, str]:
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = cli_main(["--config", str(cfg_path), *argv])
                return rc, buf.getvalue()

            # 1. pc ingress tls init + trust-info + export-caddy
            rc, out = _run_cli(["ingress", "tls", "init", "--ca-dir", str(ca_dir), "--san", "lab.local", "--json"])
            self.assertEqual(rc, 0, out)
            ca_res = json.loads(out)
            self.assertTrue(ca_res["created"])
            self.assertIn("lab.local", ca_res["sans"])

            rc, out = _run_cli(["ingress", "tls", "trust-info", "--ca-dir", str(ca_dir), "--json"])
            self.assertEqual(rc, 0, out)
            ti = json.loads(out)
            self.assertTrue(ti["initialized"])
            self.assertIn("linux", ti["instructions"])

            rc, out = _run_cli(["ingress", "export-caddy", "--ca-dir", str(ca_dir), "--json"])
            self.assertEqual(rc, 0, out)
            self.assertIn("reverse_proxy", json.loads(out)["caddyfile"])

            # 2. pc expose --tls saves tls=True
            rc, out = _run_cli(["expose", "8499", "node1:8080", "--proto", "tcp", "--tls", "--json"])
            self.assertEqual(rc, 0, out)
            self.assertTrue(json.loads(out)["tls"])

            # 3. pc ingress list (backward compatible with no subcommand + list)
            rc, out = _run_cli(["ingress", "--json"])
            self.assertEqual(rc, 0, out)
            routes = json.loads(out)["routes"]
            self.assertTrue(any(r["listen_port"] == 8499 and r["tls"] is True for r in routes))

            # 4. pc tls rotate --all --dry-run & pc tls mtls status
            rc, out = _run_cli(["tls", "rotate", "--all", "--dry-run", "--json"])
            self.assertEqual(rc, 0, out)
            self.assertTrue(json.loads(out)["dry_run"])

            rc, out = _run_cli(["tls", "mtls", "status", "--json"])
            self.assertEqual(rc, 0, out)
            self.assertFalse(json.loads(out)["require_mtls"])

            # 5. pc storage-audit --json
            rc, out = _run_cli(["storage-audit", "--json"])
            self.assertEqual(rc, 0, out)
            sa = json.loads(out)
            self.assertIn("runtime_dir", sa)
            self.assertIn("state_dir_fs", sa)

            # 6. pc app check-digests --json & pc app scaffold --dry-run --json
            rc, out = _run_cli(["app", "check-digests", "--json"])
            self.assertEqual(rc, 0, out)
            dig = json.loads(out)
            self.assertGreater(dig["total_images"], 10)
            self.assertEqual(dig["untagged"], 0)
            by_app = {f["app"]: f["classification"] for f in dig["findings"]}
            for p2_app in (
                "caddy-local-https",
                "wyoming-piper",
                "wyoming-whisper",
                "wyoming-openwakeword",
                "adguard-home",
                "zigbee2mqtt",
                "forgejo-runner",
                "homebox",
                "filebrowser",
                "navidrome",
                "kiwix-offline-wiki",
            ):
                self.assertIn(by_app.get(p2_app), {"pinned_version", "pinned_digest"}, f"{p2_app}: {by_app.get(p2_app)}")

            rc, out = _run_cli(
                [
                    "app",
                    "scaffold",
                    "my-custom-demo",
                    "--image",
                    "ghcr.io/example/demo:1.2.3",
                    "--dry-run",
                    "--json",
                ]
            )
            self.assertEqual(rc, 0, out)
            scf = json.loads(out)
            self.assertTrue(scf["ok"])
            self.assertGreaterEqual(scf["port"], 8100)
            self.assertNotIn(scf["port"], {8080, 8765, 8766, 8767, 8888})

    def test_dashboard_phase2_endpoints_403_lockout_and_zero_innerhtml(self) -> None:
        # Confirm zero innerHTML in the entire zero-innerHTML section including our new Phase 2.5 JS
        idx = DASHBOARD_HTML.index("function _usbhEl(")
        tail = DASHBOARD_HTML[idx : DASHBOARD_HTML.index("</script>", idx)]
        for lineno, line in enumerate(tail.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue
            self.assertNotIn("innerHTML", line, msg=f"Forbidden innerHTML at line {lineno}: {line}")
        self.assertIn("ops-tls-storage-card", DASHBOARD_HTML)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            ca_dir = root / "dash_ca"
            cfg = _make_cfg(require_auth=False)
            save_config(cfg, cfg_path)
            ctrl = MasterController(cfg)
            srv = DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl,
                config_path=cfg_path,
                enable_pairing_beacon=False,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
                enable_alerts=False,
            )
            srv.ingress_manager.ca_dir = ca_dir
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            th.start()
            port = srv.server_address[1]
            try:
                base = f"http://127.0.0.1:{port}"
                hdrs = {"Authorization": f"Bearer {cfg.auth_token}", "Origin": base}

                # 1. Read-only GET endpoints succeed with Bearer token
                for ep in ("/api/ingress/tls", "/api/ingress/caddyfile", "/api/storage/audit", "/api/apps/digests"):
                    st, raw = _http_call(base + ep, headers=hdrs)
                    self.assertEqual(st, 200, f"{ep}: {raw}")

                # 2. Mutating Phase 2 endpoints MUST return 403 when dashboard_require_auth=False
                for ep, body in (
                    ("/api/ingress/tls/init", {"extra_sans": ["lab.local"]}),
                    ("/api/ingress/tls/toggle", {"listen_port": 8096, "enabled": True}),
                    ("/api/tls/rotate", {"rotate_all": True, "dry_run": True}),
                ):
                    st, raw = _http_call(base + ep, method="POST", headers=hdrs, body=body)
                    self.assertEqual(st, 403, f"Expected 403 lockout on {ep}, got {st}: {raw}")

                # 3. With dashboard_require_auth=True, mutating endpoints work cleanly
                with ctrl.config_lock:
                    ctrl.config.dashboard_require_auth = True

                st, raw = _http_call(base + "/api/ingress/tls/init", method="POST", headers=hdrs, body={"extra_sans": ["lab.local"]})
                self.assertEqual(st, 200, raw)
                self.assertTrue(json.loads(raw)["created"])

                st, raw = _http_call(base + "/api/tls/rotate", method="POST", headers=hdrs, body={"rotate_all": True, "dry_run": True})
                self.assertEqual(st, 200, raw)
                self.assertTrue(json.loads(raw)["dry_run"])
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=20.0)


if __name__ == "__main__":
    unittest.main()
