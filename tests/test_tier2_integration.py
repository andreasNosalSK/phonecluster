"""Integration tests for Phase 2 wiring: gateway presets/creds, live dashboard gateway auto-reload,
CLI onboard Tier 2 flags, dashboard systemd service installer, doctor APT allowlist check,
and state_vault code-sync allowlist parity.
"""

from __future__ import annotations

import io
import json
import os
import socket
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from phonecluster.cli import (
    _install_dashboard_systemd_service,
    main as cli_main,
    render_dashboard_systemd_unit,
)
from phonecluster.config import ClusterConfig, GatewayConfig, NodeConfig, load_config, save_config
from phonecluster.dashboard import DashboardHTTPServer
from phonecluster.doctor import run_doctor
from phonecluster.gateway import (
    GATEWAY_PRESETS,
    _rndis_master_host_for_node,
    apply_gateway_preset,
    build_worker_proxy_env,
    get_worker_proxy_credentials,
    validate_gateway_preset_name,
)
from phonecluster.master import MasterController
from phonecluster.state_vault import is_code_only_relpath


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestPhase2GatewayCliDashboardDoctorIntegration(unittest.TestCase):
    def test_gateway_debian_apt_preset_and_usb_proxy_host_resolution(self) -> None:
        self.assertIn("debian_apt", GATEWAY_PRESETS)
        self.assertIn("deb.debian.org", GATEWAY_PRESETS["debian_apt"]["domains"])
        self.assertIn("security.debian.org", GATEWAY_PRESETS["debian_apt"]["domains"])

        with self.assertRaises(ValueError):
            validate_gateway_preset_name("bad;preset")
        with self.assertRaises(ValueError):
            validate_gateway_preset_name("nonexistent_preset")

        cfg = ClusterConfig(
            cluster_name="gw-test",
            auth_token="master-tok-0123456789abcdef",
            gateway=GatewayConfig(enabled=True, mode="allowlist", port=8888, allowed_domains=["github.com"]),
            nodes=[
                NodeConfig(id="node0", host="192.168.1.200", role="master", auth_token="master-tok-0123456789abcdef"),
                # USB-only node on 10.77.2.2 WITHOUT explicit usb-mode:rndis tag (must still resolve to 10.77.2.1!)
                NodeConfig(id="usb2", host="10.77.2.2", role="worker", tier=2, auth_token="usb2-tok-0123456789abcdef"),
                NodeConfig(id="wifi1", host="192.168.1.211", role="worker", tier=1, auth_token="wifi1-tok-0123456789abcdef"),
            ],
        )
        res = apply_gateway_preset(cfg, "debian_apt")
        self.assertEqual(res["preset"], "debian_apt")
        self.assertIn("deb.debian.org", cfg.gateway.allowed_domains)
        self.assertIn("security.debian.org", cfg.gateway.allowed_domains)
        # Idempotent second call adds zero duplicates
        res2 = apply_gateway_preset(cfg, "debian_apt")
        self.assertEqual(res2["added_domains"], [])

        usb_node = cfg.get_node("usb2")
        self.assertEqual(_rndis_master_host_for_node(usb_node), "10.77.2.1")
        creds_usb = get_worker_proxy_credentials(cfg, usb_node)
        self.assertEqual(creds_usb["proxy_host"], "10.77.2.1")
        self.assertEqual(creds_usb["proxy_port"], 8888)
        self.assertIn("@10.77.2.1:8888", creds_usb["proxy_url"])
        self.assertIn('Acquire::http::Proxy "http://usb2:', creds_usb["apt_conf_content"])

        env_usb = build_worker_proxy_env(cfg, usb_node)
        self.assertIn("@10.77.2.1:8888", env_usb["HTTP_PROXY"])

        creds_wifi = get_worker_proxy_credentials(cfg, cfg.get_node("wifi1"))
        self.assertEqual(creds_wifi["proxy_host"], "192.168.1.200")

        with self.assertRaises(ValueError):
            get_worker_proxy_credentials(cfg, cfg.get_node("node0"))

    def test_cli_onboard_tier2_flags_and_gateway_preset_creds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="cli-t2-lab",
                auth_token="cli-t2-token-0123456789abcdef",
                dashboard_port=0,
                gateway=GatewayConfig(enabled=False, mode="allowlist", port=8888, allowed_domains=["github.com"]),
                nodes=[
                    NodeConfig(id="node0", host="192.168.1.200", role="master", auth_token="cli-t2-token-0123456789abcdef"),
                    NodeConfig(
                        id="usb1",
                        host="10.77.1.2",
                        usb_host="10.77.1.2",
                        role="worker",
                        tier=2,
                        auth_token="usb1-tok-0123456789abcdef",
                        tags=["worker", "usb-hub", "usb-mode:rndis"],
                    ),
                ],
            )
            save_config(cfg, cfg_path)

            # 1. `pc onboard usb --mode tier2-debian --no-airgap-apt --rootfs-cache ... --rebuild-rootfs --dry-run --json`
            captured_opts = []

            def fake_onboard(opts, **_kw):
                captured_opts.append(opts)
                return {"ok": True, "dry_run": True, "mode": opts.mode, "node_id": "usb2", "tier": 2}

            buf = io.StringIO()
            with mock.patch("phonecluster.onboard.run_onboard", side_effect=fake_onboard):
                with redirect_stdout(buf):
                    rc = cli_main([
                        "--config", str(cfg_path), "onboard", "usb",
                        "--mode", "tier2-debian",
                        "--no-airgap-apt",
                        "--rootfs-cache", str(Path(td) / "rootfs.tar.gz"),
                        "--rebuild-rootfs",
                        "--dry-run", "--json",
                    ])
            self.assertEqual(rc, 0)
            self.assertEqual(len(captured_opts), 1)
            o = captured_opts[0]
            self.assertEqual(o.setup_mode, "tier2-debian")
            self.assertIs(o.airgap_apt, False)
            self.assertTrue(o.rebuild_rootfs)
            self.assertEqual(str(o.rootfs_cache), str(Path(td) / "rootfs.tar.gz"))

            # 2. `pc onboard --upgrade-tier2 usb1 --uninstall-termux --airgap-apt --dry-run --json`
            captured_opts.clear()
            buf = io.StringIO()
            with mock.patch("phonecluster.onboard.run_onboard", side_effect=fake_onboard):
                with redirect_stdout(buf):
                    rc2 = cli_main([
                        "--config", str(cfg_path), "onboard",
                        "--upgrade-tier2", "usb1",
                        "--uninstall-termux",
                        "--airgap-apt",
                        "--dry-run", "--json",
                    ])
            self.assertEqual(rc2, 0)
            o2 = captured_opts[0]
            self.assertEqual(o2.upgrade_tier2, "usb1")
            self.assertTrue(o2.uninstall_termux)
            self.assertIs(o2.airgap_apt, True)

            # 3. `pc gateway preset list --json` and `pc gateway preset debian_apt --json`
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_p1 = cli_main(["--config", str(cfg_path), "gateway", "preset", "list", "--json"])
            self.assertEqual(rc_p1, 0)
            self.assertIn("debian_apt", json.loads(buf.getvalue())["presets"])

            buf = io.StringIO()
            with mock.patch("phonecluster.cli._reload_running_dashboard_gateway", return_value={"reloaded": False, "method": "none", "gateway_enabled": False, "gateway_port": 8888, "gateway_listening": False}):
                with redirect_stdout(buf):
                    rc_p2 = cli_main(["--config", str(cfg_path), "gateway", "preset", "debian_apt", "--json"])
            self.assertEqual(rc_p2, 0)
            self.assertIn("deb.debian.org", load_config(cfg_path).gateway.allowed_domains)

            # 4. `pc gateway creds usb1 --apt-conf`
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_c = cli_main(["--config", str(cfg_path), "gateway", "creds", "usb1", "--apt-conf"])
            self.assertEqual(rc_c, 0)
            self.assertIn("@10.77.1.1:8888/", buf.getvalue())

    def test_dashboard_install_service_preview_and_apply(self) -> None:
        unit_txt = render_dashboard_systemd_unit(
            user="pi",
            repo_dir=Path("/home/pi/phonecluster"),
            config_path=Path("/home/pi/phonecluster/config/cluster.json"),
            bind="0.0.0.0",
            port=8080,
            require_auth=True,
        )
        self.assertIn("User=pi", unit_txt)
        self.assertIn("NoNewPrivileges=yes", unit_txt)
        self.assertIn("--require-auth", unit_txt)
        with self.assertRaises(ValueError):
            render_dashboard_systemd_unit(
                user="bad;user",
                repo_dir=Path("/home/pi/phonecluster"),
                config_path=Path("/home/pi/phonecluster/config/cluster.json"),
            )

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            unit_path = Path(td) / "phonecluster-dashboard.service"
            cfg = ClusterConfig(
                cluster_name="svc-lab",
                auth_token="svc-lab-token-0123456789abcdef",
                nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master", auth_token="svc-lab-token-0123456789abcdef")],
            )
            save_config(cfg, cfg_path)

            cmds: list[list[str]] = []

            def fake_run(argv, **kwargs):
                self.assertFalse(kwargs.get("shell", True))
                cmds.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, "", "")

            with mock.patch("phonecluster.cli._poll_local_tcp_port", return_value=True):
                res = _install_dashboard_systemd_service(
                    cfg,
                    cfg_path,
                    user="pi",
                    bind="127.0.0.1",
                    port=8080,
                    require_auth=True,
                    apply_changes=True,
                    unit_path=unit_path,
                    cmd_runner=fake_run,
                    poll_timeout_sec=0.5,
                )
            self.assertTrue(res["ok"])
            self.assertTrue(res["applied"])
            self.assertTrue(res["dashboard_listening"])
            self.assertTrue(unit_path.is_file())
            self.assertEqual(
                cmds,
                [
                    ["systemctl", "daemon-reload"],
                    ["systemctl", "enable", "phonecluster-dashboard.service"],
                    ["systemctl", "restart", "phonecluster-dashboard.service"],
                ],
            )

    def test_live_dashboard_auto_reloads_and_starts_gateway_on_cli_enable(self) -> None:
        token = "live-gw-reload-token-0123456789"
        gw_port = _free_port()
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="live-gw-lab",
                auth_token=token,
                dashboard_require_auth=True,
                gateway=GatewayConfig(enabled=False, mode="allowlist", bind_host="127.0.0.1", port=gw_port, allowed_domains=["github.com"]),
                nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master", worker_port=19879, auth_token=token)],
            )
            save_config(cfg, cfg_path)
            ctrl = MasterController(cfg)
            srv = DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl,
                config_path=cfg_path,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
                enable_alerts=False,
            )
            dash_port = srv.server_address[1]
            # Persist actual ephemeral dashboard port so `pc gateway --enable` pokes this server!
            cfg.dashboard_port = dash_port
            save_config(cfg, cfg_path)
            srv.maybe_reload_config()

            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                self.assertFalse(srv.gateway_manager.is_running)

                # External CLI `pc gateway --enable` MUST hot-start the live gateway on gw_port!
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["--config", str(cfg_path), "gateway", "--enable", "--mode", "allowlist"])
                self.assertEqual(rc, 0)
                self.assertTrue(srv.gateway_manager.is_running)
                self.assertEqual(srv.gateway_manager.bound_port, gw_port)
                self.assertIn("now listening", buf.getvalue())

                # External CLI `pc gateway --disable` MUST hot-stop the live gateway!
                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    rc2 = cli_main(["--config", str(cfg_path), "gateway", "--disable"])
                self.assertEqual(rc2, 0)
                self.assertFalse(srv.gateway_manager.is_running)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_doctor_flags_missing_debian_apt_allowlist_and_state_vault_allows_tier2_module(self) -> None:
        self.assertTrue(is_code_only_relpath("phonecluster/tier2_debian.py"))
        self.assertFalse(is_code_only_relpath("config/cluster.json"))
        self.assertFalse(is_code_only_relpath("apps/custom/my_app.json"))

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="doc-t2-lab",
                auth_token="doc-t2-tok-0123456789abcdef",
                gateway=GatewayConfig(enabled=True, mode="allowlist", port=0, allowed_domains=["github.com"]),
                nodes=[
                    NodeConfig(id="node0", host="127.0.0.1", role="master", auth_token="doc-t2-tok-0123456789abcdef"),
                    NodeConfig(id="usb1", host="10.77.1.2", usb_host="10.77.1.2", role="worker", tier=2, auth_token="u1-tok-0123456789abcdef", tags=["worker", "usb-mode:rndis"]),
                ],
            )
            save_config(cfg, cfg_path)
            rep1 = run_doctor(cfg_path, check_remote=False)
            apt_checks1 = [c for c in rep1["checks"] if c["name"] == "USB Tier 2 APT Proxy Allowlist"]
            self.assertEqual(len(apt_checks1), 1)
            self.assertEqual(apt_checks1[0]["status"], "warn")
            self.assertIn("pc gateway preset debian_apt", apt_checks1[0]["fix_hint"])

            apply_gateway_preset(cfg, "debian_apt")
            save_config(cfg, cfg_path)
            rep2 = run_doctor(cfg_path, check_remote=False)
            apt_checks2 = [c for c in rep2["checks"] if c["name"] == "USB Tier 2 APT Proxy Allowlist"]
            self.assertEqual(apt_checks2, [])

    def test_verifier_regressions_py39_argparse_defaults_and_wifi_tier2_guard(self) -> None:
        from phonecluster.cli import build_parser
        from phonecluster.onboard import plan_onboarding_strategy

        # 1. Verify Python 3.9-3.13 argparse invariant: positional/optional args with `choices`
        #    MUST NOT have a string `default=""` outside `choices` (caused crash on Py 3.9-3.13).
        parser = build_parser()
        sub_action = next(a for a in parser._actions if getattr(a, "choices", None) and isinstance(a.choices, dict))
        gw_parser = sub_action.choices["gateway"]
        gw_act = next(a for a in gw_parser._actions if a.dest == "gw_action")
        self.assertIsNone(gw_act.default)
        onb_parser = sub_action.choices["onboard"]
        setup_act = next(a for a in onb_parser._actions if a.dest == "setup_mode")
        self.assertIsNone(setup_act.default)

        # 2. Verify `--mode tier2-debian` rejects incompatible `wifi`-only transport cleanly
        with self.assertRaises(ValueError):
            plan_onboarding_strategy(
                {"platform": "android", "os_env": "termux"},
                has_root=True,
                mode="wifi",
                requested_tier="auto",
                setup_mode="tier2-debian",
            )


if __name__ == "__main__":
    unittest.main()
