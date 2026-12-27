"""Tests for the 24/7 Operations Pack (Alerts, Battery Guard, Cordon/Drain, Cluster-as-Code, Encrypted Vault, Net Config, Container Hardening & New Stacks)."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import stat
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from phonecluster.alerts import (
    AlertManager,
    redact_alerts_config,
    validate_alert_url,
)
from phonecluster.apps import AppCatalog, AppManager, select_node_for_app
from phonecluster.battery_guard import (
    BatteryHealthGuard,
    cordon_node,
    drain_node,
    extract_battery_details,
    uncordon_node,
)
from phonecluster.cli import main as cli_main
from phonecluster.config import (
    AlertsConfig,
    AutoUpdateConfig,
    ClusterConfig,
    IngressRouteConfig,
    NodeConfig,
    SafetyConfig,
    save_config,
)
from phonecluster.dashboard import DASHBOARD_HTML, DashboardHTTPServer
from phonecluster.doctor import run_doctor
from phonecluster.master import JobSpec, MasterController, NodeSnapshot
from phonecluster.net_config import generate_mikrotik_config, generate_wireguard_config
from phonecluster.stack_sync import (
    apply_cluster_stack,
    export_cluster_stack,
    plan_cluster_stack,
)
from phonecluster.state_vault import (
    VAULT_ENC_MAGIC,
    StateVault,
    create_master_state_snapshot,
    decrypt_vault_bytes,
    encrypt_vault_bytes,
    init_vault_keyfile,
    read_and_verify_snapshot_archive,
    restore_master_state_snapshot,
    validate_vault_keyfile,
)
from phonecluster.supervisor import ManagedService, ServiceSupervisor, validate_docker_adapter
from phonecluster.telemetry import read_battery_via_sysfs

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_cluster(
    *,
    require_auth: bool = False,
    ingress_routes: list[IngressRouteConfig] | None = None,
) -> ClusterConfig:
    return ClusterConfig(
        cluster_name="ops-test-cluster",
        auth_token="master-secret-token-0123456789abcdef0123456789",
        app_secret_key="app-secret-key-never-export-me-0123456789",
        dashboard_port=8080,
        dashboard_require_auth=require_auth,
        nodes=[
            NodeConfig(
                id="node0",
                role="master",
                host="192.168.1.200",
                tier=3,
                pool="docker",
                auth_token="tok-node0-abcdef0123456789",
            ),
            NodeConfig(
                id="node1",
                role="worker",
                host="192.168.1.201",
                tier=3,
                pool="docker",
                auth_token="tok-node1-abcdef0123456789",
                tls_fingerprint="a" * 64,
            ),
            NodeConfig(
                id="node2",
                role="worker",
                host="192.168.1.202",
                tier=3,
                pool="docker",
                auth_token="tok-node2-abcdef0123456789",
                tls_fingerprint="b" * 64,
            ),
        ],
        ingress_routes=list(ingress_routes or []),
    )


class _FakeHTTPResponse:
    def __init__(self, status: int = 200, body: bytes = b"ok") -> None:
        self.status = status
        self._body = body

    def read(self, _n: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *_args: object) -> None:
        return None


class AlertEngineTests(unittest.TestCase):
    def test_ssrf_url_validation_and_ntfy_loopback_exception(self) -> None:
        cfg = _make_cluster(
            ingress_routes=[
                IngressRouteConfig(
                    listen_port=8094,
                    target_node="node1",
                    target_port=8094,
                    proto="tcp",
                    app_name="ntfy-alerts",
                    enabled=True,
                )
            ]
        )
        # Blocks cloud metadata, link-local, 0.0.0.0, file://, and arbitrary loopback
        for bad in (
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0:8080/hook",
            "file:///etc/passwd",
            "http://127.0.0.1:8080/internal",
            "http://127.0.0.1:8094/hook",  # wrong channel for loopback
        ):
            ch = "webhook" if "8094" in bad else "ntfy"
            with self.assertRaises(ValueError, msg=f"Expected rejection for {bad}"):
                validate_alert_url(bad, channel=ch, config=cfg)

        # Allows registered local ntfy-alerts loopback ONLY on channel="ntfy" + matching port
        ok_local = validate_alert_url("http://127.0.0.1:8094/phonecluster", channel="ntfy", config=cfg)
        self.assertEqual(ok_local, "http://127.0.0.1:8094/phonecluster")

        # Rejects loopback ntfy when ntfy-alerts is NOT registered in cluster ingress
        cfg_empty = _make_cluster()
        with self.assertRaises(ValueError):
            validate_alert_url("http://127.0.0.1:8094/phonecluster", channel="ntfy", config=cfg_empty)

    def test_cooldown_severity_redaction_hmac_and_deadman(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = _make_cluster()
            cfg.alerts = AlertsConfig(
                enabled=True,
                ntfy_url="https://ntfy.example.com/pc",
                ntfy_token="ntfy-super-secret",
                telegram_bot_token="123456:ABCDEF-bot-secret",
                telegram_chat_id="-100123456",
                discord_webhook_url="https://discord.com/api/webhooks/111/secret-tok",
                webhook_url="https://hooks.example.com/alerts",
                webhook_hmac_secret="hmac-top-secret-key",
                deadman_ping_url="https://hc-ping.com/secret-uuid-1234",
                deadman_interval_sec=300,
                cooldown_sec=300,
                min_severity="warning",
            )
            # Redaction must never leak secrets
            red = redact_alerts_config(cfg.alerts)
            serialized = json.dumps(red)
            for secret in ("ntfy-super-secret", "ABCDEF-bot-secret", "secret-tok", "hmac-top-secret-key", "secret-uuid-1234"):
                self.assertNotIn(secret, serialized)
            self.assertTrue(red["ntfy_token_set"])
            self.assertTrue(red["telegram_bot_token_set"])
            self.assertTrue(red["discord_webhook_set"])
            self.assertTrue(red["webhook_hmac_secret_set"])
            self.assertTrue(red["deadman_ping_url_set"])

            sent_reqs: list[urllib.request.Request] = []

            class _MockOpener:
                def open(self, req: urllib.request.Request, timeout: float = 8.0) -> _FakeHTTPResponse:
                    sent_reqs.append(req)
                    return _FakeHTTPResponse(200, b"ok")

            clock = [1000.0]
            ctrl = MasterController(cfg)
            mgr = AlertManager(ctrl, state_dir=Path(td), now_fn=lambda: clock[0], opener=_MockOpener())
            try:
                # Below min_severity ("info" < "warning") -> dropped
                r_info = mgr.dispatch("k:info", "Info", "skip me", severity="info", wait=True)
                self.assertFalse(r_info["dispatched"])
                self.assertEqual(r_info["reason"], "below_min_severity")

                # Warning dispatched synchronously -> hits all 4 channels (ntfy, telegram, discord, webhook)
                r1 = mgr.dispatch("node:node1:hot", "Hot", "43C on node1", severity="warning", node_id="node1", wait=True)
                self.assertTrue(r1["dispatched"])
                self.assertEqual(len(sent_reqs), 4)

                # Verify HMAC-SHA256 signature on generic webhook request
                wh_req = next(r for r in sent_reqs if r.full_url == "https://hooks.example.com/alerts")
                sig_hdr = wh_req.get_header("X-phonecluster-signature")
                expected_sig = "sha256=" + hmac.new(b"hmac-top-secret-key", wh_req.data or b"", hashlib.sha256).hexdigest()
                self.assertEqual(sig_hdr, expected_sig)

                # Immediate duplicate key within 300s -> cooldown suppressed
                r2 = mgr.dispatch("node:node1:hot", "Hot again", "43C", severity="warning", wait=True)
                self.assertFalse(r2["dispatched"])
                self.assertEqual(r2["reason"], "cooldown_active")

                # Advance clock past cooldown -> allowed again
                clock[0] += 305.0
                r3 = mgr.dispatch("node:node1:hot", "Hot after cd", "44C", severity="critical", wait=True)
                self.assertTrue(r3["dispatched"])

                # Verify 0600 history file persisted
                hp = Path(td) / "alerts_history.json"
                self.assertTrue(hp.is_file())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(hp.stat().st_mode), 0o600)

                # Dead-man's switch ping
                dm = mgr.ping_deadman_once()
                self.assertTrue(dm["ok"])
                self.assertEqual(sent_reqs[-1].full_url, "https://hc-ping.com/secret-uuid-1234")
            finally:
                mgr.stop()


class BatteryGuardAndNodeDrainTests(unittest.TestCase):
    def test_sysfs_expanded_battery_telemetry_and_wear_pct(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "battery"
            bdir.mkdir()
            (bdir / "type").write_text("Battery\n", encoding="utf-8")
            (bdir / "capacity").write_text("82\n", encoding="utf-8")
            (bdir / "status").write_text("Charging\n", encoding="utf-8")
            (bdir / "temp").write_text("365\n", encoding="utf-8")
            (bdir / "health").write_text("Good\n", encoding="utf-8")
            (bdir / "voltage_now").write_text("4185000\n", encoding="utf-8")
            (bdir / "current_now").write_text("950000\n", encoding="utf-8")
            (bdir / "cycle_count").write_text("412\n", encoding="utf-8")
            (bdir / "charge_full").write_text("3200000\n", encoding="utf-8")
            (bdir / "charge_full_design").write_text("4000000\n", encoding="utf-8")

            info = read_battery_via_sysfs(base_dir=Path(td))
            self.assertIsNotNone(info)
            assert info is not None
            self.assertEqual(info.percentage, 82)
            self.assertEqual(info.status, "CHARGING")
            self.assertEqual(info.health, "GOOD")
            self.assertAlmostEqual(info.temperature_c or 0.0, 36.5, places=1)
            self.assertEqual(info.voltage_mv, 4185)
            self.assertEqual(info.current_ma, 950)
            self.assertEqual(info.cycle_count, 412)
            self.assertAlmostEqual(info.wear_pct or 0.0, 20.0, places=1)

            # Backward-compatible extraction supports legacy string battery_health + battery_details
            det = extract_battery_details(
                {
                    "battery_pct": 82,
                    "battery_status": "CHARGING",
                    "battery_health": "GOOD",
                    "battery_details": info.to_details_dict(),
                }
            )
            self.assertEqual(det["voltage_mv"], 4185)
            self.assertAlmostEqual(det["wear_pct"] or 0.0, 20.0, places=1)

    def test_swell_risk_detection_auto_cordon_and_scheduler_skip(self) -> None:
        cfg = _make_cluster()
        cfg.safety = SafetyConfig(
            battery_webhook_url="https://hooks.example.com/plug-off",
            auto_cordon_on_battery_critical=True,
            auto_drain_on_critical=False,
        )
        ctrl = MasterController(cfg)
        clock = [10_000.0]
        webhooks_fired: list[tuple[str, dict]] = []
        guard = BatteryHealthGuard(
            ctrl,
            now_fn=lambda: clock[0],
            webhook_post_fn=lambda u, p: (webhooks_fired.append((u, p)) or True),
        )

        # 1. Sustained float voltage >= 4250 mV at >= 95% for > 12h triggers warning, >= 24h critical
        float_health = {
            "battery_pct": 99,
            "battery_status": "CHARGING",
            "battery_health": "GOOD",
            "temp_c": 34.0,
            "battery_details": {"voltage_mv": 4310, "temp_c": 34.0, "status": "CHARGING", "health": "GOOD"},
        }
        r0 = guard.evaluate_node_health("node1", float_health, now=clock[0])
        self.assertEqual(r0["risk_level"], "ok")
        clock[0] += 13 * 3600.0
        r13 = guard.evaluate_node_health("node1", float_health, now=clock[0])
        self.assertEqual(r13["risk_level"], "warning")
        self.assertEqual(r13["findings"][0]["code"], "sustained_high_float_voltage")

        # 2. Charging over-temp >= 42.0C triggers critical + cutoff webhook + auto-cordon
        hot_charge_snap = NodeSnapshot(
            node=cfg.get_node("node1"),
            online=True,
            health={
                "battery_pct": 85,
                "battery_status": "CHARGING",
                "battery_health": "GOOD",
                "temp_c": 43.2,
                "ready_for_jobs": True,
                "cpu_cores": 8,
                "mem_available_mb": 4096,
                "tools": {"docker": True, "distccd": True, "mpirun": True},
                "services": {"distccd_3632": True},
            },
        )
        healthy_snap = NodeSnapshot(
            node=cfg.get_node("node2"),
            online=True,
            health={
                "battery_pct": 55,
                "battery_status": "DISCHARGING",
                "battery_health": "GOOD",
                "temp_c": 31.0,
                "ready_for_jobs": True,
                "cpu_cores": 8,
                "mem_available_mb": 4096,
                "tools": {"docker": True, "distccd": True, "mpirun": True},
                "services": {"distccd_3632": True},
            },
        )
        reps = guard.process_snapshots([hot_charge_snap, healthy_snap], now=clock[0])
        self.assertEqual(reps["node1"]["risk_level"], "critical")
        self.assertTrue(cfg.get_node("node1").cordoned)
        self.assertEqual(len(webhooks_fired), 1)
        self.assertEqual(webhooks_fired[0][1]["event"], "charge_off")

        # 3. Cordoned node1 is skipped by apps.py smart placement AND master workload builders
        prof = AppCatalog().get_profile("beszel-hub")
        picked_snap, _adapter, _why = select_node_for_app(prof, [hot_charge_snap, healthy_snap], cfg)
        self.assertEqual(picked_snap.node.id, "node2")

        distcc_str = ctrl.build_distcc_hosts(snapshots=[hot_charge_snap, healthy_snap])
        self.assertNotIn("192.168.1.201", distcc_str)
        self.assertIn("192.168.1.202", distcc_str)

        mpi_str = ctrl.build_mpi_hostfile(snapshots=[hot_charge_snap, healthy_snap])
        self.assertNotIn("192.168.1.201", mpi_str)
        self.assertIn("192.168.1.202", mpi_str)

        # 4. Critical low battery <= 15% while discharging
        low_rep = guard.evaluate_node_health(
            "node2",
            {"battery_pct": 12, "battery_status": "DISCHARGING", "battery_health": "GOOD", "temp_c": 30.0},
            now=clock[0],
        )
        self.assertEqual(low_rep["risk_level"], "critical")
        self.assertEqual(low_rep["findings"][0]["code"], "critical_low_battery")

        # Uncordon restores scheduling
        uncordon_node(ctrl, "node1")
        self.assertFalse(cfg.get_node("node1").cordoned)

    def test_drain_node_migrates_apps_and_keeps_unmigratable_alive(self) -> None:
        cfg = _make_cluster()
        ctrl = MasterController(cfg)

        with mock.patch.object(
            ctrl.apps,
            "list_deployed",
            return_value=[
                {"name": "beszel-hub", "node_id": "node1", "adapter": "tier3_docker", "status": "running"},
                {"name": "ntfy-alerts", "node_id": "node1", "adapter": "tier3_docker", "status": "running"},
            ],
        ):
            def _fake_move(app_name: str, **_kwargs: object) -> dict:
                if app_name == "beszel-hub":
                    return {"ok": True, "app": app_name, "from_node": "node1", "to_node": "node2", "adapter": "tier3_docker"}
                raise ValueError("No eligible uncordoned target node with sufficient RAM")

            with mock.patch.object(ctrl.apps, "move_app", side_effect=_fake_move) as mv_mock, \
                 mock.patch.object(ctrl.apps, "service_action") as act_mock:
                res = drain_node(ctrl, "node1", target_node="node2")

        self.assertTrue(cfg.get_node("node1").cordoned)
        self.assertEqual(len(res["migrated"]), 1)
        self.assertEqual(res["migrated"][0]["app"], "beszel-hub")
        self.assertEqual(len(res["unmigratable"]), 1)
        self.assertEqual(res["unmigratable"][0]["app"], "ntfy-alerts")
        self.assertEqual(mv_mock.call_count, 2)
        # Unmigratable app MUST NOT be killed
        act_mock.assert_not_called()


class ClusterAsCodeStackTests(unittest.TestCase):
    def test_export_strips_secrets_and_plan_apply_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg = _make_cluster(
                ingress_routes=[
                    IngressRouteConfig(
                        listen_port=8092,
                        target_node="node1",
                        target_port=8092,
                        proto="tcp",
                        app_name="beszel-hub",
                        enabled=True,
                    )
                ]
            )
            save_config(cfg, cfg_path)
            ctrl = MasterController(cfg)

            # Seed apps_state.json containing sensitive env overrides
            ctrl.apps._record_app_state(
                "beszel-hub",
                node_id="node1",
                adapter="tier3_docker",
                tier=3,
                env_overrides={
                    "TZ": "Europe/Bratislava",
                    "ADMIN_PASSWORD": "super-secret-password",
                    "API_TOKEN": "tok-leak-test",
                    "DYN_KEY": "{{secret:admin}}",
                },
                expose=True,
                config_path=cfg_path,
            )

            with mock.patch.object(ctrl.apps, "list_deployed", return_value=[]):
                exported = export_cluster_stack(ctrl, config_path=cfg_path)

            raw_dump = json.dumps(exported)
            for forbidden in (
                cfg.auth_token,
                cfg.app_secret_key,
                "tok-node1",
                "super-secret-password",
                "tok-leak-test",
                "{{secret:admin}}",
            ):
                self.assertNotIn(forbidden, raw_dump)
            self.assertEqual(exported["apps"][0]["env"], {"TZ": "Europe/Bratislava"})

            # Plan against a desired stack with 1 in-sync, 1 missing deploy, and 1 missing node
            desired = {
                "schema_version": 1,
                "apps": [
                    {"app": "beszel-hub", "node": "node1", "tier": 3, "env": {"TZ": "UTC"}, "expose": True},
                    {"app": "ntfy-alerts", "node": "node2", "tier": 3, "env": {}, "expose": True},
                    {"app": "memos-notes", "node": "ghost99", "tier": 3, "env": {}, "expose": True},
                ],
                "ingress_routes": [
                    {"listen_port": 8092, "target_node": "node1", "target_port": 8092, "proto": "tcp", "app_name": "beszel-hub"},
                    {"listen_port": 8094, "target_node": "node2", "target_port": 8094, "proto": "tcp", "app_name": "ntfy-alerts"},
                ],
            }
            with mock.patch.object(ctrl.apps, "list_deployed", return_value=[]):
                plan = plan_cluster_stack(ctrl, desired, config_path=cfg_path)

            acts_by_app = {a["app"]: a["action"] for a in plan["apps"]}
            self.assertEqual(acts_by_app["beszel-hub"], "in_sync")
            self.assertEqual(acts_by_app["ntfy-alerts"], "deploy")
            self.assertEqual(acts_by_app["ghost99"] if "ghost99" in acts_by_app else acts_by_app["memos-notes"], "missing_node")

            # Apply deploys only missing apps (never re-deploys in_sync beszel-hub)
            deployed_calls: list[str] = []

            def _fake_deploy(name: str, **_kw: object) -> dict:
                deployed_calls.append(name)
                return {"ok": True, "name": name, "node_id": "node2"}

            with mock.patch.object(ctrl.apps, "list_deployed", return_value=[]), \
                 mock.patch.object(ctrl.apps, "deploy", side_effect=_fake_deploy):
                apply_res = apply_cluster_stack(ctrl, desired, config_path=cfg_path)
            self.assertTrue(apply_res["ok"])
            self.assertNotIn("beszel-hub", deployed_calls)
            self.assertIn("ntfy-alerts", deployed_calls)
            self.assertIn("memos-notes", deployed_calls)


class EncryptedVaultBackupTests(unittest.TestCase):
    def test_keyfile_validation_and_encrypt_then_mac_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_repo = root / "repo"
            fake_repo.mkdir()
            ext_dir = root / "external_keys"
            ext_dir.mkdir()

            # Reject keyfile inside git repo
            with self.assertRaises(ValueError):
                init_vault_keyfile(str(fake_repo / "backup.key"), repo_root=fake_repo)

            # Create valid external 0600 keyfile
            key_path = init_vault_keyfile(str(ext_dir / "backup.key"), repo_root=fake_repo)
            self.assertEqual(len(key_path.read_bytes()), 32)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)

            # Reject overly permissive 0644 keyfile
            if os.name != "nt":
                bad_key = ext_dir / "open.key"
                bad_key.write_bytes(b"k" * 32)
                os.chmod(bad_key, 0o644)
                with self.assertRaises(ValueError):
                    validate_vault_keyfile(str(bad_key), repo_root=fake_repo)

            # Verify derived key NEVER appears in subprocess argv during encrypt/decrypt
            key_bytes = key_path.read_bytes()
            key_hex = key_bytes.hex()
            seen_argvs: list[list[str]] = []
            orig_popen = subprocess.Popen

            def _spy_popen(argv: list[str], *args: object, **kwargs: object) -> subprocess.Popen:
                seen_argvs.append([str(a) for a in argv])
                self.assertIn("pass_fds", kwargs)
                self.assertTrue(len(kwargs["pass_fds"]) == 1)  # type: ignore[arg-type]
                joined = " ".join(str(a) for a in argv)
                self.assertNotIn(key_hex, joined)
                self.assertIn("-pass fd:", joined)
                return orig_popen(argv, *args, **kwargs)

            plaintext = b"PhoneCluster confidential profile snapshot tar payload " * 64
            with mock.patch("phonecluster.state_vault.subprocess.Popen", side_effect=_spy_popen):
                enc = encrypt_vault_bytes(plaintext, key_bytes)
                self.assertTrue(enc.startswith(VAULT_ENC_MAGIC))
                dec = decrypt_vault_bytes(enc, key_bytes)
                self.assertEqual(dec, plaintext)
            self.assertEqual(len(seen_argvs), 2)

            # Single-byte ciphertext tamper MUST fail HMAC BEFORE invoking openssl -d!
            tampered = bytearray(enc)
            tampered[len(VAULT_ENC_MAGIC) + 32 + 5] ^= 0xFF
            with mock.patch("phonecluster.state_vault._run_openssl_enc_fd") as mock_ssl:
                with self.assertRaises(ValueError) as ctx:
                    decrypt_vault_bytes(bytes(tampered), key_bytes)
                self.assertIn("HMAC", str(ctx.exception))
                mock_ssl.assert_not_called()

            # Full Master snapshot + verify + restore round-trip with .tar.gz.pcenc
            cfg_dir = fake_repo / "config"
            cfg_dir.mkdir()
            cfg_path = cfg_dir / "cluster.json"
            cfg_path.write_text('{"cluster_name": "enc-test"}\n', encoding="utf-8")
            (cfg_dir / "apps_state.json").write_text('{"beszel-hub": {"node_id": "node1"}}\n', encoding="utf-8")
            bak_dir = root / "backups"
            rec = create_master_state_snapshot(
                snapshot_id="snap-enc-001",
                config_path=cfg_path,
                repo_root=fake_repo,
                state_dir=root / "state",
                backup_dir=bak_dir,
                min_free_disk_mb=1,
                key_bytes=key_bytes,
            )
            archive_path = Path(rec["archive_path"])
            self.assertTrue(archive_path.name.endswith(".tar.gz.pcenc"))
            self.assertTrue(rec["encrypted"])
            self.assertTrue(archive_path.read_bytes().startswith(VAULT_ENC_MAGIC))

            # Verify archive & restore after modifying config
            manifest, entries = read_and_verify_snapshot_archive(
                archive_path,
                key_bytes=key_bytes,
            )
            self.assertEqual(manifest["snapshot_id"], "snap-enc-001")
            self.assertIn("config/cluster.json", entries)
            cfg_path.write_text('{"cluster_name": "clobbered"}\n', encoding="utf-8")
            rest = restore_master_state_snapshot(
                archive_path,
                config_path=cfg_path,
                repo_root=fake_repo,
                state_dir=root / "state",
                key_bytes=key_bytes,
            )
            self.assertTrue(rest["restored"])
            self.assertIn("enc-test", cfg_path.read_text(encoding="utf-8"))


class NetConfigGeneratorTests(unittest.TestCase):
    def test_mikrotik_and_wireguard_generators(self) -> None:
        cfg = _make_cluster(
            ingress_routes=[
                IngressRouteConfig(listen_port=8222, target_node="node1", target_port=8222, proto="tcp", app_name="vaultwarden"),
                IngressRouteConfig(listen_port=21027, target_node="node2", target_port=21027, proto="udp", app_name="syncthing"),
            ]
        )
        mk = generate_mikrotik_config(cfg, vlan_subnet="10.50.0.0/24")
        txt = mk["config_text"]
        self.assertIn("/ip firewall filter", txt)
        self.assertIn("out-interface-list=WAN", txt)
        self.assertIn("dst-port=8222", txt)
        self.assertIn("dst-port=21027", txt)
        # Mandatory operational reminders
        self.assertIn("adb shell settings put global captive_portal_mode 0", txt)
        self.assertIn("allowed_master_ips", txt)

        wg = generate_wireguard_config(cfg, endpoint="home.example.org:51820", subnet="10.66.0.0/24")
        self.assertIn("[Interface]", wg["server_conf"])
        self.assertIn("8080, 8222", wg["server_conf"])
        self.assertIn("21027", wg["server_conf"])
        self.assertIn("Endpoint = home.example.org:51820", wg["client_conf"])
        self.assertIn("AllowedIPs = 10.66.0.1/32", wg["client_conf"])


class CatalogHardeningCliAndDashboardTests(unittest.TestCase):
    def test_full_catalog_integrity_zero_port_collisions_and_12_new_profiles(self) -> None:
        catalog = AppCatalog()
        profs = catalog.list_profiles()
        by_name = {p["name"]: p for p in profs}
        expected_new = {
            "vaultwarden",
            "syncthing",
            "privacy-vault-stack",
            "beszel-hub",
            "ntfy-alerts",
            "ops-watch-stack",
            "memos-notes",
            "linkding-bookmarks",
            "stirling-pdf",
            "knowledge-stash-stack",
            "mediamtx-cam-hub",
            "minecraft-network-stack",
        }
        self.assertTrue(expected_new.issubset(set(by_name.keys())))
        self.assertGreaterEqual(len(profs), 64)

        # Confirm ZERO exposed port collisions across all standalone app manifests
        seen_ports: dict[tuple[str, int], str] = {}
        for p in profs:
            if p["type"] != "app":
                continue
            for pt in p.get("ports") or []:
                ex = pt.get("expose")
                if not ex:
                    continue
                key = (str(pt["proto"]), int(ex))
                self.assertNotIn(
                    key,
                    seen_ports,
                    msg=f"Port collision {key} between '{seen_ports.get(key)}' and '{p['name']}'",
                )
                seen_ports[key] = p["name"]

        # Verify beszel-hub hardening flags validated cleanly
        dk_beszel = validate_docker_adapter(by_name["beszel-hub"]["adapters"]["tier3_docker"])
        self.assertTrue(dk_beszel["no_new_privileges"])
        self.assertTrue(dk_beszel["read_only"])
        # Every default capability is dropped except DAC_OVERRIDE: Beszel runs as root and has to create its
        # database in the data folder, which belongs to the worker's user (with ALL dropped it never starts).
        self.assertNotIn("DAC_OVERRIDE", dk_beszel["cap_drop"])
        self.assertTrue({"CHOWN", "SETUID", "SETGID", "NET_RAW", "MKNOD", "NET_BIND_SERVICE"} <= set(dk_beszel["cap_drop"]))
        self.assertEqual(dk_beszel["pids_limit"], 128)

    def test_supervisor_emits_docker_hardening_flags_and_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            called_cmds: list[list[str]] = []

            def _fake_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess:
                called_cmds.append([str(a) for a in argv])
                return subprocess.CompletedProcess(argv, 0, stdout="cid123\n", stderr="")

            sup = ServiceSupervisor(
                mock.SimpleNamespace(node_id="node1") if hasattr(mock, "SimpleNamespace") else type("_WS", (), {"node_id": "node1"})(),
                state_dir=Path(td),
                docker_data_root=Path(td) / "docker-data",
                cmd_runner=_fake_run,
                load_persisted=False,
            )
            svc = ManagedService(
                name="beszel-hub",
                adapter="tier3_docker",
                manifest={
                    "name": "beszel-hub",
                    "adapters": {
                        "tier3_docker": {
                            "image": "henrygd/beszel:latest",
                            "ports": ["8092:8090"],
                            "cap_drop": ["ALL"],
                            "no_new_privileges": True,
                            "read_only": True,
                            "tmpfs": ["/tmp:rw,noexec,nosuid,size=64m"],
                            "pids_limit": 128,
                        }
                    },
                },
                ports=[{"internal": 8090, "expose": 8092, "proto": "tcp"}],
                persistent_dir="beszel-hub",
                ram_mb_reserved=128,
                env={},
            )

            sup._services["beszel-hub"] = svc
            with mock.patch("phonecluster.supervisor.shutil.which", return_value="/usr/bin/docker"):
                ok, err = sup._start_docker_service("beszel-hub")
            self.assertTrue(ok, msg=f"docker start failed: {err}")

            run_cmd = next(c for c in called_cmds if "run" in c)
            self.assertIn("no-new-privileges:true", run_cmd)
            self.assertIn("--cap-drop", run_cmd)
            self.assertIn("ALL", run_cmd)
            self.assertIn("--read-only", run_cmd)
            self.assertIn("--tmpfs", run_cmd)
            self.assertIn("--pids-limit", run_cmd)
            self.assertIn("128", run_cmd)

            # Audit flags an unhardened container and passes a hardened one (deduplicating live vs manifest pc-app-beszel-hub)
            inspect_by_name = {
                "pc-app-beszel-hub": json.dumps(
                    [
                        {
                            "Name": "/pc-app-beszel-hub",
                            "State": {"Status": "running"},
                            "HostConfig": {
                                "Privileged": False,
                                "Memory": 134217728,
                                "SecurityOpt": ["no-new-privileges:true"],
                                "CapDrop": ["ALL"],
                                "ReadonlyRootfs": True,
                                "PidsLimit": 128,
                            },
                        }
                    ]
                ),
                "pc-legacy-bad": json.dumps(
                    [
                        {
                            "Name": "/pc-legacy-bad",
                            "State": {"Status": "running"},
                            "HostConfig": {
                                "Privileged": True,
                                "Memory": 0,
                                "SecurityOpt": [],
                                "CapDrop": [],
                                "ReadonlyRootfs": False,
                                "PidsLimit": 0,
                            },
                        }
                    ]
                ),
            }

            def _fake_audit_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess:
                if "ps" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout="pc-app-beszel-hub\npc-legacy-bad\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout=inspect_by_name[str(argv[-1])], stderr="")

            sup._cmd_runner = _fake_audit_run
            with mock.patch("phonecluster.supervisor.shutil.which", return_value="/usr/bin/docker"):
                audit = sup.audit_containers()
            self.assertEqual(audit["containers_checked"], 2)
            self.assertEqual(audit["flagged_count"], 1)
            by_c = {c["name"]: c for c in audit["containers"]}
            self.assertTrue(by_c["pc-app-beszel-hub"]["hardened"])
            self.assertFalse(by_c["pc-legacy-bad"]["hardened"])
            self.assertIn("running privileged", by_c["pc-legacy-bad"]["issues"])

    def test_cli_subcommands_and_doctor_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg = _make_cluster()
            save_config(cfg, cfg_path)

            def _run_cli(argv: list[str]) -> tuple[int, str]:
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = cli_main(["--config", str(cfg_path), *argv])
                return rc, buf.getvalue()

            rc, out = _run_cli(["alerts", "status", "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("deadman", json.loads(out))

            rc, out = _run_cli(["alerts", "enable", "--ntfy-url", "https://ntfy.example.com/ops", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["alerts"]["enabled"])

            ext_key = Path(td) / "vault.key"
            rc, out = _run_cli(["auto-update", "backups", "init-key", str(ext_key), "--enable-encryption", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(ext_key.is_file())

            rc, out = _run_cli(["node", "cordon", "node1", "--reason", "cable test", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["cordoned"])

            # Doctor reports cordoned node + alerts + encrypted vault checks
            doc_rep = run_doctor(config_path=cfg_path, check_remote=False)
            check_names = {c["name"] for c in doc_rep["checks"]}
            self.assertIn("Cordoned Nodes", check_names)
            self.assertIn("Encrypted Profile Vault", check_names)
            self.assertIn("Alerting Engine", check_names)

            rc, out = _run_cli(["node", "uncordon", "node1", "--json"])
            self.assertEqual(rc, 0)
            self.assertFalse(json.loads(out)["cordoned"])

            stack_file = Path(td) / "cluster-stack.json"
            with mock.patch("phonecluster.apps.AppManager.list_deployed", return_value=[]):
                rc, _ = _run_cli(["stack", "export", "-o", str(stack_file)])
                self.assertEqual(rc, 0)
                self.assertTrue(stack_file.is_file())
                rc, out = _run_cli(["stack", "plan", "-f", str(stack_file), "--json"])
                self.assertEqual(rc, 0)
                self.assertTrue(json.loads(out)["in_sync"])

            rc, out = _run_cli(["net-config", "mikrotik", "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("captive_portal_mode 0", json.loads(out)["config_text"])

            rc, out = _run_cli(["net-config", "wireguard", "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("[Peer]", json.loads(out)["server_conf"])

    def test_dashboard_403_lockout_and_zero_innerhtml_ops_pack(self) -> None:
        # 1. Verify ZERO innerHTML from _usbhEl through end of script (covers USB hardening + Ops Pack!)
        idx = DASHBOARD_HTML.index("function _usbhEl(")
        tail = DASHBOARD_HTML[idx : DASHBOARD_HTML.index("</script>", idx)]
        for lineno, line in enumerate(tail.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue
            self.assertNotIn("innerHTML", line, msg=f"Forbidden innerHTML in zero-innerHTML section line {lineno}: {line}")

        # 2. Verify all mutating Ops Pack endpoints return 403 when dashboard_require_auth=False, and 200 when True
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg_off = _make_cluster(require_auth=False)
            save_config(cfg_off, cfg_path)
            ctrl_off = MasterController(cfg_off)
            srv_off = DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl_off,
                config_path=cfg_path,
                enable_pairing_beacon=False,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
                enable_alerts=False,
            )
            t = threading.Thread(target=srv_off.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            port = srv_off.server_address[1]
            try:
                base = f"http://127.0.0.1:{port}"
                hdrs = {
                    "Authorization": f"Bearer {cfg_off.auth_token}",
                    "Content-Type": "application/json",
                }
                for ep, body in (
                    ("/api/alerts/config", {"enabled": True}),
                    ("/api/alerts/test", {}),
                    ("/api/nodes/cordon", {"node_id": "node1", "cordoned": True}),
                    ("/api/nodes/drain", {"node_id": "node1", "dry_run": True}),
                    ("/api/stack/apply", {"stack": {"apps": []}, "dry_run": True}),
                ):
                    req = urllib.request.Request(base + ep, data=json.dumps(body).encode(), headers=hdrs, method="POST")
                    with self.assertRaises(urllib.error.HTTPError, msg=f"Expected 403 on {ep}") as ctx:
                        urllib.request.urlopen(req, timeout=20.0)
                    self.assertEqual(ctx.exception.code, 403)
                    ctx.exception.close()

                # Read-only GET endpoints succeed with Bearer token (mock list_deployed to avoid outbound RFC1918 timeout in CI)
                with mock.patch.object(ctrl_off.apps, "list_deployed", return_value=[]):
                    for get_ep in ("/api/alerts", "/api/stack/export", "/api/stack/plan"):
                        req = urllib.request.Request(base + get_ep, headers={"Authorization": f"Bearer {cfg_off.auth_token}"})
                        with urllib.request.urlopen(req, timeout=20.0) as resp:
                            self.assertEqual(resp.status, 200)
                            data = json.loads(resp.read().decode("utf-8"))
                            self.assertIsInstance(data, dict)

                # Enable require-auth -> mutating endpoints succeed
                with ctrl_off.config_lock:
                    ctrl_off.config.dashboard_require_auth = True
                req_c = urllib.request.Request(
                    base + "/api/nodes/cordon",
                    data=json.dumps({"node_id": "node1", "cordoned": True, "reason": "test"}).encode(),
                    headers=hdrs,
                    method="POST",
                )
                with urllib.request.urlopen(req_c, timeout=20.0) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(json.loads(resp.read().decode("utf-8"))["cordoned"])
            finally:
                srv_off.shutdown()
                srv_off.server_close()
                t.join(timeout=20.0)


if __name__ == "__main__":
    unittest.main()
