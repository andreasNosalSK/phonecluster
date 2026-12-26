"""Offline unit tests for Wave 2 Resilience, Security & Chaos modules.

Covers:
- `phonecluster.secrets_store` (EncryptedSecretsStore, Snap-Docker-safe `-e KEY` + `env=`,
  Tier 2 tmpfs ephemeral secrets, reboot hydration reconciliation, rotation recreate)
- `phonecluster.cluster_cron` (5-field cron parser, coolest-node selection, alert routing,
  strict Web UI vs CLI arbitrary-command security boundary)
- `phonecluster.master_standby` (pre-shared 0600 key, PCENC1 bundle, HMAC-before-write,
  passive sync, `--switch-to-wifi` / `--keep-usb` promotion, tar traversal/symlink defense,
  `allowed_master_ips` & mTLS audit)
- `phonecluster.scheduling_rules` (`depends_on_health` topo-sort / cycle detection / health
  waiter, `anti_affinity` direct + symmetric + two-step `pending_move` exclusion)
- `phonecluster.chaos` (all 5 local failure-injection scenarios & suite runner)

100% offline-safe (no real hardware, no RFC1918 connections, zero wall-clock sleeps).
"""

from __future__ import annotations

import io
import json
import os
import stat
import tarfile
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

from phonecluster.chaos import (
    CHAOS_SCENARIO_NAMES,
    run_chaos_allow_from,
    run_chaos_corrupt_vault,
    run_chaos_drop_usb,
    run_chaos_kill_mid_move,
    run_chaos_spike_temp,
    run_chaos_suite,
)
from phonecluster.cluster_cron import (
    BUILTIN_MAINTENANCE_JOBS,
    ClusterCronScheduler,
    CronJob,
    cron_matches,
    parse_cron_expression,
    select_coolest_node,
)
from phonecluster.config import (
    ClusterConfig,
    NetworkHardeningConfig,
    NodeConfig,
    SafetyConfig,
    TransportConfig,
    load_config,
    save_config,
)
from phonecluster.master import NodeSnapshot
from phonecluster.master_standby import (
    STANDBY_BUNDLE_FILENAME,
    StandbyConfig,
    build_standby_bundle,
    build_standby_ssh_command,
    init_standby_key,
    load_standby_key,
    promote_standby,
    receive_standby_bundle,
    standby_status,
    sync_to_standby,
    verify_standby_bundle_bytes,
)
from phonecluster.scheduling_rules import (
    anti_affinity_excluded_nodes,
    apply_anti_affinity_filter,
    topological_deploy_order,
    validate_anti_affinity,
    validate_depends_on_health,
    wait_for_dependencies_healthy,
)
from phonecluster.secrets_store import (
    EncryptedSecretsStore,
    build_tier3_docker_secret_flags,
    cleanup_tier2_ephemeral_secret_env,
    collect_worker_needs_secret_hydration,
    parse_secret_ref,
    reconcile_secret_hydration,
    redact_env_map,
    tier2_ephemeral_secret_env_path,
    validate_secret_name,
    write_tier2_ephemeral_secret_env,
)
from phonecluster.state_vault import encrypt_vault_bytes, is_encrypted_vault_file, sha256_file
from phonecluster.tls_ca import CA_CERT_FILENAME, CA_KEY_FILENAME, META_FILENAME


class SecretsStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pc-test-secrets-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.fake_repo = self.root / "repo"
        self.fake_repo.mkdir()
        self.state_dir = self.root / "state"
        self.key_path = self.root / "keys" / "secrets.key"
        self.store = EncryptedSecretsStore(
            self.state_dir,
            key_path=self.key_path,
            auto_init_key=True,
            repo_root=self.fake_repo,
        )

    def test_secret_name_validation_and_ref_parsing(self) -> None:
        self.assertEqual(validate_secret_name("db.password_1-prod"), "db.password_1-prod")
        for bad in ("", " ", "a/b", "..", "a..b", "has space", "x" * 65, "a:b"):
            with self.assertRaises(ValueError):
                validate_secret_name(bad)
        self.assertEqual(parse_secret_ref("secret://db_pass"), "db_pass")
        # Must leave appsecrets.py placeholders completely untouched!
        self.assertIsNone(parse_secret_ref("{{secret:mqtt}}"))
        self.assertIsNone(parse_secret_ref("{{secret:ntfy-alerts-token:ntfy-token}}"))
        self.assertIsNone(parse_secret_ref("plain-literal"))

    def test_encrypted_vault_crud_never_exposes_plaintext_in_metadata_or_disk(self) -> None:
        secret_val = "s3cr3t-operator-token-XYZ-999!"
        meta1 = self.store.set_secret("api_token", secret_val, metadata={"owner": "ops"})
        self.assertEqual(meta1["name"], "api_token")
        self.assertEqual(meta1["version"], 1)
        self.assertNotIn("value", meta1)
        self.assertNotIn(secret_val, json.dumps(meta1))
        self.assertEqual(len(meta1["sha256_prefix"]), 12)

        # Vault file is PCENC1 encrypted, 0600, and contains zero plaintext bytes
        self.assertTrue(is_encrypted_vault_file(self.store.vault_path))
        self.assertEqual(stat.S_IMODE(self.store.vault_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.key_path.stat().st_mode), 0o600)
        raw_disk = self.store.vault_path.read_bytes()
        self.assertNotIn(secret_val.encode("utf-8"), raw_disk)

        # list_secrets returns metadata ONLY
        listed = self.store.list_secrets()
        self.assertEqual(len(listed), 1)
        self.assertNotIn("value", listed[0])
        self.assertNotIn(secret_val, json.dumps(listed))

        # get_secret resolves internally
        self.assertEqual(self.store.get_secret("api_token"), secret_val)

        # Updating increments version
        meta2 = self.store.set_secret("api_token", "new-secret-value-2")
        self.assertEqual(meta2["version"], 2)
        self.assertNotEqual(meta2["sha256_prefix"], meta1["sha256_prefix"])
        self.assertEqual(self.store.get_secret("api_token"), "new-secret-value-2")

        # Delete works and returns False on second delete
        self.assertTrue(self.store.delete_secret("api_token"))
        self.assertFalse(self.store.delete_secret("api_token"))
        with self.assertRaises(KeyError):
            self.store.get_secret("api_token")

    def test_resolve_and_redact_preserves_appsecrets_and_blocks_plaintext_persistence(self) -> None:
        self.store.set_secret("pg_pass", "ultra-secret-pg-42")
        orig_env = {
            "POSTGRES_PASSWORD": "secret://pg_pass",
            "MQTT_PASS": "{{secret:mqtt}}",
            "TZ": "UTC",
        }
        resolved, used = self.store.resolve_env_secrets(orig_env)
        self.assertEqual(used, ["pg_pass"])
        self.assertEqual(resolved["POSTGRES_PASSWORD"], "ultra-secret-pg-42")
        # appsecrets placeholder untouched!
        self.assertEqual(resolved["MQTT_PASS"], "{{secret:mqtt}}")
        # Original dict untouched
        self.assertEqual(orig_env["POSTGRES_PASSWORD"], "secret://pg_pass")

        # Redacting already-resolved env strips plaintext back to secret://<name>
        redacted_by_names = self.store.redact_env_map(resolved, referenced_names=used)
        self.assertEqual(redacted_by_names["POSTGRES_PASSWORD"], "secret://pg_pass")
        self.assertEqual(redacted_by_names["MQTT_PASS"], "{{secret:mqtt}}")
        self.assertNotIn("ultra-secret-pg-42", json.dumps(redacted_by_names))

        redacted_by_map = redact_env_map(resolved, secret_key_refs={"POSTGRES_PASSWORD": "pg_pass"})
        self.assertEqual(redacted_by_map["POSTGRES_PASSWORD"], "secret://pg_pass")

    def test_tier3_docker_secret_flags_argv_safe_and_snap_safe(self) -> None:
        flags, sub_env = build_tier3_docker_secret_flags(
            {"DB_PASS": "top-secret-val", "API_KEY": "line1\nline2"},
            base_env={"PATH": "/usr/bin"},
        )
        # Bare `-e KEY` flags ONLY — zero `=VALUE` in argv, zero `--env-file` or `/run`!
        self.assertEqual(flags, ["-e", "API_KEY", "-e", "DB_PASS"])
        for arg in flags:
            self.assertNotIn("=", arg)
            self.assertNotIn("top-secret-val", arg)
            self.assertNotIn("line1", arg)
            self.assertNotIn("--env-file", arg)
            self.assertNotIn("/run", arg)
        self.assertEqual(sub_env["DB_PASS"], "top-secret-val")
        self.assertEqual(sub_env["API_KEY"], "line1\nline2")
        self.assertEqual(sub_env["PATH"], "/usr/bin")

        with self.assertRaises(ValueError):
            build_tier3_docker_secret_flags({"BAD-KEY": "val"}, base_env={})

    def test_tier2_ephemeral_secret_env_write_cleanup_and_symlink_refusal(self) -> None:
        rt = self.root / "runtime"
        rt.mkdir()
        path = write_tier2_ephemeral_secret_env(
            "home-assistant",
            {"MQTT_TOKEN": "tok-123", "DB_PASS": "pw-456"},
            runtime_dir=rt,
        )
        self.assertEqual(path, tier2_ephemeral_secret_env_path("home-assistant", runtime_dir=rt))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        self.assertIn("DB_PASS=pw-456\n", path.read_text(encoding="utf-8"))

        self.assertTrue(cleanup_tier2_ephemeral_secret_env("home-assistant", runtime_dir=rt))
        self.assertFalse(cleanup_tier2_ephemeral_secret_env("home-assistant", runtime_dir=rt))

        # Symlink target must be hard-refused
        decoy = self.root / "decoy.env"
        decoy.write_text("orig", encoding="utf-8")
        os.symlink(decoy, path)
        with self.assertRaises(ValueError):
            write_tier2_ephemeral_secret_env("home-assistant", {"A": "B"}, runtime_dir=rt)
        with self.assertRaises(ValueError):
            cleanup_tier2_ephemeral_secret_env("home-assistant", runtime_dir=rt)

    def test_reboot_hydration_collector_and_master_reconcile(self) -> None:
        rt = self.root / "rt-reboot"
        rt.mkdir()
        self.store.set_secret("ha_secret", "hydrated-secret-value")

        services = [
            {"name": "app-needs-hydrate", "adapter": "tier2_debian", "secret_refs": ["ha_secret"], "status": "stopped"},
            {"name": "app-already-hydrated", "adapter": "tier2_debian", "env": {"K": "secret://ha_secret"}, "status": "running"},
            {"name": "app-stopped-desired", "adapter": "tier2_debian", "secret_refs": ["ha_secret"], "desired_state": "stopped"},
            {"name": "app-explicit-flag", "adapter": "tier3_docker", "needs_secret_hydration": True, "status": "stopped"},
        ]
        # Only app-already-hydrated has its tmpfs secret file present
        write_tier2_ephemeral_secret_env("app-already-hydrated", {"K": "x"}, runtime_dir=rt)

        needed = collect_worker_needs_secret_hydration(services, runtime_dir=rt)
        self.assertEqual(needed, ["app-explicit-flag", "app-needs-hydrate"])

        # Master reconciler pushes resolved secrets to rebooted worker
        node = NodeConfig(id="node1", host="127.0.0.1", role="worker", tier=2)
        snap = NodeSnapshot(node=node, online=True, health={"needs_secret_hydration": ["app-needs-hydrate"]})
        apps_state = {
            "app-needs-hydrate": {
                "node_id": "node1",
                "adapter": "tier2_debian",
                "env_overrides": {"API_SECRET": "secret://ha_secret"},
            }
        }
        pushed: list[tuple[str, str, dict[str, str]]] = []

        def _hydrate(n: NodeConfig, app: str, env: dict[str, str], _rec: dict[str, object]) -> dict[str, object]:
            pushed.append((n.id, app, dict(env)))
            return {"ok": True, "detail": "hydrated and started"}

        res = reconcile_secret_hydration(
            None,
            [snap],
            self.store,
            apps_state=apps_state,
            hydrate_fn=_hydrate,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(len(pushed), 1)
        self.assertEqual(pushed[0][2]["API_SECRET"], "hydrated-secret-value")
        # Plaintext must NOT appear in reconciler report
        self.assertNotIn("hydrated-secret-value", json.dumps(res))

    def test_rotate_secret_recreates_tier3_container_not_restart(self) -> None:
        self.store.set_secret("db_pass", "old-pass-1")
        apps_state = {
            "webapp-t3": {
                "node_id": "node3",
                "adapter": "tier3_docker",
                "tier": 3,
                "env_overrides": {"DB_PASSWORD": "secret://db_pass", "TZ": "UTC"},
            },
            "worker-t2": {
                "node_id": "node2",
                "adapter": "tier2_debian",
                "tier": 2,
                "env_overrides": {"DB_PASSWORD": "secret://db_pass"},
            },
            "unrelated": {
                "node_id": "node2",
                "adapter": "tier2_debian",
                "tier": 2,
                "env_overrides": {"OTHER": "plain"},
            },
        }

        calls: list[tuple[str, str, str, dict[str, object]]] = []

        class _FakeApps:
            def _worker_request(
                self,
                node: NodeConfig,
                method: str,
                path: str,
                payload: dict[str, object] | None = None,
                **_kw: object,
            ) -> tuple[int, dict[str, object]]:
                calls.append((node.id, method, path, dict(payload or {})))
                return 200, {"ok": True}

        class _FakeCtrl:
            def __init__(self) -> None:
                self.config = ClusterConfig(
                    cluster_name="sec",
                    auth_token="local-token-0123456789abcdef",
                    nodes=[
                        NodeConfig(id="node2", host="127.0.0.2", role="worker", tier=2),
                        NodeConfig(id="node3", host="127.0.0.3", role="worker", tier=3),
                    ],
                )
                self.config_lock = threading.RLock()
                self.apps = _FakeApps()

        report = self.store.rotate_secret(
            "db_pass",
            "new-rotated-pass-2",
            controller=_FakeCtrl(),
            apps_state=apps_state,
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["secret"]["version"], 2)
        self.assertEqual(report["affected_apps"], ["webapp-t3", "worker-t2"])
        self.assertEqual(report["recreated_apps"], ["webapp-t3", "worker-t2"])
        self.assertNotIn("new-rotated-pass-2", json.dumps(report))

        # Verify Tier 3 got explicit `action: "recreate"` (NEVER `restart`!)
        t3_call = next(c for c in calls if c[0] == "node3")
        self.assertEqual(t3_call[2], "/services/webapp-t3/action")
        self.assertEqual(t3_call[3]["action"], "recreate")
        self.assertEqual(t3_call[3]["env"]["DB_PASSWORD"], "new-rotated-pass-2")  # type: ignore[index]

        # Verify Tier 2 got hydrate-secrets + restart
        t2_call = next(c for c in calls if c[0] == "node2")
        self.assertEqual(t2_call[2], "/services/worker-t2/hydrate-secrets")
        self.assertTrue(t2_call[3]["restart"])
        self.assertEqual(t2_call[3]["env"]["DB_PASSWORD"], "new-rotated-pass-2")  # type: ignore[index]


class ClusterCronTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pc-test-cron-")
        self.addCleanup(self._tmp.cleanup)
        self.cfg_dir = Path(self._tmp.name) / "config"
        self.cfg_dir.mkdir()

    def test_cron_expression_parser_and_matching(self) -> None:
        self.assertTrue(cron_matches("*/15 * * * *", datetime(2026, 12, 6, 10, 30, tzinfo=timezone.utc)))
        self.assertFalse(cron_matches("*/15 * * * *", datetime(2026, 12, 6, 10, 31, tzinfo=timezone.utc)))
        self.assertTrue(cron_matches("0,30 2-4 * * 0", datetime(2026, 12, 6, 3, 30, tzinfo=timezone.utc)))  # 2026-12-06 is Sunday
        self.assertTrue(cron_matches("0 3 * * 7", datetime(2026, 12, 6, 3, 0, tzinfo=timezone.utc)))  # 7 == Sunday
        self.assertTrue(cron_matches("10-20/5 * * * *", datetime(2026, 12, 6, 0, 15, tzinfo=timezone.utc)))
        self.assertFalse(cron_matches("10-20/5 * * * *", datetime(2026, 12, 6, 0, 16, tzinfo=timezone.utc)))

        for bad in ("* * *", "* * * * * *", "60 * * * *", "*/0 * * * *", "5-2 * * * *", "abc * * * *"):
            with self.assertRaises(ValueError):
                parse_cron_expression(bad)

    def test_select_coolest_eligible_node(self) -> None:
        cfg = ClusterConfig(
            cluster_name="cron",
            auth_token="local-token-0123456789abcdef",
            nodes=[
                NodeConfig(id="offline-cool", host="127.0.0.1", role="worker"),
                NodeConfig(id="cordoned-cool", host="127.0.0.2", role="worker", cordoned=True, cordon_reason="maint"),
                NodeConfig(id="quarantined-cool", host="127.0.0.3", role="worker"),
                NodeConfig(id="hot-node", host="127.0.0.4", role="worker"),
                NodeConfig(id="warm-node", host="127.0.0.5", role="worker"),
                NodeConfig(id="coolest-node", host="127.0.0.6", role="worker"),
            ],
        )
        cfg.gateway.quarantined_nodes = ["quarantined-cool"]
        snaps = [
            NodeSnapshot(node=cfg.nodes[0], online=False, health={"temp_c": 22.0}),
            NodeSnapshot(node=cfg.nodes[1], online=True, health={"temp_c": 24.0}),
            NodeSnapshot(node=cfg.nodes[2], online=True, health={"temp_c": 25.0}),
            NodeSnapshot(node=cfg.nodes[3], online=True, health={"temp_c": 42.5, "overheated": True}),
            NodeSnapshot(node=cfg.nodes[4], online=True, health={"temp_c": 35.5, "overheated": False}),
            NodeSnapshot(node=cfg.nodes[5], online=True, health={"temp_c": 29.2, "overheated": False}),
        ]
        chosen, info = select_coolest_node(snaps, config=cfg)
        self.assertEqual(chosen.node.id, "coolest-node")
        self.assertEqual(info["temp_c"], 29.2)
        self.assertEqual(info["eligible_count"], 2)

    def test_tick_disabled_by_default_dedup_and_alert_on_failure(self) -> None:
        dispatched: list[tuple[str, str, str, str]] = []

        class _FakeAlerts:
            def dispatch(
                self,
                event_key: str,
                title: str,
                message: str,
                *,
                severity: str = "warning",
                **_kw: object,
            ) -> dict[str, object]:
                dispatched.append((event_key, title, message, severity))
                return {"dispatched": True}

        class _FakeCtrl:
            def __init__(self) -> None:
                self.config = ClusterConfig(
                    cluster_name="cron",
                    auth_token="local-token-0123456789abcdef",
                    nodes=[
                        NodeConfig(id="n1", host="127.0.0.1", role="worker"),
                        NodeConfig(id="n2", host="127.0.0.2", role="worker"),
                    ],
                )
                self.alerts = _FakeAlerts()

        ctrl = _FakeCtrl()
        sched = ClusterCronScheduler(ctrl, config_dir=self.cfg_dir, tz=timezone.utc)
        self.assertFalse(sched.enabled)
        sched.add_job(
            CronJob(job_id="nightly-audit", schedule="0 3 * * *", kind="builtin", builtin_name="storage_audit"),
            source="api",
        )
        self.assertEqual(stat.S_IMODE(sched.cron_path.stat().st_mode), 0o600)

        snaps = [
            NodeSnapshot(node=ctrl.config.nodes[0], online=True, health={"temp_c": 36.0}),
            NodeSnapshot(node=ctrl.config.nodes[1], online=True, health={"temp_c": 28.0}),
        ]
        dt = datetime(2026, 12, 6, 3, 0, tzinfo=timezone.utc)

        # Disabled scheduler does nothing
        r0 = sched.tick(snaps, now=dt)
        self.assertFalse(r0["enabled"])
        self.assertEqual(r0["ran"], [])

        # Enable & tick -> executes on coolest node (n2)
        sched.set_enabled(True)
        chosen_nodes: list[str] = []
        r1 = sched.tick(
            snaps,
            now=dt,
            run_fn=lambda _job, snap: (chosen_nodes.append(snap.node.id) or {"ok": True}),
        )
        self.assertEqual(len(r1["ran"]), 1)
        self.assertEqual(chosen_nodes, ["n2"])

        # Second tick in the SAME minute deduplicates
        r2 = sched.tick(snaps, now=dt)
        self.assertEqual(r2["ran"], [])
        self.assertEqual(r2["skipped"][0]["reason"], "already_ran_this_minute")

        # Next day failure routes alert to controller.alerts.dispatch(..., severity="warning")
        dt_next = datetime(2026, 12, 7, 3, 0, tzinfo=timezone.utc)
        r3 = sched.tick(
            snaps,
            now=dt_next,
            run_fn=lambda _job, _snap: {"ok": False, "error": "disk full"},
        )
        self.assertEqual(len(r3["failed"]), 1)
        self.assertEqual(len(dispatched), 1)
        self.assertEqual(dispatched[0][0], "cron:nightly-audit:failed")
        self.assertEqual(dispatched[0][3], "warning")

    def test_strict_web_ui_vs_cli_arbitrary_command_boundary(self) -> None:
        sched = ClusterCronScheduler(None, config_dir=self.cfg_dir)
        cmd_job = CronJob(
            job_id="custom-cleanup",
            schedule="0 4 * * *",
            kind="command",
            command="echo cleanup",
        )
        # Web API CANNOT create arbitrary shell command jobs
        with self.assertRaises(PermissionError):
            sched.add_job(cmd_job, allow_arbitrary_command=False, source="api")
        with self.assertRaises(PermissionError):
            sched.add_job(cmd_job, allow_arbitrary_command=True, source="api")

        # CLI CAN create arbitrary shell command jobs
        added = sched.add_job(cmd_job, allow_arbitrary_command=True, source="cli")
        self.assertEqual(added["job_id"], "custom-cleanup")

        # Web API CANNOT edit, pause, or trigger arbitrary command jobs
        with self.assertRaises(PermissionError):
            sched.update_job("custom-cleanup", {"command": "id"}, allow_arbitrary_command=False, source="api")
        with self.assertRaises(PermissionError):
            sched.set_job_paused("custom-cleanup", True)
        with self.assertRaises(PermissionError):
            sched.trigger_builtin_job("custom-cleanup", snapshots=[])
        with self.assertRaises(PermissionError):
            sched.trigger_builtin_job("not-a-builtin", snapshots=[])

        # Web UI CAN pause & trigger whitelisted built-in maintenance jobs
        sched.add_job(
            CronJob(job_id="verify-job", schedule="0 2 * * *", kind="builtin", builtin_name="backup_verify"),
            source="api",
        )
        paused = sched.set_job_paused("verify-job", True)
        self.assertTrue(paused["paused"])

        node = NodeConfig(id="n1", host="127.0.0.1", role="worker")
        snaps = [NodeSnapshot(node=node, online=True, health={"temp_c": 30.0})]
        for bname in sorted(BUILTIN_MAINTENANCE_JOBS):
            res = sched.trigger_builtin_job(bname, snapshots=snaps, run_fn=lambda _job, _snap: {"ok": True})
            self.assertTrue(res["ok"], f"builtin {bname} failed: {res}")
        # Without a Master there are no backups to check: that is a failure, not a success
        self.assertFalse(sched.trigger_builtin_job("backup_verify", snapshots=snaps)["ok"])


class MasterStandbyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pc-test-standby-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.fake_repo = self.root / "repo"
        self.fake_repo.mkdir()
        self.cfg_dir = self.root / "master-config"
        self.ca_dir = self.root / "master-ca"
        self.standby_dir = self.root / "standby-store"
        self.key_path = self.root / "keys" / "standby.key"
        self.cfg_dir.mkdir()
        self.ca_dir.mkdir()

        cfg = ClusterConfig(
            cluster_name="prod-home",
            auth_token="master-cluster-token-0123456789abcdef",
            nodes=[
                NodeConfig(id="node0", host="192.168.1.200", role="master"),
                NodeConfig(
                    id="node1",
                    host="10.77.1.2",
                    role="worker",
                    usb_host="10.77.1.2",
                    wifi_host="192.168.1.201",
                    tags=["usb-hub", "usb-mode:rndis"],
                ),
                NodeConfig(
                    id="node2",
                    host="10.77.2.2",
                    role="worker",
                    usb_host="10.77.2.2",
                    wifi_host="192.168.1.202",
                    tags=["usb-hub", "usb-mode:rndis"],
                ),
            ],
            transport=TransportConfig(mode="dual_plane"),
            network=NetworkHardeningConfig(
                enforce_worker_source_ip=True,
                allowed_master_ips=["192.168.1.200", "192.168.1.250"],
                require_mtls=True,
            ),
        )
        save_config(cfg, self.cfg_dir / "cluster.json")
        (self.cfg_dir / "apps_state.json").write_text('{"schema_version": 1, "apps": {}}\n', encoding="utf-8")
        (self.cfg_dir / "ingress.json").write_text('{"routes": []}\n', encoding="utf-8")
        (self.cfg_dir / "cron.json").write_text('{"enabled": false, "jobs": []}\n', encoding="utf-8")
        (self.cfg_dir / "secrets.vault").write_bytes(b"PCENC1\x00\x01opaque-encrypted-vault")
        # Stray key file inside config_dir MUST NEVER be archived into standby bundle!
        (self.cfg_dir / "standby.key").write_bytes(b"MUST-NEVER-BE-BUNDLED-0123456789")

        (self.ca_dir / CA_CERT_FILENAME).write_text("-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n", encoding="utf-8")
        (self.ca_dir / CA_KEY_FILENAME).write_text("-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n", encoding="utf-8")
        (self.ca_dir / META_FILENAME).write_text('{"cn": "PhoneCluster Local CA"}\n', encoding="utf-8")

    def test_init_standby_key_outside_repo_and_0600(self) -> None:
        info = init_standby_key(self.key_path, repo_root=self.fake_repo)
        self.assertTrue(info["ok"])
        self.assertTrue(info["out_of_band_only"])
        self.assertEqual(stat.S_IMODE(self.key_path.stat().st_mode), 0o600)
        self.assertEqual(len(load_standby_key(self.key_path, repo_root=self.fake_repo)), 32)

        # Refuses keyfile inside git repository
        with self.assertRaises(ValueError):
            init_standby_key(self.fake_repo / "bad.key", repo_root=self.fake_repo)

    def test_bundle_receive_hmac_before_atomic_write_and_passive_sync(self) -> None:
        init_standby_key(self.key_path, repo_root=self.fake_repo)
        key = load_standby_key(self.key_path, repo_root=self.fake_repo)

        bundle = build_standby_bundle(self.cfg_dir, ca_dir=self.ca_dir, key_bytes=key)
        self.assertTrue(bundle["encrypted"])
        self.assertIn("config/cluster.json", bundle["files"])
        self.assertIn("config/apps_state.json", bundle["files"])
        self.assertIn("config/ingress.json", bundle["files"])
        self.assertIn("config/cron.json", bundle["files"])
        self.assertIn("config/secrets.vault", bundle["files"])
        self.assertIn(f"ca/{CA_CERT_FILENAME}", bundle["files"])
        self.assertIn(f"ca/{CA_KEY_FILENAME}", bundle["files"])
        self.assertIn(f"ca/{META_FILENAME}", bundle["files"])
        # Pre-shared keyfile is NEVER bundled!
        self.assertNotIn("config/standby.key", bundle["files"])
        self.assertNotIn(b"MUST-NEVER-BE-BUNDLED", bundle["bundle_bytes"])

        # Receive good snapshot
        rec = receive_standby_bundle(
            bundle["bundle_bytes"],
            self.standby_dir,
            key_bytes=key,
            expected_sha256=bundle["bundle_sha256"],
        )
        self.assertTrue(rec["ok"])
        self.assertTrue(rec["passive"])
        good_path = self.standby_dir / STANDBY_BUNDLE_FILENAME
        self.assertEqual(stat.S_IMODE(good_path.stat().st_mode), 0o600)
        good_sha = sha256_file(good_path)

        # Tampered ciphertext, wrong key, and truncated drop MUST fail BEFORE overwriting good snapshot
        bad_ct = bytearray(bundle["bundle_bytes"])
        bad_ct[-10] ^= 0x01
        with self.assertRaises(ValueError):
            receive_standby_bundle(bytes(bad_ct), self.standby_dir, key_bytes=key)
        with self.assertRaises(ValueError):
            receive_standby_bundle(bundle["bundle_bytes"], self.standby_dir, key_bytes=b"\x11" * 32)
        with self.assertRaises(ValueError):
            receive_standby_bundle(bundle["bundle_bytes"][:80], self.standby_dir, key_bytes=key)
        self.assertEqual(sha256_file(good_path), good_sha)

        # sync_to_standby uses injectable transport_fn cleanly & stays strictly passive
        scfg = StandbyConfig(
            enabled=True,
            standby_host="192.168.1.250",
            standby_ssh_user="pi",
            standby_ssh_port=22,
            standby_dir="~/phonecluster-standby",
        )
        received_via_sync: list[str] = []

        def _transport(_cfg: StandbyConfig, data: bytes, sha: str) -> dict[str, object]:
            r = receive_standby_bundle(data, self.standby_dir, key_bytes=key, expected_sha256=sha)
            received_via_sync.append(r["bundle_sha256"])
            return {"ok": True}

        sync_res = sync_to_standby(
            None,
            scfg,
            config_dir=self.cfg_dir,
            ca_dir=self.ca_dir,
            key_bytes=key,
            transport_fn=_transport,
        )
        self.assertTrue(sync_res["ok"])
        self.assertTrue(sync_res["passive"])
        self.assertFalse(sync_res["keyfile_transmitted"])
        self.assertEqual(len(received_via_sync), 1)

        # Verify shell=False SSH argv never includes key material or daemon starts
        ssh_argv = build_standby_ssh_command(scfg, expected_sha256=bundle["bundle_sha256"])
        self.assertEqual(ssh_argv[0], "ssh")
        self.assertIn("pi@192.168.1.250", ssh_argv)
        self.assertNotIn("sudo", " ".join(ssh_argv))

        st = standby_status(scfg, standby_dir=self.standby_dir)
        self.assertTrue(st["passive"])
        self.assertTrue(st["bundle_present"])
        self.assertTrue(st["bundle_encrypted"])

    def test_promote_standby_switch_to_wifi_and_keep_usb_and_ip_check(self) -> None:
        init_standby_key(self.key_path, repo_root=self.fake_repo)
        key = load_standby_key(self.key_path, repo_root=self.fake_repo)
        bundle = build_standby_bundle(self.cfg_dir, ca_dir=self.ca_dir, key_bytes=key)
        receive_standby_bundle(bundle["bundle_bytes"], self.standby_dir, key_bytes=key)
        bundle_file = self.standby_dir / STANDBY_BUNDLE_FILENAME

        # Default promotion: --switch-to-wifi with pre-authorized IP
        target_cfg = self.root / "promoted-wifi-cfg"
        target_ca = self.root / "promoted-wifi-ca"
        res_wifi = promote_standby(
            bundle_file,
            target_cfg,
            key_bytes=key,
            ca_dir=target_ca,
            switch_to_wifi=True,
            standby_ip="::ffff:192.168.1.250",
        )
        self.assertTrue(res_wifi["ok"])
        self.assertEqual(res_wifi["transport_mode"], "wifi_only")
        self.assertTrue(res_wifi["standby_ip_authorized"])
        self.assertEqual(len(res_wifi["switched_nodes"]), 2)
        self.assertEqual(stat.S_IMODE((target_ca / CA_KEY_FILENAME).stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((target_ca / CA_CERT_FILENAME).stat().st_mode), 0o644)
        # mTLS warning still emitted because require_mtls=True
        self.assertTrue(any("mTLS" in w for w in res_wifi["warnings"]))

        promoted_cfg = load_config(target_cfg / "cluster.json")
        self.assertEqual(promoted_cfg.transport.mode, "wifi_only")
        self.assertEqual(promoted_cfg.get_node("node1").host, "192.168.1.201")
        self.assertEqual(promoted_cfg.get_node("node2").host, "192.168.1.202")

        # Unauthorized IP + --keep-usb
        target_usb = self.root / "promoted-usb-cfg"
        res_usb = promote_standby(
            bundle_file,
            target_usb,
            key_bytes=key,
            switch_to_wifi=False,
            standby_ip="192.168.1.99",
        )
        self.assertEqual(res_usb["transport_mode"], "dual_plane")
        self.assertFalse(res_usb["standby_ip_authorized"])
        self.assertTrue(any("NOT in network.allowed_master_ips" in w for w in res_usb["warnings"]))
        usb_cfg = load_config(target_usb / "cluster.json")
        self.assertEqual(usb_cfg.get_node("node1").host, "10.77.1.2")

    def test_verify_standby_bundle_rejects_tar_traversal_and_symlinks(self) -> None:
        key = b"\x22" * 32

        # 1. Path traversal tar member
        buf1 = io.BytesIO()
        with tarfile.open(fileobj=buf1, mode="w:gz") as tf:
            ti = tarfile.TarInfo(name="../escape.txt")
            data = b"pwn"
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        with self.assertRaises(ValueError):
            verify_standby_bundle_bytes(encrypt_vault_bytes(buf1.getvalue(), key), key_bytes=key)

        # 2. Symlink tar member
        buf2 = io.BytesIO()
        with tarfile.open(fileobj=buf2, mode="w:gz") as tf:
            ti = tarfile.TarInfo(name="config/cluster.json")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        with self.assertRaises(ValueError):
            verify_standby_bundle_bytes(encrypt_vault_bytes(buf2.getvalue(), key), key_bytes=key)


class SchedulingRulesTests(unittest.TestCase):
    def test_validators_strict_bounds_and_no_self_reference(self) -> None:
        self.assertEqual(validate_depends_on_health(["db", "redis", "db"], app_name="web"), ["db", "redis"])
        self.assertEqual(validate_anti_affinity(["pihole-b"], app_name="pihole-a"), ["pihole-b"])
        with self.assertRaises(ValueError):
            validate_depends_on_health(["web"], app_name="web")
        with self.assertRaises(ValueError):
            validate_anti_affinity(["pihole-a"], app_name="pihole-a")
        with self.assertRaises(ValueError):
            validate_depends_on_health([f"app-{i}" for i in range(17)])
        with self.assertRaises(ValueError):
            validate_anti_affinity(["BAD NAME!"])

    def test_topological_deploy_order_and_cycle_rejection(self) -> None:
        services = [
            {"app": "frontend", "depends_on_health": ["api", "cache"]},
            {"app": "api", "depends_on_health": ["postgres", "cache"]},
            {"app": "cache", "depends_on_health": ["postgres"]},
            {"app": "postgres"},
        ]
        ordered = topological_deploy_order(services)
        names = [s["app"] for s in ordered]
        self.assertEqual(names, ["postgres", "cache", "api", "frontend"])

        # Catalog-level depends_on_health merged cleanly
        class _FakeCatalog:
            def get_profile(self, name: str) -> dict[str, object]:
                return {"name": name, "depends_on_health": ["mqtt"] if name == "ha" else []}

        cat_ordered = topological_deploy_order([{"app": "ha"}, {"app": "mqtt"}], catalog=_FakeCatalog())
        self.assertEqual([s["app"] for s in cat_ordered], ["mqtt", "ha"])

        # Cycle detection
        with self.assertRaisesRegex(ValueError, "Circular depends_on_health"):
            topological_deploy_order(
                [
                    {"app": "a", "depends_on_health": ["b"]},
                    {"app": "b", "depends_on_health": ["c"]},
                    {"app": "c", "depends_on_health": ["a"]},
                ]
            )

    def test_wait_for_dependencies_healthy_deterministic(self) -> None:
        now = [0.0]

        def _clock() -> float:
            return now[0]

        def _sleep(sec: float) -> None:
            now[0] += sec

        calls = {"db": 0, "redis": 0}

        def _probe_ok(dep: str) -> dict[str, object]:
            calls[dep] += 1
            if dep == "db":
                return {"reachable": calls[dep] >= 2}
            return {"ok": calls[dep] >= 3}

        res = wait_for_dependencies_healthy(
            ["db", "redis"],
            probe_fn=_probe_ok,
            timeout_sec=10.0,
            poll_interval=0.5,
            sleep_fn=_sleep,
            now_fn=_clock,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["ready"], ["db", "redis"])
        self.assertEqual(res["attempts"], 3)

        # Timeout case
        now[0] = 0.0
        res_to = wait_for_dependencies_healthy(
            ["db", "redis"],
            probe_fn=lambda d: d == "db",
            timeout_sec=2.0,
            poll_interval=0.5,
            sleep_fn=_sleep,
            now_fn=_clock,
        )
        self.assertFalse(res_to["ok"])
        self.assertEqual(res_to["ready"], ["db"])
        self.assertEqual(res_to["unhealthy"], ["redis"])

    def test_anti_affinity_direct_symmetric_pending_move_and_soft_fallback(self) -> None:
        n1 = NodeSnapshot(node=NodeConfig(id="node1", host="127.0.0.1", role="worker"), online=True)
        n2 = NodeSnapshot(node=NodeConfig(id="node2", host="127.0.0.2", role="worker"), online=True)
        n3 = NodeSnapshot(node=NodeConfig(id="node3", host="127.0.0.3", role="worker"), online=True)

        deployed = [
            {"name": "pihole-a", "node_id": "node1", "anti_affinity": ["pihole-b"]},
            # Pending two-step move staging pihole-c onto node2 must also block node2!
            {"name": "pihole-c", "node_id": "node9", "pending_move": {"to_node": "node2"}},
        ]

        # Direct + pending_move exclusion
        eligible, notes = apply_anti_affinity_filter(
            "pihole-b",
            ["pihole-a", "pihole-c"],
            [n1, n2, n3],
            deployed,
        )
        self.assertEqual([s.node.id for s in eligible], ["node3"])
        self.assertEqual(len(notes), 2)

        # Symmetric exclusion: pihole-b doesn't list pihole-a, but pihole-a lists pihole-b
        excluded_ids, _ = anti_affinity_excluded_nodes("pihole-b", [], deployed)
        self.assertEqual(excluded_ids, {"node1"})

        # Hard anti-affinity returns empty list when all candidates conflict; soft fallback allows it
        hard_elig, _ = apply_anti_affinity_filter("pihole-b", ["pihole-a"], [n1], deployed, allow_soft_fallback=False)
        self.assertEqual(hard_elig, [])
        soft_elig, soft_notes = apply_anti_affinity_filter(
            "pihole-b",
            ["pihole-a"],
            [n1],
            deployed,
            allow_soft_fallback=True,
        )
        self.assertEqual([s.node.id for s in soft_elig], ["node1"])
        self.assertTrue(any("soft fallback" in n for n in soft_notes))


class ChaosHarnessTests(unittest.TestCase):
    def test_individual_chaos_scenarios_all_pass(self) -> None:
        for fn in (
            run_chaos_drop_usb,
            run_chaos_kill_mid_move,
            lambda: run_chaos_spike_temp(48.0),
            run_chaos_corrupt_vault,
            run_chaos_allow_from,
        ):
            res = fn()
            self.assertTrue(res["passed"], f"Chaos scenario failed: {res}")
            self.assertTrue(all(c["ok"] for c in res["checks"]), res)

    def test_chaos_suite_all_and_cli_names(self) -> None:
        full = run_chaos_suite(["all"], spike_temp_c=48.0)
        self.assertTrue(full["ok"], full)
        self.assertEqual(full["total_count"], len(CHAOS_SCENARIO_NAMES))
        self.assertEqual(full["failed_count"], 0)

        subset = run_chaos_suite(["--drop-usb", "allow-from"])
        self.assertTrue(subset["ok"], subset)
        self.assertEqual([s["scenario"] for s in subset["scenarios"]], ["drop_usb", "allow_from"])

        with self.assertRaises(ValueError):
            run_chaos_suite(["nonexistent-scenario"])

    def test_verifier_regressions_tier3_rotate_secret_refs_reconcile_and_stack_deps(self) -> None:
        import subprocess
        from unittest import mock
        from phonecluster.apps import validate_profile
        from phonecluster.config import SafetyConfig
        from phonecluster.stack_sync import sanitize_env_for_export
        from phonecluster.supervisor import ServiceSupervisor
        from phonecluster.worker import WorkerState

        # 1. sanitize_env_for_export keeps secret://<name> refs while stripping plaintext secrets
        sanitized = sanitize_env_for_export({
            "DB_PASSWORD": "secret://prod_db_pass",
            "API_TOKEN": "plaintext-must-be-stripped",
            "GEN_PASS": "{{secret:gen_pass}}",
            "TZ": "UTC",
        })
        self.assertEqual(sanitized, {"DB_PASSWORD": "secret://prod_db_pass", "TZ": "UTC"})

        # 2. Stack step-level depends_on_health preserved by validate_profile
        stack_prof = validate_profile({
            "name": "my-stack",
            "type": "stack",
            "description": "Stack with step health deps",
            "services": [
                {"app": "postgres-db"},
                {"app": "grafana", "depends_on_health": ["postgres-db"]},
            ],
        })
        self.assertEqual(stack_prof["services"][1]["depends_on_health"], ["postgres-db"])

        # 3. Supervisor deploy_service 400 on bad secret_env, recreate updates _runtime_secret_env,
        #    to_status_dict includes desired_state, and reconcile_from_disk preserves secret_refs
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            state_dir = base / "sup"
            dk_root = base / "docker-data"
            ws = WorkerState(
                node_id="node3",
                role="worker",
                auth_token="local-token-0123456789abcdef",
                safety=SafetyConfig(),
                workdir=base,
                supervisor_dir=state_dir,
            )
            docker_calls: list[tuple[list[str], dict[str, str]]] = []

            def fake_cmd(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                docker_calls.append((list(argv), dict(kwargs.get("env") or {})))
                return subprocess.CompletedProcess(argv, 0, stdout="cid12345\n", stderr="")

            sup = ServiceSupervisor(
                ws,
                state_dir=state_dir,
                docker_data_root=dk_root,
                cmd_runner=fake_cmd,
                load_persisted=False,
            )

            # Malformed secret_env returns 400 (never unhandled 500)
            base_payload = {
                "name": "sec-app",
                "adapter": "tier3_docker",
                "ports": [{"internal": 8080, "expose": 18080, "proto": "tcp"}],
                "adapters": {
                    "tier3_docker": {
                        "image": "alpine:3.20",
                        "no_new_privileges": True,
                        "mounts": [],
                    }
                },
            }
            code_bad1, _ = sup.deploy_service({**base_payload, "secret_env": "not-a-dict"})
            self.assertEqual(code_bad1, 400)
            code_bad2, _ = sup.deploy_service({**base_payload, "secret_env": {"BAD-KEY!": "v"}})
            self.assertEqual(code_bad2, 400)

            with mock.patch("phonecluster.supervisor.find_executable", return_value="/usr/bin/docker"):
                code_ok, resp_ok = sup.deploy_service({
                    **base_payload,
                    "secret_env": {"DB_PASSWORD": "initial-secret-v1"},
                    "secret_refs": ["prod_db_pass"],
                })
                self.assertEqual(code_ok, 200, resp_ok)
                self.assertEqual(resp_ok["service"]["desired_state"], "running")

                # Rotate via recreate action with updated env -> passes rotated secret via subprocess env + bare -e KEY
                docker_calls.clear()
                code_rot, resp_rot = sup.service_action(
                    "sec-app",
                    {"action": "recreate", "env": {"DB_PASSWORD": "rotated-secret-v2"}},
                )
                self.assertEqual(code_rot, 200, resp_rot)
                run_calls = [c for c in docker_calls if len(c[0]) >= 2 and c[0][1] == "run"]
                self.assertEqual(len(run_calls), 1)
                run_argv, run_env = run_calls[0]
                self.assertIn("-e", run_argv)
                self.assertIn("DB_PASSWORD", run_argv)
                self.assertNotIn("rotated-secret-v2", " ".join(run_argv))
                self.assertEqual(run_env.get("DB_PASSWORD"), "rotated-secret-v2")
                # Never persisted in plaintext to services.json
                persisted_txt = sup.services_file.read_text(encoding="utf-8")
                self.assertNotIn("rotated-secret-v2", persisted_txt)
                self.assertNotIn("initial-secret-v1", persisted_txt)

                # Stopped service includes desired_state="stopped" and is NOT flagged for secret hydration
                code_st, resp_st = sup.service_action("sec-app", {"action": "stop"})
                self.assertEqual(code_st, 200, resp_st)
                self.assertEqual(resp_st["service"]["desired_state"], "stopped")
                self.assertEqual(collect_worker_needs_secret_hydration([resp_st["service"]]), [])

                # Reconcile from disk preserves secret_refs
                sup2 = ServiceSupervisor(
                    ws,
                    state_dir=state_dir,
                    docker_data_root=dk_root,
                    cmd_runner=fake_cmd,
                    load_persisted=False,
                )
                rec_out = sup2.reconcile_from_disk()
                svcs_by_name = {s["name"]: s for s in rec_out["services"]}
                self.assertEqual(svcs_by_name["sec-app"]["secret_refs"], ["prod_db_pass"])
                self.assertEqual(svcs_by_name["sec-app"]["desired_state"], "stopped")


if __name__ == "__main__":
    unittest.main()
