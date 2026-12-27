"""Held-out unmocked regression tests for Phase 1 forensic audit fixes."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from phonecluster.alerts import (
    _http_post_bytes,
    redact_alerts_config,
)
from phonecluster.apps import analyze_profile_security
from phonecluster.autoupdate import AutoUpdateEngine
from phonecluster.battery_guard import BatteryHealthGuard, drain_node
from phonecluster.config import (
    AlertsConfig,
    AutoUpdateConfig,
    ClusterConfig,
    NetworkHardeningConfig,
    NodeConfig,
    SafetyConfig,
    UsbWatchdogConfig,
    save_config,
)
from phonecluster.dashboard import DashboardHTTPServer
from phonecluster.master import MasterController, NodeSnapshot
from phonecluster.net_config import generate_mikrotik_config, generate_wireguard_config
from phonecluster.stack_sync import (
    apply_cluster_stack,
    export_cluster_stack,
    sanitize_env_for_export,
    write_stack_file,
)
from phonecluster.state_vault import (
    StateVault,
    create_master_state_snapshot,
    init_vault_keyfile,
    prune_old_snapshots,
    read_and_verify_snapshot_archive,
    validate_vault_keyfile,
)
from phonecluster.supervisor import (
    ManagedService,
    ServiceSupervisor,
    validate_docker_adapter,
)
from phonecluster.updater import UpdateError, update_checkout
from phonecluster.usb_hardening import (
    apply_usb_isolation,
    generate_usb_isolation_rules,
    inspect_usb_isolation_status,
)
from phonecluster.usb_watchdog import UsbFreezeWatchdog
from phonecluster.worker import WorkerState, create_worker_server
from phonecluster.workertls import (
    CERT_FILENAME,
    build_server_context,
    ensure_worker_identity,
    is_same_host_endpoint,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
RECOVER_HELPER_PATH = REPO_ROOT / "scripts" / "phonecluster-usb-recover.py"
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _direct_http(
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


def _seed_minimal_repo(repo_dir: Path, version_marker: str = "0.1.0") -> None:
    (repo_dir / "phonecluster").mkdir(parents=True, exist_ok=True)
    (repo_dir / "apps").mkdir(parents=True, exist_ok=True)
    (repo_dir / "scripts").mkdir(parents=True, exist_ok=True)
    (repo_dir / "phonecluster" / "__init__.py").write_text(
        f'__version__ = "{version_marker}"\n', encoding="utf-8"
    )
    (repo_dir / "phonecluster_cli.py").write_text("print('ok')\n", encoding="utf-8")


def _git(cwd: Path, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.setdefault("GIT_AUTHOR_NAME", "PhoneCluster Test")
    env.setdefault("GIT_AUTHOR_EMAIL", "test@phonecluster.local")
    env.setdefault("GIT_COMMITTER_NAME", "PhoneCluster Test")
    env.setdefault("GIT_COMMITTER_EMAIL", "test@phonecluster.local")
    if env_extra:
        env.update(env_extra)
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed (rc={res.returncode}): {res.stderr}\n{res.stdout}")
    return res


class SupervisorCapAddAndReadOnlyTests(unittest.TestCase):
    def test_cap_add_allowlist_emission_audit_and_readonly_mounts(self) -> None:
        clean = validate_docker_adapter(
            {
                "image": "adguard/adguardhome:v0.107.55",
                "cap_add": ["CAP_NET_BIND_SERVICE", "CHOWN", "NET_BIND_SERVICE"],
                "mounts": [{"subpath": "conf", "container": "/opt/conf", "read_only": True}],
                "volumes": ["work:/opt/work:ro"],
            }
        )
        self.assertEqual(clean["cap_add"], ["NET_BIND_SERVICE", "CHOWN"])
        self.assertTrue(clean["mounts"][0].get("read_only"))
        self.assertTrue(clean["mounts"][1].get("read_only"))

        for bad_caps in (
            ["SYS_RAWIO"],
            ["BPF"],
            ["SYS_ADMIN"],
            ["NET_ADMIN"],
            ["ALL"],
            ["--privileged"],
            ["NET_BIND_SERVICE"] * 9,
        ):
            with self.assertRaises(ValueError, msg=f"Should reject cap_add={bad_caps!r}"):
                validate_docker_adapter({"image": "alpine:3.20", "cap_add": bad_caps})

        # Verify analyze_profile_security warns on cap_add
        sec = analyze_profile_security(
            {
                "name": "dns-guard",
                "adapters": {
                    "tier3_docker": {
                        "image": "adguard/adguardhome:v0.107.55",
                        "cap_add": ["NET_BIND_SERVICE"],
                    }
                },
            }
        )
        self.assertTrue(sec["valid"])
        self.assertTrue(any("cap_add" in w for w in sec["warnings"]))

        # Verify ServiceSupervisor actually emits --cap-add and :ro mount flags
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            seen_cmds: list[list[str]] = []

            def fake_runner(argv, **kwargs):
                seen_cmds.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, "container-123\n", "")

            dummy_ws = types.SimpleNamespace(
                node_id="n1",
                role="worker",
                safety=SafetyConfig(),
                workdir=root,
                temp_c=30.0,
            )
            sup = ServiceSupervisor(
                dummy_ws,
                state_dir=root / "state",
                docker_data_root=root / "docker-data",
                load_persisted=False,
                cmd_runner=fake_runner,
            )
            manifest = {
                "name": "dns-guard",
                "persistent_dir": "dns-guard",
                "ports": [{"internal": 53, "expose": 5354, "proto": "udp"}],
                "adapters": {
                    "tier3_docker": {
                        "image": "adguard/adguardhome:v0.107.55",
                        "cap_add": ["NET_BIND_SERVICE"],
                        "mounts": [
                            {"subpath": "conf", "container": "/opt/conf", "read_only": True},
                            {"subpath": "work", "container": "/opt/work"},
                        ],
                    }
                },
            }
            with mock.patch("phonecluster.supervisor.shutil.which", return_value="/usr/bin/docker"):
                st_code, dep_res = sup.deploy_service({**manifest, "adapter": "tier3_docker"})
            self.assertEqual(st_code, 200, dep_res)
            run_cmd = next(c for c in seen_cmds if len(c) >= 2 and c[1] == "run")
            self.assertIn("--cap-add", run_cmd)
            cap_idx = run_cmd.index("--cap-add")
            self.assertEqual(run_cmd[cap_idx + 1], "NET_BIND_SERVICE")
            v_specs = [run_cmd[i + 1] for i, tok in enumerate(run_cmd) if tok == "-v"]
            self.assertTrue(any(v.endswith(":/opt/conf:ro") for v in v_specs), v_specs)
            self.assertTrue(any(v.endswith(":/opt/work") for v in v_specs), v_specs)

            # Verify audit_containers flags dangerous CapAdd (SYS_RAWIO) and allows NET_BIND_SERVICE
            inspect_by_name = {
                "pc-app-safe": json.dumps(
                    [
                        {
                            "Name": "/pc-app-safe",
                            "HostConfig": {
                                "Privileged": False,
                                "SecurityOpt": ["no-new-privileges:true"],
                                "Memory": 256 * 1024 * 1024,
                                "CapDrop": ["ALL"],
                                "CapAdd": ["NET_BIND_SERVICE"],
                                "PidsLimit": 256,
                                "Binds": [],
                            },
                        }
                    ]
                ),
                "pc-app-badcap": json.dumps(
                    [
                        {
                            "Name": "/pc-app-badcap",
                            "HostConfig": {
                                "Privileged": False,
                                "SecurityOpt": ["no-new-privileges:true"],
                                "Memory": 256 * 1024 * 1024,
                                "CapDrop": ["ALL"],
                                "CapAdd": ["SYS_RAWIO"],
                                "PidsLimit": 256,
                                "Binds": [],
                            },
                        }
                    ]
                ),
            }

            def fake_audit_runner(argv, **kwargs):
                if argv[1] == "ps":
                    return subprocess.CompletedProcess(argv, 0, "pc-app-safe\npc-app-badcap\n", "")
                if argv[1] == "inspect":
                    return subprocess.CompletedProcess(argv, 0, inspect_by_name.get(str(argv[-1]), "[]"), "")
                return subprocess.CompletedProcess(argv, 0, "", "")

            sup._cmd_runner = fake_audit_runner
            with mock.patch("phonecluster.supervisor.shutil.which", return_value="/usr/bin/docker"):
                audit = sup.audit_containers()
            by_name = {c["name"]: c for c in audit["containers"]}
            self.assertTrue(by_name["pc-app-safe"]["hardened"])
            self.assertFalse(by_name["pc-app-badcap"]["hardened"])
            self.assertTrue(any("SYS_RAWIO" in issue for issue in by_name["pc-app-badcap"]["issues"]))


class VaultStorageNodeEncryptionAndPruneTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.master_home = self.root / "master_home"
        self.master_repo = self.master_home / "phonecluster"
        self.master_state = self.master_home / ".phonecluster"
        self.master_home.mkdir(mode=0o700)
        self.master_state.mkdir(mode=0o700)
        _seed_minimal_repo(self.master_repo, version_marker="0.2.0")

        self.workers: dict[str, dict[str, object]] = {}
        node_cfgs: list[NodeConfig] = []
        for nid in ("node1", "node2"):
            w_home = self.root / f"w_{nid}"
            w_repo = w_home / "phonecluster"
            w_state = w_home / ".phonecluster"
            w_tls = w_state / "tls"
            w_home.mkdir(mode=0o700)
            _seed_minimal_repo(w_repo, version_marker="0.2.0")
            ident = ensure_worker_identity(w_tls, common_name=f"pc-{nid}")
            self.assertIsNotNone(ident)
            assert ident is not None
            tls_ctx = build_server_context(ident.cert_path, ident.key_path)
            tok = f"token_{nid}_0123456789abcdef"
            w_obj = WorkerState(
                node_id=nid,
                role="worker",
                auth_token=tok,
                safety=SafetyConfig(),
                workdir=w_home,
                supervisor_dir=w_state,
                load_persisted_supervisor=False,
                tls_fingerprint=ident.fingerprint,
                require_worker_tls=True,
                repo_root=w_repo,
                home_dir=w_home,
            )
            w_obj.supervisor.docker_data_root = (w_home / "phonecluster" / "docker-data").resolve()
            app_dir = w_obj.supervisor.docker_data_root / "myvaultapp"
            app_dir.mkdir(parents=True, exist_ok=True)
            (app_dir / "state.txt").write_text(f"payload-{nid}\n", encoding="utf-8")
            with w_obj.supervisor._lock:
                w_obj.supervisor._services["myvaultapp"] = ManagedService(
                    name="myvaultapp",
                    adapter="tier3_docker",
                    manifest={"name": "myvaultapp", "adapters": {"tier3_docker": {"image": "alpine:3.20"}}},
                    status="running",
                    persistent_dir="myvaultapp",
                    autostart=True,
                    desired_state="running",
                )
                w_obj.supervisor._save_services_locked()
            srv, _guard, stop_ev = create_worker_server("127.0.0.1", 0, w_obj, tls_context=tls_ctx)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            self.workers[nid] = {
                "server": srv,
                "thread": t,
                "stop_ev": stop_ev,
                "state": w_obj,
                "home": w_home,
                "port": port,
            }
            self.addCleanup(self._stop_worker, nid)
            node_cfgs.append(
                NodeConfig(
                    id=nid,
                    role="worker",
                    host="127.0.0.1",
                    worker_port=port,
                    auth_token=tok,
                    tier=3,
                    pool="docker",
                    tls_fingerprint=ident.fingerprint,
                )
            )

        self.cfg_path = self.master_repo / "config" / "cluster.json"
        self.cfg_path.parent.mkdir(parents=True, exist_ok=True)
        self.cfg = ClusterConfig(
            cluster_name="vault-audit-test",
            auth_token="master-admin-0123456789abcdef",
            network=NetworkHardeningConfig(require_worker_tls=True),
            nodes=node_cfgs,
            auto_update=AutoUpdateConfig(
                enabled=True,
                backup_target="storage_node",
                backup_storage_node="node2",
                master_backup_dir=str(self.master_state / "backups"),
                worker_backup_dir="~/backups",
                min_free_disk_mb=1,
                keep_backups=1,
            ),
        )
        save_config(self.cfg, self.cfg_path)
        self.ctrl = MasterController(self.cfg)

    def _stop_worker(self, nid: str) -> None:
        w = self.workers.get(nid)
        if not w:
            return
        w["stop_ev"].set()  # type: ignore[union-attr]
        w["server"].shutdown()  # type: ignore[union-attr]
        w["server"].server_close()  # type: ignore[union-attr]
        w["thread"].join(timeout=20.0)  # type: ignore[union-attr]

    def test_storage_node_and_encrypted_worker_backup_restore_e2e(self) -> None:
        key_file = self.master_state / "vault.key"
        init_vault_keyfile(key_file)
        vault = StateVault(
            self.ctrl,
            config_path=self.cfg_path,
            repo_root=self.master_repo,
            state_dir=self.master_state,
            home_dir=self.master_home,
        )

        # 1. Encrypted backup_target="storage_node": stores encrypted .pcenc on node2 (ZERO plaintext!) and restores node1
        self.cfg.auto_update.backup_target = "storage_node"
        self.cfg.auto_update.backup_storage_node = "node2"
        self.cfg.auto_update.encrypt_backups = True
        self.cfg.auto_update.backup_key_file = str(key_file)
        snap = vault.create_pre_update_snapshot(from_ref="v0.2.0", to_ref="v0.2.1", current_version="v0.2.0")
        sid = snap["snapshot_id"]
        self.assertTrue(sid, snap)
        self.assertTrue(
            any(loc.startswith("storage_node:node2:") for loc in snap["workers"]["node1"]["locations"]),
            snap["workers"]["node1"],
        )
        node2_bak = self.workers["node2"]["home"] / "backups"  # type: ignore[operator]
        self.assertEqual(list(node2_bak.glob("*.tar.gz")), [], "Encrypted storage_node backup must not leave plaintext .tar.gz")
        self.assertTrue(list(node2_bak.glob(f"{sid}-node1.tar.gz.pcenc")))

        # Wipe node1 app data and restore directly from encrypted storage_node:node2
        n1_file = self.workers["node1"]["home"] / "phonecluster" / "docker-data" / "myvaultapp" / "state.txt"  # type: ignore[operator]
        n1_file.write_text("CORRUPTED\n", encoding="utf-8")
        rest = vault.restore_snapshot(sid, restore_master=False)
        self.assertTrue(rest["ok"], rest)
        self.assertEqual(n1_file.read_text(encoding="utf-8"), "payload-node1\n")

        # 2. Encrypted backup_target="worker": ZERO plaintext .tar.gz left on worker disk + restores cleanly
        self.cfg.auto_update.backup_target = "worker"
        snap2 = vault.create_pre_update_snapshot(from_ref="v0.2.1", to_ref="v0.2.2", current_version="v0.2.0")
        sid2 = snap2["snapshot_id"]
        self.assertTrue(sid2, snap2)
        node1_bak = self.workers["node1"]["home"] / "backups"  # type: ignore[operator]
        self.assertEqual(list(node1_bak.glob("*.tar.gz")), [], "Encrypted worker backup must not leave plaintext .tar.gz")
        self.assertTrue(list(node1_bak.glob(f"{sid2}-node1.tar.gz.pcenc")))
        n1_file.write_text("CORRUPTED-2\n", encoding="utf-8")
        rest2 = vault.restore_snapshot(sid2, restore_master=False)
        self.assertTrue(rest2["ok"], rest2)
        self.assertEqual(n1_file.read_text(encoding="utf-8"), "payload-node1\n")

        # 3. Verify encrypted rollback baseline (`v0.2.0`) survived `keep_backups=1` pruning via snapshots_index.json
        master_bak = self.master_state / "backups"
        self.assertTrue((master_bak / f"{sid}-master.tar.gz.pcenc").is_file())

    def test_master_cert_archive_prune_grouping_and_keyfile_ancestor_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bak = root / "bak"
            bak.mkdir()
            state_dir = root / "state"
            (state_dir / "tls").mkdir(parents=True)
            (state_dir / "tls" / CERT_FILENAME).write_text("-----BEGIN CERTIFICATE-----\nTEST\n", encoding="utf-8")
            repo = root / "repo"
            _seed_minimal_repo(repo)
            cfg_p = repo / "config" / "cluster.json"
            cfg_p.parent.mkdir(parents=True)
            cfg_p.write_text('{"cluster_name":"x"}\n', encoding="utf-8")

            res = create_master_state_snapshot(
                snapshot_id="snap-20261204-010000-v0.1.0",
                backup_dir=bak,
                config_path=cfg_p,
                repo_root=repo,
                state_dir=state_dir,
                min_free_disk_mb=1,
            )
            _mf, entries = read_and_verify_snapshot_archive(Path(res["archive_path"]))
            self.assertIn(f"tls/{CERT_FILENAME}", entries)

            # Multi-node grouping: 1 logical snapshot across master + node1 + node2 with keep_backups=1 must NOT self-prune
            grp_dir = root / "grp"
            grp_dir.mkdir()
            for suf in ("master", "node1", "node2"):
                p_old = grp_dir / f"snap-20261204-010000-v0.1.0-{suf}.tar.gz"
                p_new = grp_dir / f"snap-20261204-020000-v0.2.0-{suf}.tar.gz"
                p_old.write_bytes(b"old")
                p_new.write_bytes(b"new")
                os.utime(p_old, (1700000100, 1700000100))
                os.utime(p_new, (1700000200, 1700000200))
            removed = prune_old_snapshots(grp_dir, keep_backups=1)
            self.assertEqual(len(removed), 3)
            remaining = sorted(p.name for p in grp_dir.glob("snap-*.tar.gz"))
            self.assertEqual(len(remaining), 3)
            self.assertTrue(all("v0.2.0" in name for name in remaining))

            # Ancestor symlink rejected by validate_vault_keyfile
            real_dir = root / "real_keys"
            real_dir.mkdir(mode=0o700)
            real_key = real_dir / "vault.key"
            init_vault_keyfile(real_key)
            sym_dir = root / "sym_keys"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                validate_vault_keyfile(sym_dir / "vault.key")


class StackSyncAlertsBatteryAndDashboardTests(unittest.TestCase):
    def test_stack_sync_redacts_url_creds_and_checks_restore_ok(self) -> None:
        cleaned = sanitize_env_for_export(
            {
                "CAMERA_URL": "http://phonecluster:supersecretpw@192.168.1.5:1984/api/frame.jpeg",
                "ALERTS_TOPIC": "my-private-topic-xyz",
                "SAFE_FLAG": "true",
            }
        )
        self.assertNotIn("CAMERA_URL", cleaned)
        self.assertNotIn("ALERTS_TOPIC", cleaned)
        self.assertEqual(cleaned.get("SAFE_FLAG"), "true")

        cfg = ClusterConfig(
            cluster_name="stack-audit",
            auth_token="tok-master-0123456789abcdef",
            nodes=[
                NodeConfig(id="node1", role="worker", host="192.168.1.201", auth_token="tok-n1-0123456789abcdef"),
            ],
        )
        with tempfile.TemporaryDirectory() as td_st:
            cfg_st = Path(td_st) / "cluster.json"
            save_config(cfg, cfg_st)
            ctrl = MasterController(cfg)
            ctrl.apps._record_app_state(
                "printfarm-ai-watcher",
                node_id="node1",
                adapter="tier3_docker",
                tier=3,
                env_overrides={"CAMERA_URL": "http://u:pw@192.168.1.5:1984/cam", "PRINTER_NAME": "P1"},
                expose=True,
                config_path=cfg_st,
            )
            with mock.patch.object(ctrl.apps, "list_deployed", return_value=[]):
                doc = export_cluster_stack(ctrl, config_path=cfg_st)
        app_env = doc["apps"][0]["env"]
        self.assertNotIn("CAMERA_URL", app_env)
        self.assertEqual(app_env["PRINTER_NAME"], "P1")

        # apply_cluster_stack propagates restore_backup ok=False
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "stack.json"
            write_stack_file(doc, sp)
            self.assertEqual(list(Path(td).glob("*.tmp")), [])
            with mock.patch.object(ctrl.apps, "list_deployed", return_value=[]), \
                 mock.patch.object(ctrl.apps, "deploy", return_value={"ok": True, "node_id": "node1"}), \
                 mock.patch.object(ctrl.apps, "list_backups", return_value=[{"snapshot_id": "snap-20261204-010000-v0.1.0"}]), \
                 mock.patch.object(ctrl.apps, "restore_backup", return_value={"ok": False, "error": "checksum mismatch"}):
                res = apply_cluster_stack(ctrl, doc, restore_latest_backup=True)
            self.assertFalse(res["ok"])
            self.assertTrue(any("checksum mismatch" in e for e in res["errors"]), res["errors"])

    def test_list_deployed_bounded_timeout_and_drain_scoped_to_node(self) -> None:
        cfg = ClusterConfig(
            cluster_name="bound-test",
            auth_token="tok-master-0123456789abcdef",
            nodes=[
                NodeConfig(id="node1", role="worker", host="192.168.1.201", auth_token="tok-n1-0123456789abcdef"),
                NodeConfig(id="node2", role="worker", host="192.168.1.202", auth_token="tok-n2-0123456789abcdef"),
            ],
        )
        ctrl = MasterController(cfg)

        def slow_req(node, method, path, **kwargs):
            time.sleep(0.15)
            return 200, {"services": [{"name": f"app-{node.id}", "node_id": node.id}]}

        with mock.patch.object(ctrl.apps, "_worker_request", side_effect=slow_req) as m_req:
            t0 = time.monotonic()
            out = ctrl.apps.list_deployed(node_ids=["node1"], timeout_sec=0.5)
            elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 15)
        self.assertEqual(m_req.call_count, 1)
        self.assertEqual([s["node_id"] for s in out], ["node1"])

        # drain_node scopes list_deployed to ONLY the target node
        with mock.patch.object(ctrl.apps, "list_deployed", return_value=[]) as m_list:
            drain_node(ctrl, "node1")
        m_list.assert_called_once()
        self.assertEqual(m_list.call_args.kwargs.get("node_ids"), ["node1"])

    def test_alerts_telegram_injection_scrub_redaction_and_dashboard_preservation(self) -> None:
        # Reject Telegram bot token URL authority injection
        with self.assertRaises(ValueError):
            AlertsConfig(telegram_bot_token="123456:tok@127.0.0.1:8080/#")

        # Scrub bot<token> from HTTP error strings
        class _FailOpener:
            def open(self, req, timeout=8.0):
                raise OSError("connect failed for https://api.telegram.org/bot123456:SuperSecretBotToken99/sendMessage")

        ok, detail = _http_post_bytes(
            "https://api.telegram.org/bot123456:SuperSecretBotToken99/sendMessage",
            b"{}",
            headers={"Content-Type": "application/json"},
            opener=_FailOpener(),
        )
        self.assertFalse(ok)
        self.assertNotIn("SuperSecretBotToken99", detail)
        self.assertIn("bot***", detail)

        # Redact secret ntfy_url path/userinfo
        al = AlertsConfig(
            enabled=True,
            ntfy_url="https://user:pass@ntfy.example.com/secret-topic-long-12345",
            webhook_url="https://hooks.example.com/v1/secret-hook-token",
        )
        red = redact_alerts_config(al)
        self.assertNotIn("pass", json.dumps(red))
        self.assertNotIn("secret-topic-long-12345", json.dumps(red))
        self.assertNotIn("secret-hook-token", json.dumps(red))
        self.assertTrue(red["ntfy_url_set"])
        self.assertTrue(red["webhook_url_set"])

        # Live DashboardHTTPServer: single-poll /api/stack/plan, redacted URL preservation, /api/tls/unpin clears legacy_http
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="dash-audit",
                auth_token="dash-secret-token-0123456789abcdef",
                dashboard_require_auth=True,
                alerts=al,
                nodes=[
                    NodeConfig(
                        id="node1",
                        role="worker",
                        host="192.168.1.201",
                        auth_token="tok-n1-0123456789abcdef",
                        tls_fingerprint="a" * 64,
                        legacy_http=True,
                    )
                ],
            )
            save_config(cfg, cfg_path)
            ctrl = MasterController(cfg)
            srv = DashboardHTTPServer(
                ("127.0.0.1", 0),
                controller=ctrl,
                config_path=cfg_path,
                enable_pairing_beacon=False,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
                enable_alerts=False,
            )
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            th.start()
            try:
                auth_hdr = {"Authorization": f"Bearer {cfg.auth_token}"}
                post_hdr = {
                    **auth_hdr,
                    "Origin": f"http://127.0.0.1:{port}",
                }

                # Submitting redacted '***' URLs must preserve real saved webhook_url and ntfy_url
                st_a, raw_a = _direct_http(
                    f"http://127.0.0.1:{port}/api/alerts/config",
                    method="POST",
                    headers=post_hdr,
                    body={
                        "enabled": True,
                        "ntfy_url": red["ntfy_url"],
                        "webhook_url": red["webhook_url"],
                    },
                )
                self.assertEqual(st_a, 200, raw_a)
                self.assertEqual(ctrl.config.alerts.webhook_url, "https://hooks.example.com/v1/secret-hook-token")
                self.assertEqual(ctrl.config.alerts.ntfy_url, "https://user:pass@ntfy.example.com/secret-topic-long-12345")

                # /api/stack/plan calls list_deployed ONLY ONCE
                with mock.patch.object(ctrl.apps, "list_deployed", return_value=[]) as m_ld:
                    st_p, _raw_p = _direct_http(f"http://127.0.0.1:{port}/api/stack/plan", headers=auth_hdr)
                self.assertEqual(st_p, 200)
                self.assertEqual(m_ld.call_count, 1)

                # /api/tls/unpin clears legacy_http
                st_u, raw_u = _direct_http(
                    f"http://127.0.0.1:{port}/api/tls/unpin",
                    method="POST",
                    headers=post_hdr,
                    body={"node_id": "node1"},
                )
                self.assertEqual(st_u, 200, raw_u)
                self.assertEqual(ctrl.config.get_node("node1").tls_fingerprint, "")
                self.assertFalse(ctrl.config.get_node("node1").legacy_http)
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=20.0)

    def test_battery_guard_failed_webhook_retries_after_short_backoff(self) -> None:
        cfg = ClusterConfig(
            cluster_name="bat-audit",
            auth_token="tok-master-0123456789abcdef",
            nodes=[NodeConfig(id="node1", role="worker", host="192.168.1.201", auth_token="tok-n1-0123456789abcdef")],
        )
        cfg.safety.battery_webhook_url = "https://plug.example.com/off"
        ctrl = MasterController(cfg)
        clock = [1000.0]
        calls: list[str] = []

        def flaky_webhook(url, payload):
            calls.append(payload["event"])
            return len(calls) >= 2  # Fail first, succeed second

        guard = BatteryHealthGuard(ctrl, now_fn=lambda: clock[0], webhook_post_fn=flaky_webhook)
        snap = NodeSnapshot(
            node=cfg.nodes[0],
            online=True,
            health={
                "battery_pct": 95,
                "battery_status": "CHARGING",
                "battery_health": "OVERHEAT",
                "battery_temp_c": 46.0,
                "temp_c": 46.0,
            },
        )
        with mock.patch.object(ctrl.alerts, "dispatch") as m_alert:
            ev1 = guard.process_snapshots([snap])
        self.assertEqual(len(calls), 1)
        self.assertIs(ev1["node1"]["cutoff_webhook_ok"], False)
        self.assertTrue(any("cutoff_webhook_failed" in str(c) for c in m_alert.call_args_list), m_alert.call_args_list)

        # After 65s (< 900s normal cooldown), failed webhook MUST retry instead of burning full 900s!
        clock[0] += 65.0
        ev2 = guard.process_snapshots([snap])
        self.assertEqual(len(calls), 2)
        self.assertIs(ev2["node1"]["cutoff_webhook_ok"], True)


class AutoUpdateNetConfigAndUsbHardeningTests(unittest.TestCase):
    def test_autoupdate_corrupt_state_and_blocked_ref_api_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            _seed_minimal_repo(repo)
            cfg_p = repo / "config" / "cluster.json"
            cfg_p.parent.mkdir(parents=True)
            cfg = ClusterConfig(
                cluster_name="au-audit",
                auth_token="tok-master-0123456789abcdef",
                nodes=[NodeConfig(id="node0", role="master", host="127.0.0.1", auth_token="tok-m-0123456789abcdef")],
                auto_update=AutoUpdateConfig(enabled=True),
            )
            save_config(cfg, cfg_p)
            ctrl = MasterController(cfg)
            eng = AutoUpdateEngine(ctrl, config_path=cfg_p, repo_root=repo, state_dir=state_dir, home_dir=root)

            # Corrupt update_state.json sets state_corrupt=True and blocks updates when force=False
            (state_dir / "update_state.json").write_text("{NOT JSON", encoding="utf-8")
            st = eng.load_state()
            self.assertTrue(st.get("state_corrupt"))
            res = eng.run(target_ref="v9.9.9", force=False, trigger="api")
            self.assertFalse(res["ok"])
            self.assertEqual(res.get("status"), "state_corrupt")

            # blocked_refs enforced for trigger="api" (using real local git repo so _fetch_and_pick_target_tag runs!)
            _git(repo, "init", "-b", "main")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            _git(repo, "tag", "-a", "v0.1.0", "-m", "v0.1.0")
            _git(repo, "tag", "-a", "v0.2.0", "-m", "v0.2.0")
            _git(repo, "remote", "add", "origin", "https://github.com/andreasNosalSK/phonecluster.git")
            (state_dir / "update_state.json").write_text(
                json.dumps({"min_allowed_version": "v0.1.0", "current_version": "v0.1.0", "blocked_refs": ["v0.2.0"]}),
                encoding="utf-8",
            )
            res_blk = eng.run(target_ref="v0.2.0", force=False, trigger="api", skip_fetch=True)
            self.assertEqual(res_blk["status"], "up_to_date")
            self.assertIn("blocked", str(res_blk.get("message", "")).lower())

    def test_net_config_wireguard_forward_drop_and_mikrotik_ipv6(self) -> None:
        cfg = ClusterConfig(
            cluster_name="net-audit",
            auth_token="tok-master-0123456789abcdef",
            nodes=[NodeConfig(id="node0", role="master", host="192.168.1.200", auth_token="tok-m-0123456789abcdef")],
        )
        wg = generate_wireguard_config(cfg)
        self.assertIn("add chain inet phonecluster_wg forward", wg["server_conf"])
        self.assertIn('iifname \\"%i\\" drop', wg["server_conf"])
        mk = generate_mikrotik_config(cfg)
        self.assertIn("/ipv6 firewall filter", mk["config_text"])
        self.assertIn("action=drop", mk["config_text"])

    def test_usb_isolation_iptables_fail_closed_and_orphan_chain_detection(self) -> None:
        cfg = ClusterConfig(
            cluster_name="usb-iso",
            auth_token="tok-master-0123456789abcdef",
            nodes=[NodeConfig(id="node0", role="master", host="127.0.0.1", auth_token="tok-m-0123456789abcdef")],
        )
        spec = generate_usb_isolation_rules(cfg)

        # ip6tables failure MUST cause applied=False
        def failing_ip6(argv, **kwargs):
            if argv[0] == "ip6tables":
                return subprocess.CompletedProcess(argv, 1, "", "ip6tables error")
            return subprocess.CompletedProcess(argv, 0, "", "")

        res = apply_usb_isolation(spec, dry_run=False, prefer_nft=False, cmd_runner=failing_ip6)
        self.assertFalse(res["applied"])
        self.assertTrue(res.get("error"))

        # Orphaned PHONECLUSTER_USB_IN chain (real INPUT output lacking jump) MUST report active=False
        def orphan_ipt(argv, **kwargs):
            if argv[0] == "nft":
                return subprocess.CompletedProcess(argv, 1, "", "no nft")
            if argv == ["iptables", "-S", "PHONECLUSTER_USB_IN"]:
                return subprocess.CompletedProcess(argv, 0, "-A PHONECLUSTER_USB_IN -i pcusb+ -j DROP\n", "")
            if argv == ["iptables", "-S", "INPUT"]:
                return subprocess.CompletedProcess(argv, 0, "-P INPUT ACCEPT\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        st = inspect_usb_isolation_status(cmd_runner=orphan_ipt)
        self.assertFalse(st["active"])

    def test_usb_recover_helper_supplementary_groups_broken_pipe_and_stage2_guards(self) -> None:
        helper = _load_script("pc_usb_recover_audit", RECOVER_HELPER_PATH)

        # 1. Supplementary group membership authorized via os.getgrouplist
        fake_pw = mock.Mock(pw_name="pcuser")
        with mock.patch.object(helper.pwd, "getpwuid", return_value=fake_pw), \
             mock.patch.object(helper.os, "getgrouplist", return_value=[1000, 998]):
            self.assertTrue(helper.is_peer_authorized(1000, 1000, pid=0, allowed_gids={998}))
            self.assertFalse(helper.is_peer_authorized(1000, 1000, pid=0, allowed_gids={999}))

        # 2. assert_root_owned_tree rejects symlinked package_root and group-writable top-level file
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_pkg = root / "opt_pc"
            (real_pkg / "phonecluster").mkdir(parents=True)
            (real_pkg / "phonecluster" / "__init__.py").write_text("__version__ = '0.1.0'\n", encoding="utf-8")
            sym_pkg = root / "sym_pc"
            sym_pkg.symlink_to(real_pkg)
            with self.assertRaises(RuntimeError):
                helper.assert_root_owned_tree(sym_pkg, owner_uid=os.getuid())

            # Writable top-level module shadow file rejected
            evil_top = real_pkg / "json.py"
            evil_top.write_text("# hijack\n", encoding="utf-8")
            evil_top.chmod(0o664)
            with self.assertRaises(RuntimeError):
                helper.assert_root_owned_tree(real_pkg, owner_uid=os.getuid())

        # 3. handle_client_connection survives BrokenPipeError cleanly
        s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s2.close()
            resp = helper.handle_client_connection(
                s1,
                config_path=Path("/nonexistent/cluster.json"),
                allowed_uids={999999},  # forces unauthorized reply onto closed peer -> BrokenPipeError caught!
            )
            self.assertFalse(resp["ok"])
        finally:
            s1.close()

        # 4. Stage 2 refuses host USB Ethernet NIC (`r8152`) and refuses post-sleep serial mismatch
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_p = root / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="stg2",
                auth_token="tok-m-0123456789abcdef",
                nodes=[
                    NodeConfig(
                        id="usb1",
                        role="worker",
                        host="10.77.1.2",
                        usb_host="10.77.1.2",
                        usb_serial="SERPHONE01",
                        usb_iface="pcusb1",
                        tags=["usb-hub", "usb-mode:rndis", "usb-serial:SERPHONE01"],
                        auth_token="tok-u1-0123456789abcdef",
                    )
                ],
            )
            save_config(cfg, cfg_p)

            # 4a. Host USB Ethernet NIC refused
            sys_usb = root / "sys_usb"
            dev = sys_usb / "1-1.2"
            iface_dir = dev / "1-1.2:1.0"
            iface_dir.mkdir(parents=True)
            (dev / "idVendor").write_text("0bda\n", encoding="utf-8")
            (dev / "idProduct").write_text("8153\n", encoding="utf-8")
            (dev / "serial").write_text("SERPHONE01\n", encoding="utf-8")
            (dev / "authorized").write_text("1\n", encoding="utf-8")
            drv_dir = root / "drivers" / "r8152"
            drv_dir.mkdir(parents=True)
            (iface_dir / "driver").symlink_to(drv_dir)
            r_nic = helper.execute_recovery_request(
                {"node_id": "usb1", "serial": "SERPHONE01", "stage": 2},
                config_path=cfg_p,
                sys_bus_usb=sys_usb,
                proc_mounts=root / "empty_mounts",
                sys_block_dir=root / "empty_block",
                sleep_fn=lambda _s: None,
            )
            self.assertFalse(r_nic["ok"])
            self.assertIn("r8152", r_nic["error"])

            # 4b. Post-sleep serial swap refused before re-authorizing
            (iface_dir / "driver").unlink()
            rndis_dir = root / "drivers" / "rndis_host"
            rndis_dir.mkdir(parents=True)
            (iface_dir / "driver").symlink_to(rndis_dir)

            def swap_serial(_sec: float) -> None:
                (dev / "serial").write_text("DIFFERENT99\n", encoding="utf-8")

            r_swap = helper.execute_recovery_request(
                {"node_id": "usb1", "serial": "SERPHONE01", "stage": 2},
                config_path=cfg_p,
                sys_bus_usb=sys_usb,
                proc_mounts=root / "empty_mounts",
                sys_block_dir=root / "empty_block",
                sleep_fn=swap_serial,
            )
            self.assertFalse(r_swap["ok"])
            self.assertIn("Post-sleep", r_swap["error"])
            self.assertEqual((dev / "authorized").read_text(encoding="utf-8").strip(), "0")

    def test_build_deb_under_umask_0002_and_watchdog_missing_socket_budget(self) -> None:
        # 1. build_deb.sh under umask 0002 must produce 0755 dirs & 0755 usb-recover helper
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "dist"
            res = subprocess.run(
                ["bash", "-c", f'umask 0002 && "{REPO_ROOT / "scripts" / "build_deb.sh"}" --out-dir "{out_dir}"'],
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            debs = list(out_dir.glob("phonecluster_*_all.deb"))
            self.assertEqual(len(debs), 1)
            raw_deb = debs[0].read_bytes()
            self.assertTrue(raw_deb.startswith(b"!<arch>\n"))
            pos = 8
            data_bytes: bytes | None = None
            data_name = ""
            while pos + 60 <= len(raw_deb):
                hdr = raw_deb[pos : pos + 60]
                name = hdr[:16].decode("ascii", errors="ignore").strip().rstrip("/")
                size = int(hdr[48:58].decode("ascii").strip())
                pos += 60
                body = raw_deb[pos : pos + size]
                pos += size + (size % 2)
                if name.startswith("data.tar"):
                    data_bytes = body
                    data_name = name
                    break
            self.assertIsNotNone(data_bytes, "data.tar.* member not found in .deb")
            assert data_bytes is not None
            mode_str = "r:gz" if data_name.endswith(".gz") else ("r:xz" if data_name.endswith(".xz") else "r:*")
            with tarfile.open(fileobj=io.BytesIO(data_bytes), mode=mode_str) as tf:
                by_name = {m.name.lstrip("./"): m for m in tf.getmembers()}
                for mname, m in by_name.items():
                    if m.isdir():
                        self.assertEqual(m.mode & 0o022, 0, f"Directory {mname} is group/world-writable: {oct(m.mode)}")
                helper_m = by_name.get("opt/phonecluster/scripts/phonecluster-usb-recover.py")
                self.assertIsNotNone(helper_m)
                assert helper_m is not None
                self.assertEqual(helper_m.mode & 0o777, 0o755)

        # 2. UsbFreezeWatchdog missing helper socket does NOT burn reset budget
        with tempfile.TemporaryDirectory() as td_wd:
            wd_root = Path(td_wd)
            sys_usb = wd_root / "sys_usb"
            dev = sys_usb / "1-1"
            dev.mkdir(parents=True)
            (dev / "idVendor").write_text("18d1\n", encoding="utf-8")
            (dev / "idProduct").write_text("4ee3\n", encoding="utf-8")
            (dev / "serial").write_text("SERWD01\n", encoding="utf-8")
            cfg = ClusterConfig(
                cluster_name="wd-budget",
                auth_token="tok-m-0123456789abcdef",
                usb_watchdog=UsbWatchdogConfig(
                    enabled=True,
                    usb_fail_threshold=2,
                    max_resets_per_hour=2,
                    socket_path=str(wd_root / "missing-recover.sock"),
                ),
                nodes=[
                    NodeConfig(
                        id="usb1",
                        role="worker",
                        host="10.77.1.2",
                        usb_host="10.77.1.2",
                        usb_serial="SERWD01",
                        usb_iface="pcusb1",
                        tags=["usb-hub", "usb-mode:rndis", "usb-serial:SERWD01"],
                        auth_token="tok-u1-0123456789abcdef",
                    )
                ],
            )
            ctrl = MasterController(cfg)
            clock = [1000.0]
            wd = UsbFreezeWatchdog(
                ctrl,
                state_dir=wd_root / "wd_state",
                sys_bus_usb=sys_usb,
                now_fn=lambda: clock[0],
            )
            wd._manual_fail_counts["usb1"] = 4
            ev = wd.run_once()
            self.assertEqual(len(ev), 1)
            self.assertFalse(ev[0]["ok"], ev)
            self.assertEqual(wd._reset_history.get("usb1", []), [])
            self.assertEqual(wd._node_stage.get("usb1", 0), 0)


class UpdaterInstallAndLaunchersTests(unittest.TestCase):
    def test_install_sh_rejects_bad_repo_url_and_enforces_require_signed_on_nongit(self) -> None:
        install_sh = REPO_ROOT / "install.sh"
        with tempfile.TemporaryDirectory() as td:
            for bad_url in ("-oProxyCommand=id", "ext::sh -c id", "https://example.com/repo with spaces"):
                res = subprocess.run(
                    ["bash", str(install_sh), "--dir", str(Path(td) / "dest")],
                    env={**os.environ, "PHONECLUSTER_REPO_URL": bad_url},
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=180,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"Should reject PHONECLUSTER_REPO_URL={bad_url!r}")

            # REQUIRE_SIGNED=1 on an existing non-git directory must fail closed
            nongit = Path(td) / "nongit"
            nongit.mkdir()
            (nongit / "phonecluster_cli.py").write_text("# fake\n", encoding="utf-8")
            res2 = subprocess.run(
                ["bash", str(install_sh), "--dir", str(nongit), "--require-signed"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            self.assertNotEqual(res2.returncode, 0, res2.stdout + res2.stderr)

    def test_updater_unsigned_tag_untrusted_commit_dirty_and_uppercase_hex_pin(self) -> None:
        if not shutil.which("ssh-keygen") or not shutil.which("git"):
            self.skipTest("git and ssh-keygen required")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            upstream = root / "upstream"
            upstream.mkdir()
            _git(upstream, "init", "-b", "main")
            _seed_minimal_repo(upstream, "0.1.0")
            _git(upstream, "add", ".")
            _git(upstream, "commit", "-m", "v0.1.0")
            _git(upstream, "tag", "-a", "v0.1.0", "-m", "v0.1.0")
            c1 = _git(upstream, "rev-parse", "HEAD").stdout.strip()

            # Create an UNTRUSTED SSH signing key and sign commit c2, then wrap in an UNSIGNED annotated tag v0.2.0
            bad_key = root / "untrusted_ed25519"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(bad_key)],
                check=True,
                stdin=subprocess.DEVNULL,
            )
            good_key = root / "trusted_ed25519"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(good_key)],
                check=True,
                stdin=subprocess.DEVNULL,
            )
            allowed = root / "allowed_signers"
            pub_good = Path(f"{good_key}.pub").read_text(encoding="utf-8").strip()
            allowed.write_text(f"release@phonecluster.local {pub_good}\n", encoding="utf-8")

            (upstream / "phonecluster" / "__init__.py").write_text('__version__ = "0.2.0"\n', encoding="utf-8")
            _git(upstream, "add", ".")
            _git(
                upstream,
                "-c", "gpg.format=ssh",
                "-c", f"user.signingkey={bad_key}",
                "commit", "-S", "-m", "signed by untrusted key",
            )
            _git(upstream, "tag", "-a", "v0.2.0", "-m", "unsigned tag over untrusted signed commit")

            # Also create a lowercase tag colliding with c1's uppercase hex SHA
            _git(upstream, "tag", c1.lower(), "HEAD")

            checkout = root / "checkout"
            _git(root, "clone", str(upstream), str(checkout))
            _git(checkout, "config", "gpg.format", "ssh")
            _git(checkout, "config", "gpg.ssh.allowedSignersFile", str(allowed))
            _git(checkout, "checkout", "--detach", c1)

            # 1. Unsigned tag over a commit signed by an untrusted key: refused when signatures are required,
            #    otherwise treated as unsigned (a fast-forward here), never as verified.
            with self.assertRaises(UpdateError) as ctx_u:
                update_checkout(checkout, ref="v0.2.0", require_signed=True)
            self.assertIn("not signed", str(ctx_u.exception).lower())
            update_checkout(checkout, ref="v0.2.0", dry_run=True)
            self.assertEqual(_git(checkout, "rev-parse", "HEAD").stdout.strip(), c1)

            # 2. Uppercase hex pin MUST detect same-named lowercase colliding tag and refuse ambiguous redirect
            with self.assertRaises(UpdateError) as ctx_hex:
                update_checkout(checkout, ref=c1.upper())
            self.assertIn("ambiguous", str(ctx_hex.exception).lower())

            # 3. Dirty tracked file on "Already at" target MUST be refused
            (checkout / "phonecluster_cli.py").write_text("# dirty edit\n", encoding="utf-8")
            with self.assertRaises(UpdateError) as ctx_d:
                update_checkout(checkout, ref="v0.1.0")
            self.assertIn("local changes", str(ctx_d.exception).lower())

    def test_launchers_tuya_workertls_and_catalog_supply_chain(self) -> None:
        # 1. workertls.is_same_host_endpoint("") -> False
        self.assertFalse(is_same_host_endpoint(""))
        self.assertFalse(is_same_host_endpoint("   "))

        # 2. uptime_kuma_start.sh kills server and fails closed on ANY non-zero bootstrap exit (e.g. rc=1)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            (fake_bin / "node").write_text(
                "#!/bin/sh\n"
                "case \"$1\" in\n"
                "  -e) sleep 0.2; exit 1 ;;\n"
                "  *) trap 'kill $spid 2>/dev/null || true; exit 143' TERM; sleep 15 >/dev/null 2>&1 & spid=$!; wait $spid ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            (fake_bin / "node").chmod(0o755)
            uk_env = {
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "UPTIME_KUMA_ADMIN_USER": "phonecluster",
                "UPTIME_KUMA_ADMIN_PASSWORD": "a" * 24,
                "PHONECLUSTER_BOOTSTRAP_TIMEOUT_MS": "5000",
            }
            res_uk = subprocess.run(
                ["sh", str(REPO_ROOT / "scripts" / "apps" / "uptime_kuma_start.sh"), "node", "server.js"],
                env=uk_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            self.assertNotEqual(res_uk.returncode, 0, "uptime_kuma_start.sh must fail closed on rc=1 bootstrap failure")

            # 3. forgejo_start.sh rejects leading '-' password
            res_fg = subprocess.run(
                ["sh", str(REPO_ROOT / "scripts" / "apps" / "forgejo_start.sh"), "/bin/true"],
                env={
                    **os.environ,
                    "SECRET_KEY": "k" * 32,
                    "FORGEJO_ADMIN_PASSWORD": "--evil-flag",
                },
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            self.assertEqual(res_fg.returncode, 1)

        # 4. tuya_local_bridge.py refuses '{{secret:...}}' placeholder token with 403
        tuya = _load_script("tuya_bridge_audit", REPO_ROOT / "scripts" / "apps" / "tuya_local_bridge.py")
        with tempfile.TemporaryDirectory() as td_tuya:
            bridge = tuya.TuyaLocalBridge(Path(td_tuya) / "tuya_devices.json", api_token="{{secret:tuya-bridge}}")
            srv = ThreadingHTTPServer(("127.0.0.1", 0), tuya.make_handler(bridge))
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            th.start()
            try:
                code, _raw = _direct_http(
                    f"http://127.0.0.1:{port}/devices",
                    method="POST",
                    headers={"Authorization": "Bearer {{secret:tuya-bridge}}"},
                    body={"id": "plug1", "ip": "192.168.1.50", "local_key": "k" * 16},
                )
                self.assertEqual(code, 403)
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=20.0)

        # 5. Catalog supply-chain guard: zero apps/*.json contain unverified curl | sh or curl | tar
        for p in sorted((REPO_ROOT / "apps").glob("*.json")):
            txt = p.read_text(encoding="utf-8")
            self.assertNotRegex(txt, r"curl\b[^\"'\n]*\|\s*(?:ba)?sh\b", f"Unverified curl|sh in {p.name}")
            self.assertNotRegex(txt, r"curl\b[^\"'\n]*\|\s*tar\b", f"Unverified curl|tar in {p.name}")


if __name__ == "__main__":
    unittest.main()
