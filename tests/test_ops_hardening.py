"""Ops Hardening tests: live atomic TLS cert rotation + rollback, mTLS, MicroSD Wear Guard & drift audit."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import ssl
import stat
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from typing import Any, Iterator
from unittest import mock

from phonecluster import workertls
from phonecluster.config import (
    ClusterConfig,
    NetworkHardeningConfig,
    NodeConfig,
    SafetyConfig,
    load_config,
    save_config,
)
from phonecluster.doctor import run_doctor
from phonecluster.master import MasterController
from phonecluster.storage_guard import (
    check_app_image_digests,
    enforce_log_rotation_caps,
    inspect_filesystem_mount,
    resolve_ephemeral_runtime_dir,
    run_storage_audit,
)
from phonecluster.tls_rotate import enable_mtls_status, rotate_worker_tls
from phonecluster.worker import WorkerHTTPServer, WorkerState

REPO_ROOT = Path(__file__).resolve().parents[1]
HAVE_OPENSSL = workertls.find_openssl() is not None
ADMIN_TOKEN = "admin-hardening-token-0123456789abcdef"
WORKER_TOKEN = "worker-hardening-token-0123456789abcdef"


def _ok_health() -> dict[str, Any]:
    return {
        "temp_c": 32.0,
        "mem_total_mb": 4096,
        "mem_available_mb": 2048,
        "cpu_cores": 8,
        "load_1m": 0.2,
        "os_env": "linux",
        "ready_for_jobs": True,
    }


@contextlib.contextmanager
def _serve_live_worker(
    state: WorkerState,
    *,
    tls_context: Any,
    tls_dir: Path | None = None,
) -> Iterator[tuple[WorkerHTTPServer, int]]:
    srv = WorkerHTTPServer(("127.0.0.1", 0), state, tls_context=tls_context, tls_dir=tls_dir)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield srv, int(srv.server_address[1])
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=20.0)


@unittest.skipUnless(HAVE_OPENSSL, "openssl command not installed")
class LiveTLSRotationTests(unittest.TestCase):
    """Real unmocked TLS server + Master rotation, rollback, dry-run, and pre-rotation degradation tests."""

    def _make_cluster_on_disk(
        self,
        tmp: Path,
        port: int,
        fingerprint: str,
        *,
        extra_nodes: list[NodeConfig] | None = None,
    ) -> tuple[Path, MasterController]:
        cfg_path = tmp / "cluster.json"
        nodes = [
            NodeConfig(id="node0", host="127.0.0.1", role="master", worker_port=1),
            NodeConfig(
                id="node1",
                host="127.0.0.1",
                role="worker",
                worker_port=port,
                auth_token=WORKER_TOKEN,
                tls_fingerprint=fingerprint,
            ),
            *(extra_nodes or []),
        ]
        cfg = ClusterConfig(
            cluster_name="rot-test",
            auth_token=ADMIN_TOKEN,
            nodes=nodes,
            network=NetworkHardeningConfig(require_worker_tls=True),
        )
        save_config(cfg, cfg_path)
        ctrl = MasterController(load_config(cfg_path))
        return cfg_path, ctrl

    def test_live_rotate_stage_activate_verify_and_atomic_config_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tls_dir = root / "worker-tls"
            ident = workertls.ensure_worker_identity(tls_dir, common_name="phonecluster-node1")
            assert ident is not None
            old_fp = ident.fingerprint
            ctx = workertls.build_server_context(ident.cert_path, ident.key_path)
            state = WorkerState(
                node_id="node1",
                role="worker",
                auth_token=WORKER_TOKEN,
                safety=SafetyConfig(),
                health_provider=_ok_health,
                tls_fingerprint=old_fp,
                require_worker_tls=True,
                tls_dir=tls_dir,
            )

            with _serve_live_worker(state, tls_context=ctx, tls_dir=tls_dir) as (_srv, port):
                cfg_path, ctrl = self._make_cluster_on_disk(
                    root,
                    port,
                    old_fp,
                    extra_nodes=[NodeConfig(id="node2", host="192.0.2.55", role="worker", auth_token="tok2-0123456789abcdef")],
                )

                # Dry-run plans without mutating cert or cluster.json
                dry = rotate_worker_tls(ctrl, rotate_all=True, dry_run=True, config_path=cfg_path)
                self.assertTrue(dry["ok"])
                self.assertTrue(dry["dry_run"])
                by_dry = {r["node_id"]: r for r in dry["results"]}
                self.assertEqual(by_dry["node1"]["status"], "dry_run")
                self.assertEqual(by_dry["node2"]["status"], "skipped_unpinned")
                self.assertEqual(workertls.probe_worker_certificate("127.0.0.1", port), old_fp)

                # Live atomic rotation across all nodes (node1 rotates, unpinned node2 skipped cleanly)
                res = rotate_worker_tls(ctrl, rotate_all=True, config_path=cfg_path)
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["rotated_count"], 1)
                self.assertEqual(res["skipped_count"], 2)  # node0 (local-http) + node2 (unpinned)
                by_id = {r["node_id"]: r for r in res["results"]}
                n1 = by_id["node1"]
                self.assertEqual(n1["status"], "rotated")
                self.assertTrue(n1["rotated"])
                new_fp = n1["new_fingerprint"]
                self.assertNotEqual(new_fp, old_fp)
                self.assertEqual(n1["previous_fingerprint"], old_fp)

                # Live server now presents the NEW cert on fresh TLS connections (zero restart!)
                self.assertEqual(workertls.probe_worker_certificate("127.0.0.1", port), new_fp)

                # cluster.json on disk and in-memory controller both hold the new fingerprint
                disk_cfg = load_config(cfg_path)
                self.assertEqual(disk_cfg.get_node("node1").tls_fingerprint, new_fp)
                self.assertEqual(ctrl.config.get_node("node1").tls_fingerprint, new_fp)

                # Existing MasterController.check_node_health now succeeds over the new pinned cert
                snap = ctrl.check_node_health(ctrl.config.get_node("node1"))
                self.assertTrue(snap.online, snap.error)
                self.assertEqual(snap.health["tls"]["fingerprint_sha256"], new_fp)

                # Verify 0700 dirs and 0600 private keys (active + prev backup)
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(tls_dir.stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE((tls_dir / workertls.KEY_FILENAME).stat().st_mode), 0o600)
                    self.assertEqual(stat.S_IMODE((tls_dir / "prev").stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE((tls_dir / "prev" / workertls.KEY_FILENAME).stat().st_mode), 0o600)

    def test_live_rollback_on_health_verification_failure_preserves_original_cert_and_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tls_dir = root / "worker-tls"
            ident = workertls.ensure_worker_identity(tls_dir, common_name="phonecluster-node1")
            assert ident is not None
            orig_fp = ident.fingerprint
            ctx = workertls.build_server_context(ident.cert_path, ident.key_path)
            state = WorkerState(
                node_id="node1",
                role="worker",
                auth_token=WORKER_TOKEN,
                safety=SafetyConfig(),
                health_provider=_ok_health,
                tls_fingerprint=orig_fp,
                require_worker_tls=True,
                tls_dir=tls_dir,
            )

            with _serve_live_worker(state, tls_context=ctx, tls_dir=tls_dir) as (_srv, port):
                cfg_path, ctrl = self._make_cluster_on_disk(root, port, orig_fp)
                orig_cfg_bytes = cfg_path.read_bytes()

                def _failing_health(*_args: Any, **_kwargs: Any) -> tuple[bool, dict[str, Any], str]:
                    return False, {}, "injected /health verification failure"

                res = rotate_worker_tls(
                    ctrl,
                    node_id="node1",
                    config_path=cfg_path,
                    health_check_fn=_failing_health,
                )
                self.assertFalse(res["ok"])
                self.assertEqual(res["rotated_count"], 0)
                self.assertEqual(res["rolled_back_count"], 1)
                n1 = res["results"][0]
                self.assertEqual(n1["status"], "rolled_back")
                self.assertTrue(n1["rolled_back"])
                self.assertIn("injected /health verification failure", n1["error"])

                # Worker MUST have rolled back to the ORIGINAL certificate on the wire!
                self.assertEqual(workertls.probe_worker_certificate("127.0.0.1", port), orig_fp)
                self.assertEqual(state.tls_fingerprint, orig_fp)

                # cluster.json MUST stay byte-for-byte untouched!
                self.assertEqual(cfg_path.read_bytes(), orig_cfg_bytes)
                self.assertEqual(ctrl.config.get_node("node1").tls_fingerprint, orig_fp)

                # Health check with ORIGINAL pin still works cleanly
                snap = ctrl.check_node_health(ctrl.config.get_node("node1"))
                self.assertTrue(snap.online, snap.error)

    def test_live_rollback_when_config_save_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tls_dir = root / "worker-tls"
            ident = workertls.ensure_worker_identity(tls_dir, common_name="phonecluster-node1")
            assert ident is not None
            orig_fp = ident.fingerprint
            ctx = workertls.build_server_context(ident.cert_path, ident.key_path)
            state = WorkerState(
                node_id="node1",
                role="worker",
                auth_token=WORKER_TOKEN,
                safety=SafetyConfig(),
                health_provider=_ok_health,
                tls_fingerprint=orig_fp,
                require_worker_tls=True,
                tls_dir=tls_dir,
            )

            with _serve_live_worker(state, tls_context=ctx, tls_dir=tls_dir) as (_srv, port):
                cfg_path, ctrl = self._make_cluster_on_disk(root, port, orig_fp)
                orig_cfg_bytes = cfg_path.read_bytes()

                def _boom_save() -> None:
                    raise OSError("simulated read-only filesystem on cluster.json")

                res = rotate_worker_tls(
                    ctrl,
                    node_id="node1",
                    config_path=cfg_path,
                    save_config_fn=_boom_save,
                )
                self.assertFalse(res["ok"])
                self.assertEqual(res["rolled_back_count"], 1)
                self.assertTrue(res["results"][0]["rolled_back"])
                self.assertEqual(workertls.probe_worker_certificate("127.0.0.1", port), orig_fp)
                self.assertEqual(cfg_path.read_bytes(), orig_cfg_bytes)
                self.assertEqual(ctrl.config.get_node("node1").tls_fingerprint, orig_fp)

    def test_pre_rotation_worker_404_degrades_gracefully_without_corrupting_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            orig_fp = "ab" * 32
            cfg_path, ctrl = self._make_cluster_on_disk(root, 8765, orig_fp)
            orig_bytes = cfg_path.read_bytes()

            class _PreRotationOpener:
                def open(self, req: Any, timeout: float = 10.0) -> Any:
                    fp_body = mock.MagicMock()
                    fp_body.read.return_value = b'{"error": "not found"}'
                    raise urllib.error.HTTPError(
                        req.full_url,
                        404,
                        "Not Found",
                        http.client.HTTPMessage(),
                        fp_body,
                    )

            res = rotate_worker_tls(
                ctrl,
                node_id="node1",
                config_path=cfg_path,
                opener=_PreRotationOpener(),
            )
            self.assertEqual(res["rotated_count"], 0)
            self.assertEqual(res["unsupported_count"], 1)
            self.assertEqual(res["failed_count"], 0)
            self.assertEqual(res["rolled_back_count"], 0)
            n1 = res["results"][0]
            self.assertEqual(n1["status"], "unsupported_pre_rotation_worker")
            self.assertFalse(n1["rotated"])
            self.assertIn("pc sync", n1["guidance"])
            self.assertEqual(cfg_path.read_bytes(), orig_bytes)
            self.assertEqual(load_config(cfg_path).get_node("node1").tls_fingerprint, orig_fp)


@unittest.skipUnless(HAVE_OPENSSL, "openssl command not installed")
class LiveMutualTLSTests(unittest.TestCase):
    """Real unmocked mTLS handshake tests: valid Master client cert accepted, missing/rogue rejected."""

    def test_worker_require_mtls_accepts_valid_master_and_rejects_missing_or_rogue_client_cert(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            worker_tls_dir = root / "worker-tls"
            master_tls_dir = root / "master-tls"
            rogue_tls_dir = root / "rogue-tls"

            worker_id = workertls.ensure_worker_identity(worker_tls_dir, common_name="phonecluster-node1")
            master_id = workertls.ensure_master_client_identity(master_tls_dir, common_name="phonecluster-master")
            rogue_id = workertls.ensure_master_client_identity(rogue_tls_dir, common_name="phonecluster-rogue")
            assert worker_id is not None and master_id is not None and rogue_id is not None

            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(master_id.key_path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(master_tls_dir.stat().st_mode), 0o700)

            srv_ctx = workertls.build_server_context(
                worker_id.cert_path,
                worker_id.key_path,
                require_mtls=True,
                client_ca_or_cert_path=master_id.cert_path,
            )
            state = WorkerState(
                node_id="node1",
                role="worker",
                auth_token=WORKER_TOKEN,
                safety=SafetyConfig(),
                health_provider=_ok_health,
                tls_fingerprint=worker_id.fingerprint,
                require_worker_tls=True,
                require_mtls=True,
                master_tls_fingerprint=master_id.fingerprint,
                mtls_client_cert_path=master_id.cert_path,
                tls_dir=worker_tls_dir,
            )

            with _serve_live_worker(state, tls_context=srv_ctx, tls_dir=worker_tls_dir) as (_srv, port):
                node = NodeConfig(
                    id="node1",
                    host="127.0.0.1",
                    role="worker",
                    worker_port=port,
                    auth_token=WORKER_TOKEN,
                    tls_fingerprint=worker_id.fingerprint,
                )
                cfg = ClusterConfig(
                    cluster_name="mtls-test",
                    auth_token=ADMIN_TOKEN,
                    nodes=[
                        NodeConfig(id="node0", host="127.0.0.1", role="master", tls_fingerprint=worker_id.fingerprint),
                        node,
                    ],
                    network=NetworkHardeningConfig(
                        require_worker_tls=True,
                        require_mtls=True,
                        master_tls_fingerprint=master_id.fingerprint,
                    ),
                )
                ctrl = MasterController(cfg)

                # 1. Master presenting valid client cert SUCCEEDS
                mtls_opener = workertls.build_worker_opener(
                    allow_plaintext=False,
                    client_cert_path=master_id.cert_path,
                    client_key_path=master_id.key_path,
                )
                req_ok = workertls.worker_request(
                    node,
                    "127.0.0.1",
                    port,
                    "/health",
                    headers=ctrl._headers_for(node, "GET", "/health"),
                    method="GET",
                    require_tls=True,
                )
                with mtls_opener.open(req_ok, timeout=20.0) as resp:
                    self.assertEqual(resp.status, 200)
                    body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["node_id"], "node1")
                self.assertTrue(body["tls"]["require_mtls"])

                # 2. Client WITHOUT client cert is REJECTED at TLS handshake (URLError or TLS 1.3 post-handshake SSLError)
                no_cert_opener = workertls.build_worker_opener(allow_plaintext=False)
                req_no_cert = workertls.worker_request(
                    node,
                    "127.0.0.1",
                    port,
                    "/health",
                    headers=ctrl._headers_for(node, "GET", "/health"),
                    method="GET",
                    require_tls=True,
                )
                with self.assertRaises((urllib.error.URLError, ssl.SSLError)):
                    no_cert_opener.open(req_no_cert, timeout=20.0)

                # 3. Client presenting ROGUE untrusted client cert is REJECTED
                rogue_opener = workertls.build_worker_opener(
                    allow_plaintext=False,
                    client_cert_path=rogue_id.cert_path,
                    client_key_path=rogue_id.key_path,
                )
                req_rogue = workertls.worker_request(
                    node,
                    "127.0.0.1",
                    port,
                    "/health",
                    headers=ctrl._headers_for(node, "GET", "/health"),
                    method="GET",
                    require_tls=True,
                )
                with self.assertRaises((urllib.error.URLError, ssl.SSLError)):
                    rogue_opener.open(req_rogue, timeout=20.0)

                # 4. enable_mtls_status reports active readiness cleanly
                st = enable_mtls_status(cfg, tls_dir=master_tls_dir)
                self.assertTrue(st["ready"])
                self.assertEqual(st["status"], "active")
                self.assertTrue(st["fingerprint_matches_config"])

                # 5. Live rotation preserves mTLS enforcement seamlessly
                rot_res = rotate_worker_tls(ctrl, node_id="node1", opener=mtls_opener)
                self.assertTrue(rot_res["ok"], rot_res)
                self.assertEqual(rot_res["rotated_count"], 1)
                # After rotation, client WITHOUT client cert is STILL rejected!
                req_after = workertls.worker_request(
                    node,
                    "127.0.0.1",
                    port,
                    "/health",
                    headers=ctrl._headers_for(node, "GET", "/health"),
                    method="GET",
                    require_tls=True,
                )
                with self.assertRaises((urllib.error.URLError, ssl.SSLError)):
                    no_cert_opener.open(req_after, timeout=20.0)

    def test_require_mtls_alone_also_refuses_plain_http(self) -> None:
        # Plain HTTP never reaches the TLS layer, so allowing it would skip the client-certificate check.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            worker_tls_dir = root / "worker-tls"
            worker_id = workertls.ensure_worker_identity(worker_tls_dir, common_name="phonecluster-node1")
            master_id = workertls.ensure_master_client_identity(root / "master-tls", common_name="phonecluster-master")
            assert worker_id is not None and master_id is not None
            srv_ctx = workertls.build_server_context(
                worker_id.cert_path,
                worker_id.key_path,
                require_mtls=True,
                client_ca_or_cert_path=master_id.cert_path,
            )
            state = WorkerState(
                node_id="node1",
                role="worker",
                auth_token=WORKER_TOKEN,
                safety=SafetyConfig(),
                health_provider=_ok_health,
                tls_fingerprint=worker_id.fingerprint,
                require_worker_tls=False,
                require_mtls=True,
                master_tls_fingerprint=master_id.fingerprint,
                mtls_client_cert_path=master_id.cert_path,
                tls_dir=worker_tls_dir,
            )
            with _serve_live_worker(state, tls_context=srv_ctx, tls_dir=worker_tls_dir) as (srv, port):
                self.assertFalse(srv.plain_http_allowed())
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20.0)
                try:
                    conn.request("GET", "/health")
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 426)
                    resp.read()
                finally:
                    conn.close()

    def test_worker_mtls_hot_install_via_tls_rotate_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            worker_tls_dir = root / "worker-tls"
            master_tls_dir = root / "master-tls"
            worker_id = workertls.ensure_worker_identity(worker_tls_dir, common_name="phonecluster-node1")
            master_id = workertls.ensure_master_client_identity(master_tls_dir, common_name="phonecluster-master")
            assert worker_id is not None and master_id is not None

            srv_ctx = workertls.build_server_context(worker_id.cert_path, worker_id.key_path)
            state = WorkerState(
                node_id="node1",
                role="worker",
                auth_token=WORKER_TOKEN,
                safety=SafetyConfig(),
                health_provider=_ok_health,
                tls_fingerprint=worker_id.fingerprint,
                require_worker_tls=True,
                tls_dir=worker_tls_dir,
            )
            with _serve_live_worker(state, tls_context=srv_ctx, tls_dir=worker_tls_dir) as (_srv, port):
                node = NodeConfig(
                    id="node1",
                    host="127.0.0.1",
                    role="worker",
                    worker_port=port,
                    auth_token=WORKER_TOKEN,
                    tls_fingerprint=worker_id.fingerprint,
                )
                ctrl = MasterController(
                    ClusterConfig(
                        cluster_name="mtls-hot",
                        auth_token=ADMIN_TOKEN,
                        nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master"), node],
                    )
                )
                plain_tls_opener = workertls.build_worker_opener(allow_plaintext=False)
                # Install Master client cert & activate require_mtls live over pinned TLS
                payload = json.dumps(
                    {
                        "action": "mtls",
                        "mtls_cert_pem": master_id.cert_path.read_text(encoding="ascii"),
                        "require_mtls": True,
                        "master_tls_fingerprint": master_id.fingerprint,
                    }
                ).encode("utf-8")
                hdrs = ctrl._headers_for(node, "POST", "/tls/rotate", payload)
                hdrs["Content-Type"] = "application/json"
                req = workertls.worker_request(
                    node, "127.0.0.1", port, "/tls/rotate", data=payload, headers=hdrs, method="POST", require_tls=True
                )
                with plain_tls_opener.open(req, timeout=20.0) as resp:
                    res = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(res["ok"])
                self.assertTrue(res["mtls_installed"])
                self.assertTrue(res["require_mtls"])
                self.assertEqual(res["mtls_cert_fingerprint"], master_id.fingerprint)

                # Next connection without client cert is rejected; with Master client cert succeeds!
                req_no = workertls.worker_request(
                    node, "127.0.0.1", port, "/health", headers=ctrl._headers_for(node, "GET", "/health"), require_tls=True
                )
                with self.assertRaises((urllib.error.URLError, ssl.SSLError)):
                    plain_tls_opener.open(req_no, timeout=20.0)

                mtls_opener = workertls.build_worker_opener(
                    allow_plaintext=False,
                    client_cert_path=master_id.cert_path,
                    client_key_path=master_id.key_path,
                )
                req_yes = workertls.worker_request(
                    node, "127.0.0.1", port, "/health", headers=ctrl._headers_for(node, "GET", "/health"), require_tls=True
                )
                with mtls_opener.open(req_yes, timeout=20.0) as resp:
                    self.assertEqual(resp.status, 200)
                    h = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(h["tls"]["require_mtls"])


class StorageGuardAndDriftAuditTests(unittest.TestCase):
    """Master MicroSD Wear Guard, doctor integration, offline app digest audit & weekly-drift workflow tests."""

    def test_inspect_filesystem_mount_parses_tmpfs_ext4_and_noatime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mounts = root / "proc_mounts"
            mounts.write_text(
                "rootfs / rootfs rw 0 0\n"
                "/dev/mmcblk0p2 / ext4 rw,noatime,nodiratime 0 0\n"
                "tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=204800k,mode=755 0 0\n"
                "/dev/sda1 /srv/data f2fs rw,relatime 0 0\n",
                encoding="utf-8",
            )
            rt_info = inspect_filesystem_mount(Path("/run/phonecluster/metrics"), proc_mounts=mounts)
            self.assertEqual(rt_info["mountpoint"], "/run")
            self.assertEqual(rt_info["fstype"], "tmpfs")
            self.assertTrue(rt_info["on_tmpfs"])
            self.assertTrue(rt_info["relatime"])
            self.assertFalse(rt_info["noatime"])

            root_info = inspect_filesystem_mount(Path("/var/lib/phonecluster"), proc_mounts=mounts)
            self.assertEqual(root_info["mountpoint"], "/")
            self.assertEqual(root_info["fstype"], "ext4")
            self.assertFalse(root_info["on_tmpfs"])
            self.assertTrue(root_info["noatime"])
            self.assertTrue(root_info["nodiratime"])
            self.assertGreaterEqual(root_info["total_mb"], 0.0)

            data_info = inspect_filesystem_mount(Path("/srv/data/db"), proc_mounts=mounts)
            self.assertEqual(data_info["mountpoint"], "/srv/data")
            self.assertEqual(data_info["fstype"], "f2fs")
            self.assertTrue(data_info["relatime"])

    def test_resolve_ephemeral_runtime_dir_fallback_tmpfs_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fb_dir = root / "cache-run"
            mounts_ext4 = root / "mounts_ext4"
            mounts_ext4.write_text("/dev/mmcblk0p2 / ext4 rw,noatime 0 0\n", encoding="utf-8")

            # Fallback works with 0700 permissions when no tmpfs candidate is available
            res = resolve_ephemeral_runtime_dir(prefer_tmpfs=False, fallback_dir=fb_dir, proc_mounts=mounts_ext4)
            self.assertEqual(Path(res["path"]), fb_dir)
            self.assertFalse(res["on_tmpfs"])
            self.assertEqual(res["fstype"], "ext4")
            self.assertTrue(res["fallback_used"])
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(fb_dir.stat().st_mode), 0o700)

            # Prefers $XDG_RUNTIME_DIR/phonecluster when mounted on tmpfs
            fake_xdg = root / "xdg-run"
            fake_xdg.mkdir(mode=0o700)
            mounts_tmpfs = root / "mounts_tmpfs"
            mounts_tmpfs.write_text(
                f"/dev/mmcblk0p2 / ext4 rw,noatime 0 0\n"
                f"tmpfs {fake_xdg.resolve()} tmpfs rw,nosuid,nodev,mode=700 0 0\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(fake_xdg)}):
                res_tmp = resolve_ephemeral_runtime_dir(
                    prefer_tmpfs=True,
                    fallback_dir=fb_dir,
                    proc_mounts=mounts_tmpfs,
                )
            self.assertEqual(Path(res_tmp["path"]), fake_xdg / "phonecluster")
            self.assertTrue(res_tmp["on_tmpfs"])
            self.assertEqual(res_tmp["fstype"], "tmpfs")
            self.assertFalse(res_tmp["fallback_used"])
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE((fake_xdg / "phonecluster").stat().st_mode), 0o700)

            # Symlink refusal on explicit fallback_dir
            real_target = root / "real_target"
            real_target.mkdir()
            sym_dir = root / "sym-run"
            sym_dir.symlink_to(real_target)
            with self.assertRaisesRegex(ValueError, "symlink"):
                resolve_ephemeral_runtime_dir(prefer_tmpfs=False, fallback_dir=sym_dir, proc_mounts=mounts_ext4)

    def test_enforce_log_rotation_caps_rotates_prunes_and_caps_total_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_dir = Path(td) / "logs"
            log_dir.mkdir(mode=0o700)
            big_log = log_dir / "worker.log"
            big_log.write_bytes(b"A" * 5000 + b"TAIL" * 500)  # 7000 bytes
            other_log = log_dir / "dashboard.log"
            other_log.write_bytes(b"B" * 3500)
            stale_bak = log_dir / "worker.log.5"
            stale_bak.write_bytes(b"OLD" * 400)
            # Symlink inside log_dir must be skipped, never followed or unlinked
            outside = Path(td) / "outside.log"
            outside.write_bytes(b"KEEP_ME")
            (log_dir / "link.log").symlink_to(outside)

            # Dry-run leaves disk untouched
            dry = enforce_log_rotation_caps(
                log_dir,
                max_file_bytes=2048,
                max_total_bytes=4096,
                max_backups=2,
                dry_run=True,
            )
            self.assertTrue(dry["dry_run"])
            self.assertGreater(dry["bytes_reclaimed"], 0)
            self.assertEqual(big_log.stat().st_size, 7000)
            self.assertTrue(stale_bak.exists())

            # Live enforcement rotates, prunes stale backup, caps total bytes, preserves symlink target
            live = enforce_log_rotation_caps(
                log_dir,
                max_file_bytes=2048,
                max_total_bytes=4096,
                max_backups=2,
                dry_run=False,
            )
            self.assertFalse(live["dry_run"])
            self.assertLessEqual(live["total_bytes_after"], 4096)
            self.assertFalse(stale_bak.exists())
            self.assertEqual(big_log.stat().st_size, 0)
            self.assertTrue((log_dir / "worker.log.1").is_file())
            self.assertLessEqual((log_dir / "worker.log.1").stat().st_size, 2048)
            self.assertEqual(outside.read_bytes(), b"KEEP_ME")
            self.assertEqual(len(live["skipped_symlinks"]), 1)

    def test_run_storage_audit_and_doctor_includes_microsd_wear_guard_and_mtls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            st_dir = root / "state"
            rt_dir = root / "rt-tmpfs"
            st_dir.mkdir()
            rt_dir.mkdir()
            mounts = root / "mounts"
            mounts.write_text(
                f"/dev/mmcblk0p2 / ext4 rw,noatime 0 0\n"
                f"tmpfs {rt_dir.resolve()} tmpfs rw,nosuid,nodev 0 0\n",
                encoding="utf-8",
            )
            audit_ok = run_storage_audit(
                state_dir=st_dir,
                runtime_dir=rt_dir,
                proc_mounts=mounts,
                min_free_mb=1.0,
                warn_free_mb=2.0,
            )
            self.assertEqual(audit_ok["status"], "ok")
            self.assertTrue(audit_ok["on_tmpfs"])
            self.assertTrue(audit_ok["free_space_ok"])
            self.assertEqual(audit_ok["state_dir_fs"]["fstype"], "ext4")

            # Without tmpfs runtime, status degrades to warn with actionable recommendation
            mounts_no_tmpfs = root / "mounts_no_tmpfs"
            mounts_no_tmpfs.write_text("/dev/mmcblk0p2 / ext4 rw 0 0\n", encoding="utf-8")
            audit_warn = run_storage_audit(
                state_dir=st_dir,
                runtime_dir=rt_dir,
                proc_mounts=mounts_no_tmpfs,
                min_free_mb=1.0,
                warn_free_mb=2.0,
            )
            self.assertEqual(audit_warn["status"], "warn")
            self.assertFalse(audit_warn["on_tmpfs"])
            self.assertTrue(any("tmpfs" in r for r in audit_warn["recommendations"]))
            self.assertTrue(any("noatime" in r for r in audit_warn["recommendations"]))

            # Doctor includes "Master Storage & MicroSD Wear Guard" and surfaces mTLS when enabled
            cfg_path = root / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="doc-hardening",
                auth_token=ADMIN_TOKEN,
                nodes=[
                    NodeConfig(id="node0", host="127.0.0.1", role="master", tls_fingerprint="a" * 64),
                    NodeConfig(id="node1", host="192.0.2.10", role="worker", auth_token=WORKER_TOKEN, tls_fingerprint="b" * 64),
                ],
                network=NetworkHardeningConfig(require_worker_tls=True, require_mtls=True),
            )
            save_config(cfg, cfg_path)
            rep = run_doctor(config_path=cfg_path, check_remote=False)
            names = {c["name"]: c for c in rep["checks"]}
            self.assertIn("Master Storage & MicroSD Wear Guard", names)
            self.assertIn("runtime=", names["Master Storage & MicroSD Wear Guard"]["detail"])
            self.assertIn("Mutual TLS (mTLS)", names)

    def test_check_app_image_digests_classifies_latest_semver_digest_and_untagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            apps_dir = Path(td)
            samples = {
                "a-latest.json": "henrygd/beszel:latest",
                "b-semver.json": "ghcr.io/example/tool:v1.2.3",
                "c-digest.json": f"ghcr.io/example/pinned:v1.2.3@sha256:{'a' * 64}",
                "d-untagged.json": "localhost:5000/org/untagged-app",
                "e-floating.json": "eclipse-mosquitto:2",
            }
            for fname, image in samples.items():
                (apps_dir / fname).write_text(
                    json.dumps(
                        {
                            "name": fname.replace(".json", ""),
                            "adapters": {"tier3_docker": {"image": image}},
                        }
                    ),
                    encoding="utf-8",
                )

            rep = check_app_image_digests(apps_dir)
            self.assertEqual(rep["exit_code"], 0)
            self.assertEqual(rep["total_images"], 5)
            self.assertEqual(rep["mutable_latest"], 1)
            self.assertEqual(rep["pinned_version"], 1)
            self.assertEqual(rep["pinned_digest"], 1)
            self.assertEqual(rep["untagged"], 1)
            self.assertEqual(rep["floating_tag"], 1)

            by_app = {f["app"]: f["classification"] for f in rep["findings"]}
            self.assertEqual(by_app["a-latest"], "mutable_latest")
            self.assertEqual(by_app["b-semver"], "pinned_version")
            self.assertEqual(by_app["c-digest"], "pinned_digest")
            self.assertEqual(by_app["d-untagged"], "untagged")
            self.assertEqual(by_app["e-floating"], "floating_tag")

            strict_rep = check_app_image_digests(apps_dir, strict=True)
            self.assertEqual(strict_rep["exit_code"], 1)

            # Real repo apps/ catalog audit runs cleanly offline with exit_code=0
            real_rep = check_app_image_digests()
            self.assertEqual(real_rep["exit_code"], 0)
            self.assertGreater(real_rep["total_images"], 0)

    def test_digest_audit_reports_missing_or_empty_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for path in (directory / "missing", directory):
                with self.subTest(path=path):
                    report = check_app_image_digests(path)
                    self.assertEqual(report["exit_code"], 1)
                    self.assertTrue(report["parse_errors"])
            (directory / "stack.json").write_text(
                '{"name":"voice-stack","type":"stack","services":[{"app":"wyoming-piper"}]}',
                encoding="utf-8",
            )
            self.assertEqual(check_app_image_digests(directory)["exit_code"], 0)
            (directory / "broken.json").write_text('{"adapters":{"tier3_docker":{}}}', encoding="utf-8")
            report = check_app_image_digests(directory)
            self.assertEqual(report["exit_code"], 1)
            self.assertEqual(report["parse_errors"][0]["file"], "broken.json")

    def test_weekly_drift_workflow_security_invariants(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "weekly-drift.yml"
        self.assertTrue(wf_path.is_file(), f"Missing {wf_path}")
        text = wf_path.read_text(encoding="utf-8")
        self.assertIn("cron: \"0 4 * * 1\"", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("permissions:\n  contents: read", text)
        self.assertIn("actions/checkout@v4", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("check_app_image_digests", text)
        self.assertIn("compileall", text)
        self.assertIn("sh tests/check_shell_syntax.sh", text)
        self.assertIn("GITHUB_STEP_SUMMARY", text)


if __name__ == "__main__":
    unittest.main()
