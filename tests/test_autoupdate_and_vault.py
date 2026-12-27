"""Comprehensive unit & end-to-end tests for Zero-Trust Canary Auto-Updates & Profile Backup Vault."""

from __future__ import annotations

import base64
import concurrent.futures
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from phonecluster.auth import ReplayCache, build_auth_headers
from phonecluster.autoupdate import (
    AutoUpdateEngine,
    is_within_maintenance_window,
    parse_semver_tag,
    run_hardened_git,
    validate_allowed_signers_file,
    verify_git_tag_signature,
)
from phonecluster.config import (
    AutoUpdateConfig,
    ClusterConfig,
    NodeConfig,
    SafetyConfig,
    load_config,
    save_config,
)
from phonecluster.dashboard import DashboardHTTPServer
from phonecluster.master import MasterController
from phonecluster.state_vault import (
    MAX_REMOTE_ARCHIVE_BYTES,
    build_signed_update_manifest,
    content_fingerprint,
    create_master_state_snapshot,
    is_code_only_relpath,
    is_protected_relpath,
    is_update_lock_held,
    probe_backup_location,
    prune_old_snapshots,
    read_and_verify_snapshot_archive,
    restore_master_state_snapshot,
    update_operation_lock,
    validate_backup_path,
    verify_and_apply_update_manifest,
)
from phonecluster.supervisor import ManagedService
from phonecluster.worker import WorkerState, create_worker_server
from phonecluster.workertls import (
    WorkerTLSPolicyError,
    build_server_context,
    build_worker_opener,
    ensure_worker_identity,
    worker_request,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git(cwd: Path, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "PhoneCluster Test",
            "GIT_AUTHOR_EMAIL": "test@phonecluster.local",
            "GIT_COMMITTER_NAME": "PhoneCluster Test",
            "GIT_COMMITTER_EMAIL": "test@phonecluster.local",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    if env_extra:
        env.update(env_extra)
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed (rc={res.returncode}): {res.stderr or res.stdout}")
    return res


def _seed_minimal_repo(dest: Path, *, version_marker: str = "0.1.0") -> None:
    """Copy a tiny self-contained runnable subset of PhoneCluster into a test git repo."""
    (dest / "phonecluster").mkdir(parents=True, exist_ok=True)
    (dest / "scripts").mkdir(parents=True, exist_ok=True)
    (dest / "apps").mkdir(parents=True, exist_ok=True)
    for src in sorted((REPO_ROOT / "phonecluster").glob("*.py")):
        if src.is_file():
            shutil.copy2(src, dest / "phonecluster" / src.name)
    (dest / "phonecluster" / "_release_marker.py").write_text(
        f'RELEASE_MARKER = "{version_marker}"\n',
        encoding="utf-8",
    )
    shutil.copy2(REPO_ROOT / "phonecluster_cli.py", dest / "phonecluster_cli.py")
    (dest / "apps" / "homestack.json").write_text(
        json.dumps({"name": "homestack", "type": "stack", "services": []}) + "\n",
        encoding="utf-8",
    )


class UpdateOperationLockTests(unittest.TestCase):
    def test_only_the_owner_thread_can_nest(self):
        with tempfile.TemporaryDirectory() as tmp, concurrent.futures.ThreadPoolExecutor(1) as pool:
            state = Path(tmp)
            waiting, entered = threading.Event(), threading.Event()

            def other_backup():
                waiting.set()
                with update_operation_lock(state, "other backup"):
                    entered.set()

            with update_operation_lock(state, "rollout") as marker:
                with update_operation_lock(state, "nested snapshot") as nested:
                    self.assertEqual(nested, marker)
                self.assertEqual(json.loads(marker.read_text())["reason"], "rollout")
                task = pool.submit(other_backup)
                self.assertTrue(waiting.wait(20.0))
                self.assertFalse(entered.wait(0.15), "backup overlapped an active rollout")
                self.assertTrue(is_update_lock_held(state)[0])
            task.result(timeout=5)
            self.assertTrue(entered.is_set())
            self.assertFalse(marker.exists())
            self.assertFalse(is_update_lock_held(state)[0])

    def test_waiting_processes_handoff_the_same_lock(self):
        child = """
import sys, time
from pathlib import Path
from phonecluster.state_vault import update_operation_lock

state = Path(sys.argv[1])
counter = state / "count"
for _ in range(12):
    with update_operation_lock(state, "snapshot"):
        value = int(counter.read_text())
        time.sleep(0.005)
        counter.write_text(str(value + 1))
"""
        with tempfile.TemporaryDirectory() as tmp, concurrent.futures.ThreadPoolExecutor(3) as pool:
            counter = Path(tmp) / "count"
            counter.write_text("0")
            tasks = [pool.submit(subprocess.run, [sys.executable, "-c", child, tmp], cwd=REPO_ROOT,
                                 capture_output=True, text=True, timeout=20) for _ in range(3)]
            for task in tasks:
                result = task.result()
                self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(counter.read_text(), "36")
            self.assertFalse(is_update_lock_held(Path(tmp))[0])

    def test_next_update_can_start_after_the_owner_process_exits(self):
        child = """
import os, sys
from pathlib import Path
from phonecluster.state_vault import update_operation_lock

with update_operation_lock(Path(sys.argv[1]), "interrupted"):
    os._exit(7)
"""
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            result = subprocess.run([sys.executable, "-c", child, tmp], cwd=REPO_ROOT, timeout=180)
            self.assertEqual(result.returncode, 7)
            self.assertFalse(is_update_lock_held(state)[0])
            with update_operation_lock(state, "retry") as marker:
                self.assertEqual(json.loads(marker.read_text())["reason"], "retry")
            self.assertFalse(marker.exists())


class AutoUpdateConfigAndPathTests(unittest.TestCase):
    def test_backward_compatible_config_defaults_and_roundtrip(self) -> None:
        raw = {
            "cluster_name": "legacy-cluster",
            "auth_token": "tok_secret_1234567890",
            "nodes": [{"id": "node1", "host": "192.168.1.50", "role": "worker"}],
        }
        cfg = ClusterConfig.from_dict(raw)
        self.assertFalse(cfg.auto_update.enabled)
        self.assertTrue(cfg.auto_update.require_signed_tags)
        self.assertEqual(cfg.auto_update.backup_target, "both")
        self.assertEqual(cfg.nodes[0].backup_dir, "")

        # Round-trip custom auto_update settings
        cfg.auto_update = AutoUpdateConfig.from_dict(
            {
                "enabled": True,
                "schedule": "weekly",
                "maintenance_window": "23:00-04:00",
                "backup_target": "storage_node",
                "backup_storage_node": "node1",
                "keep_backups": 5,
                "min_free_disk_mb": 128,
            }
        )
        cfg.nodes[0].backup_dir = "~/.phonecluster/custom-bak"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cluster.json"
            save_config(cfg, p)
            loaded = load_config(p)
            self.assertTrue(loaded.auto_update.enabled)
            self.assertEqual(loaded.auto_update.schedule, "weekly")
            self.assertEqual(loaded.auto_update.backup_target, "storage_node")
            self.assertEqual(loaded.auto_update.backup_storage_node, "node1")
            self.assertEqual(loaded.nodes[0].backup_dir, "~/.phonecluster/custom-bak")

    def test_invalid_autoupdate_config_rejected(self) -> None:
        with self.assertRaises(ValueError):
            AutoUpdateConfig.from_dict({"backup_target": "cloud_s3"})
        with self.assertRaises(ValueError):
            AutoUpdateConfig.from_dict({"schedule": "every_second"})
        with self.assertRaises(ValueError):
            AutoUpdateConfig.from_dict({"maintenance_window": "25:00-26:00"})
        with self.assertRaises(ValueError):
            AutoUpdateConfig.from_dict({"allowed_remote_url": "http://insecure.example/repo.git"})
        with self.assertRaises(ValueError):
            AutoUpdateConfig.from_dict({"keep_backups": 0})
        with self.assertRaises(ValueError):
            AutoUpdateConfig.from_dict({"health_timeout_sec": 2})

    def test_code_vs_state_boundary_allowlist_and_denylist(self) -> None:
        self.assertTrue(is_code_only_relpath("phonecluster/worker.py"))
        self.assertTrue(is_code_only_relpath("phonecluster_cli.py"))
        self.assertTrue(is_code_only_relpath("scripts/03_sync_cluster.sh"))
        self.assertTrue(is_code_only_relpath("scripts/apps/air_quality_hub.py"))
        self.assertTrue(is_code_only_relpath("apps/homestack.json"))

        for forbidden in (
            "config/cluster.json",
            "apps/custom/my_lab.json",
            ".phonecluster/services.json",
            ".phonecluster/thermal.json",
            "phonecluster/docker-data/homestack/configuration.yaml",
            "../outside.py",
            "/etc/passwd",
            ".git/config",
        ):
            self.assertFalse(is_code_only_relpath(forbidden), f"Should block {forbidden}")
        self.assertTrue(is_protected_relpath("apps/custom/my_lab.json"))
        self.assertTrue(is_protected_relpath("config/cluster.json"))

    def test_backup_path_safety_and_tier3_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            repo = home / "phonecluster"
            ext_mnt = Path(td) / "mnt_usb"
            home.mkdir()
            repo.mkdir()
            ext_mnt.mkdir()

            # Valid under $HOME
            ok_p = validate_backup_path(
                str(home / ".phonecluster" / "backups"),
                role="master",
                repo_root=repo,
                home_dir=home,
            )
            self.assertEqual(ok_p, (home / ".phonecluster" / "backups").resolve())

            # Reject relative, traversal, system dirs, repo overlap
            for bad in (
                "relative/backups",
                f"{home}/../etc/backups",
                "/",
                "/etc/phonecluster",
                "/usr/local/backups",
                "/system/backups",
                "/proc/backups",
                str(repo / "backups"),
                str(repo),
                f"{home}/bad\x00path",
            ):
                with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                    validate_backup_path(bad, role="master", repo_root=repo, home_dir=home)

            # Reject escaping symlink inside $HOME
            escape_link = home / "sneaky-bak"
            escape_link.symlink_to("/etc")
            with self.assertRaises(ValueError):
                validate_backup_path(str(escape_link), role="master", repo_root=repo, home_dir=home)

            # Tier 3 Ubuntu Touch worker strictly confined to $HOME (even if extra_allowed_roots has external path)
            with self.assertRaises(ValueError):
                validate_backup_path(
                    str(ext_mnt / "backups"),
                    role="worker",
                    tier=3,
                    repo_root=repo,
                    home_dir=home,
                    extra_allowed_roots=[str(ext_mnt)],
                )
            # Same path works for Master when explicitly whitelisted
            ok_ext = validate_backup_path(
                str(ext_mnt / "backups"),
                role="master",
                repo_root=repo,
                home_dir=home,
                extra_allowed_roots=[str(ext_mnt)],
            )
            self.assertEqual(ok_ext, (ext_mnt / "backups").resolve())

            probe_ok = probe_backup_location(
                str(home / ".phonecluster" / "backups"),
                role="master",
                min_free_mb=1,
                repo_root=repo,
                home_dir=home,
            )
            self.assertTrue(probe_ok["valid"])
            self.assertTrue(probe_ok["writable"])
            self.assertGreater(probe_ok["free_mb"], 0)

            probe_bad = probe_backup_location("/etc/evil", role="master", repo_root=repo, home_dir=home)
            self.assertFalse(probe_bad["valid"])
            self.assertIn("system", probe_bad["error"].lower())

    def test_maintenance_window_and_semver(self) -> None:
        import datetime

        self.assertEqual(parse_semver_tag("v1.2.3"), (1, 2, 3))
        self.assertIsNone(parse_semver_tag("main"))
        self.assertIsNone(parse_semver_tag("v1.2.3-rc1"))
        self.assertTrue(is_within_maintenance_window("", datetime.datetime(2026, 1, 1, 14, 0)))
        self.assertTrue(is_within_maintenance_window("02:00-05:00", datetime.datetime(2026, 1, 1, 3, 30)))
        self.assertFalse(is_within_maintenance_window("02:00-05:00", datetime.datetime(2026, 1, 1, 6, 0)))
        # Midnight wrap
        self.assertTrue(is_within_maintenance_window("23:00-04:00", datetime.datetime(2026, 1, 1, 1, 0)))
        self.assertFalse(is_within_maintenance_window("23:00-04:00", datetime.datetime(2026, 1, 1, 12, 0)))


class ArchiveIntegrityAndWorkerSwapTests(unittest.TestCase):
    def test_master_snapshot_permissions_restore_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            cfg_dir = root / "cfg"
            state_dir = root / "state"
            bak_dir = root / "backups"
            (repo / "apps" / "custom").mkdir(parents=True)
            cfg_dir.mkdir()
            state_dir.mkdir()

            cfg_file = cfg_dir / "cluster.json"
            cfg_file.write_text('{"cluster_name":"vault-test"}\n', encoding="utf-8")
            custom_prof = repo / "apps" / "custom" / "my-printer.json"
            custom_prof.write_text('{"name":"my-printer","type":"app"}\n', encoding="utf-8")

            meta = create_master_state_snapshot(
                snapshot_id="snap-20261202-010000-v0.1.0-v0.2.0",
                backup_dir=bak_dir,
                config_path=cfg_file,
                repo_root=repo,
                state_dir=state_dir,
                from_ref="v0.1.0",
                to_ref="v0.2.0",
                running_profiles=["homestack"],
                min_free_disk_mb=1,
                keep_backups=2,
                current_version="v0.1.0",
            )
            arc = Path(meta["archive_path"])
            self.assertTrue(arc.is_file())
            self.assertEqual(stat.S_IMODE(bak_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(arc.stat().st_mode), 0o600)

            # Wipe files and verify restore recovers them cleanly
            cfg_file.write_text('{"cluster_name":"corrupted"}\n', encoding="utf-8")
            custom_prof.unlink()
            rest = restore_master_state_snapshot(
                arc,
                config_path=cfg_file,
                repo_root=repo,
                state_dir=state_dir,
            )
            self.assertTrue(rest["restored"])
            self.assertIn("vault-test", cfg_file.read_text(encoding="utf-8"))
            self.assertTrue(custom_prof.is_file())

            # Tampered SHA-256 archive is rejected
            bad_arc = root / "tampered.tar.gz"
            with tarfile.open(str(bad_arc), "w:gz") as tf:
                mf = json.dumps({"files": {"config/cluster.json": "0" * 64}}).encode("utf-8")
                ti1 = tarfile.TarInfo("manifest.json")
                ti1.size = len(mf)
                tf.addfile(ti1, io.BytesIO(mf))
                body = b'{"hacked":true}'
                ti2 = tarfile.TarInfo("config/cluster.json")
                ti2.size = len(body)
                tf.addfile(ti2, io.BytesIO(body))
            with self.assertRaises(ValueError):
                read_and_verify_snapshot_archive(bad_arc)

            # Tar-slip & symlink archives are rejected
            for bad_kind in ("traversal", "symlink"):
                evil_arc = root / f"evil-{bad_kind}.tar.gz"
                with tarfile.open(str(evil_arc), "w:gz") as tf:
                    if bad_kind == "traversal":
                        ti = tarfile.TarInfo("../escape.txt")
                        ti.size = 4
                        tf.addfile(ti, io.BytesIO(b"evil"))
                    else:
                        ti = tarfile.TarInfo("config/link")
                        ti.type = tarfile.SYMTYPE
                        ti.linkname = "/etc/passwd"
                        tf.addfile(ti)
                with self.assertRaises(ValueError, msg=f"Should reject {bad_kind}"):
                    read_and_verify_snapshot_archive(evil_arc)

            # Retention pruning keeps protected current version + newest keep_backups
            for i in range(4):
                create_master_state_snapshot(
                    snapshot_id=f"snap-20261202-01000{i}-v0.2.{i}",
                    backup_dir=bak_dir,
                    config_path=cfg_file,
                    repo_root=repo,
                    state_dir=state_dir,
                    from_ref=f"v0.2.{i}",
                    to_ref=f"v0.2.{i + 1}",
                    min_free_disk_mb=1,
                    keep_backups=2,
                    current_version="v0.1.0",
                )
            remaining = {p.name for p in bak_dir.glob("snap-*.tar.gz")}
            self.assertIn("snap-20261202-010000-v0.1.0-v0.2.0-master.tar.gz", remaining)
            self.assertLessEqual(len(remaining), 3)

    def test_this_repository_fits_in_one_worker_update(self) -> None:
        """The limits are those of workers already installed, so growing past them would end their updates."""
        manifest = build_signed_update_manifest(
            Path(__file__).resolve().parent.parent, version="v9.9.9", commit_sha="a" * 40, node_token="t" * 32)
        self.assertLessEqual(len(manifest["files"]), 512 * 3 // 4)
        self.assertLess(len(json.dumps(manifest)), 24 * 1024 * 1024 // 2)
        self.assertIn("phonecluster/worker.py", manifest["files"])

    def test_hmac_update_manifest_atomic_swap_and_replay_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_repo = root / "src"
            dst_repo = root / "dst"
            dst_state = root / "worker_state"
            _seed_minimal_repo(src_repo, version_marker="0.2.0")
            _seed_minimal_repo(dst_repo, version_marker="0.1.0")

            # Add protected user state on both src & dst — MUST never be shipped or overwritten
            (src_repo / "apps" / "custom").mkdir(parents=True)
            (src_repo / "apps" / "custom" / "master_only.json").write_text('{"x":1}\n', encoding="utf-8")
            (dst_repo / "apps" / "custom").mkdir(parents=True)
            (dst_repo / "apps" / "custom" / "worker_custom.json").write_text('{"keep":"yes"}\n', encoding="utf-8")
            (dst_repo / "config").mkdir(parents=True)
            (dst_repo / "config" / "cluster.json").write_text('{"auth_token":"keep_me"}\n', encoding="utf-8")

            tok = "worker_secret_token_abc123"
            manifest = build_signed_update_manifest(
                src_repo,
                version="v0.2.0",
                commit_sha="a" * 40,
                node_token=tok,
            )
            self.assertNotIn("apps/custom/master_only.json", manifest["files"])
            self.assertIn("phonecluster/_release_marker.py", manifest["files"])
            self.assertFalse([rel for rel in manifest["files"] if rel.startswith("apps/")])

            rcache = ReplayCache(ttl_sec=600.0)
            res = verify_and_apply_update_manifest(
                manifest,
                node_token=tok,
                repo_root=dst_repo,
                state_dir=dst_state,
                replay_cache=rcache,
            )
            self.assertTrue(res["applied"])
            self.assertIn("0.2.0", (dst_repo / "phonecluster" / "_release_marker.py").read_text(encoding="utf-8"))
            # Protected state untouched
            self.assertEqual(
                (dst_repo / "apps" / "custom" / "worker_custom.json").read_text(encoding="utf-8"),
                '{"keep":"yes"}\n',
            )
            self.assertIn("keep_me", (dst_repo / "config" / "cluster.json").read_text(encoding="utf-8"))
            # Prev code backup created
            self.assertIn("0.1.0", (dst_state / "backups" / "prev-code" / "phonecluster" / "_release_marker.py").read_text(encoding="utf-8"))

            # Replaying the exact same manifest MUST fail
            with self.assertRaises(PermissionError):
                verify_and_apply_update_manifest(
                    manifest,
                    node_token=tok,
                    repo_root=dst_repo,
                    state_dir=dst_state,
                    replay_cache=rcache,
                )

            # Wrong HMAC signature MUST fail
            bad_sig = dict(manifest, nonce="freshnonce123456", signature="0" * 64)
            with self.assertRaises(PermissionError):
                verify_and_apply_update_manifest(
                    bad_sig,
                    node_token=tok,
                    repo_root=dst_repo,
                    state_dir=dst_state,
                    replay_cache=rcache,
                )

            # Protected path injection MUST fail even if properly signed
            evil = build_signed_update_manifest(src_repo, version="v0.2.1", commit_sha="b" * 40, node_token=tok)
            evil["files"]["config/cluster.json"] = {
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "mode": 0o600,
                "content_b64": "",
            }
            with self.assertRaises(ValueError):
                verify_and_apply_update_manifest(
                    evil,
                    node_token=tok,
                    repo_root=dst_repo,
                    state_dir=dst_state,
                    replay_cache=rcache,
                )


class EndToEndCanaryAutoUpdateTests(unittest.TestCase):
    """Full local E2E: OpenSSH-signed git tags, 2 pinned-TLS workers, homestack preservation, all 4 backup targets & rollback."""

    def setUp(self) -> None:
        # The cluster in this test runs v0.1.0, whatever version PhoneCluster itself has by now.
        installed = mock.patch("phonecluster.autoupdate.PACKAGE_VERSION", "0.1.0")
        installed.start()
        self.addCleanup(installed.stop)
        self._td = tempfile.TemporaryDirectory(prefix="pc-au-e2e-")
        self.root = Path(self._td.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.state_dir = self.home / ".phonecluster"
        self.state_dir.mkdir(mode=0o700)

        # Generate real OpenSSH Ed25519 signing key & external allowed_signers (0600)
        self.key_dir = self.root / "keys"
        self.key_dir.mkdir(mode=0o700)
        self.priv_key = self.key_dir / "release_signer"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.priv_key)],
            check=True,
        )
        pub_txt = (self.key_dir / "release_signer.pub").read_text(encoding="utf-8").strip()
        self.allowed_signers = self.key_dir / "allowed_signers"
        self.allowed_signers.write_text(f"release@phonecluster.local {pub_txt}\n", encoding="utf-8")
        self.allowed_signers.chmod(0o600)

        # Create bare upstream git repo + master clone + commit v0.1.0
        self.upstream = self.root / "upstream.git"
        self.upstream.mkdir()
        _git(self.upstream, "init", "--bare")

        self.work_author = self.root / "author_repo"
        self.work_author.mkdir()
        _git(self.work_author, "init", "-b", "main")
        _git(self.work_author, "remote", "add", "origin", str(self.upstream))
        _seed_minimal_repo(self.work_author, version_marker="0.1.0")
        _git(self.work_author, "add", "-A")
        _git(self.work_author, "commit", "-m", "Initial v0.1.0")
        self._sign_tag(self.work_author, "v0.1.0", "Release v0.1.0")
        _git(self.work_author, "push", "origin", "main", "--tags")

        self.master_repo = self.home / "master_repo"
        _git(self.home, "clone", str(self.upstream), str(self.master_repo))
        _git(self.master_repo, "checkout", "--detach", "v0.1.0")

        # Put custom profile on Master (MUST survive every update & rollback!)
        (self.master_repo / "apps" / "custom").mkdir(parents=True, exist_ok=True)
        (self.master_repo / "apps" / "custom" / "homelab_custom.json").write_text(
            '{"name":"homelab_custom","type":"app"}\n', encoding="utf-8"
        )

        # Start 2 real pinned-TLS worker servers (node1 = canary, node2 = fleet/storage_node)
        self.workers: dict[str, dict[str, object]] = {}
        node_cfgs: list[NodeConfig] = []
        for idx, nid in enumerate(("node1", "node2"), start=1):
            w_home = self.root / f"worker_{nid}_home"
            w_repo = w_home / "phonecluster"
            w_state = w_home / ".phonecluster"
            w_tls = w_state / "tls"
            w_home.mkdir(mode=0o700)
            _seed_minimal_repo(w_repo, version_marker="0.1.0")
            ident = ensure_worker_identity(w_tls, common_name=f"phonecluster-{nid}")
            self.assertIsNotNone(ident, "openssl must be available for pinned-TLS E2E tests")
            assert ident is not None
            tls_ctx = build_server_context(ident.cert_path, ident.key_path)

            tok = f"token_{nid}_0123456789abcdef"
            w_state_obj = WorkerState(
                node_id=nid,
                role="worker",
                auth_token=tok,
                safety=SafetyConfig(),
                workdir=w_home,
                health_provider=lambda _nid=nid: {
                    "node_id": _nid,
                    "role": "worker",
                    "ready_for_jobs": True,
                    "active_jobs": 0,
                    "temp_c": 31.0,
                    "mem_total_mb": 4096,
                    "mem_available_mb": 2800,
                },
                supervisor_dir=w_state,
                load_persisted_supervisor=False,
                tls_fingerprint=ident.fingerprint,
                require_worker_tls=True,
                repo_root=w_repo,
                home_dir=w_home,
            )
            # No container engine: a real Docker on this computer would say that this app's container is gone.
            w_state_obj.supervisor._container_engine = lambda: None  # type: ignore[method-assign]
            # Point supervisor docker_data_root inside isolated worker home & seed running `homestack`
            w_state_obj.supervisor.docker_data_root = (w_home / "phonecluster" / "docker-data").resolve()
            hs_data = w_state_obj.supervisor.docker_data_root / "homestack"
            hs_data.mkdir(parents=True, exist_ok=True)
            (hs_data / "configuration.yaml").write_text(f"homeassistant:\n  name: {nid}-lab\n", encoding="utf-8")
            svc = ManagedService(
                name="homestack",
                adapter="tier3_docker",
                manifest={"name": "homestack", "adapters": {"tier3_docker": {"image": "ghcr.io/home-assistant/home-assistant:stable"}}},
                status="running",
                persistent_dir="homestack",
                autostart=True,
                desired_state="running",
            )
            with w_state_obj.supervisor._lock:
                w_state_obj.supervisor._services["homestack"] = svc
                w_state_obj.supervisor._save_services_locked()

            srv, _guard, stop_ev = create_worker_server("127.0.0.1", 0, w_state_obj, tls_context=tls_ctx)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            self.workers[nid] = {
                "server": srv,
                "thread": t,
                "stop_ev": stop_ev,
                "state": w_state_obj,
                "home": w_home,
                "repo": w_repo,
                "port": port,
                "fingerprint": ident.fingerprint,
                "token": tok,
            }
            node_cfgs.append(
                NodeConfig(
                    id=nid,
                    host="127.0.0.1",
                    worker_port=port,
                    role="worker",
                    tier=3,
                    auth_token=tok,
                    tls_fingerprint=ident.fingerprint,
                    legacy_http=False,
                )
            )

        self.cfg_path = self.home / "cluster.json"
        self.master_bak_dir = self.home / ".phonecluster" / "backups"
        cfg = ClusterConfig(
            cluster_name="e2e-canary",
            auth_token="master_tok_0123456789abcdef",
            nodes=node_cfgs,
            auto_update=AutoUpdateConfig(
                enabled=True,
                maintenance_window="",
                require_signed_tags=True,
                allowed_signers_file=str(self.allowed_signers),
                canary_node="node1",
                backup_target="both",
                master_backup_dir=str(self.master_bak_dir),
                worker_backup_dir="~/.phonecluster/backups",
                min_free_disk_mb=1,
                health_timeout_sec=10,
                verify_profiles_after_update=True,
                rollback_on_health_failure=True,
            ),
        )
        save_config(cfg, self.cfg_path)
        self.ctrl = MasterController(load_config(self.cfg_path))
        self.engine = AutoUpdateEngine(
            self.ctrl,
            config_path=self.cfg_path,
            repo_root=self.master_repo,
            state_dir=self.state_dir,
            home_dir=self.home,
            allow_local_remote=True,
        )

    def tearDown(self) -> None:
        for w in self.workers.values():
            w["stop_ev"].set()  # type: ignore[union-attr]
            w["server"].shutdown()  # type: ignore[union-attr]
            w["server"].server_close()  # type: ignore[union-attr]
        self._td.cleanup()

    def _sign_tag(self, repo: Path, tag: str, msg: str) -> None:
        _git(
            repo,
            "-c", "gpg.format=ssh",
            "-c", f"user.signingkey={self.priv_key}",
            "tag", "-s", tag, "-m", msg,
        )

    def test_a_worker_does_not_send_an_app_backup_the_master_already_has(self) -> None:
        node = self.ctrl.config.get_node("node1")

        def ask(known: str) -> dict:
            code, res = self.ctrl.apps._worker_request(node, "POST", "/backup/snapshot", {
                "snapshot_id": "snap-known", "store_local": False, "return_archive_b64": True, "tier": 3,
                "app_filter": "homestack", "known_fingerprint": known}, max_response_bytes=MAX_REMOTE_ARCHIVE_BYTES)
            self.assertEqual((code, res.get("ok")), (200, True), res)
            return res

        first = ask("")
        self.assertTrue(first["archive_b64"])
        known = content_fingerprint(first["manifest"]["files"], "homestack")
        again = ask(known)
        self.assertTrue(again["unchanged"])
        self.assertNotIn("archive_b64", again)
        data = self.workers["node1"]["state"].supervisor.docker_data_root / "homestack" / "configuration.yaml"
        data.write_text("homeassistant:\n  name: changed\n", encoding="utf-8")
        self.assertTrue(ask(known)["archive_b64"])

    def test_allowed_signers_security_and_tls_refusal(self) -> None:
        # Reject allowed_signers inside repo
        in_repo = self.master_repo / "allowed_signers"
        in_repo.write_text(self.allowed_signers.read_text(encoding="utf-8"), encoding="utf-8")
        with self.assertRaises(ValueError):
            validate_allowed_signers_file(str(in_repo), repo_root=self.master_repo)

        # Reject world-writable allowed_signers
        bad_perm = self.key_dir / "bad_perm_signers"
        bad_perm.write_text(self.allowed_signers.read_text(encoding="utf-8"), encoding="utf-8")
        bad_perm.chmod(0o666)
        with self.assertRaises(ValueError):
            validate_allowed_signers_file(str(bad_perm), repo_root=self.master_repo)

        # Reject unsigned tag
        (self.work_author / "phonecluster" / "_release_marker.py").write_text('RELEASE_MARKER = "0.1.9"\n', encoding="utf-8")
        _git(self.work_author, "add", "-A")
        _git(self.work_author, "commit", "-m", "Unsigned v0.1.9")
        _git(self.work_author, "tag", "-a", "v0.1.9", "-m", "Unsigned")
        _git(self.work_author, "push", "origin", "main", "--tags")
        run_hardened_git(self.master_repo, ["fetch", "--tags", "origin"], allow_local_remote=True)
        ok_sig, _sha, detail = verify_git_tag_signature(
            self.master_repo,
            "v0.1.9",
            allowed_signers_file=str(self.allowed_signers),
            allow_local_remote=True,
        )
        self.assertFalse(ok_sig)
        self.assertIn("failed", detail.lower())

        # Strict pinned-TLS refuses legacy_http & unpinned nodes
        legacy_node = NodeConfig(id="legacy1", host="127.0.0.1", worker_port=8765, legacy_http=True)
        with self.assertRaises(WorkerTLSPolicyError):
            worker_request(legacy_node, "127.0.0.1", 8765, "/health", require_tls=True)
        opener = build_worker_opener(allow_plaintext=False)
        req_plain = worker_request(legacy_node, "127.0.0.1", 8765, "/health", require_tls=False)
        with self.assertRaises(urllib.error.URLError):
            opener.open(req_plain, timeout=20.0)

    def test_backup_targets_master_worker_both_storage_node_and_restore(self) -> None:
        # Test all 4 backup_target modes cleanly
        for target_mode in ("both", "master", "worker", "storage_node"):
            upd = {"backup_target": target_mode}
            if target_mode == "storage_node":
                upd["backup_storage_node"] = "node2"
            self.engine.update_config(upd)
            rec = self.engine.vault.create_pre_update_snapshot(
                from_ref="v0.1.0",
                to_ref=f"test-{target_mode}",
                current_version="v0.1.0",
            )
            locs = rec["locations"]
            self.assertIn("homestack", rec["running_profiles"])
            if target_mode == "both":
                self.assertTrue(any(l.startswith("master:") and "node1" in l for l in locs))
                self.assertTrue(any(l.startswith("worker:node1:") for l in locs))
            elif target_mode == "master":
                self.assertTrue(any(l.startswith("master:") and "node1" in l for l in locs))
                self.assertFalse(any(l.startswith("worker:") for l in locs))
            elif target_mode == "worker":
                self.assertTrue(any(l.startswith("worker:node1:") for l in locs))
                self.assertFalse(any(l.startswith("master:") and "node1" in l for l in locs))
            elif target_mode == "storage_node":
                self.assertTrue(any(l.startswith("storage_node:node2:") for l in locs))

        # Verify restore recovers wiped worker persistent homestack config!
        latest = self.engine.vault.list_snapshots()[0]
        # Switch back to 'both' and take a clean snapshot to restore from
        self.engine.update_config({"backup_target": "both"})
        snap = self.engine.vault.create_pre_update_snapshot(from_ref="v0.1.0", to_ref="restore-test")
        w1_cfg = self.workers["node1"]["home"] / "phonecluster" / "docker-data" / "homestack" / "configuration.yaml"  # type: ignore[operator]
        w1_cfg.write_text("CORRUPTED\n", encoding="utf-8")
        res = self.engine.vault.restore_snapshot(snap["snapshot_id"], source="auto", restore_master=False, restore_workers=True, node_ids=["node1"])
        self.assertTrue(res["ok"])
        self.assertIn("node1-lab", w1_cfg.read_text(encoding="utf-8"))

    def test_canary_update_preserves_homestack_then_rollback_blocks_bad_tag(self) -> None:
        # 1. Publish signed v0.2.0 and run end-to-end canary update
        (self.work_author / "phonecluster" / "_release_marker.py").write_text('RELEASE_MARKER = "0.2.0"\n', encoding="utf-8")
        _git(self.work_author, "add", "-A")
        _git(self.work_author, "commit", "-m", "Release v0.2.0")
        self._sign_tag(self.work_author, "v0.2.0", "Signed v0.2.0")
        _git(self.work_author, "push", "origin", "main", "--tags")

        res = self.engine.run(trigger="timer")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["status"], "updated")
        self.assertEqual(res["to_ref"], "v0.2.0")
        self.assertEqual(res["canary_node"], "node1")
        self.assertEqual(res["updated_nodes"], ["node1", "node2"])
        self.assertIn("homestack", res["preserved_profiles"]["node1"])
        self.assertIn("homestack", res["preserved_profiles"]["node2"])

        # Verify code updated on Master + both Workers AND protected state preserved!
        self.assertIn("0.2.0", (self.master_repo / "phonecluster" / "_release_marker.py").read_text(encoding="utf-8"))
        self.assertTrue((self.master_repo / "apps" / "custom" / "homelab_custom.json").is_file())
        for nid in ("node1", "node2"):
            w_repo: Path = self.workers[nid]["repo"]  # type: ignore[assignment]
            w_home: Path = self.workers[nid]["home"]  # type: ignore[assignment]
            self.assertIn("0.2.0", (w_repo / "phonecluster" / "_release_marker.py").read_text(encoding="utf-8"))
            self.assertIn(f"{nid}-lab", (w_home / "phonecluster" / "docker-data" / "homestack" / "configuration.yaml").read_text(encoding="utf-8"))

        # Verify monotonic anti-downgrade floor rejects v0.1.0
        st = self.engine.load_state()
        self.assertEqual(st["min_allowed_version"], "v0.2.0")
        with self.assertRaises(ValueError):
            self.engine.run(trigger="manual", target_ref="v0.1.0", skip_fetch=True)

        # 2. Publish signed v0.3.0, inject canary failure on node1 -> assert automatic rollback + blocked_refs
        (self.work_author / "phonecluster" / "_release_marker.py").write_text('RELEASE_MARKER = "0.3.0"\n', encoding="utf-8")
        _git(self.work_author, "add", "-A")
        _git(self.work_author, "commit", "-m", "Release v0.3.0 (simulated canary regression)")
        self._sign_tag(self.work_author, "v0.3.0", "Signed v0.3.0")
        _git(self.work_author, "push", "origin", "main", "--tags")

        w1_state: WorkerState = self.workers["node1"]["state"]  # type: ignore[assignment]

        def _break_on_v030() -> dict[str, object]:
            if w1_state._code_version == "v0.3.0":
                # Simulate v0.3.0 breaking homestack on canary node1
                with w1_state.supervisor._lock:
                    w1_state.supervisor._services["homestack"].status = "failed"
            else:
                # Rollback to v0.2.0 restores homestack healthy
                with w1_state.supervisor._lock:
                    w1_state.supervisor._services["homestack"].status = "running"
            return {}

        w1_state.reload_handler = _break_on_v030
        self.engine.update_config({"health_timeout_sec": 10})
        # Use quick 2s timeout inside test by patching config directly after validation
        self.ctrl.config.auto_update.health_timeout_sec = 2

        rb_res = self.engine.run(trigger="timer")
        self.assertFalse(rb_res["ok"])
        self.assertEqual(rb_res["status"], "rolled_back")
        self.assertEqual(rb_res["failed_node"], "node1")
        self.assertEqual(rb_res["failed_phase"], "canary")

        # Master & canary node1 rolled back to v0.2.0, node2 was never touched!
        self.assertIn("0.2.0", (self.master_repo / "phonecluster" / "_release_marker.py").read_text(encoding="utf-8"))
        self.assertIn("0.2.0", (self.workers["node1"]["repo"] / "phonecluster" / "_release_marker.py").read_text(encoding="utf-8"))  # type: ignore[operator]
        self.assertIn("0.2.0", (self.workers["node2"]["repo"] / "phonecluster" / "_release_marker.py").read_text(encoding="utf-8"))  # type: ignore[operator]
        self.assertEqual(w1_state.supervisor._services["homestack"].status, "running")

        # v0.3.0 is now blocked so unattended timer skips it cleanly
        st2 = self.engine.load_state()
        self.assertIn("v0.3.0", st2["blocked_refs"])
        next_run = self.engine.run(trigger="timer", skip_fetch=True)
        self.assertTrue(next_run["ok"])
        self.assertEqual(next_run["status"], "up_to_date")


class DashboardAuthLockoutAndScriptsTests(unittest.TestCase):
    def test_dashboard_403_lockout_without_require_auth(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "cluster.json"
            bak_dir = root / "backups"
            cfg = ClusterConfig(
                cluster_name="dash-lockout",
                auth_token="dash_tok_0123456789abcdef",
                dashboard_require_auth=False,
                nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master")],
                auto_update=AutoUpdateConfig(
                    master_backup_dir=str(bak_dir),
                    extra_backup_roots=[str(root)],
                    min_free_disk_mb=1,
                ),
            )
            save_config(cfg, cfg_path)
            ctrl = MasterController(load_config(cfg_path))
            srv = DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl,
                config_path=cfg_path,
                enable_pairing_beacon=False,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
            )
            srv.autoupdate_engine = AutoUpdateEngine(
                ctrl,
                config_path=cfg_path,
                state_dir=root / "state",
                home_dir=root,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            headers = {
                **build_auth_headers(cfg.auth_token),
                "Origin": base,
                "Content-Type": "application/json",
            }
            try:
                # 1. Read-only status & probe-path work with Bearer token even when --require-auth is OFF
                req_st = urllib.request.Request(f"{base}/api/autoupdate/status", headers=build_auth_headers(cfg.auth_token))
                with urllib.request.urlopen(req_st, timeout=20.0) as r:
                    self.assertEqual(r.status, 200)
                    st_data = json.loads(r.read().decode("utf-8"))
                    self.assertFalse(st_data["dashboard_require_auth"])

                req_prb = urllib.request.Request(
                    f"{base}/api/autoupdate/probe-path",
                    data=json.dumps({"path": str(bak_dir), "role": "master"}).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(req_prb, timeout=20.0) as r:
                    self.assertEqual(r.status, 200)
                    self.assertTrue(json.loads(r.read().decode("utf-8"))["valid"])

                # 2. ALL 6 mutating routes MUST return 403 Forbidden while dashboard_require_auth is False
                for mpath, mbody in (
                    ("/api/autoupdate/config", {"backup_target": "master"}),
                    ("/api/autoupdate/backup", {}),
                    ("/api/autoupdate/run", {"dry_run": True}),
                    ("/api/autoupdate/rollback", {}),
                    ("/api/autoupdate/restore", {"snapshot_id": "snap-1"}),
                    ("/api/autoupdate/unblock", {"ref": "v0.2.0"}),
                ):
                    req = urllib.request.Request(
                        f"{base}{mpath}",
                        data=json.dumps(mbody).encode("utf-8"),
                        headers=headers,
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError, msg=f"{mpath} must 403 without --require-auth") as cm:
                        urllib.request.urlopen(req, timeout=20.0)
                    self.assertEqual(cm.exception.code, 403)
                    cm.exception.close()

                # 3. Enable dashboard_require_auth -> mutating config & backup now succeed!
                ctrl.config.dashboard_require_auth = True
                req_cfg = urllib.request.Request(
                    f"{base}/api/autoupdate/config",
                    data=json.dumps({"backup_target": "master", "master_backup_dir": str(bak_dir)}).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(req_cfg, timeout=20.0) as r:
                    self.assertEqual(r.status, 200)
                    body = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(body["saved"])
                    self.assertEqual(body["auto_update"]["backup_target"], "master")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_hardened_timer_apt_hook_and_deb_builder(self) -> None:
        # 1. Systemd timer refuses root and emits all required hardening directives for non-root
        r_root = subprocess.run(
            ["bash", str(REPO_ROOT / "scripts" / "install_autoupdate_timer.sh"), "--system", "--user-account", "root", "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(r_root.returncode, 0)

        r_sys = subprocess.run(
            ["bash", str(REPO_ROOT / "scripts" / "install_autoupdate_timer.sh"), "--system", "--user-account", "pi", "--dry-run"],
            capture_output=True,
            text=True,
            check=True,
        )
        for directive in (
            "User=pi",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "ProtectSystem=strict",
            "ProtectHome=read-only",
            "ReadWritePaths=",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelLogs=yes",
            "ProtectControlGroups=yes",
            "ProtectClock=yes",
            "ProtectHostname=yes",
            "RestrictRealtime=yes",
            "RestrictSUIDSGID=yes",
            "LockPersonality=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
            "CapabilityBoundingSet=",
            "SystemCallFilter=@system-service",
            "UMask=0077",
        ):
            self.assertIn(directive, r_sys.stdout)

        # 2. APT hook refuses root and drops privileges cleanly
        r_apt_root = subprocess.run(
            ["bash", str(REPO_ROOT / "scripts" / "install_apt_hook.sh"), "--user-account", "root", "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(r_apt_root.returncode, 0)

        r_apt = subprocess.run(
            ["bash", str(REPO_ROOT / "scripts" / "install_apt_hook.sh"), "--user-account", "pi", "--dry-run"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("DPkg::Post-Invoke", r_apt.stdout)
        self.assertIn("auto-update run --trigger apt", r_apt.stdout)
        self.assertIn("exit 0", r_apt.stdout)

        # 3. Build .deb + SHA256SUMS into temporary directory and verify structure
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(
                ["bash", str(REPO_ROOT / "scripts" / "build_deb.sh"), "--out-dir", td],
                capture_output=True,
                text=True,
                check=True,
            )
            debs = list(Path(td).glob("phonecluster_*_all.deb"))
            self.assertEqual(len(debs), 1)
            raw = debs[0].read_bytes()
            self.assertTrue(raw.startswith(b"!<arch>\n"))
            self.assertIn(b"debian-binary", raw[:256])
            self.assertIn(b"control.tar", raw)
            self.assertIn(b"data.tar", raw)
            sums = (Path(td) / "SHA256SUMS").read_text(encoding="utf-8")
            self.assertIn(debs[0].name, sums)


if __name__ == "__main__":
    unittest.main()
