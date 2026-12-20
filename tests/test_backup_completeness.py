"""A valid tar and matching file hashes do not prove that collection was complete."""
from __future__ import annotations

import base64
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from test_failover_backups import ClusterFixture

from phonecluster.app_backups import verify_archive_by_restore
from phonecluster.state_vault import _write_tar_gz_atomically, create_worker_state_snapshot
from phonecluster.supervisor import ManagedService, ServiceSupervisor


class CollectionTests(ClusterFixture):
    def setUp(self):
        super().setUp()
        deployment = self.place("db", "w1")
        self.ctrl.config.backups["retention"] = 1
        self.ctrl.config.auto_update.max_app_backup_mb = 1
        self.volume = self.root / "volume" / "db"
        self.volume.mkdir(parents=True)
        self.config = self.volume / "config.ini"
        self.config.write_bytes(b"keep")
        self.sup = ServiceSupervisor(SimpleNamespace(node_id="w1"), state_dir=self.root / "state",
                                     docker_data_root=self.volume.parent, load_persisted=False, cmd_runner=mock.Mock())
        self.sup._services["db"] = ManagedService(
            name="db", adapter="tier3_docker", persistent_dir="db",
            manifest={"name": "db", "_deployment_id": deployment},
        )
        self._patch(self.sup, "list_services", return_value=[{"name": "db"}])
        self.ctrl.apps._worker_request.side_effect = self.worker

    def snapshot(self, snapshot_id="snap-test"):
        return create_worker_state_snapshot(
            snapshot_id=snapshot_id, node_id="w1", supervisor=self.sup, backup_dir=None, store_local=False,
            return_archive_b64=True, app_filter="db", max_app_backup_mb=1,
        )

    def worker(self, node, method, path, payload=None, **kw):
        if path != "/backup/snapshot":
            return self.cluster.request(node, method, path, payload, **kw)
        return 200, {**self.snapshot(payload["snapshot_id"]), "ok": True}

    def test_partial_with_same_fingerprint_cannot_deduplicate_or_prune(self):
        first = self.backups.run_backup("db")
        self.assertTrue(first["ok"], first)
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.clock.advance(60)
        large = self.volume / "new.bin"
        large.write_bytes(b"x" * (1024 * 1024))
        partial = self.snapshot()
        report = partial["manifest"]["app_collection"]["db"]
        self.assertFalse(report["complete"])
        self.assertEqual(report["reasons"], {"size_limit": 1})
        self.assertEqual(report["omitted_files"], 1)
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            verify_archive_by_restore(base64.b64decode(partial["archive_b64"]), "db", stateful=True)
        rejected = self.backups.run_backup("db")
        self.assertFalse(rejected["ok"])
        self.assertIn("cap", rejected["error"])
        row = self.backups.status()["apps"][0]
        self.assertEqual(row["last_success_at"], first["at"])
        self.assertEqual(row["archives"], 1)
        self.assertEqual(row["health"], "retrying")
        self.assertEqual(self.backups.latest_archive("db", verified_only=True)["snapshot_id"], first["snapshot_id"])
        self.assertTrue(Path(first["path"]).is_file())
        large.write_bytes(b"small again")
        repaired = self.backups.run_backup("db")
        self.assertTrue(repaired["ok"], repaired)
        self.assertTrue(Path(first["path"]).is_file())  # retention one still protects the verified copy
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.assertEqual(self.backups.latest_archive("db", verified_only=True)["snapshot_id"], repaired["snapshot_id"])
        self.assertTrue(self.backups.run_backup("db")["unchanged"])

    def test_directory_error_is_distinct_from_intentional_exclusions(self):
        nested = self.volume / "required"
        nested.mkdir()
        (nested / "data.bin").write_bytes(b"data")
        (self.volume / "cache.tmp").write_bytes(b"temporary")
        (self.volume / "__pycache__").mkdir()
        (self.volume / "pointer").symlink_to(self.config)
        original = Path.iterdir

        def iterdir(path):
            if path == nested:
                raise PermissionError("test")
            return original(path)

        with mock.patch.object(Path, "iterdir", iterdir):
            report = self.snapshot()["manifest"]["app_collection"]["db"]
            self.assertEqual(report["skipped_directories"], 1)
            self.assertEqual(report["reasons"], {"unreadable_directory": 1})
            self.assertFalse(self.backups.run_backup("db")["ok"])
            self.assertIsNone(self.backups.latest_archive("db"))
        manifest = self.snapshot()["manifest"]
        self.assertTrue(manifest["app_collection"]["db"]["complete"])
        self.assertEqual(manifest["app_collection"]["db"]["excluded_entries"], 3)
        self.assertIn("appdata/db/docker-data/required/data.bin", manifest["files"])
        self.assertNotIn("appdata/db/docker-data/pointer", manifest["files"])

    def test_changing_file_and_missing_volume_cannot_be_certified(self):
        original = Path.read_bytes

        def changing(path):
            data = original(path)
            if path == self.config:
                path.write_bytes(data + b"more")
            return data

        with mock.patch.object(Path, "read_bytes", changing):
            report = self.snapshot()["manifest"]["app_collection"]["db"]
            self.assertEqual(report["reasons"], {"changed_during_read": 1})
            self.assertFalse(report["complete"])
        self.volume.rename(self.root / "offline")
        report = self.snapshot()["manifest"]["app_collection"]["db"]
        self.assertEqual(report["reasons"], {"missing_directory": 1})
        self.assertFalse(report["complete"])

    def test_legacy_or_inconsistent_worker_cannot_claim_success(self):
        for warnings in ([], ["App 'db' persistent data exceeded 1 MB cap (partially archived)."]):
            with self.subTest(warnings=warnings):
                result = self.snapshot()
                result["manifest"].pop("app_collection")
                result["manifest"]["warnings"] = warnings
                with mock.patch.object(self, "snapshot", return_value=result):
                    self.assertFalse(self.backups.run_backup("db")["ok"])
                self.assertIsNone(self.backups.latest_archive("db"))
        result = self.snapshot()
        result["manifest"]["app_collection"]["db"]["omitted_files"] = 1
        with mock.patch.object(self, "snapshot", return_value=result):
            self.assertFalse(self.backups.run_backup("db")["ok"])

    def test_old_warning_archive_is_rejected_even_with_a_clean_outer_report(self):
        legacy = self.root / "legacy.tar.gz"
        arc = _write_tar_gz_atomically(
            legacy, {"appdata/db/meta.json": b'{"name":"db"}', "appdata/db/docker-data/config": b"one"},
            {"warnings": ["App 'db' persistent data exceeded 1 MB cap (partially archived)."]},
        )
        raw = legacy.read_bytes()
        with self.assertRaisesRegex(ValueError, "partially archived"):
            verify_archive_by_restore(raw, "db", stateful=True)
        result = self.snapshot()
        result.update(archive_b64=base64.b64encode(raw).decode("ascii"), archive_sha256=arc["archive_sha256"])
        with mock.patch.object(self, "snapshot", return_value=result):
            rejected = self.backups.run_backup("db")
            self.assertFalse(rejected["ok"])
            self.assertIn("partially archived", rejected["error"])
        self.assertIsNone(self.backups.latest_archive("db"))

    def test_legacy_success_row_needs_a_fresh_copy(self):
        self.assertTrue(self.backups.run_backup("db")["ok"])
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.backups.store().update_app("db", lambda entry: entry["archives"][-1].pop("complete"))
        self.assertIsNone(self.backups.latest_archive("db", verified_only=True))
        self.assertFalse(self.backups.run_verify("db")["ok"])
        legacy = self.backups.latest_archive("db")
        with self.assertRaisesRegex(ValueError, "completeness"):
            self.backups.restore_to_node("db", self.ctrl.config.get_node("w2"), legacy)
        self.assertFalse(self.cluster.restored)
        self.assertFalse(self.backups.run_backup("db")["unchanged"])
        self.assertTrue(self.backups.run_verify("db")["ok"])
