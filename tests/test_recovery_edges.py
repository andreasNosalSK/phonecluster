"""Adversarial timing and disk failure drills for failover, using local fixtures."""
from __future__ import annotations

import os
from pathlib import Path
import unittest
from unittest import mock

import test_failover_backups as fixtures
from phonecluster.app_backups import AppBackupManager


class RecoveryEdges(fixtures.ClusterFixture):
    go_down = fixtures.FailoverTests.go_down
    queue_restore = fixtures.FailoverTests.queue_restore
    run_cli = fixtures.CliTests.run_cli

    def _snapshot(self, content=b"v1", verify=True):
        self.cluster.data["w1"]["db"] = {"docker-data/important": content}
        result = self.backups.run_backup("db")
        self.assertTrue(result["ok"], result)
        if verify:
            self.assertTrue(self.backups.run_verify("db")["ok"])
        return result

    def test_explicit_snapshot_must_have_actually_passed_verification(self):
        self.place("db", "w1")
        unchecked = self._snapshot(verify=False)
        self.cluster.online["w1"] = False
        with self.assertRaises(ValueError):
            self.fo.plan_restore("db", to_node="w2", snapshot_id=unchecked["snapshot_id"])

    def test_new_verification_does_not_rehabilitate_an_older_failed_archive(self):
        self.place("db", "w1")
        failed = self._snapshot()
        self.ctrl.config.backups["apps"] = {"db": {"expect_files": ["docker-data/missing"]}}
        self.assertFalse(self.backups.run_verify("db")["ok"])
        self.ctrl.config.backups["apps"] = {}
        self._snapshot(b"another")
        self.cluster.online["w1"] = False
        with self.assertRaises(ValueError):
            self.fo.plan_restore("db", to_node="w2", snapshot_id=failed["snapshot_id"])

    def test_retention_waits_for_status_commit(self):
        self.ctrl.config.backups["retention"] = 1
        self.place("db", "w1")
        first = self._snapshot(verify=False)
        self.cluster.data["w1"]["db"]["docker-data/important"] = b"changed"
        with mock.patch.object(self.backups.store(), "save", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.backups.run_backup("db")
        self.assertEqual(self.backups.latest_archive("db")["snapshot_id"], first["snapshot_id"])
        self.assertTrue(Path(first["path"]).is_file())

    def test_failed_backup_index_read_must_not_erase_it(self):
        self.place("db", "w1")
        self._snapshot()
        index = self.backups.store().path
        index.write_text('{"apps":', encoding="utf-8")
        self.assertIn("Unreadable backup index", self.backups.status()["policy_error"])
        self.assertEqual(self.backups.tick(self.cluster.snapshots(self.ctrl.config)), [])
        try:
            self.backups.run_backup("db")
        except (ValueError, OSError):
            pass
        self.assertEqual(index.read_text(), '{"apps":')

    def test_no_move_or_journal_overwrite_after_damaged_failover_state(self):
        self.place("web", "w1")
        self.poll()
        journal = self.fo.store().path
        journal.write_text('{"pending":', encoding="utf-8")
        self.go_down("w1")
        self.assertIn("Failover paused", self.fo.status()["policy_error"])
        self.assertNotIn("web", self.cluster.services["w2"])
        self.assertEqual(journal.read_text(), '{"pending":')

    def test_failover_never_replaces_an_existing_destination(self):
        self.place("web", "w1")
        other = self.cluster.add_service("w2", "web")
        self.poll()
        self.go_down("w1")
        self.assertEqual(other, self.cluster.services["w2"]["web"]["deployment_id"])
        self.assertEqual(self.record("web")["node_id"], "w1")

    def test_deploy_reply_without_matching_service_cannot_commit_placement(self):
        self.place("web", "w1")
        self.poll()

        def reply(node, method, path, **kw):
            if path.startswith("/services/deploy"):
                return 200, {"deployed": True, "service": {"status": "running", "name": "other"}}
            return self.cluster.request(node, method, path, **kw)

        self.ctrl.apps._worker_request.side_effect = reply
        self.go_down("w1")
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertEqual(self.fo_state()["pending"]["web"]["uncertain_target"], "w2")

    def test_restore_cannot_start_after_short_worker_receipt(self):
        self.queue_restore()

        def reply(node, method, path, **kw):
            if path.startswith("/backup/restore-app"):
                return 200, {"restored": True, "app": "db", "node_id": node.id, "files_restored": 0}
            return self.cluster.request(node, method, path, **kw)

        self.ctrl.apps._worker_request.side_effect = reply
        self.fo.run_queued()
        self.assertNotIn("db", self.cluster.services["w2"])
        self.assertEqual(self.record("db")["node_id"], "w1")

    def test_age_limit_expires_while_data_is_being_copied(self):
        self.queue_restore()

        def slow(node, method, path, **kw):
            answer = self.cluster.request(node, method, path, **kw)
            if path.startswith("/backup/restore-app"):
                self.clock.advance(3601)
            return answer

        self.ctrl.apps._worker_request.side_effect = slow
        self.fo.run_queued()
        self.assertNotIn("db", self.cluster.services["w2"])
        self.assertEqual(self.record("db")["node_id"], "w1")

    def test_cli_must_not_restore_different_data_than_the_user_confirmed(self):
        self.place("db", "w1")
        self._snapshot()
        self.cluster.online["w1"] = False

        def confirm(*_):
            self.cluster.online["w1"] = True
            self._snapshot(b"changed")
            self.cluster.online["w1"] = False
            return "yes"

        with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", side_effect=confirm):
            rc, _ = self.run_cli("failover", "restore", "db", "--to", "w2")
        self.assertNotEqual(rc, 0)
        self.assertFalse(self.cluster.restored)

    def test_unreadable_master_record_cannot_fence_a_source(self):
        self.place("web", "w1")
        self.poll()
        self.go_down("w1")
        self.cluster.online["w1"] = True
        self.ctrl.apps._apps_state_path(self.cfg_path).write_text('{"apps":', encoding="utf-8")
        self.poll()
        self.assertIn("web", self.cluster.services["w1"])
        self.assertIn("web", self.fo_state()["stale_copies"])

    def test_the_old_copy_of_an_app_that_was_removed_meanwhile_is_stopped(self):
        self.place("web", "w1")
        self.poll()
        self.go_down("w1")
        self.fo.run_queued()
        self.assertEqual(self.record("web")["node_id"], "w2")
        gone = self.ctrl.apps.service_action("web", "remove", node_id="w2", config_path=self.cfg_path)
        self.assertTrue(gone["ok"], gone)
        self.assertIn("w1 still has an old copy", " ".join(gone["notes"]))
        self.cluster.online["w1"] = True
        self.poll(2)
        self.assertNotIn("web", self.cluster.services["w1"])
        self.assertEqual(self.fo_state()["stale_copies"], {})

    def test_a_lost_record_alone_does_not_stop_an_old_copy(self):
        self.place("web", "w1")
        self.poll()
        self.go_down("w1")
        self.fo.run_queued()
        self.ctrl.apps._apps_state_path(self.cfg_path).unlink()
        self.cluster.online["w1"] = True
        self.poll(2)
        self.assertIn("web", self.cluster.services["w1"])

    def test_explicit_older_good_copy_is_still_available(self):
        self.place("db", "w1")
        first = self._snapshot()
        self._snapshot(b"v2")
        self.cluster.online["w1"] = False
        out = self.fo.restore("db", to_node="w2", snapshot_id=first["snapshot_id"], confirmed=True)
        self.assertTrue(out["ok"], out)
        self.assertEqual(self.cluster.restored["w2"]["appdata/db/docker-data/important"], b"v1")

    def test_profile_directory_changed_since_backup_aborts_before_worker_writes(self):
        self.place("db", "w1")
        self._snapshot()
        self.cluster.online["w1"] = False
        self.cluster.calls.clear()
        with mock.patch.dict(fixtures.DB, {"persistent_dir": "different"}):
            with self.assertRaisesRegex(ValueError, "directory differs"):
                self.fo.restore("db", to_node="w2", confirmed=True)
        self.assertFalse(any(c[1] == "POST" for c in self.cluster.calls))
        self.assertFalse(self.fo_state()["pending"])

    def test_changed_required_files_block_restore_without_contacting_destination(self):
        self.place("db", "w1")
        self._snapshot()
        self.cluster.online["w1"] = False
        self.ctrl.config.backups["apps"] = {"db": {"expect_files": ["docker-data/missing"]}}
        with self.assertRaisesRegex(ValueError, "required data"):
            self.fo.restore("db", to_node="w2", confirmed=True)
        self.assertFalse(self.cluster.restored)
        self.assertFalse(self.fo_state()["pending"])

    def test_missing_deployment_id_is_never_fenced_by_name(self):
        self.place("web", "w1")
        self.poll()
        self.go_down("w1")
        self.cluster.online["w1"] = True
        self.cluster.services["w1"]["web"]["deployment_id"] = ""
        self.cluster.calls.clear()
        self.poll(2)
        self.assertFalse(any(c[1] == "POST" for c in self.cluster.calls))
        self.assertIn("web", self.fo_state()["stale_copies"])

    def test_reconcile_requires_confirmation_and_empty_target(self):
        self.place("web", "w1")
        self.fo._journal("web", self.record("web"), "w2", "a" * 32, "deploying")
        rc, out = self.run_cli("failover", "reconcile", "web")
        self.assertEqual(rc, 0, out)
        self.assertIn("--yes", out)
        self.assertIn("web", self.fo_state()["pending"])
        self.cluster.add_service("w2", "web")
        rc, _ = self.run_cli("failover", "reconcile", "web", "--yes")
        self.assertNotEqual(rc, 0)
        self.assertIn("web", self.fo_state()["pending"])
        self.cluster.services["w2"].pop("web")
        self.cluster.online["w2"] = False
        rc, _ = self.run_cli("failover", "reconcile", "web", "--yes")
        self.assertNotEqual(rc, 0)
        self.assertIn("web", self.fo_state()["pending"])
        self.cluster.online["w2"] = True
        rc, out = self.run_cli("failover", "reconcile", "web", "--yes")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("web", self.fo_state()["pending"])
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertFalse(any(c[1] == "POST" for c in self.cluster.calls))

    def test_reconcile_after_placement_commit_checks_both_inventories(self):
        self.place("web", "w1")
        self.fo._journal("web", self.record("web"), "w2", "f" * 32, "deploying")
        self.cluster.add_service("w2", "web")
        self.ctrl.apps._record_app_state("web", node_id="w2", adapter="tier3_docker", tier=3,
                                        env_overrides={}, expose=False, config_path=self.cfg_path,
                                        deployment_id="f" * 32)
        with self.assertRaises(ValueError):
            self.fo.reconcile("web", confirmed=True)
        self.cluster.services["w1"].pop("web")
        with self.assertRaises(ValueError):
            self.fo.reconcile("web", confirmed=True)
        self.cluster.services["w2"]["web"]["deployment_id"] = "f" * 32
        self.assertTrue(self.fo.reconcile("web", confirmed=True)["cleared"])
        self.assertFalse(any(c[1] == "POST" for c in self.cluster.calls))

    def test_older_worker_cannot_trigger_legacy_deploy_fallback(self):
        self.place("web", "w1")
        self.poll()
        with mock.patch.object(self.ctrl.apps, "_worker_request", return_value=(404, {"error": "Not found"})) as call:
            self.go_down("w1")
        self.assertEqual([c.args[2] for c in call.call_args_list], ["/services/deploy-if-absent"])
        self.assertEqual(self.record("web")["node_id"], "w1")

    def test_short_restore_result_records_the_destination_before_the_write(self):
        self.queue_restore()
        seen = []

        def copy(node, method, path, **kw):
            if path.startswith("/backup/restore-app"):
                seen.append((self.fo_state()["pending"]["db"], kw["max_attempts"]))
                return 503, {"error": "reply lost"}
            return self.cluster.request(node, method, path, **kw)

        self.ctrl.apps._worker_request.side_effect = copy
        self.fo.run_queued()
        self.assertEqual(len(seen), 1)
        row, attempts = seen[0]
        self.assertEqual((row["phase"], row["uncertain_target"], attempts), ("restoring", "w2", 1))
        self.assertEqual(row["operation_id"], self.fo_state()["pending"]["db"]["operation_id"])
        self.assertIn("failover:db:copy", self.alerts.keys())
        self.assertEqual(self.record("db")["node_id"], "w1")


class WorkerRecoveryEdges(unittest.TestCase):
    setUp = fixtures.PinnedTlsEndToEnd.setUp

    def _verified(self):
        mgr = AppBackupManager(self.ctrl, config_path=self.cfg_path, run_async=False)
        with mock.patch.object(self.ctrl.apps.catalog, "get_profile", return_value=fixtures.DB):
            self.assertTrue(mgr.run_backup("db")["ok"])
            self.assertTrue(mgr.run_verify("db")["ok"])
        return mgr, mgr.latest_archive("db", verified_only=True), self.ctrl.config.get_node("wb")

    def test_restore_does_not_mix_files_into_a_previous_volume(self):
        mgr, arc, target = self._verified()
        folder = self.workers["wb"].supervisor.docker_data_root / "db"
        folder.mkdir(parents=True)
        (folder / "prior.db").write_bytes(b"retain")
        with self.assertRaises(RuntimeError):
            mgr.restore_to_node("db", target, arc)
        self.assertEqual([p.name for p in folder.iterdir()], ["prior.db"])
        self.assertEqual((folder / "prior.db").read_bytes(), b"retain")

    def test_conditional_start_uses_operation_id_and_never_replaces(self):
        sup = self.workers["wb"].supervisor
        target = self.ctrl.config.get_node("wb")
        deploy = {**fixtures.WEB, "adapter": "tier3_docker", "move_id": "b" * 32}

        def start(name, **kw):
            sup._services[name].status = "running"
            return True, ""

        def request(payload):
            return self.ctrl.apps._worker_request(target, "POST", "/services/deploy-if-absent", payload=payload)

        with mock.patch.object(sup, "_start_service_internal", side_effect=start) as started, \
                mock.patch.object(sup, "_fetch_image", return_value=""), \
                mock.patch.object(sup, "_stop_service_internal") as stopped:
            self.assertEqual(request({**deploy, "move_id": ""})[0], 400)
            code, reply = request(deploy)
            self.assertEqual(code, 200, reply)
            self.assertEqual(reply["service"]["deployment_id"], deploy["move_id"])
            self.assertEqual(request({**deploy, "move_id": "c" * 32})[0], 409)
            self.assertEqual(request(deploy)[0], 409)
            started.assert_called_once()
            stopped.assert_not_called()
        self.assertEqual(sup._services["web"].manifest["_deployment_id"], deploy["move_id"])

    def test_restore_rejects_another_apps_overlapping_volume(self):
        mgr, arc, target = self._verified()
        sup = self.workers["wb"].supervisor
        from phonecluster.supervisor import ManagedService
        sup._services["second"] = ManagedService(name="second", adapter="tier3_docker", manifest={},
                                                  persistent_dir="db/cache")
        with self.assertRaisesRegex(RuntimeError, "overlap"):
            mgr.restore_to_node("db", target, arc)
        self.assertFalse((sup.docker_data_root / "db").exists())

    def test_worker_must_not_report_success_when_publication_fails(self):
        mgr, arc, target = self._verified()
        folder = self.workers["wb"].supervisor.docker_data_root / "db"
        replace = os.replace

        def fail_publish(src, dest, *args, **kw):
            if Path(dest) in (folder, folder / "blob.bin"):
                raise OSError("no space left")
            return replace(src, dest, *args, **kw)

        with mock.patch("os.replace", side_effect=fail_publish):
            with self.assertRaises(RuntimeError):
                mgr.restore_to_node("db", target, arc)
        self.assertFalse((folder / "blob.bin").exists())
