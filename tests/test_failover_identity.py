"""Cross-component tests for backup identity, placement and failed destination commits."""
from __future__ import annotations

from unittest import mock

import test_failover_backups as fixtures
from phonecluster.failover import record_generation


class IdentityTests(fixtures.ClusterFixture):
    go_down = fixtures.FailoverTests.go_down
    queue_restore = fixtures.FailoverTests.queue_restore

    def _queue_web(self):
        self.place("web", "w1")
        self.poll()
        with mock.patch.object(self.fo, "_drain", side_effect=lambda jobs: jobs):
            self.assertIn(("redeploy", "web"), self.go_down("w1"))
        self.cluster.calls.clear()

    def _backup(self):
        result = self.backups.run_backup("db")
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.backups.run_verify("db")["ok"])
        return result["snapshot_id"]

    def test_reinstall_same_node_same_bytes_cannot_reuse_or_restore_previous_snapshot(self):
        data = {"docker-data/db": b"same"}
        self.place("db", "w1", data)
        first = self._backup()
        previous = self.record("db")
        self.assertTrue(self.ctrl.apps.service_action("db", "remove", node_id="w1", config_path=self.cfg_path)["ok"])
        self.place("db", "w1", data)
        self.assertNotEqual(previous["installation_id"], self.record("db")["installation_id"])
        self.assertIsNone(self.backups.latest_archive("db", verified_only=True))
        self.assertIsNone(self.backups.status()["apps"][0]["usable_verified_at"])
        self.cluster.online["w1"] = False
        with self.assertRaisesRegex(ValueError, "installation"):
            self.fo.plan_restore("db", to_node="w2", snapshot_id=first)
        self.cluster.online["w1"] = True
        self.assertNotEqual(first, self._backup())

    def test_legacy_record_gets_an_identity_and_keeps_it_across_restore(self):
        self.place("db", "w1", {"docker-data/item": b"data"})
        with self.ctrl.apps._edit_apps_state(self.cfg_path) as records:
            del records["db"]["installation_id"]
        snapshot = self._backup()
        before = self.record("db")
        self.cluster.online["w1"] = False
        self.assertTrue(self.fo.restore("db", to_node="w2", confirmed=True)["ok"])
        self.assertEqual(self.record("db")["installation_id"], before["installation_id"])
        self.assertEqual(self.backups.latest_archive("db", verified_only=True)["snapshot_id"], snapshot)
        self.assertNotEqual(before["revision"], self.record("db")["revision"])
        self.cluster.services["w2"]["db"]["deployment_id"] = "different-instance"
        self.assertIn("differs", self.backups.run_backup("db")["error"])

    def test_reinstall_gets_a_new_scheduled_backup_even_in_the_same_slot(self):
        self.place("db", "w1", {"docker-data/item": b"old"})
        first = self._backup()
        self.assertTrue(self.ctrl.apps.service_action("db", "remove", node_id="w1", config_path=self.cfg_path)["ok"])
        self.place("db", "w2", {"docker-data/item": b"new"})
        self.assertIsNone(self.backups.status()["apps"][0]["last_success_at"])
        self.assertIn(("backup", "db"), self.backups.tick(self.cluster.snapshots(self.ctrl.config)))
        self.assertNotEqual(first, self.backups.latest_archive("db", verified_only=True)["snapshot_id"])

    def test_explicit_auto_does_not_deploy_a_blank_database(self):
        self.ctrl.config.failover["apps"] = {"db": {"mode": "auto"}}
        self.place("db", "w1", {"docker-data/item": b"keep"})
        self.poll()
        self.go_down("w1")
        self.assertIn("db", self.fo_state()["pending"])
        self.assertFalse(any(c[1] == "POST" for c in self.cluster.calls))

    def test_even_an_identical_rewrite_during_preflight_cancels_the_queue_item(self):
        self._queue_web()
        old = self.record("web")

        def rewrite():
            with mock.patch("phonecluster.apps.time.time", return_value=old["updated_at"]):
                self.ctrl.apps._record_app_state("web", node_id="w1", adapter="tier3_docker", tier=3,
                                                 env_overrides={"TZ": "UTC"}, expose=False, ports=[],
                                                 config_path=self.cfg_path)
            return self.cluster.snapshots(self.ctrl.config)

        self.ctrl.poll_health.side_effect = rewrite
        self.fo.run_queued()
        self.assertNotEqual(record_generation(old), record_generation(self.record("web")))
        self.assertFalse(any(c[1] == "POST" for c in self.cluster.calls))

    def test_placement_poll_cancels_a_relocation_when_the_source_returns(self):
        self._queue_web()
        offline = self.cluster.snapshots(self.ctrl.config)
        self.cluster.online["w1"] = True
        self.ctrl.poll_health.side_effect = [offline, self.cluster.snapshots(self.ctrl.config)]
        self.fo.run_queued()
        self.assertEqual(self.ctrl.poll_health.call_count, 2)
        self.assertFalse(any(c[1] == "POST" for c in self.cluster.calls))
        self.assertEqual(self.fo_state()["stale_copies"], {})

    def test_source_back_after_copy_prevents_starting_second_writer(self):
        self.queue_restore()
        offline = self.cluster.snapshots(self.ctrl.config)
        self.cluster.online["w1"] = True
        self.ctrl.poll_health.side_effect = [offline, self.cluster.snapshots(self.ctrl.config)]
        self.fo.run_queued()
        self.assertIn("w2", self.cluster.restored)
        self.assertNotIn("db", self.cluster.services["w2"])
        self.assertEqual(self.record("db")["node_id"], "w1")

    def test_failed_placement_write_only_rolls_back_the_returned_deployment(self):
        self._queue_web()
        with mock.patch.object(self.ctrl.apps, "_record_app_state", side_effect=OSError("disk full")):
            self.fo.run_queued()
        calls = [c for c in self.cluster.calls if c[2].endswith("action-if-current")]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "w2")
        self.assertTrue(calls[0][3]["if_deployment_id"])
        self.assertFalse(calls[0][3]["purge_data"])
        self.assertNotIn("web", self.cluster.services["w2"])
        self.assertEqual(self.record("web")["node_id"], "w1")

    def test_changed_destination_is_never_removed_and_incident_survives_source_return(self):
        self._queue_web()

        def replace(*args, **kwargs):
            self.cluster.add_service("w2", "web")
            raise OSError("disk full")

        with mock.patch.object(self.ctrl.apps, "_record_app_state", side_effect=replace):
            self.fo.run_queued()
        self.cluster.online["w1"] = True
        self.poll(5)
        incident = self.fo_state()["pending"]["web"]
        self.assertEqual(incident["uncertain_target"], "w2")
        self.assertNotEqual(incident["target_deployment_id"], self.cluster.services["w2"]["web"]["deployment_id"])
        self.assertIn("failover:web:cleanup", self.alerts.keys())
        self.cluster.online["w1"] = False
        with self.assertRaisesRegex(ValueError, "existing copy"):
            self.fo.plan_restore("web", to_node="w2")

    def test_lost_reply_keeps_write_ahead_incident_and_blocks_automatic_retry(self):
        self._queue_web()
        started = []

        def lost_reply(node, method, path, **kwargs):
            if path != "/services/deploy-if-absent":
                return self.cluster.request(node, method, path, **kwargs)
            started.append(self.fo_state()["pending"]["web"])
            self.assertEqual(kwargs["max_attempts"], 1)
            self.cluster.request(node, method, path, **kwargs)
            return 503, {"error": "lost reply"}

        self.ctrl.apps._worker_request.side_effect = lost_reply
        self.fo.run_queued()
        self.assertEqual(len(started), 1)
        self.assertEqual(started[0]["phase"], "deploying")
        self.assertEqual(started[0]["generation"], record_generation(self.record("web")))
        incident = self.fo_state()["pending"]["web"]
        self.assertEqual(started[0]["operation_id"], incident["operation_id"])
        self.assertEqual(incident["phase"], "check_destination")
        self.assertTrue(self.fo._auto_redeploy("web", "w1")["skipped"])
        self.assertEqual(len(started), 1)
