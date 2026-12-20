"""Transport evidence and recovery of a specific service, with no live worker required."""
from __future__ import annotations

import io
import urllib.error
from unittest import mock

import test_failover_backups as fixtures
from phonecluster import master
from phonecluster.failover import UNHEALTHY, source_unreachable
from phonecluster.supervisor import ManagedService, ServiceSupervisor
from phonecluster.workertls import WorkerTLSPinMismatch


def _http_error(code):
    return urllib.error.HTTPError("http://fixture/health", code, "error", {}, io.BytesIO(b"busy"))


class FailoverHealthTests(fixtures.ClusterFixture):
    go_down = fixtures.FailoverTests.go_down

    def test_http_errors_break_failure_streak_without_scheduling_or_relocation(self):
        self.place("web", "w1")
        self.poll()
        self.go_down("w1", polls=5)
        node = self.ctrl.config.get_node("w1")
        for combined in (False, True):
            with mock.patch.object(self.ctrl, "_supports_combined_health_jobs", return_value=combined):
                for code in (401, 403, 503, 503):
                    with mock.patch.object(master._DIRECT_OPENER, "open", side_effect=_http_error(code)) as opener:
                        snap, jobs = self.ctrl.check_node_health_and_jobs(node)
                    self.assertEqual(opener.call_args.args[0].selector, "/health-jobs" if combined else "/health")
                    self.assertFalse(snap.online or snap.ready_for_jobs or jobs["online"] or source_unreachable(snap))
                    self.fo.tick([snap])
                    self.clock.advance(10)
        self.assertEqual(self.fo.tracker.nodes["w1"].state, UNHEALTHY)
        self.assertEqual(self.fo.tracker.nodes["w1"].fail_count, 0)
        self.assertEqual([e["kind"] for e in self.fo_state()["events"]], ["node_unhealthy"])
        self.go_down("w1", polls=5)
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertNotIn("web", self.cluster.services["w2"])

    def test_indeterminate_health_is_distinct_from_a_network_timeout(self):
        node = self.ctrl.config.get_node("w1")
        self.assertFalse(source_unreachable(None))
        for combined in (False, True):
            with mock.patch.object(self.ctrl, "_supports_combined_health_jobs", return_value=combined):
                with mock.patch.object(master._DIRECT_OPENER, "open", return_value=io.BytesIO(b"bad json")):
                    self.assertFalse(source_unreachable(self.ctrl.check_node_health_and_jobs(node)[0]))
                refusal = urllib.error.URLError(WorkerTLSPinMismatch("peer changed"))
                with mock.patch.object(master._DIRECT_OPENER, "open", side_effect=refusal):
                    self.assertFalse(source_unreachable(self.ctrl.check_node_health_and_jobs(node)[0]))
        with mock.patch.object(self.ctrl, "_supports_combined_health_jobs", return_value=True):
            with mock.patch.object(master._DIRECT_OPENER, "open", side_effect=[_http_error(404), TimeoutError()]):
                self.assertFalse(source_unreachable(self.ctrl.check_node_health_and_jobs(node)[0]))
        with mock.patch.object(master._DIRECT_OPENER, "open", side_effect=TimeoutError()):
            self.assertTrue(source_unreachable(self.ctrl.check_node_health(node)))

    def test_http_reply_at_execution_cancels_a_previously_queued_move(self):
        self.place("web", "w1")
        self.poll()
        with mock.patch.object(self.fo, "_drain", side_effect=lambda planned: planned):
            self.assertIn(("redeploy", "web"), self.go_down("w1"))
        snaps = self.cluster.snapshots(self.ctrl.config)
        source = next(s for s in snaps if s.node.id == "w1")
        source.error, source.unreachable = "HTTP 503: busy", False
        self.ctrl.poll_health.side_effect = lambda *a, **k: snaps
        self.fo.run_queued()
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertFalse([c for c in self.cluster.calls if c[1] == "POST"])

    def test_health_alert_is_distinct_and_not_repeated_every_poll(self):
        node = self.ctrl.config.get_node("w1")
        snap = master.NodeSnapshot(node, online=False, unreachable=False, error="HTTP 503: busy")
        for _ in range(2):
            summary = self.ctrl._build_cluster_summary([snap], record_history=False)
            self.assertTrue(summary["nodes"][0]["health_unhealthy"])
        self.assertEqual(self.alerts.keys().count("node:w1:unhealthy"), 1)
        self.assertNotIn("node:w1:offline", self.alerts.keys())

    def _waiting(self):
        dep = self.place("db", "w1", {"docker-data/item": b"data"})
        self.poll()
        self.go_down("w1")
        self.cluster.online["w1"] = True
        self.poll(3)  # still within the configured recovery window
        self.assertIn("db", self.fo_state()["pending"])
        return dep

    def test_only_the_expected_running_deployment_resolves_and_retries(self):
        dep = self._waiting()
        svc = self.cluster.services["w1"]["db"]
        svc["status"] = "failed"
        self.poll(2)
        svc.update(status="running", deployment_id="different")
        self.poll(2)
        self.assertIn("db", self.fo_state()["pending"])
        self.assertNotIn("failover:db:resolved", self.alerts.keys())
        svc["deployment_id"] = dep
        self.poll(2)
        self.assertNotIn("db", self.fo_state()["pending"])
        self.assertEqual(self.alerts.keys().count("failover:db:resolved"), 1)
        self.assertFalse([c for c in self.cluster.calls if c[2] == "/services"])

    def test_missing_summary_queries_only_the_source_off_sampler_and_retries(self):
        self._waiting()
        snaps = self.cluster.snapshots(self.ctrl.config)
        next(s for s in snaps if s.node.id == "w1").health["managed_services"] = []
        with mock.patch.object(self.fo, "_drain", side_effect=lambda planned: planned):
            self.fo.tick(snaps)
        self.assertFalse([c for c in self.cluster.calls if c[2] == "/services"])
        with mock.patch.object(self.ctrl.apps, "list_deployed", side_effect=OSError("inventory unavailable")):
            self.fo.run_queued()
        self.assertIn("db", self.fo_state()["pending"])
        self.fo.tick(snaps)
        self.assertEqual([c[0] for c in self.cluster.calls if c[2] == "/services"], ["w1"])
        self.assertNotIn("db", self.fo_state()["pending"])

    def test_uncertain_destination_is_not_resolved_by_source_return(self):
        self._waiting()
        with self.fo.store().edit() as st:
            st["pending"]["db"]["uncertain_target"] = "w2"
        self.poll(2)
        self.assertIn("db", self.fo_state()["pending"])
        self.assertNotIn("failover:db:resolved", self.alerts.keys())

    def test_inventory_read_racing_a_new_outage_does_not_close_the_incident(self):
        dep = self._waiting()
        snaps = self.cluster.snapshots(self.ctrl.config)
        next(s for s in snaps if s.node.id == "w1").health["managed_services"] = []

        def delayed(**_kwargs):
            self.cluster.online["w1"] = False
            self.poll()
            return [{"node_id": "w1", "name": "db", "deployment_id": dep, "status": "running"}]

        with mock.patch.object(self.ctrl.apps, "list_deployed", side_effect=delayed):
            self.fo.tick(snaps)
        self.assertIn("db", self.fo_state()["pending"])
        self.assertNotIn("failover:db:resolved", self.alerts.keys())

    def test_failed_docker_inspection_blocks_both_inventory_paths(self):
        dep = self._waiting()
        sup = ServiceSupervisor(None, state_dir=self.root / "sup", load_persisted=False)
        sup._services["db"] = ManagedService(name="db", adapter="tier3_docker",
                                             manifest={"_deployment_id": dep}, status="running")
        sup._last_inspect_ok["db"] = False
        for limit in (32, 0):
            snaps = self.cluster.snapshots(self.ctrl.config)
            next(s for s in snaps if s.node.id == "w1").health = sup.health_snapshot(summary_limit=limit)
            self.cluster.services["w1"]["db"] = sup.list_services(refresh=False)[0]
            self.fo.tick(snaps)
            self.assertIn("db", self.fo_state()["pending"])
        sup._last_inspect_ok["db"] = True
        snaps = self.cluster.snapshots(self.ctrl.config)
        next(s for s in snaps if s.node.id == "w1").health = sup.health_snapshot()
        self.fo.tick(snaps)
        self.assertNotIn("db", self.fo_state()["pending"])
