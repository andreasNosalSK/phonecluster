"""A phone that is off or slow holds up only itself, not the jobs for the other phones."""

from __future__ import annotations

import threading
import time
import unittest
from unittest import mock

from phonecluster import master
from phonecluster.config import ClusterConfig, NodeConfig
from phonecluster.master import JobSpec, MasterController, NodeSnapshot

HOLD_SEC = 20.0  # far longer than any wait these tests expect; a hang ends in a failure, not a stuck run


class DispatchStallTests(unittest.TestCase):
    def setUp(self) -> None:
        self.nodes = [NodeConfig(id=f"p{i}", host=f"192.0.2.{i + 1}", max_concurrency=1) for i in range(3)]
        self.ctrl = MasterController(ClusterConfig("stall", "stall-test-token-0123456789abcdef", self.nodes))
        self.health = {n.id: {"ready_for_jobs": True, "tier": 1} for n in self.nodes}
        self.release = threading.Event()  # lets a held health check finish
        self.addCleanup(self.release.set)
        self.held: set[str] = set()
        self.off: set[str] = set()
        self.checks: list[str] = []
        self.sent: list[tuple[str, str]] = []
        self.patch(self.ctrl, "check_node_health", self.check)
        self.patch(self.ctrl, "exec_on_node", self.execute)
        self.patch(master, "DISPATCH_GRACE_SEC", 0.01)

    def patch(self, obj, name, value) -> None:
        patcher = mock.patch.object(obj, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def check(self, node):
        self.checks.append(node.id)
        if node.id in self.held:
            self.release.wait(HOLD_SEC)
        if node.id in self.off:
            return NodeSnapshot(node, online=False, error="timed out", unreachable=True)
        return NodeSnapshot(node, online=True, health=dict(self.health[node.id]))

    def execute(self, node, spec):
        self.sent.append((node.id, spec.job_id))
        return "ok", {"job_id": spec.job_id, "returncode": 0}

    def note_off(self, node_id: str) -> None:
        self.off.add(node_id)
        self.held.add(node_id)
        self.ctrl._note_reachability(node_id, False)

    def job(self, i: int = 0) -> JobSpec:
        return JobSpec(index=i, job_id=f"j{i}", command="echo ok")

    def test_single_job_does_not_wait_for_a_phone_that_was_off(self):
        self.note_off("p2")
        out = self.ctrl.run_single(self.job(), target="best")[0]
        self.assertTrue(out.ok)
        self.assertFalse(self.release.is_set())
        self.assertIn("p2", self.checks)  # still checked, only not waited for

    def test_phone_that_accepts_the_connection_again_is_waited_for(self):
        self.ctrl._note_reachability("p2", False)

        def check(node):
            if node.id == "p2":
                self.ctrl._note_reachability("p2", True)  # what a successful connect does
                time.sleep(0.1)  # longer than the grace period
            return NodeSnapshot(node, online=True, health=dict(self.health[node.id]))

        with mock.patch.object(self.ctrl, "check_node_health", check), mock.patch.object(master, "DISPATCH_GRACE_SEC", 0.05):
            snaps, gave_up = self.ctrl._poll_for_dispatch()
        self.assertFalse(gave_up)
        self.assertEqual([(s.node.id, s.online) for s in snaps], [("p0", True), ("p1", True), ("p2", True)])

    def test_only_an_off_phone_can_take_the_job_so_it_is_checked_in_full(self):
        self.health["p2"]["tier"] = 3
        self.note_off("p2")
        self.off.clear()  # it is back, but answers only after the grace period
        threading.Timer(0.2, self.release.set).start()
        out = self.ctrl.run_single(self.job(), target="tier:3")[0]
        self.assertTrue(out.ok, out.error)
        self.assertEqual(out.node_id, "p2")

    def test_broadcast_and_pinned_jobs_wait_for_the_phone_they_go_to(self):
        for target in ("all", "p2"):
            with self.subTest(target=target):
                self.release.clear()
                self.note_off("p2")
                self.off.clear()
                threading.Timer(0.1, self.release.set).start()
                outs = self.ctrl.run_single(self.job(), target=target)
                self.assertIn("p2", [o.node_id for o in outs])
                self.assertTrue(self.release.is_set())

    def test_slow_phone_does_not_stop_a_batch_and_gets_no_job_before_it_answers(self):
        started = threading.Event()

        def execute(node, spec):
            if spec.job_id == "j0":
                self.held.add("p2")
                started.set()
            # p2 may only have been used before its health check was held up
            self.sent.append((node.id, spec.job_id))
            time.sleep(0.01)
            return "ok", {"job_id": spec.job_id, "returncode": 0}

        with mock.patch.object(self.ctrl, "exec_on_node", execute):
            outs = self.ctrl.map_jobs([self.job(i) for i in range(60)], target="best", health_refresh_sec=0.05)
        self.assertTrue(all(o.ok for o in outs))
        self.assertTrue(started.is_set())
        self.assertFalse(self.release.is_set())  # the batch ended while p2 still had not answered
        late = [node for node, _job in self.sent[-20:]]
        self.assertNotIn("p2", late)
        self.assertEqual(set(late), {"p0", "p1"})

    def test_phone_that_turns_hot_during_a_batch_gets_no_more_jobs(self):
        hot_seen = threading.Event()

        def check(node):
            if node.id == "p0" and len(self.sent) >= 6:
                hot_seen.set()
                return NodeSnapshot(node, online=True, health={
                    "ready_for_jobs": False, "overheated": True, "not_ready_reasons": ["overheated"], "tier": 1})
            return NodeSnapshot(node, online=True, health=dict(self.health[node.id]))

        after_hot: list[str] = []

        def execute(node, spec):
            was_hot = hot_seen.is_set()
            self.sent.append((node.id, spec.job_id))
            time.sleep(0.01)
            if was_hot:
                after_hot.append(node.id)
            return "ok", {"job_id": spec.job_id, "returncode": 0}

        with mock.patch.object(self.ctrl, "check_node_health", check), mock.patch.object(self.ctrl, "exec_on_node", execute):
            outs = self.ctrl.map_jobs([self.job(i) for i in range(80)], target="best", health_refresh_sec=0.05)
        self.assertTrue(all(o.ok for o in outs))
        self.assertTrue(after_hot)
        # One job may have been handed out just before the check that found the phone hot.
        self.assertLessEqual(after_hot.count("p0"), 1)

    def test_phone_that_rejected_a_job_is_asked_again_before_the_next_one(self):
        events: list[str] = []
        rejected = threading.Event()

        def check(node):
            if node.id == "p0":
                time.sleep(0.05)  # a job sent without waiting for this answer would come first
                events.append("check")
            return NodeSnapshot(node, online=node.id == "p0", health=dict(self.health[node.id]))

        def execute(node, spec):
            events.append("exec")
            if not rejected.is_set():
                rejected.set()
                return "retryable", {"error": "node_not_ready"}
            return "ok", {"job_id": spec.job_id, "returncode": 0}

        with mock.patch.object(self.ctrl, "check_node_health", check), mock.patch.object(self.ctrl, "exec_on_node", execute):
            outs = self.ctrl.map_jobs([self.job(0), self.job(1)], target="best", health_refresh_sec=60)
        self.assertTrue(all(o.ok for o in outs))
        self.assertEqual(events, ["check", "exec", "check", "exec", "exec"])

    def test_no_polling_when_every_job_is_already_running(self):
        def execute(node, spec):
            time.sleep(0.3)
            return "ok", {"job_id": spec.job_id, "returncode": 0}

        with mock.patch.object(self.ctrl, "exec_on_node", execute):
            outs = self.ctrl.map_jobs([self.job(0)], target="best", health_refresh_sec=0.02)
        self.assertTrue(outs[0].ok)
        self.assertEqual(sorted(self.checks), ["p0", "p1", "p2"])

    def test_error_in_a_background_refresh_reaches_the_caller(self):
        first = self.ctrl.poll_health()
        with mock.patch.object(self.ctrl, "poll_health", side_effect=[first, RuntimeError("broken poll")]), \
                mock.patch.object(self.ctrl, "exec_on_node", side_effect=lambda n, s: (time.sleep(0.02), ("ok", {"job_id": s.job_id, "returncode": 0}))[1]):
            with self.assertRaisesRegex(RuntimeError, "broken poll"):
                self.ctrl.map_jobs([self.job(i) for i in range(200)], target="best", health_refresh_sec=0.01)


class PinnedToAnOffPhoneTests(unittest.TestCase):
    def setUp(self) -> None:
        self.node = NodeConfig(id="p1", host="192.0.2.10", role="worker")
        self.ctrl = MasterController(ClusterConfig("off", "stall-test-token-0123456789abcdef", [self.node]))
        self.opener = mock.Mock()
        patcher = mock.patch.object(master, "_DIRECT_OPENER", self.opener)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.spec = JobSpec(index=0, job_id="pinned", command="true")

    def test_job_is_reported_as_not_sent(self):
        self.ctrl._note_reachability("p1", False)
        with mock.patch.object(master.socket, "create_connection", side_effect=TimeoutError("timed out")) as connect:
            kind, data = self.ctrl.exec_on_node(self.node, self.spec)
        self.assertEqual(kind, "retryable")  # not "unknown": nothing reached the phone
        self.assertIn("was not sent", data["error"])
        self.opener.open.assert_not_called()
        self.assertEqual(connect.call_args.kwargs["timeout"], self.ctrl.config.health_timeout_sec)

    def test_phone_that_accepts_the_connection_gets_the_job(self):
        self.ctrl._note_reachability("p1", False)
        self.opener.open.side_effect = ConnectionResetError("lost")
        with mock.patch.object(master.socket, "create_connection", return_value=mock.MagicMock()):
            kind, _data = self.ctrl.exec_on_node(self.node, self.spec)
        self.opener.open.assert_called_once()
        self.assertEqual(kind, "unknown")

    def test_phone_that_answered_its_last_poll_gets_no_extra_connection(self):
        self.opener.open.side_effect = ConnectionResetError("lost")
        with mock.patch.object(master.socket, "create_connection") as connect:
            self.ctrl.exec_on_node(self.node, self.spec)
        connect.assert_not_called()

    def test_only_one_caller_does_the_due_full_length_poll(self):
        self.ctrl._unreachable["p1"] = time.monotonic() - master.UNREACHABLE_FULL_RECHECK_SEC - 1
        with mock.patch.object(master.socket, "create_connection", side_effect=TimeoutError("timed out")) as connect:
            self.assertEqual(self.ctrl._quick_unreachable(self.node, "192.0.2.10", 8765), "")
            connect.assert_not_called()
            self.assertEqual(self.ctrl._quick_unreachable(self.node, "192.0.2.10", 8765), "timed out")


if __name__ == "__main__":
    unittest.main()
