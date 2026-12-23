"""A phone that did not answer its last poll first gets only a short TCP connect, not the full timeout."""

from __future__ import annotations

import io
import json
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from phonecluster import doctor, master
from phonecluster.config import ClusterConfig, NodeConfig, save_config


class _Reply(io.BytesIO):
    def __init__(self, payload: dict) -> None:
        super().__init__(json.dumps(payload).encode("utf-8"))


class QuickUnreachableTests(unittest.TestCase):
    def setUp(self) -> None:
        self.node = NodeConfig(id="p1", host="192.0.2.10", role="worker")
        self.ctrl = master.MasterController(ClusterConfig("q", "quick-test-token-0123456789abcdef", [self.node]))
        self.opener = mock.Mock()
        patcher = mock.patch.object(master, "_DIRECT_OPENER", self.opener)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.connects: list[tuple] = []
        self.connect_ok = False

        def connect(address, timeout=None, *_a, **_k):
            self.connects.append((address, timeout))
            if not self.connect_ok:
                raise socket.timeout("timed out")
            return mock.MagicMock()

        patcher2 = mock.patch.object(master.socket, "create_connection", side_effect=connect)
        patcher2.start()
        self.addCleanup(patcher2.stop)

    def offline(self) -> None:
        self.opener.open.side_effect = urllib.error.URLError(socket.timeout("timed out"))

    def online(self) -> None:
        self.opener.open.side_effect = None
        self.opener.open.return_value = _Reply({"node_id": "p1", "ready_for_jobs": True})

    def test_second_poll_of_an_offline_phone_uses_a_short_connect(self):
        self.offline()
        first = self.ctrl.check_node_health(self.node)
        self.assertFalse(first.online)
        self.assertEqual(self.opener.open.call_count, 1)
        self.assertEqual(self.opener.open.call_args.kwargs["timeout"], self.ctrl.config.health_timeout_sec)
        self.assertEqual(self.connects, [])  # a phone seen for the first time gets the full poll

        second = self.ctrl.check_node_health(self.node)
        self.assertFalse(second.online)
        self.assertEqual(second.error, "timed out")
        self.assertEqual(self.opener.open.call_count, 1)  # no full request this time
        self.assertEqual(self.connects, [(("192.0.2.10", self.node.worker_port), master.QUICK_CONNECT_SEC)])

    def test_a_full_length_poll_still_runs_every_30_seconds(self):
        self.offline()
        self.ctrl.check_node_health(self.node)
        self.ctrl.check_node_health(self.node)
        self.assertEqual(self.opener.open.call_count, 1)
        with self.ctrl._unreachable_lock:
            self.ctrl._unreachable["p1"] = time.monotonic() - master.UNREACHABLE_FULL_RECHECK_SEC - 1
        self.ctrl.check_node_health(self.node)
        self.assertEqual(self.opener.open.call_count, 2)

    def test_a_phone_that_accepts_the_connection_gets_the_normal_poll_and_is_online_again(self):
        self.offline()
        self.ctrl.check_node_health(self.node)
        self.connect_ok = True
        self.online()
        snap = self.ctrl.check_node_health(self.node)
        self.assertTrue(snap.online)
        self.assertEqual(self.opener.open.call_count, 2)
        self.assertEqual(self.ctrl._unreachable, {})
        self.connect_ok = False
        self.ctrl.check_node_health(self.node)  # online last time: full poll, no quick connect first
        self.assertEqual(len(self.connects), 1)

    def test_a_phone_answering_with_an_http_error_is_not_treated_as_off(self):
        self.opener.open.side_effect = urllib.error.HTTPError("https://p1/health", 401, "Unauthorized", {}, io.BytesIO(b"{}"))
        snap = self.ctrl.check_node_health(self.node)
        self.assertFalse(snap.online)
        self.assertEqual(self.ctrl._unreachable, {})

    def test_combined_health_and_jobs_poll_uses_the_quick_connect_too(self):
        host, port, _plane = self.ctrl.transport.control_endpoint(self.node)
        with self.ctrl._caps_lock:
            self.ctrl._combined_caps["p1"] = (host, port, True)
        self.offline()
        snap, jobs = self.ctrl.check_node_health_and_jobs(self.node)
        self.assertFalse(snap.online)
        self.assertEqual(self.opener.open.call_count, 1)
        snap, jobs = self.ctrl.check_node_health_and_jobs(self.node)
        self.assertFalse(snap.online)
        self.assertFalse(jobs["online"])
        self.assertEqual(self.opener.open.call_count, 1)
        self.assertEqual(len(self.connects), 1)

    def test_app_inventory_skips_a_phone_that_is_still_off(self):
        worker = mock.Mock(return_value=(200, {"services": [{"name": "web"}]}))
        self.ctrl.apps._worker_request = worker
        self.offline()
        self.ctrl.check_node_health(self.node)
        with self.assertRaises(OSError):
            self.ctrl.apps.list_deployed(node_ids=["p1"], require_complete=True)
        self.assertEqual(self.ctrl.apps.list_deployed(), [])  # fleet views stay best effort
        worker.assert_not_called()
        self.connect_ok = True  # it is back: the inventory asks it again
        self.assertEqual([s["name"] for s in self.ctrl.apps.list_deployed(node_ids=["p1"], require_complete=True)],
                         ["web"])
        worker.assert_called_once()

    def test_container_audit_does_not_wait_long_for_a_phone_that_is_off(self):
        worker = mock.Mock(return_value=(503, {"error": "timed out"}))
        self.ctrl.apps._worker_request = worker
        self.ctrl.apps.audit_containers()  # reachable as far as anyone knows
        self.offline()
        self.ctrl.check_node_health(self.node)
        self.assertFalse(self.ctrl.apps.audit_containers()["nodes"][0]["online"])
        self.connect_ok = True
        self.ctrl.apps.audit_containers()
        self.assertEqual([c.kwargs["timeout_sec"] for c in worker.call_args_list], [8.0, 1.0, 8.0])

    def test_doctor_checks_adb_and_the_release_while_it_polls_and_keeps_the_order(self):
        polling = threading.Event()

        def poll(_ctrl):
            polling.set()
            return []

        def during_poll(result):
            def check(*_a):
                self.assertTrue(polling.wait(20))
                return result
            return check

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cluster.json"
            save_config(self.ctrl.config, path)
            with (
                mock.patch.object(master.MasterController, "poll_health", poll),
                mock.patch.object(doctor, "_adb_enrollment_check", during_poll(doctor.CheckResult("Phones on ADB", "info", "x"))),
                mock.patch.object(doctor, "_release_check", during_poll(doctor.CheckResult("PhoneCluster Release", "ok", "y"))),
            ):
                names = [c["name"] for c in doctor.run_doctor(path)["checks"]]
        self.assertEqual(names[-1], "PhoneCluster Release")
        self.assertEqual(names.count("PhoneCluster Release"), 1)
        self.assertLess(names.index("Cluster Nodes"), names.index("Phones on ADB"))


if __name__ == "__main__":
    unittest.main()
