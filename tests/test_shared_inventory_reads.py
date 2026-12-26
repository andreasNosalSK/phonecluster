"""Simultaneous views of one phone share one in-flight /services read. Failures are never cached."""

from __future__ import annotations

import threading
import time
import unittest
from unittest import mock

from phonecluster import master
from phonecluster.apps import SharedReads
from phonecluster.config import ClusterConfig, NodeConfig


def _wait_until(test: unittest.TestCase, check, what: str) -> None:
    deadline = time.monotonic() + 20.0
    while not check():
        if time.monotonic() > deadline:
            test.fail(f"timed out waiting for {what}")
        time.sleep(0.005)


class SharedInventoryReadTests(unittest.TestCase):
    def setUp(self) -> None:
        nodes = [NodeConfig(id=f"phone-{i}", host=f"192.0.2.{i}", role="worker") for i in range(1, 6)]
        self.ctrl = master.MasterController(ClusterConfig("inv", "inventory-test-token-0123456789abcdef", nodes))
        self.release = threading.Event()
        self.addCleanup(self.release.set)
        self.calls: list[str] = []
        self.reply: tuple[int, dict] = (200, {"services": [{"name": "web", "status": "running"}]})

        def slow_worker(node, method, path, **_kw):
            self.calls.append(node.id)
            self.release.wait(5)
            return self.reply

        self.ctrl.apps._worker_request = slow_worker

    def view(self, count: int) -> tuple[list[threading.Thread], list, list]:
        results: list = [None] * count
        errors: list = [None] * count

        def one(i: int) -> None:
            try:
                results[i] = self.ctrl.apps.list_deployed(node_ids=["phone-4"], require_complete=True)
            except Exception as exc:  # recorded for the assertions
                errors[i] = exc

        threads = [threading.Thread(target=one, args=(i,), daemon=True) for i in range(count)]
        for t in threads:
            t.start()
        return threads, results, errors

    def finish(self, threads: list[threading.Thread]) -> None:
        self.release.set()
        for t in threads:
            t.join(20.0)
            self.assertFalse(t.is_alive())

    def test_ten_simultaneous_views_make_one_request(self):
        threads, results, errors = self.view(10)
        _wait_until(self, lambda: self.ctrl.apps.inventory_reads.waiting() == 9, "nine waiting viewers")
        self.finish(threads)
        self.assertEqual(self.calls, ["phone-4"])
        self.assertEqual(errors, [None] * 10)
        for rows in results:
            self.assertEqual([(r["name"], r["node_id"]) for r in rows], [("web", "phone-4")])
        self.assertEqual(len({id(rows[0]) for rows in results}), 10)  # every viewer gets its own rows

    def test_a_failed_read_is_shared_but_never_cached_as_empty(self):
        self.reply = (503, {"error": "worker unreachable"})
        threads, results, errors = self.view(4)
        _wait_until(self, lambda: self.ctrl.apps.inventory_reads.waiting() == 3, "three waiting viewers")
        self.finish(threads)
        self.assertEqual(self.calls, ["phone-4"])
        self.assertEqual(results, [None] * 4)
        self.assertTrue(all(isinstance(e, OSError) for e in errors), errors)
        # The next view asks the phone again.
        self.reply = (200, {"services": []})
        self.assertEqual(self.ctrl.apps.list_deployed(node_ids=["phone-4"], require_complete=True), [])
        self.assertEqual(self.calls, ["phone-4", "phone-4"])
        # A fleet view still treats one failed phone as best effort, and asks it every time.
        self.reply = (503, {"error": "worker unreachable"})
        self.assertEqual(self.ctrl.apps.list_deployed(node_ids=["phone-4"]), [])
        self.assertEqual(len(self.calls), 3)

    def test_sequential_views_are_not_cached(self):
        self.release.set()
        self.ctrl.apps.list_deployed(node_ids=["phone-4"], require_complete=True)
        self.ctrl.apps.list_deployed(node_ids=["phone-4"], require_complete=True)
        self.assertEqual(self.calls, ["phone-4", "phone-4"])

    def test_viewers_after_a_change_start_a_new_read(self):
        first, _r, _e = self.view(1)
        _wait_until(self, lambda: len(self.calls) == 1, "the first read")
        self.ctrl.apps.invalidate_inventory()  # what deploy, action, move and config reload do
        second, _r2, _e2 = self.view(1)
        _wait_until(self, lambda: len(self.calls) == 2, "a second read")
        self.finish(first + second)
        self.assertEqual(self.calls, ["phone-4", "phone-4"])

    def test_app_operations_invalidate_before_and_after(self):
        with mock.patch.object(self.ctrl.apps.inventory_reads, "invalidate") as invalidate:
            with self.ctrl.apps._app_operation("web", None):
                self.assertEqual(invalidate.call_count, 1)
        self.assertEqual(invalidate.call_count, 2)

    def test_different_phones_do_not_share(self):
        self.release.set()
        self.ctrl.apps.list_deployed(node_ids=["phone-1"], require_complete=True)
        self.ctrl.apps.list_deployed(node_ids=["phone-2"], require_complete=True)
        self.assertEqual(self.calls, ["phone-1", "phone-2"])


class SharedReadsTests(unittest.TestCase):
    def test_waiting_for_someone_elses_read_is_bounded(self):
        reads = SharedReads()
        gate = threading.Event()
        leader = threading.Thread(target=reads.run, args=(("k",), lambda: gate.wait(60)), kwargs={"wait_sec": 60},
                                  daemon=True)
        leader.start()
        _wait_until(self, lambda: bool(reads._calls), "the leader's read")
        started = time.monotonic()
        with self.assertRaisesRegex(OSError, "Timed out"):
            reads.run(("k",), lambda: None, wait_sec=0.05)
        self.assertLess(time.monotonic() - started, 15)
        gate.set()
        leader.join(20.0)
        self.assertEqual(reads.waiting(), 0)

    def test_leader_keeps_its_own_exception(self):
        reads = SharedReads()
        with self.assertRaises(KeyError):
            reads.run(("k",), lambda: {}["missing"], wait_sec=1)
        self.assertEqual(reads.run(("k",), lambda: 7, wait_sec=1), 7)


if __name__ == "__main__":
    unittest.main()
