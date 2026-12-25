"""Many phones that fall silent at once: a health round stays short for the others."""

from __future__ import annotations

import threading
import unittest
from unittest import mock

from phonecluster import master
from phonecluster.config import ClusterConfig, NodeConfig
from phonecluster.master import JobSpec, MasterController, NodeSnapshot


class PollTests(unittest.TestCase):
    def setUp(self) -> None:
        self.nodes = [NodeConfig(id=f"p{i:02d}", host=f"192.0.2.{i + 1}") for i in range(40)]
        self.ctrl = MasterController(ClusterConfig("silent", "silent-test-token-0123456789abcdef", self.nodes))

    def poll(self, silent: int) -> tuple[list[NodeSnapshot], list[str], int]:
        """The first `silent` phones answer only after all others did. Returns snapshots, arrival order and most calls at once."""
        rest_answered = threading.Event()
        lock, now, most, left = threading.Lock(), [0], [0], [len(self.nodes) - silent]
        arrived: list[str] = []

        def check(node: NodeConfig) -> NodeSnapshot:
            with lock:
                now[0] += 1
                most[0] = max(most[0], now[0])
            quiet = int(node.id[1:]) < silent
            if quiet:
                self.assertTrue(rest_answered.wait(20), "the other phones were never asked")
            with lock:
                now[0] -= 1
                left[0] -= not quiet
                if not left[0]:
                    rest_answered.set()
            return NodeSnapshot(node, online=not quiet, unreachable=quiet)

        with mock.patch.object(self.ctrl, "check_node_health", check), mock.patch.object(master, "POLL_SPREAD_SEC", 0.05):
            snaps = self.ctrl.poll_health(on_snapshot=lambda s: arrived.append(s.node.id))
        return snaps, arrived, most[0]

    def test_silent_phones_do_not_hold_up_the_others(self) -> None:
        snaps, arrived, _most = self.poll(silent=20)  # more than are asked at a time
        self.assertEqual([s.node.id for s in snaps], [n.id for n in self.nodes])
        self.assertEqual([s.online for s in snaps], [False] * 20 + [True] * 20)
        self.assertEqual(sorted(arrived), [n.id for n in self.nodes])  # each one once

    def test_a_healthy_fleet_uses_no_extra_threads(self) -> None:
        _snaps, _arrived, most = self.poll(silent=0)
        self.assertLessEqual(most, master.POLL_THREADS)

    def test_only_the_named_phones_are_asked(self) -> None:
        asked: list[str] = []

        def check(node: NodeConfig) -> NodeSnapshot:
            asked.append(node.id)
            return NodeSnapshot(node, online=True)

        with mock.patch.object(self.ctrl, "check_node_health", check):
            self.assertEqual([s.node.id for s in self.ctrl.poll_health(node_ids=["p07", "p03", "nobody"])], ["p03", "p07"])
            self.assertEqual(sorted(asked), ["p03", "p07"])
            self.assertEqual(self.ctrl.poll_health(node_ids=[]), [])

    def test_settings_and_job_lists_reach_the_others_first_too(self) -> None:
        for ask_one, ask_all, rows in (
            ("push_config_to_node", self.ctrl.push_config_to_all, lambda r: r["results"]),
            ("push_thermal_to_node", self.ctrl.push_thermal_to_all, lambda r: r["results"]),
            ("get_node_jobs", self.ctrl.get_all_jobs, lambda r: r),
        ):
            rest, lock, left = threading.Event(), threading.Lock(), [20]

            def ask(node: NodeConfig, *_args: object, **_kw: object) -> dict[str, object]:
                quiet = int(node.id[1:]) < 20  # more than are asked at a time, and first in the list
                if quiet:
                    self.assertTrue(rest.wait(20), "the other phones were never asked")
                with lock:
                    left[0] -= not quiet
                    if not left[0]:
                        rest.set()
                return {"node_id": node.id, "ok": not quiet, "persisted": not quiet}

            with self.subTest(ask_one), mock.patch.object(self.ctrl, ask_one, ask), \
                    mock.patch.object(master, "POLL_SPREAD_SEC", 0.05):
                result = ask_all()
                self.assertEqual([r["node_id"] for r in rows(result)], [n.id for n in self.nodes])
                self.assertEqual([r["ok"] for r in rows(result)], [False] * 20 + [True] * 20)
                if isinstance(result, dict):
                    self.assertEqual((result["ok_count"], result["total"]), (20, 40))

    def test_an_error_in_a_check_is_raised_not_swallowed(self) -> None:
        for error in (RuntimeError("bug"), TimeoutError("bug")):
            with self.subTest(error), mock.patch.object(self.ctrl, "check_node_health", side_effect=error):
                with self.assertRaises(type(error)):
                    self.ctrl.poll_health()

    def test_a_command_for_all_phones_runs_on_all_at_the_same_time(self) -> None:
        together = threading.Barrier(len(self.nodes), timeout=20)  # breaks when some have to wait for others

        def run(_node: NodeConfig, spec: JobSpec) -> tuple[str, dict[str, object]]:
            together.wait()
            return "ok", {"job_id": spec.job_id, "returncode": 0}

        snaps = [NodeSnapshot(n, online=True, health={"ready_for_jobs": True}) for n in self.nodes]
        with mock.patch.object(self.ctrl, "poll_health", return_value=snaps), \
                mock.patch.object(self.ctrl, "exec_on_node", run):
            outcomes = self.ctrl.run_single(JobSpec(index=0, job_id="j", command="true"), target="all")
        self.assertEqual([o.node_id for o in outcomes], [n.id for n in self.nodes])
        self.assertTrue(all(o.ok for o in outcomes))


if __name__ == "__main__":
    unittest.main()
