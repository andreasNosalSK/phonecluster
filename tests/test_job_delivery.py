"""Delivery and journaling regressions for interrupted worker connections."""

import contextlib
import io
import json
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from phonecluster import cli
from phonecluster.config import ClusterConfig, NodeConfig
from phonecluster.master import JobOutcome, JobSpec, MasterController, NodeSnapshot
from phonecluster.routing import classify_workload, select_snapshots_for_target


class TestJobDelivery(unittest.TestCase):
    def setUp(self):
        self.nodes = [
            NodeConfig(id="node0", host="127.0.0.1", role="master", max_concurrency=1),
            NodeConfig(id="node1", host="127.0.0.2", role="worker", max_concurrency=1),
        ]
        config = ClusterConfig(cluster_name="delivery", auth_token="test-token-0123456789", nodes=self.nodes)
        self.controller = MasterController(config)
        snapshots = [
            NodeSnapshot(node, online=True, health={"ready_for_jobs": True, "tier": 1})
            for node in self.nodes
        ]
        self.poll = self.enter_patch(mock.patch.object(self.controller, "poll_health", return_value=snapshots))
        self.job = JobSpec(index=0, job_id="result-test", command="echo done")

    def enter_patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def submit(self, mode, **kwargs):
        if mode == "run":
            return self.controller.run_single(self.job, target="best", **kwargs)[0]
        return self.controller.map_jobs([self.job], target="best", wait_for_ready_sec=0, **kwargs)[0]

    def success(self):
        return io.BytesIO(json.dumps({"job_id": self.job.job_id, "returncode": 0}).encode())

    @staticmethod
    def busy():
        return urllib.error.HTTPError("http://worker/exec", 503, "Busy", {}, io.BytesIO(b'{"error":"node_busy"}'))

    def test_lost_result_stops_dispatch_and_reports_job_identity(self):
        for mode in ("run", "map"):
            with self.subTest(mode=mode), mock.patch(
                "phonecluster.master._DIRECT_OPENER.open", side_effect=ConnectionResetError("lost response")
            ) as dispatch:
                result = self.submit(mode)
                dispatch.assert_called_once()
                self.assertTrue(result.to_dict()["outcome_unknown"])
                self.assertEqual(result.unconfirmed_nodes, [result.node_id])
                self.assertIn(self.job.job_id, result.error)
                self.assertFalse(result.ok)

    def test_map_only_checks_one_blocked_run_when_spare_capacity_is_unusable(self):
        primary, spare = self.poll.return_value
        primary.health.update(tier=3, tools={"docker": True}, docker_socket_accessible=True)
        jobs = [JobSpec(index=i, job_id=f"job-{i}", command="docker ps") for i in range(200)]
        for scenario in ("offline", "overheated", "incompatible"):
            spare.online = scenario != "offline"
            spare.health.update(
                ready_for_jobs=(scenario != "overheated"),
                not_ready_reasons=["overheated"] if scenario == "overheated" else [],
            )
            with self.subTest(scenario=scenario), mock.patch.object(
                self.controller, "exec_on_node", return_value=("ok", {"returncode": 0})
            ) as execute, mock.patch("phonecluster.master.classify_workload", wraps=classify_workload) as classify, mock.patch(
                "phonecluster.master.select_snapshots_for_target", wraps=select_snapshots_for_target
            ) as select:
                results = self.controller.map_jobs(jobs, wait_for_ready_sec=0, health_refresh_sec=60)
                self.assertEqual([r.job_id for r in results], [j.job_id for j in jobs])
                self.assertTrue(all(r.ok and r.node_id == "node0" for r in results))
                self.assertEqual(execute.call_count, len(jobs))
                self.assertLessEqual(classify.call_count, len(jobs))
                self.assertLessEqual(select.call_count, (2 if spare.online else 1) * len(jobs))

    def test_map_alternating_routes_and_repeated_user_indices(self):
        primary, spare = self.poll.return_value
        primary.health.update(tier=3, tools={"docker": True}, docker_socket_accessible=True)
        spare.online = True
        spare.health.update(tier=1, ready_for_jobs=True, tools={})
        # Alternating strict Docker & strict Debian service jobs cannot use Tier 1 spare;
        # per-pass blocked cache must prevent quadratic selection rescans.
        jobs = [
            JobSpec(index=i // 4, job_id=f"alt-{i}", command=("docker ps" if i % 2 == 0 else "apt list"))
            for i in range(60)
        ]
        callbacks = []
        with mock.patch.object(
            self.controller, "exec_on_node", return_value=("ok", {"returncode": 0})
        ) as execute, mock.patch("phonecluster.master.classify_workload", wraps=classify_workload) as classify, mock.patch(
            "phonecluster.master.select_snapshots_for_target", wraps=select_snapshots_for_target
        ) as select:
            results = self.controller.map_jobs(
                jobs, wait_for_ready_sec=0, health_refresh_sec=60,
                on_result=lambda item, *_: callbacks.append(item.job_id),
            )
        self.assertEqual(execute.call_count, len(jobs))
        self.assertEqual(classify.call_count, len(jobs))
        self.assertLessEqual(select.call_count, 3 * len(jobs))
        self.assertEqual([r.job_id for r in results], [j.job_id for j in jobs])
        self.assertEqual([r.index for r in results], [j.index for j in jobs])
        self.assertCountEqual(callbacks, [j.job_id for j in jobs])

    def test_map_respects_preoccupied_slot_all_offline_timeout_and_midbatch_health_change(self):
        primary, spare = self.poll.return_value
        # 1. Preoccupied slot (external active_jobs=1 fills node0's single slot -> spills to node1)
        primary.health.update(active_jobs=1, ready_for_jobs=True)
        spare.health.update(active_jobs=0, ready_for_jobs=True)
        jobs = [JobSpec(index=0, job_id="j0", command="echo ok")]
        with mock.patch.object(self.controller, "exec_on_node", return_value=("ok", {"returncode": 0})):
            res = self.controller.map_jobs(jobs, wait_for_ready_sec=0)
        self.assertTrue(res[0].ok)
        self.assertEqual(res[0].node_id, "node1")

        # 2. All offline + wait_for_ready_sec timeout expires cleanly with one callback per job
        primary.online = False
        spare.online = False
        seen = []
        with mock.patch.object(self.controller, "exec_on_node") as execute:
            res_off = self.controller.map_jobs(
                [JobSpec(index=0, job_id="off-0", command="echo a"), JobSpec(index=0, job_id="off-1", command="echo b")],
                wait_for_ready_sec=0.05,
                on_result=lambda item, *_: seen.append(item.job_id),
            )
        execute.assert_not_called()
        self.assertEqual([r.ok for r in res_off], [False, False])
        self.assertEqual(seen, ["off-0", "off-1"])
        self.assertTrue(all("waited" in r.error for r in res_off))

        # 3. Health changes mid-batch: node1 cools down and comes online on subsequent poll
        primary.online = True
        primary.health.update(active_jobs=0, ready_for_jobs=False, not_ready_reasons=["overheated"])
        spare.online = False
        poll_calls = {"n": 0}

        def dynamic_health(**_kwargs):
            poll_calls["n"] += 1
            if poll_calls["n"] >= 2:
                spare.online = True
                spare.health.update(ready_for_jobs=True, not_ready_reasons=[])
            return [primary, spare]

        self.poll.side_effect = dynamic_health
        with mock.patch.object(self.controller, "exec_on_node", return_value=("ok", {"returncode": 0})):
            res_mid = self.controller.map_jobs(
                [JobSpec(index=0, job_id="cool-0", command="echo cool")],
                wait_for_ready_sec=1.0,
            )
        self.assertTrue(res_mid[0].ok)
        self.assertEqual(res_mid[0].node_id, "node1")
        self.assertGreaterEqual(poll_calls["n"], 2)

    def test_map_blocked_run_does_not_hide_later_work_or_reorder_results(self):
        self.poll.return_value[0].health.update(tier=3, tools={"docker": True}, docker_socket_accessible=True)
        jobs = [JobSpec(index=i, job_id=f"job-{i}", command="docker ps") for i in range(4)]
        jobs.append(JobSpec(index=4, job_id="other", command="echo ok"))
        other_started = threading.Event()

        def execute(node, spec):
            if spec.job_id == "job-0":
                self.assertTrue(other_started.wait(timeout=20.0), "compute work was starved")
            elif spec.job_id == "other":
                other_started.set()
            return "ok", {"returncode": 0}

        seen = []
        with mock.patch.object(self.controller, "exec_on_node", side_effect=execute):
            results = self.controller.map_jobs(
                jobs, wait_for_ready_sec=0, on_result=lambda item, *_: seen.append(item.job_id)
            )
        self.assertCountEqual(seen, [j.job_id for j in jobs])
        self.assertEqual([r.job_id for r in results], [j.job_id for j in jobs])
        self.assertEqual([r.node_id for r in results], ["node0"] * 4 + ["node1"])

    def test_map_defers_unready_jobs_without_losing_force_or_reason(self):
        for snap in self.poll.return_value:
            snap.health.update(ready_for_jobs=False, not_ready_reasons=["overheated"])
        jobs = [JobSpec(index=i, job_id=f"job-{i}", command="echo ok", force=i == 2) for i in range(4)]
        with mock.patch.object(self.controller, "exec_on_node", return_value=("ok", {"returncode": 0})) as execute:
            results = self.controller.map_jobs(jobs, target="best", wait_for_ready_sec=0)
        execute.assert_called_once()
        self.assertEqual([r.ok for r in results], [False, False, True, False])
        self.assertTrue(all("0 ready" in r.routing_reason for r in results if not r.ok))

    def test_map_retry_exclusions_are_private_to_one_job(self):
        jobs = [JobSpec(index=i, job_id=f"job-{i}", command="echo x") for i in range(2)]
        attempts = []

        def execute(node, spec):
            attempts.append((spec.job_id, node.id))
            if len(attempts) == 1:
                return "retryable", {"error": "busy"}
            return "ok", {"returncode": 0}

        # A retry should avoid node0, while the rest of the run still prefers node0.
        self.poll.return_value[1].health.update(tier=2)
        self.poll.return_value[1].online = False

        def health(**_kwargs):
            snapshots = self.poll.return_value
            snapshots[1].online = bool(attempts)
            return snapshots

        self.poll.side_effect = health
        with mock.patch.object(self.controller, "exec_on_node", side_effect=execute):
            results = self.controller.map_jobs(jobs, retries=1, wait_for_ready_sec=0)
        self.assertTrue(all(r.ok for r in results))
        self.assertEqual([r.attempts for r in results], [2, 1])
        self.assertEqual([r.node_id for r in results], ["node1", "node0"])

    def test_worker_rejection_retries_and_explicit_replay_records_uncertainty(self):
        for mode in ("run", "map"):
            for retry_unknown in (False, True):
                with self.subTest(mode=mode, retry_unknown=retry_unknown), mock.patch(
                    "phonecluster.master._DIRECT_OPENER.open",
                    side_effect=[TimeoutError("result lost") if retry_unknown else self.busy(), self.success()],
                ) as dispatch:
                    result = self.submit(mode, retry_unknown=retry_unknown)
                    self.assertTrue(result.ok, result.error)
                    self.assertFalse(result.outcome_unknown)
                    self.assertEqual(result.attempts, 2)
                    self.assertEqual(dispatch.call_count, 2)
                    hosts = [call.args[0].host for call in dispatch.call_args_list]
                    self.assertNotEqual(*hosts)
                    self.assertEqual(len(result.unconfirmed_nodes), int(retry_unknown))

    def test_invalid_result_and_non_worker_503_are_ambiguous(self):
        for response in (
            io.BytesIO(b"truncated"),
            io.BytesIO(b'{"job_id":"different","returncode":0}'),
            urllib.error.HTTPError("http://worker/exec", 503, "Unavailable", {}, io.BytesIO(b"unavailable")),
        ):
            with self.subTest(response=response), mock.patch(
                "phonecluster.master._DIRECT_OPENER.open", side_effect=[response]
            ) as dispatch:
                result = self.submit("run")
                self.assertTrue(result.outcome_unknown)
                dispatch.assert_called_once()

    def test_unknown_survives_replay_when_workers_are_unavailable(self):
        self.poll.side_effect = [self.poll.return_value, []]
        with mock.patch("phonecluster.master._DIRECT_OPENER.open", side_effect=TimeoutError("lost")):
            result = self.submit("map", retry_unknown=True)
        self.assertTrue(result.outcome_unknown)
        self.assertEqual(len(result.unconfirmed_nodes), 1)
        self.assertEqual(result.attempts, 1)

    def test_cli_map_flushes_each_completion_before_interruption(self):
        with tempfile.TemporaryDirectory() as tempdir:
            output = Path(tempdir) / "nested" / "result.jsonl"

            def interrupted_map(jobs, *, on_result, retry_unknown, **kwargs):
                self.assertTrue(retry_unknown)
                completed = jobs[1]
                on_result(JobOutcome(completed.index, completed.job_id, completed.label, "node1", 0, 0.1), 1, 2)
                records = output.read_text().splitlines()
                self.assertEqual(len(records), 1)
                self.assertEqual(json.loads(records[0])["index"], 1)
                raise KeyboardInterrupt

            with mock.patch.object(cli, "load_config", return_value=self.controller.config), mock.patch.object(
                cli.MasterController, "map_jobs", side_effect=interrupted_map
            ), contextlib.redirect_stderr(io.StringIO()):
                status = cli.main(["map", "--retry-unknown", "--quiet", "--output-jsonl", str(output), "--repeat", "2", "echo"])
            self.assertEqual(status, 130)
            self.assertEqual(len(output.read_text().splitlines()), 1)

    def test_cli_map_preserves_existing_output_before_dispatch(self):
        with tempfile.TemporaryDirectory() as tempdir:
            output = Path(tempdir) / "results.jsonl"
            output.write_text("previous batch\n", encoding="utf-8")
            with mock.patch.object(cli, "load_config", return_value=self.controller.config), mock.patch.object(
                cli.MasterController, "map_jobs"
            ) as run, contextlib.redirect_stderr(io.StringIO()):
                status = cli.main(["map", "--target", "tier:99", "--output-jsonl", str(output), "--repeat", "1", "echo"])
            self.assertEqual(status, 2)
            run.assert_not_called()
            self.assertEqual(output.read_text(encoding="utf-8"), "previous batch\n")
