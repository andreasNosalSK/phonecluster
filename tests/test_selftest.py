"""`pc selftest`: the step runner against fake workers, plus the echo app and the ingress relay probe."""

from __future__ import annotations

import contextlib
import io
import json
import threading
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from phonecluster import __version__, cli
from phonecluster.selftest import (
    FAIL,
    PASS,
    SKIP,
    STEP_APP,
    STEP_BACKUP,
    STEP_CLEANUP,
    STEP_JOB,
    STEP_NODES,
    STEP_RESTART,
    TEST_APP_NAME,
    ClusterOps,
    DeployResult,
    Health,
    SelfTest,
    build_test_profile,
    fetch_through_relay,
    format_result,
    format_summary,
)

REPO = Path(__file__).resolve().parents[1]
MUTATING = {"deploy_test_app", "remove_test_app", "run_job", "restart_worker"}


@dataclass
class FakeWorker:
    id: str
    role: str = "worker"
    mode: str = "tls"
    online: bool = True
    error: str = ""
    version: str = __version__
    deploy_error: str = ""
    answers: bool = True
    remove_error: str = ""
    job_ok: bool = True
    leftover: bool = False
    backup_ok: bool = True
    restart_ok: bool = True
    comes_back: bool = True
    services_resume: bool = True
    starting_polls: int = 0  # so many health answers after a restart say that the apps still start
    instance: str = "a1"
    app_running: bool = False
    services: list[str] = field(default_factory=lambda: ["homeassistant"])

    @property
    def host(self) -> str:
        return f"10.0.0.{abs(hash(self.id)) % 200 + 2}"


class FakeOps:
    def __init__(self, *workers: FakeWorker, master_backup_ok: bool = True, raise_on_fetch: BaseException | None = None):
        self.workers = {w.id: w for w in workers}
        self.calls: list[tuple[str, str]] = []
        self.master_backup_ok = master_backup_ok
        self.raise_on_fetch = raise_on_fetch
        self.lock = threading.Lock()

    def _call(self, name: str, node: Any = None) -> FakeWorker | None:
        with self.lock:
            self.calls.append((name, getattr(node, "id", "")))
        return self.workers.get(getattr(node, "id", ""))

    def called(self, name: str) -> list[str]:
        return [nid for n, nid in self.calls if n == name]

    def nodes(self):
        return list(self.workers.values())

    def local_version(self):
        return __version__

    def transport_mode(self, node):
        return self._call("transport_mode", node).mode

    def health(self, node):
        w = self._call("health", node)
        if not w.online:
            return Health(False, error=w.error or "timed out")
        svcs = [{"name": s, "status": "running"} for s in w.services]
        if w.starting_polls and w.instance == "b2":  # restarted, and its apps take a while
            w.starting_polls -= 1
            svcs = [{"name": s, "status": "restarting", "starting": True} for s in w.services]
        if w.app_running:
            svcs.append({"name": TEST_APP_NAME, "status": "running"})
        h = {"worker_instance": w.instance, "managed_services": svcs}
        if w.version:
            h["phonecluster_version"] = w.version
        return Health(True, h, latency_ms=12.0)

    def test_app_present(self, node):
        w = self._call("test_app_present", node)
        return w.leftover or w.app_running

    def deploy_test_app(self, node, port):
        w = self._call("deploy_test_app", node)
        if w.deploy_error:
            return DeployResult(False, error=w.deploy_error)
        w.app_running = True
        return DeployResult(True, port, "tier1_termux")

    def fetch_via_ingress(self, node, worker_port, path, timeout):
        w = self._call("fetch_via_ingress", node)
        if self.raise_on_fetch is not None:
            raise self.raise_on_fetch
        if w.app_running and w.answers and w.online:
            return True, json.dumps({"service": TEST_APP_NAME, "path": path}), ""
        return False, "", "connection refused"

    def remove_test_app(self, node):
        w = self._call("remove_test_app", node)
        if w.remove_error:
            return False, w.remove_error
        existed = w.app_running or w.leftover
        w.app_running = w.leftover = False
        return True, "removed" if existed else "was not deployed"

    def run_job(self, node, command, timeout):
        w = self._call("run_job", node)
        token = command.split()[-1]
        return (True, token + "\n", "") if w.job_ok else (False, "", "worker busy")

    def restart_worker(self, node, timeout):
        w = self._call("restart_worker", node)
        if not w.restart_ok:
            return False, "ssh: connect to host refused"
        if w.comes_back:
            w.instance = "b2"
            if not w.services_resume:
                w.services = []
                w.app_running = False
        else:
            w.online = False
        return True, "restarted"

    def probe_master_backup(self, *, write_test):
        self._call("probe_master_backup")
        if self.master_backup_ok:
            return {"ok": True, "path": "/home/pc/.phonecluster/backups", "free_mb": 900, "write_tested": write_test}
        return {"ok": False, "path": "/mnt/full", "error": "Low free disk space"}

    def probe_worker_backup(self, node):
        w = self._call("probe_worker_backup", node)
        return {"ok": w.backup_ok, "path": "~/.phonecluster/backups", "free_mb": 300,
                "error": "" if w.backup_ok else "not writable"}


def run(ops: FakeOps, **kw) -> tuple[dict, SelfTest]:
    test = SelfTest(ops, sleep=lambda _s: None, poll_interval=0, **kw)
    return test.run(), test


def statuses(report: dict, step: str) -> dict[str, str]:
    return {r["node"]: r["status"] for r in report["results"] if r["step"] == step}


def cluster(**overrides: Any) -> FakeOps:
    return FakeOps(FakeWorker("node0", role="master", mode="local-http"), FakeWorker("node1"), FakeWorker("node2"),
                   **overrides)


class SelfTestRunnerTests(unittest.TestCase):
    def test_healthy_cluster_passes_every_step_and_cleans_up(self):
        ops = cluster()
        report, _ = run(ops)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["counts"][FAIL], 0)
        self.assertEqual(statuses(report, STEP_NODES), {"node0": PASS, "node1": PASS, "node2": PASS})
        # The app goes to the workers, not the Master; jobs run everywhere.
        self.assertEqual(statuses(report, STEP_APP), {"node1": PASS, "node2": PASS})
        self.assertEqual(statuses(report, STEP_JOB), {"node0": PASS, "node1": PASS, "node2": PASS})
        self.assertEqual(statuses(report, STEP_CLEANUP), {"node1": PASS, "node2": PASS})
        self.assertEqual(statuses(report, STEP_BACKUP), {"master": PASS, "node1": PASS, "node2": PASS})
        self.assertNotIn(STEP_RESTART, {r["step"] for r in report["results"]})
        self.assertFalse(any(w.app_running for w in ops.workers.values()))
        self.assertEqual(sorted(ops.called("remove_test_app")), ["node1", "node2"])

    def test_unpinned_legacy_offline_and_old_version_nodes_fail_with_fixes(self):
        ops = FakeOps(
            FakeWorker("node1", mode="unpinned"),
            FakeWorker("node2", mode="legacy-http"),
            FakeWorker("node3", online=False, error="HTTP 401: unauthorized"),
            FakeWorker("node4", online=False, error="[SSL: CERTIFICATE_VERIFY_FAILED] fingerprint mismatch"),
            FakeWorker("node5", version="0.0.9"),
            FakeWorker("node6", version=""),
            FakeWorker("node7"),
        )
        report, _ = run(ops)
        self.assertFalse(report["ok"])
        by_node = {r["node"]: r for r in report["results"] if r["step"] == STEP_NODES}
        self.assertEqual(by_node["node7"]["status"], PASS)
        for nid in ("node1", "node2", "node3", "node4", "node5", "node6"):
            self.assertEqual(by_node[nid]["status"], FAIL, nid)
            self.assertTrue(by_node[nid]["fix"], nid)
        self.assertIn("pc tls pin node1 --from-probe", by_node["node1"]["fix"])
        self.assertIn("pc tls deny-http node2", by_node["node2"]["fix"])
        self.assertIn("token", by_node["node3"]["fix"])
        self.assertIn("pc tls show", by_node["node4"]["fix"])
        self.assertIn("0.0.9", by_node["node5"]["detail"])
        self.assertIn("pc sync --node node5", by_node["node5"]["fix"])
        self.assertIn("does not report its version", by_node["node6"]["detail"])
        # The Master never talks to unpinned/legacy nodes; offline nodes are skipped, not deployed to.
        self.assertNotIn("node1", ops.called("health"))
        self.assertNotIn("node2", ops.called("health"))
        apps = statuses(report, STEP_APP)
        self.assertEqual(apps["node3"], SKIP)
        self.assertEqual(apps["node7"], PASS)
        self.assertEqual(apps["node5"], PASS)  # reachable but outdated nodes are still exercised
        self.assertNotIn("node3", ops.called("deploy_test_app"))
        self.assertNotIn("node3", ops.called("run_job"))

    def test_app_failures_are_reported_and_cleanup_always_runs(self):
        ops = FakeOps(
            FakeWorker("node1", deploy_error="port 18799 is already in use"),
            FakeWorker("node2", answers=False),
            FakeWorker("node3", remove_error="worker timed out"),
            FakeWorker("node4", leftover=True),
        )
        report, _ = run(ops, app_timeout=0)
        apps = {r["node"]: r for r in report["results"] if r["step"] == STEP_APP}
        self.assertEqual(apps["node1"]["status"], FAIL)
        self.assertIn("already in use", apps["node1"]["detail"])
        self.assertIn("--app-port", apps["node1"]["fix"])
        self.assertEqual(apps["node2"]["status"], FAIL)
        self.assertIn("connection refused", apps["node2"]["detail"])
        self.assertEqual(apps["node3"]["status"], PASS)
        self.assertEqual(apps["node4"]["status"], FAIL)
        self.assertIn("pc selftest --cleanup --node node4", apps["node4"]["fix"])
        cleanup = {r["node"]: r for r in report["results"] if r["step"] == STEP_CLEANUP}
        # Every node a deploy was attempted on is cleaned, including the failed deploy; never the leftover.
        self.assertEqual(sorted(cleanup), ["node1", "node2", "node3"])
        self.assertEqual(cleanup["node3"]["status"], FAIL)
        self.assertIn("pc selftest --cleanup --node node3", cleanup["node3"]["fix"])
        self.assertNotIn("node4", ops.called("deploy_test_app"))
        self.assertNotIn("node4", ops.called("remove_test_app"))
        self.assertTrue(ops.workers["node4"].leftover)
        self.assertFalse(ops.workers["node2"].app_running)

    def test_interrupt_or_crash_mid_run_still_removes_the_app(self):
        for exc in (KeyboardInterrupt(), RuntimeError("boom")):
            ops = FakeOps(FakeWorker("node1"), FakeWorker("node2"), raise_on_fetch=exc)
            test = SelfTest(ops, sleep=lambda _s: None, poll_interval=0)
            with self.assertRaises(type(exc)):
                test.run()
            # node2 is tested at the same time; wherever the app was installed, it is removed again.
            self.assertIn("node1", ops.called("remove_test_app"))
            self.assertEqual(sorted(ops.called("remove_test_app")), sorted(ops.called("deploy_test_app")))
            self.assertFalse(any(w.app_running for w in ops.workers.values()))

    def test_four_phones_are_tested_at_once_and_reported_in_order(self):
        class Ops(FakeOps):
            together = threading.Barrier(4)

            def deploy_test_app(self, node, port):
                self.together.wait(timeout=20)  # returns only when four installs run at the same time
                return super().deploy_test_app(node, port)

        ops = Ops(*(FakeWorker(f"node{i}") for i in range(1, 9)))
        report, _ = run(ops)
        self.assertTrue(report["ok"], report)
        nodes = [f"node{i}" for i in range(1, 9)]
        for step in (STEP_APP, STEP_CLEANUP):
            self.assertEqual([r["node"] for r in report["results"] if r["step"] == step], nodes)
        self.assertEqual(ops.together.n_waiting, 0)

    def test_nothing_is_installed_after_an_interrupt(self):
        started, interrupted = threading.Event(), threading.Event()

        class Ops(FakeOps):
            def test_app_present(self, node):
                if node.id == "node1":
                    started.wait(20)
                    raise KeyboardInterrupt
                started.set()
                interrupted.wait(20)  # node2 is still being looked at when Ctrl-C arrives
                return super().test_app_present(node)

        ops = Ops(*(FakeWorker(f"node{i}") for i in range(1, 9)))
        test = SelfTest(ops, sleep=lambda _s: None, poll_interval=0)
        real_set = test._stop.set
        with mock.patch.object(test._stop, "set", lambda: (real_set(), interrupted.set())), \
                self.assertRaises(KeyboardInterrupt):
            test.run()
        self.assertEqual(ops.called("deploy_test_app"), [])
        self.assertEqual(ops.called("remove_test_app"), [])

    def test_job_failure(self):
        ops = FakeOps(FakeWorker("node1", job_ok=False), FakeWorker("node2"))
        report, _ = run(ops)
        jobs = {r["node"]: r for r in report["results"] if r["step"] == STEP_JOB}
        self.assertEqual((jobs["node1"]["status"], jobs["node2"]["status"]), (FAIL, PASS))
        self.assertIn("worker busy", jobs["node1"]["detail"])
        self.assertIn("pc run --target node1", jobs["node1"]["fix"])

    def test_unusable_docker_gets_a_docker_fix(self):
        ops = FakeOps(FakeWorker("node1", deploy_error="permission denied while trying to connect to the docker API",
                                 remove_error="Docker could not confirm removal of pc-app-pc-selftest"))
        report, _ = run(ops)
        fixes = {r["step"]: r["fix"] for r in report["results"] if r["status"] == FAIL}
        self.assertIn("docker group", fixes[STEP_APP])
        self.assertIn("docker group", fixes[STEP_CLEANUP])
        self.assertIn("pc selftest --cleanup --node node1", fixes[STEP_CLEANUP])

    def test_hot_node_is_flagged_and_failures_name_the_reason(self):
        ops = FakeOps(FakeWorker("node1", job_ok=False, deploy_error="No eligible node found: node1: overheated (41C)"))
        orig = ops.health

        def hot(node):
            h = orig(node)
            h.health.update(ready_for_jobs=False, not_ready_reasons=["overheated (41.0C >= 40.0C)"])
            return h

        ops.health = hot
        report, _ = run(ops)
        by_step = {r["step"]: r for r in report["results"] if r["node"] == "node1"}
        self.assertEqual(by_step[STEP_NODES]["status"], PASS)
        self.assertIn("refuses new work right now: overheated", by_step[STEP_NODES]["detail"])
        for step in (STEP_APP, STEP_JOB):
            self.assertEqual(by_step[step]["status"], FAIL)
            self.assertIn("too hot", by_step[step]["fix"])
            self.assertIn("pc thermal", by_step[step]["fix"])

    def test_dry_run_changes_nothing(self):
        ops = cluster()
        report, _ = run(ops, dry_run=True, reboot_test=True)
        self.assertTrue(report["ok"], report)
        self.assertTrue(report["dry_run"])
        self.assertEqual([c for c in ops.calls if c[0] in MUTATING], [])
        self.assertEqual(set(statuses(report, STEP_APP).values()), {SKIP})
        self.assertEqual(set(statuses(report, STEP_JOB).values()), {SKIP})
        self.assertEqual(statuses(report, STEP_RESTART), {"node1": SKIP})
        self.assertEqual(statuses(report, STEP_NODES)["node1"], PASS)  # read-only checks still run
        master_backup = next(r for r in report["results"] if r["step"] == STEP_BACKUP and r["node"] == "master")
        self.assertIn("folder is writable", master_backup["detail"])  # no test file in a dry run
        self.assertIn("dry run", format_summary(report))

    def test_node_selection(self):
        ops = cluster()
        report, _ = run(ops, node_ids=["node2"])
        self.assertEqual({r["node"] for r in report["results"]} - {"master"}, {"node2"})
        self.assertEqual(ops.called("deploy_test_app"), ["node2"])
        # A chosen Master node gets the test app too.
        ops = cluster()
        run(ops, node_ids=["node0"])
        self.assertEqual(ops.called("deploy_test_app"), ["node0"])
        with self.assertRaisesRegex(ValueError, "Unknown node"):
            run(cluster(), node_ids=["node9"])

    def test_reboot_test_passes_when_worker_and_services_come_back(self):
        ops = cluster()
        report, _ = run(ops, reboot_test=True)
        self.assertTrue(report["ok"], report)
        self.assertEqual(ops.called("restart_worker"), ["node1"])
        restart = next(r for r in report["results"] if r["step"] == STEP_RESTART)
        self.assertEqual(restart["status"], PASS)
        self.assertIn("test app answers again", restart["detail"])
        # The restart happens while the app is deployed, and the app is removed afterwards.
        order = [c for c in ops.calls if c[0] in MUTATING and c[1] == "node1"]
        self.assertEqual([c[0] for c in order], ["deploy_test_app", "run_job", "restart_worker", "remove_test_app"])

    def test_reboot_test_waits_for_apps_that_are_still_starting(self):
        ops = FakeOps(FakeWorker("node1", starting_polls=3))
        report, _ = run(ops, reboot_test=True)
        self.assertEqual(statuses(report, STEP_RESTART), {"node1": PASS})
        self.assertEqual(ops.workers["node1"].starting_polls, 0)
        ops = FakeOps(FakeWorker("node1", starting_polls=999))
        report, _ = run(ops, reboot_test=True, restart_timeout=0)
        restart = next(r for r in report["results"] if r["step"] == STEP_RESTART)
        self.assertEqual(restart["status"], FAIL)
        self.assertIn("still starting", restart["detail"])
        self.assertIn("homeassistant", restart["detail"])

    def test_reboot_test_failures(self):
        for worker, phrase in (
            (FakeWorker("node1", restart_ok=False), "Could not restart"),
            (FakeWorker("node1", comes_back=False), "did not come back"),
            (FakeWorker("node1", services_resume=False), "did not resume: homeassistant, pc-selftest"),
        ):
            ops = FakeOps(worker)
            report, _ = run(ops, reboot_test=True, restart_timeout=0)
            restart = next(r for r in report["results"] if r["step"] == STEP_RESTART)
            self.assertEqual(restart["status"], FAIL, phrase)
            self.assertIn(phrase, restart["detail"])
            self.assertTrue(restart["fix"])
            self.assertEqual(ops.called("remove_test_app"), ["node1"])

    def test_reboot_node_choice_and_no_worker(self):
        ops = cluster()
        run(ops, reboot_test=True, reboot_node="node2")
        self.assertEqual(ops.called("restart_worker"), ["node2"])
        ops = FakeOps(FakeWorker("node0", role="master", mode="local-http"))
        report, _ = run(ops, reboot_test=True)
        self.assertEqual(statuses(report, STEP_RESTART), {"": FAIL})

    def test_backup_failures(self):
        ops = FakeOps(FakeWorker("node1", backup_ok=False), master_backup_ok=False)
        report, _ = run(ops)
        backups = {r["node"]: r for r in report["results"] if r["step"] == STEP_BACKUP}
        self.assertEqual((backups["master"]["status"], backups["node1"]["status"]), (FAIL, FAIL))
        self.assertIn("--master-backup-dir", backups["master"]["fix"])
        self.assertIn("--worker-backup-dir", backups["node1"]["fix"])

    def test_cleanup_only(self):
        ops = FakeOps(FakeWorker("node1", leftover=True), FakeWorker("node2"))
        report = SelfTest(ops).cleanup_only()
        self.assertTrue(report["ok"])
        self.assertEqual(ops.called("remove_test_app"), ["node1"])
        self.assertEqual(ops.called("deploy_test_app"), [])
        self.assertFalse(ops.workers["node1"].leftover)
        ops = FakeOps(FakeWorker("node1", leftover=True))
        SelfTest(ops, dry_run=True).cleanup_only()
        self.assertEqual(ops.called("remove_test_app"), [])

    def test_output_format(self):
        report, _ = run(FakeOps(FakeWorker("node1", job_ok=False)))
        fail = next(r for r in report["results"] if r["status"] == FAIL)
        line = format_result(SimpleNamespace(**fail))
        self.assertTrue(line.startswith("FAIL  Job round trip [node1]: "), line)
        self.assertIn("\n      fix: ", line)
        summary = format_summary(report)
        self.assertIn("Self-test FAILED: ", summary)
        self.assertIn("To fix:", summary)


class EchoAppAndRelayTests(unittest.TestCase):
    def test_profile_is_valid_and_lightweight(self):
        prof = build_test_profile(18799)
        self.assertEqual(prof["name"], TEST_APP_NAME)
        self.assertEqual(set(prof["adapters"]), {"tier1_termux", "tier2_debian", "tier3_docker"})
        self.assertEqual(prof["ports"][0]["internal"], 18799)
        docker = prof["adapters"]["tier3_docker"]
        self.assertRegex(docker["image"], r":v\d+\.\d+\.\d+$")  # pinned image
        self.assertEqual(docker["cap_drop"], ["ALL"])
        self.assertTrue((REPO / prof["adapters"]["tier1_termux"]["install_script"]).is_file())

    def test_echo_app_answers_through_the_ingress_relay_code(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("selftest_echo", REPO / "scripts" / "apps" / "selftest_echo.py")
        echo = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(echo)
        httpd = echo.make_server("127.0.0.1", 0)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        ok, body, err = fetch_through_relay(lambda: ("127.0.0.1", port), "node1", port, "/pc-selftest/abc/node1", 60.0)
        self.assertTrue(ok, err)
        self.assertEqual(json.loads(body)["path"], "/pc-selftest/abc/node1")
        httpd.shutdown()
        ok, _, err = fetch_through_relay(lambda: ("127.0.0.1", port), "node1", port, "/x", 0.3)
        self.assertFalse(ok)
        self.assertTrue(err)


class ClusterOpsTests(unittest.TestCase):
    def _ops(self) -> tuple[ClusterOps, mock.MagicMock]:
        ctrl = mock.MagicMock()
        ctrl.config_lock = threading.Lock()
        return ClusterOps(ctrl, Path("/tmp/cluster.json"), REPO), ctrl

    def test_deploy_records_nothing_and_remove_maps_responses(self):
        ops, ctrl = self._ops()
        node = SimpleNamespace(id="node1")
        ctrl.apps._deploy_one.return_value = {"ok": True, "adapter": "tier3_docker"}
        res = ops.deploy_test_app(node, 18800)
        self.assertEqual((res.ok, res.worker_port, res.adapter), (True, 18800, "tier3_docker"))
        kwargs = ctrl.apps._deploy_one.call_args.kwargs
        self.assertIsNone(kwargs["config_path"])
        self.assertIsNone(kwargs["save_config_fn"])
        self.assertIsNone(kwargs["ingress_manager"])
        self.assertFalse(kwargs["expose"])
        self.assertEqual(kwargs["target_node"], "node1")
        ctrl.apps._deploy_one.return_value = {"ok": False, "error": "HTTP 500"}
        self.assertEqual(ops.deploy_test_app(node, 18800).error, "HTTP 500")

        ctrl.apps._worker_request.return_value = (200, {"ok": True, "data_purged": True})
        self.assertEqual(ops.remove_test_app(node), (True, "removed with its data folder"))
        args = ctrl.apps._worker_request.call_args
        self.assertEqual(args.args[1:3], ("POST", f"/services/{TEST_APP_NAME}/action"))
        self.assertEqual(args.kwargs["payload"], {"action": "remove", "purge_data": True})
        ctrl.apps._worker_request.return_value = (404, {"error": "not found"})
        self.assertEqual(ops.remove_test_app(node), (True, "was not deployed"))
        ctrl.apps._worker_request.return_value = (503, {"error": "busy"})
        self.assertEqual(ops.remove_test_app(node), (False, "busy"))

        ctrl.apps._worker_request.return_value = (200, {"services": [{"name": TEST_APP_NAME}]})
        self.assertTrue(ops.test_app_present(node))
        ctrl.apps._worker_request.return_value = (200, {"services": [{"name": "other"}]})
        self.assertFalse(ops.test_app_present(node))

    def test_relay_refuses_targets_outside_the_cluster(self):
        ops, ctrl = self._ops()
        with mock.patch("phonecluster.ingress.resolve_registered_target", side_effect=ValueError("disallowed")):
            ok, _, err = ops.fetch_via_ingress(SimpleNamespace(id="node0"), 18799, "/x", 1.0)
        self.assertFalse(ok)
        self.assertIn("cannot relay", err)


class SelfTestCliTests(unittest.TestCase):
    def test_cli_prints_steps_summary_and_exit_code(self):
        ops = cluster()
        with mock.patch("phonecluster.selftest.ClusterOps", return_value=ops), \
                mock.patch.object(cli, "load_config", return_value=SimpleNamespace(nodes=[1, 2, 3])), \
                mock.patch.object(cli, "MasterController", create=True), \
                mock.patch.object(cli, "resolve_config_path", return_value=REPO / "pyproject.toml"):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main(["selftest"])
            self.assertEqual(rc, 0, out.getvalue())
            text = out.getvalue()
            self.assertIn("self-test (live) on all 3 node(s)", text)
            self.assertIn("PASS  Test app via ingress [node1]", text)
            self.assertIn("Self-test PASSED", text)

            ops.workers["node2"].job_ok = False
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main(["selftest", "--json"])
            self.assertEqual(rc, 1)
            report = json.loads(out.getvalue())
            self.assertFalse(report["ok"])

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(["selftest", "--app-port", "80"]), 2)


if __name__ == "__main__":
    unittest.main()
