"""Scheduled jobs, with the real Master class and a real worker server on loopback."""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from phonecluster import cluster_cron
from phonecluster.cluster_cron import ClusterCronScheduler, cron_due
from phonecluster.config import ClusterConfig, NodeConfig, SafetyConfig, load_config, save_config
from phonecluster.master import MasterController
from phonecluster.worker import WorkerState, create_worker_server

TOKEN = "cron-test-token-0123456789abcdef"
REPO = Path(cluster_cron.__file__).resolve().parent.parent
AT_3 = datetime(2026, 12, 6, 3, 0, tzinfo=timezone.utc)


def wait_until(check, timeout: float = 60.0) -> None:
    end = time.monotonic() + timeout
    while not check():
        if time.monotonic() > end:
            raise AssertionError("timed out")
        time.sleep(0.02)


class CronCase(unittest.TestCase):
    workers = ("p1",)

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="pc-test-cron-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = mock.patch.dict(os.environ, {"HOME": str(self.root), "PHONECLUSTER_NO_BOOT_SETUP": "1"})
        env.start()
        self.addCleanup(env.stop)
        self.health = {nid: {"ready_for_jobs": True, "temp_c": 30.0 + i, "tier": 1}
                       for i, nid in enumerate(self.workers)}
        self.states: dict[str, WorkerState] = {}
        nodes = []
        for nid in self.workers:
            state = WorkerState(nid, "worker", TOKEN, SafetyConfig(), max_concurrency=1, workdir=self.root,
                                supervisor_dir=self.root / nid, health_provider=lambda nid=nid: dict(self.health[nid]))
            srv, _guard, stop = create_worker_server("127.0.0.1", 0, state)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            self.addCleanup(stop.set)
            self.states[nid] = state
            nodes.append(NodeConfig(id=nid, host="127.0.0.1", worker_port=srv.server_address[1], max_concurrency=1))
        self.cfg_path = self.root / "config" / "cluster.json"
        self.cfg_path.parent.mkdir()
        save_config(ClusterConfig("cron", TOKEN, nodes), self.cfg_path)
        self.ctrl = self.master()
        self.cron = self.ctrl.cron

    def master(self) -> MasterController:
        ctrl = MasterController(load_config(self.cfg_path))
        ctrl.reliability_daemon = True
        ctrl.cron._tz = timezone.utc  # the tests give their times in UTC
        self.addCleanup(lambda: wait_until(lambda: not ctrl.cron._active))
        return ctrl

    def add(self, job_id: str, command: str = "", *, cron: ClusterCronScheduler | None = None, **more) -> None:
        kind = "command" if command else "builtin"
        (cron or self.cron).add_job({"job_id": job_id, "schedule": "0 3 * * *", "kind": kind, "command": command, **more},
                                    allow_arbitrary_command=True, source="cli")

    def tick(self, now: datetime = AT_3) -> dict:
        return self.cron.tick(self.ctrl.poll_health(), now=now)

    def job(self, job_id: str) -> dict:
        return next(j for j in self.cron.status()["jobs"] if j["job_id"] == job_id)

    def result(self, job_id: str) -> dict:
        wait_until(lambda: job_id not in self.cron._active)
        return self.job(job_id)


class CommandJobTests(CronCase):
    def setUp(self) -> None:
        super().setUp()
        self.cron.set_enabled(True)

    def test_a_command_runs_on_the_worker_and_its_result_is_kept(self) -> None:
        self.add("hello", "echo out-$PHONECLUSTER_JOB_ID")
        self.assertEqual(self.tick()["started"], ["hello"])
        job = self.result("hello")
        self.assertEqual((job["last_ok"], job["last_returncode"], job["last_node_id"]), (True, 0, "p1"))
        self.assertIn("out-cron-hello-", job["last_output"])
        self.assertIsNone(job["running"])
        self.assertEqual(self.tick()["skipped"], [{"job_id": "hello", "reason": "already_ran_this_minute"}])
        # Another process sees the same
        other = ClusterCronScheduler(None, config_dir=self.cfg_path.parent).status()
        self.assertEqual(other["jobs"], self.cron.status()["jobs"])
        self.assertEqual(other["history"][0]["returncode"], 0)

    def test_failure_exit_code_output_and_alert(self) -> None:
        self.add("bad", "echo password=hunter2secret; echo went wrong >&2; exit 7")
        with mock.patch.object(self.ctrl.alerts, "dispatch") as alert:
            self.tick()
            job = self.result("bad")
            wait_until(lambda: alert.called)
        self.assertEqual((job["last_ok"], job["last_error"], job["last_returncode"]), (False, "exit code 7", 7))
        self.assertEqual((job["last_output"], job["fail_count"]), ("went wrong", 1))
        self.assertEqual(alert.call_args.args[0], "cron:bad:failed")
        self.assertEqual(alert.call_args.args[2], "exit code 7")

    def test_passwords_in_the_output_are_hidden_and_the_output_is_short(self) -> None:
        self.add("leaky", "head -c 9000 /dev/zero | tr '\\0' x; echo; echo password=hunter2''secret")
        self.tick()
        out = self.result("leaky")["last_output"]
        self.assertNotIn("hunter2secret", out)
        self.assertNotIn("hunter2secret", self.cron.cron_path.read_text())
        self.assertLessEqual(len(out), 500)

    def test_the_time_limit_stops_a_command(self) -> None:
        self.add("slow", "sleep 300", timeout_sec=5)
        started = time.monotonic()
        run_single, asked = self.ctrl.run_single, []

        def sooner(spec, **kw):  # 5 s is the shortest limit a job can have
            asked.append(spec.timeout_sec)
            return run_single(dataclasses.replace(spec, timeout_sec=0.5), **kw)

        with mock.patch.object(self.ctrl, "run_single", sooner):
            self.tick()
            job = self.result("slow")
        self.assertEqual(asked, [5])
        self.assertLess(time.monotonic() - started, 60)
        self.assertEqual((job["last_ok"], job["last_error"]), (False, "stopped at the time limit of 5 s"))

    def test_a_slow_job_holds_up_nothing_and_never_runs_twice(self) -> None:
        release = self.root / "release"
        self.add("slow", f"echo x >> {self.root}/starts; while [ ! -e {release} ]; do sleep 0.05; done", schedule="* * * * *")
        started = time.monotonic()
        self.assertEqual(self.tick()["started"], ["slow"])
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(self.job("slow")["running"]["node_id"], "p1")
        later = self.tick(datetime(2026, 12, 6, 3, 1, tzinfo=timezone.utc))
        self.assertEqual(later["skipped"], [{"job_id": "slow", "reason": "still_running"}])
        self.add("slow", "echo replaced", schedule="* * * * *")  # replaced while it runs
        later = self.tick(datetime(2026, 12, 6, 3, 2, tzinfo=timezone.utc))
        self.assertEqual(later["skipped"], [{"job_id": "slow", "reason": "still_running"}])
        release.touch()
        self.result("slow")
        self.assertEqual((self.root / "starts").read_text(), "x\n")
        self.assertEqual(self.tick(datetime(2026, 12, 6, 3, 3, tzinfo=timezone.utc))["started"], ["slow"])

    def test_a_restarted_master_does_not_start_a_second_copy(self) -> None:
        release = self.root / "release"
        self.add("slow", f"echo x >> {self.root}/starts; while [ ! -e {release} ]; do sleep 0.05; done", schedule="* * * * *")
        now = time.time()
        self.cron._now_fn = lambda: now
        self.cron.tick(self.ctrl.poll_health(), now=now)
        wait_until(lambda: (self.root / "starts").exists())
        # The next Master: same files, but it knows nothing of the thread of the first one
        data = json.loads(self.cron.cron_path.read_text())
        data["jobs"][0]["running"]["pid"] = 0
        self.cron.cron_path.write_text(json.dumps(data))
        old, self.ctrl = self.ctrl, self.master()
        self.cron = self.ctrl.cron
        self.assertTrue(self.job("slow")["running"])
        self.cron.tick(self.ctrl.poll_health(), now=now + 60)
        self.assertIsNone(self.result("slow")["last_ok"])
        self.assertEqual((self.root / "starts").read_text(), "x\n")
        release.touch()
        wait_until(lambda: not old.cron._active)

    def test_a_lost_connection_does_not_start_a_second_copy(self) -> None:
        release = self.root / "release"
        self.add("slow", f"echo x >> {self.root}/starts; while [ ! -e {release} ]; do sleep 0.05; done", schedule="* * * * *")
        real, sent = self.ctrl.exec_on_node, []

        def answer_gets_lost(node, spec):
            sent.append(threading.Thread(target=real, args=(node, spec)))
            sent[0].start()
            wait_until(lambda: (self.root / "starts").exists())
            return "unknown", {"error": "Outcome unknown"}

        with mock.patch.object(self.ctrl, "exec_on_node", side_effect=answer_gets_lost):
            self.tick()
            self.assertEqual(self.result("slow")["last_error"], "Outcome unknown")
        self.tick(datetime(2026, 12, 6, 3, 1, tzinfo=timezone.utc))
        self.result("slow")
        self.assertEqual((self.root / "starts").read_text(), "x\n")
        release.touch()
        sent[0].join()
        self.tick(datetime(2026, 12, 6, 3, 2, tzinfo=timezone.utc))
        self.assertTrue(self.result("slow")["last_ok"])
        self.assertEqual((self.root / "starts").read_text(), "x\nx\n")

    def test_a_result_lost_with_the_master_counts_as_failed(self) -> None:
        self.add("gone", "true")
        data = json.loads(self.cron.cron_path.read_text())
        since = int(AT_3.timestamp()) - 4000
        data["jobs"][0]["running"] = {"run_id": "cron-gone-1", "node_id": "p1", "since": since, "until": since + 400, "pid": 0}
        self.cron.cron_path.write_text(json.dumps(data))
        with mock.patch.object(self.ctrl.alerts, "dispatch") as alert:
            self.tick(datetime(2026, 12, 6, 2, 0, tzinfo=timezone.utc))
        self.assertIn("result unknown", self.job("gone")["last_error"])
        alert.assert_called_once()

    def test_no_job_runs_in_a_short_lived_process(self) -> None:
        self.add("hello", "echo hi", schedule="* * * * *")
        self.ctrl.reliability_daemon = False
        self.ctrl.cluster_summary()
        self.assertEqual(self.job("hello")["run_count"], 0)
        self.ctrl.reliability_daemon = True
        self.ctrl.cluster_summary()
        self.assertTrue(self.result("hello")["last_ok"])

    def test_paused_and_disabled(self) -> None:
        self.add("hello", "echo hi")
        self.cron.set_job_paused("hello", True, allow_command_jobs=True)
        self.assertEqual(self.tick()["skipped"], [{"job_id": "hello", "reason": "paused"}])
        self.cron.set_job_paused("hello", False, allow_command_jobs=True)
        self.cron.set_enabled(False)
        self.assertFalse(self.tick()["enabled"])
        self.assertEqual(self.job("hello")["run_count"], 0)

    def test_a_power_cut_delays_jobs_until_the_power_is_back(self) -> None:
        self.add("hello", "echo hi")
        with mock.patch.object(self.ctrl.ups_guard, "hold_reason", return_value="a power cut is in progress"):
            self.assertEqual(self.tick()["skipped"], [{"job_id": "hello", "reason": "power_cut"}])
        self.assertEqual(self.tick(datetime(2026, 12, 6, 3, 40, tzinfo=timezone.utc))["started"], ["hello"])
        self.result("hello")
        self.assertEqual(self.tick(datetime(2026, 12, 6, 3, 41, tzinfo=timezone.utc))["started"], [])


class NodeChoiceTests(CronCase):
    workers = ("cool", "warm")

    def setUp(self) -> None:
        super().setUp()
        self.cron.set_enabled(True)

    def test_coolest_chosen_and_heat_rules(self) -> None:
        self.add("any", "true")
        self.add("pinned", "true", target_node="warm")
        self.tick()
        self.assertEqual((self.result("any")["last_node_id"], self.result("pinned")["last_node_id"]), ("cool", "warm"))
        self.health["cool"].update(temp_c=50.0, overheated=True, ready_for_jobs=False, not_ready_reasons=["overheated"])
        self.health["warm"].update(ready_for_jobs=False, not_ready_reasons=["battery_low (9%)"])
        self.tick(datetime(2026, 12, 7, 3, 0, tzinfo=timezone.utc))
        job = self.result("any")
        self.assertFalse(job["last_ok"])
        self.assertIn("No eligible node", job["last_error"])

    def test_two_jobs_at_once_use_the_second_phone(self) -> None:
        release = self.root / "release"
        for name in ("a", "b"):
            self.add(name, f"touch {self.root}/{name}; while [ ! -e {release} ]; do sleep 0.05; done")
        self.tick()
        wait_until(lambda: (self.root / "a").exists() and (self.root / "b").exists())
        release.touch()
        self.assertEqual({self.result("a")["last_node_id"], self.result("b")["last_node_id"]}, {"cool", "warm"})

    def test_a_command_waits_for_a_free_phone(self) -> None:
        with mock.patch.object(cluster_cron, "BUSY_RETRY_SEC", 0.05):
            for name in ("a", "b", "c"):
                self.add(name, "sleep 0.5")
            self.tick()
            self.assertEqual([self.result(n)["last_ok"] for n in "abc"], [True] * 3)


class LocalTimeTests(unittest.TestCase):
    def runs(self, expr: str, day: datetime) -> list[str]:
        """The UTC times in the 24 hours from `day` at which `expr` is due in Bratislava."""
        try:
            tz = ZoneInfo("Europe/Bratislava")
        except ZoneInfoNotFoundError:
            self.skipTest("no time zone data")
        start = int(day.replace(tzinfo=timezone.utc).timestamp())
        due = [t for t in range(start, start + 86400, 60) if cron_due(expr, t + 7, tz)]
        return [datetime.fromtimestamp(t, timezone.utc).strftime("%H:%M") for t in due]

    def test_schedules_follow_the_local_clock(self) -> None:
        self.assertEqual(self.runs("0 3 * * *", datetime(2026, 12, 6)), ["02:00"])
        self.assertEqual(self.runs("0 3 * * *", datetime(2026, 7, 6)), ["01:00"])
        self.assertEqual(self.runs("0 0 6 12 *", datetime(2026, 12, 5, 12)), ["23:00"])  # the local day counts

    def test_a_nightly_job_runs_once_when_the_clock_changes(self) -> None:
        spring, autumn = datetime(2026, 3, 29), datetime(2026, 10, 25)  # 2:00 -> 3:00 and 3:00 -> 2:00, both at 01:00 UTC
        self.assertEqual(self.runs("30 2 * * *", spring), ["01:00"])  # 2:30 does not exist
        self.assertEqual(self.runs("0 3 * * *", spring), ["01:00"])
        self.assertEqual(self.runs("30 2 * * *", autumn), ["00:30"])  # 2:30 exists twice
        self.assertEqual(self.runs("0 3 * * *", autumn), ["02:00"])
        for day in (spring, autumn):
            self.assertEqual(len(self.runs("*/30 * * * *", day)), 48)

    def test_the_computers_own_time_zone_is_the_default(self) -> None:
        code = ("from phonecluster.cluster_cron import ClusterCronScheduler, cron_due\n"
                "import sys\nprint(cron_due('0 3 * * *', 1796522400), cron_due('0 3 * * *', 1796526000),"
                " ClusterCronScheduler(None, config_dir=sys.argv[1]).status()['timezone'])\n")
        with tempfile.TemporaryDirectory() as tmp:
            out = subprocess.run([sys.executable, "-c", code, tmp], cwd=REPO, env={**os.environ, "TZ": "XST-1"},
                                 capture_output=True, text=True, timeout=30, check=True).stdout
        self.assertEqual(out.split(), ["True", "False", "XST"])  # 02:00 and 03:00 UTC


class SharedFileTests(CronCase):
    def test_changes_by_two_processes_do_not_undo_each_other(self) -> None:
        cli = ClusterCronScheduler(None, config_dir=self.cfg_path.parent)
        self.add("storage_audit")
        cli.set_enabled(True)
        self.add("from-cli", "echo hi", cron=cli)
        self.cron.set_job_paused("storage_audit", True)  # the dashboard saves without having been restarted
        self.assertEqual([j["job_id"] for j in cli.status()["jobs"]], ["from-cli", "storage_audit"])
        self.assertEqual(self.tick()["started"], ["from-cli"])
        self.assertTrue(self.result("from-cli")["last_ok"])
        cli.remove_job("from-cli", allow_arbitrary_command=True)
        self.cron.set_job_paused("storage_audit", False)
        self.assertEqual([j["job_id"] for j in cli.status()["jobs"]], ["storage_audit"])

    def test_many_writers(self) -> None:
        code = ("import sys\nfrom phonecluster.cluster_cron import ClusterCronScheduler\n"
                "c = ClusterCronScheduler(None, config_dir=sys.argv[1])\n"
                "for i in range(8): c.add_job({'job_id': f'{sys.argv[2]}{i}', 'schedule': '0 1 * * *', 'kind': 'command',"
                " 'command': 'true'}, allow_arbitrary_command=True, source='cli')\n")
        procs = [subprocess.Popen([sys.executable, "-c", code, str(self.cfg_path.parent), n], cwd=REPO) for n in "abcd"]
        for p in procs:
            self.assertEqual(p.wait(60), 0)
        self.assertEqual(self.cron.status()["job_count"], 32)

    def test_nothing_is_read_while_nothing_changed(self) -> None:
        self.add("storage_audit")
        with mock.patch.object(ClusterCronScheduler, "_load_from_disk") as load:
            self.tick(datetime(2026, 12, 6, 4, 0, tzinfo=timezone.utc))
            self.cron.status()
        load.assert_not_called()

    def test_a_damaged_file_is_not_replaced(self) -> None:
        self.add("storage_audit")
        self.cron.cron_path.write_text("{ damaged")
        with self.assertLogs("phonecluster.cron", "WARNING"):
            self.assertIn("unreadable", self.cron.status()["state_error"])
        with self.assertRaisesRegex(ValueError, "unreadable"):
            self.add("health_check")
        self.assertEqual(self.cron.cron_path.read_text(), "{ damaged")
        self.assertEqual(self.cron.status()["job_count"], 1)  # still known

    def test_an_invalid_entry_is_kept_for_the_user_to_fix(self) -> None:
        self.cron.cron_path.write_text(json.dumps({"enabled": True, "jobs": [{"job_id": "typo", "schedule": "0 3 * *"}]}))
        with self.assertLogs("phonecluster.cron", "WARNING"):
            self.add("storage_audit")
        self.assertIn("typo", self.cron.cron_path.read_text())
        self.assertEqual(self.cron.status()["invalid_jobs"], 1)
        self.assertTrue(self.cron.remove_job("typo", allow_arbitrary_command=True))
        self.assertNotIn("typo", self.cron.cron_path.read_text())


class BuiltinTests(CronCase):
    def run_now(self, name: str) -> dict:
        return self.cron.trigger_builtin_job(name)

    def test_health_check(self) -> None:
        self.assertTrue(self.run_now("health_check")["ok"])
        self.health["p1"].update(ready_for_jobs=False, not_ready_reasons=["battery_low (9%)"])
        res = self.run_now("health_check")
        self.assertFalse(res["ok"])
        self.assertIn("p1: battery_low (9%)", res["detail"])
        self.ctrl.config.nodes[0].cordoned = True
        self.assertIn("no device to check", self.run_now("health_check")["detail"])

    def test_backup_verify_runs_the_restore_test_of_every_app(self) -> None:
        self.assertIn("nothing to check", self.run_now("backup_verify")["detail"])
        rows = [{"app": "a", "deployed": True, "archives": 2}, {"app": "b", "deployed": True, "archives": 1},
                {"app": "gone", "deployed": False, "archives": 1}, {"app": "none", "deployed": True, "archives": 0}]
        backups = self.ctrl.app_backups
        with mock.patch.object(backups, "status", return_value={"policy_error": "", "apps": rows}), \
                mock.patch.object(backups, "run_verify", side_effect=[{"ok": True}, {"ok": False, "error": "torn"}]) as verify:
            res = self.run_now("backup_verify")
        self.assertEqual([c.args[0] for c in verify.call_args_list], ["a", "b"])
        self.assertFalse(res["ok"])
        self.assertIn("b: torn", res["detail"])

    def test_storage_audit_reports_a_full_disk(self) -> None:
        from phonecluster import storage_guard

        full = {"status": "fail", "recommendations": ["Critical low disk space"], "free_mb": 1.0}
        with mock.patch.object(storage_guard, "run_storage_audit", return_value=full) as audit:
            res = self.run_now("storage_audit")
        self.assertEqual(audit.call_args.kwargs["config_path"], self.cfg_path)
        self.assertEqual((res["ok"], res["detail"]), (False, "Critical low disk space"))

    def test_digest_audit_reads_the_catalog(self) -> None:
        res = self.run_now("digest_audit")
        self.assertTrue(res["ok"], res)
        self.assertRegex(res["detail"], r"^[1-9]\d* of [1-9]\d* catalog images")

    def test_standby_sync_sends_the_settings_or_says_what_is_missing(self) -> None:
        from phonecluster import master_standby

        self.assertIn("no standby Master is set up", self.run_now("standby_sync")["detail"])
        key = self.root / "standby.key"
        master_standby.init_standby_key(key)
        self.ctrl.config.standby = {"enabled": True, "standby_host": "127.0.0.1", "keyfile_path": str(key)}
        home = self.root / "home"
        files = {"ca/ca-key.pem": home / ".local/share/phonecluster/tls/ingress-ca/ca-key.pem",
                 "config/secrets.vault": home / ".phonecluster/secrets.vault"}
        for path in files.values():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(path.name.encode())
        done = subprocess.CompletedProcess([], 0, b"", b"")
        with mock.patch.object(master_standby.subprocess, "run", return_value=done) as ssh, \
                mock.patch.dict(os.environ, {"HOME": str(home), "PHONECLUSTER_INGRESS_CA_DIR": ""}):
            res = self.run_now("standby_sync")
        self.assertTrue(res["ok"], res)
        sent = ssh.call_args.kwargs["input"]
        self.assertTrue(sent.startswith(b"PCENC1"))
        _manifest, got = master_standby.verify_standby_bundle_bytes(sent, key_bytes=master_standby.load_standby_key(key))
        self.assertEqual({name: got.get(name) for name in files}, {name: p.name.encode() for name, p in files.items()})

    def test_a_long_manual_start_answers_early_and_is_not_started_twice(self) -> None:
        release = threading.Event()
        self.cron.register_builtin_handler("health_check", lambda _job, _snap: {"ok": release.wait(10)})
        res = self.cron.trigger_builtin_job("health_check", wait_sec=0.05)
        self.assertEqual((res["ok"], res["running"]), (None, True))
        with self.assertRaisesRegex(ValueError, "already running"):
            self.cron.trigger_builtin_job("health_check")
        release.set()
        wait_until(lambda: not self.cron._active)
        self.assertTrue(self.cron.status()["history"][0]["ok"])

    def test_every_built_in_has_code(self) -> None:
        for name in cluster_cron.BUILTIN_MAINTENANCE_JOBS:
            self.assertTrue(callable(getattr(self.cron, f"_builtin_{name}")), name)


if __name__ == "__main__":
    unittest.main()
