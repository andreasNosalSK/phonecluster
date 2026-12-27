"""Starting, stopping, deploying and backing up apps without doing the same work twice."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from phonecluster.app_backups import content_fingerprint
from phonecluster.apps import validate_profile
from phonecluster.config import ClusterConfig, NodeConfig
from phonecluster.master import MasterController, NodeSnapshot
from phonecluster.state_vault import create_worker_state_snapshot
from phonecluster.supervisor import RUN_LABEL, ServiceSupervisor, _engine_time
from test_failover_backups import ClusterFixture, _FakeSupervisor

T0 = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)


class Engine:
    """A container engine that remembers what runs, across worker restarts."""

    label = kind = "docker"
    passes_process_env = True

    def __init__(self) -> None:
        self.box: dict[str, dict] = {}
        self.calls: list[list[str]] = []
        self.inspect_fails = False
        self.newer: set[str] = set()  # tags that name another image since the containers started

    def argv(self, args: list[str]) -> list[str]:
        return ["docker", *args]

    def verbs(self) -> list[str]:
        return [c[0] for c in self.calls]

    def __call__(self, argv, **_kw):
        args = argv[1:]
        self.calls.append(args)
        out = SimpleNamespace(returncode=0, stdout="", stderr="")
        if args[0] == "run":
            name = args[args.index("--name") + 1]
            labels = dict(a.split("=", 1) for flag, a in zip(args, args[1:]) if flag == "--label")
            self.box[name] = {"status": "running", "restarts": 0, "id": f"{len(self.calls):064x}", "created": T0,
                              "started": T0 + timedelta(seconds=2), "label": labels.get(RUN_LABEL, ""),
                              "image": f"sha256:{args[-1].partition(':')[0]}", "health": ""}
            out.stdout = self.box[name]["id"]
        elif args[0] == "rm":
            self.box.pop(args[-1], None)
        elif args[0] == "inspect" and "--type" in args:
            if self.inspect_fails:
                raise subprocess.TimeoutExpired(argv, 20)
            template = args[args.index("--format") + 1]
            if "{{.Id}}" in template and "{{if .State.Health}}" in template:
                # The Docker command knows the field as .ID. With .Id it falls back to the plain JSON, where asking
                # for a field that is not there is an error, and most containers have no Health.
                out.returncode, out.stderr = 1, 'template: :1:168: executing "" at <.State.Health>: map has no entry for key "Health"'
                return out
            for name in args[args.index("--format") + 2:]:
                c = self.box.get(name)
                if c is None:
                    out.returncode = 1
                    continue
                stamp = [json.dumps(c[k].isoformat().replace("+00:00", "Z")) for k in ("created", "started")]
                out.stdout += "|".join(["/" + name, c["status"], str(c["restarts"]), c["id"], *stamp, c["label"],
                                        c["image"], c["health"]]) + "\n"
        elif args[:2] == ["image", "inspect"] and args[3] == "{{.Id}}" and self.box:
            out.stdout = "".join(f"sha256:{t.partition(':')[0]}{'-new' * (t in self.newer)}\n" for t in args[4:])
        return out


class WorkerFixture(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.eng = Engine()
        self.sup = self.worker()

    def worker(self) -> ServiceSupervisor:
        state = SimpleNamespace(node_id="n1", on_battery=False)
        sup = ServiceSupervisor(state, state_dir=self.dir, docker_data_root=self.dir / "data", cmd_runner=self.eng)
        sup._container_engine = lambda: self.eng  # type: ignore[method-assign]
        sup._monitor_loop = sup._status_refresh_loop = lambda: None  # type: ignore[method-assign]
        return sup

    def deploy(self, name: str, **extra) -> None:
        payload = {"name": name, "adapter": "tier3_docker", "env": {"PW": "secret-ü"}, "max_ram_mb": 64,
                   "ports": [{"internal": 80, "expose": 8080, "proto": "tcp"}],
                   "adapters": {"tier3_docker": {"image": f"{name}:1", "mounts": [{"subpath": "d", "container": "/d"}]}}}
        code, reply = self.sup.deploy_service({**payload, **extra})
        self.assertEqual(code, 200, reply)

    def restart(self) -> list[str]:
        self.sup.stop()
        self.eng.calls.clear()
        self.sup = self.worker()
        self.sup.start()
        self.addCleanup(self.sup.stop)
        return [c[c.index("--name") + 1] for c in self.eng.calls if c[0] == "run"]


class WorkerRestartTests(WorkerFixture):
    """The worker restarts (an update, say) while its containers run on."""

    def test_running_apps_are_kept_with_two_questions_to_the_engine(self) -> None:
        for name in ("web", "db", "mail"):
            self.deploy(name)
        ids = {n: c["id"] for n, c in self.eng.box.items()}
        self.assertEqual(self.restart(), [])
        self.assertEqual(self.eng.verbs(), ["inspect", "image"])
        self.assertEqual({n: c["id"] for n, c in self.eng.box.items()}, ids)
        web = self.sup._services["web"]
        self.assertEqual((web.status, web.pid_or_id, web.started_at),
                         ("running", ids["pc-app-web"][:12], (T0 + timedelta(seconds=2)).timestamp()))

    def test_only_an_untouched_container_is_kept(self) -> None:
        changes = {
            "started again after a power cut": {"started": T0 + timedelta(hours=3)},
            "crashed": {"restarts": 1},
            "stopped": {"status": "exited"},
            "created but never started": {"status": "created", "started": datetime(1, 1, 1, tzinfo=timezone.utc)},
            "paused": {"status": "paused"},
            "unhealthy": {"health": "unhealthy"},
            "still in its start-up check": {"health": "starting"},
            "engine tells no image": {"image": ""},
            "from an older worker": {"label": ""},
            "other settings": {"label": "0" * 64},
            "clock went back": {"started": T0 - timedelta(hours=1)},
        }
        for why, change in changes.items():
            with self.subTest(why):
                self.deploy("web")
                self.deploy("mail")
                self.eng.box["pc-app-web"].update(change)
                self.assertEqual(self.restart(), ["pc-app-web"])

    def test_a_missing_container_and_an_engine_that_hangs_mean_a_normal_start(self) -> None:
        self.deploy("web")
        self.deploy("mail")
        del self.eng.box["pc-app-web"]
        self.assertEqual(self.restart(), ["pc-app-web"])
        self.eng.inspect_fails = True
        self.assertEqual(self.restart(), ["pc-app-mail", "pc-app-web"])

    def test_a_healthy_app_is_kept(self) -> None:
        self.deploy("web")
        self.eng.box["pc-app-web"]["health"] = "healthy"
        self.assertEqual(self.restart(), [])

    def test_a_newer_image_under_the_same_tag_is_used(self) -> None:
        self.deploy("web")
        self.deploy("mail")
        self.eng.newer.add("web:1")
        self.assertEqual(self.restart(), ["pc-app-web"])

    def test_a_redeploy_always_starts_a_new_container(self) -> None:
        self.deploy("web")
        first = self.eng.box["pc-app-web"]["id"]
        self.deploy("web")
        self.assertNotEqual(self.eng.box["pc-app-web"]["id"], first)
        self.assertEqual(self.restart(), [])

    def test_changed_settings_on_disk_replace_the_container(self) -> None:
        for key, value in (("env", {"PW": "other"}), ("ram_mb_reserved", 128), ("max_cpus", 0.5),
                           ("ports", [{"internal": 80, "expose": 8081, "proto": "tcp"}])):
            with self.subTest(key):
                self.deploy("web")
                self.sup.stop()
                data = json.loads(self.sup.services_file.read_text())
                data["services"][0][key] = value
                self.sup.services_file.write_text(json.dumps(data))
                self.assertEqual(self.restart(), ["pc-app-web"])
                self.assertEqual(self.restart(), [])

    def test_another_image_in_the_saved_settings_replaces_the_container(self) -> None:
        self.deploy("web")
        self.sup.stop()
        self.sup.services_file.write_text(self.sup.services_file.read_text().replace('"web:1"', '"web:2"'))
        self.assertEqual(self.restart(), ["pc-app-web"])

    def test_stricter_container_options_in_an_update_reach_running_apps(self) -> None:
        self.deploy("web")
        real = ServiceSupervisor._container_options
        with mock.patch.object(ServiceSupervisor, "_container_options",
                               staticmethod(lambda *a: [*real(*a), "--cap-drop", "ALL"])):
            self.assertEqual(self.restart(), ["pc-app-web"])

    def test_apps_with_secrets_or_allow_from_always_start_anew(self) -> None:
        self.deploy("web", secret_env={"TOKEN": "t"}, secret_refs=["token"])
        self.assertNotIn(RUN_LABEL, " ".join(next(c for c in self.eng.calls if c[0] == "run")))
        self.assertEqual(self.restart(), ["pc-app-web"])
        self.deploy("web")
        self.sup._services["web"].ports = [{"internal": 80, "proto": "tcp", "allow_from": ["10.0.0.1"]}]
        self.eng.calls.clear()
        self.assertEqual(self.sup._keep_running_containers(["web"]), ["web"])
        self.assertEqual(self.eng.calls, [])  # not even asked about

    def test_an_app_whose_files_were_restored_starts_anew_once(self) -> None:
        self.deploy("web")
        self.deploy("mail")
        self.sup.restore_app_backup_entries({"appdata/web/docker-data/d/x": b"old data"})
        self.assertEqual(self.restart(), ["pc-app-web"])
        self.assertEqual(self.restart(), [])

    def test_databases_still_start_first(self) -> None:
        for name, category in (("app", "web"), ("zdb", "databases")):
            self.deploy(name, category=category)
        for c in self.eng.box.values():
            c["started"] += timedelta(hours=1)
        self.assertEqual(self.restart(), ["pc-app-zdb", "pc-app-app"])

    def test_engine_timestamps(self) -> None:
        want = T0.timestamp()
        self.assertEqual(_engine_time('"2026-12-23T10:00:00Z"'), want)
        self.assertAlmostEqual(_engine_time('"2026-12-23T11:00:00.123456789+01:00"'), want + 0.123, places=2)
        for bad in ("", '""', "null", '"2026-13-40T10:00:00Z"', "2026-12-23 10:00:00 +0100 CET"):
            self.assertIsNone(_engine_time(bad), bad)


class FailedDeployTests(WorkerFixture):
    """A deploy that fails must not leave anything the Master does not know."""

    def failing(self, name: str, stderr: str = "no space left on device", **extra) -> str:
        real = self.eng.__call__

        def run(argv, **kw):
            if argv[1] == "run" and argv[-1] == f"{name}:2":
                real(argv, **kw)
                self.eng.box[f"pc-app-{name}"]["status"] = "created"  # what an engine leaves behind
                return SimpleNamespace(returncode=125, stdout="", stderr=stderr)
            return real(argv, **kw)

        self.sup._cmd_runner = run
        code, reply = self.sup.deploy_service({"name": name, "adapter": "tier3_docker", "ports": [],
                                               "adapters": {"tier3_docker": {"image": f"{name}:2"}}, **extra})
        self.sup._cmd_runner = self.eng
        self.assertEqual(code, 500)
        return reply["error"]

    def test_a_new_app_that_does_not_start_is_not_registered(self) -> None:
        self.assertIn("'web' was not installed", self.failing("web"))
        self.assertEqual((self.sup._services, self.eng.box), ({}, {}))
        self.assertEqual(self.restart(), [])

    def test_the_version_before_runs_again(self) -> None:
        self.deploy("web")
        before = self.sup._services["web"]
        self.assertIn("'web' runs again as it was before", self.failing("web"))
        self.assertIs(self.sup._services["web"], before)
        self.assertEqual((before.status, self.eng.box["pc-app-web"]["status"]), ("running", "running"))
        self.assertEqual(self.restart(), [])
        self.sup.service_action("web", {"action": "stop"})
        self.assertIn("is stopped, as it was", self.failing("web"))
        self.assertEqual(self.restart(), [])

    def test_the_values_only_this_phone_has_are_kept_on_request(self) -> None:
        self.deploy("web")
        self.deploy("web", env={}, keep={"keep_env": ["PW", "GONE"], "known_env": []})
        self.assertEqual(self.sup._services["web"].env["PW"], "secret-ü")
        self.assertNotIn("keep", self.sup._services["web"].manifest)
        code, _ = self.sup.deploy_service({"name": "web", "adapters": {"tier3_docker": {"image": "web:1"}}, "keep": {"keep_env": "PW"}})
        self.assertEqual(code, 400)


class AuditTests(unittest.TestCase):
    def audit(self, answer) -> tuple[dict, list[list[str]]]:
        calls: list[list[str]] = []

        def run(argv, **_kw):
            calls.append(argv[1:])
            if argv[1] == "ps":
                return subprocess.CompletedProcess(argv, 0, "a\nb\nc\n", "")
            return answer(argv, argv[2:])

        with tempfile.TemporaryDirectory() as td:
            sup = ServiceSupervisor(SimpleNamespace(node_id="n1"), state_dir=Path(td), cmd_runner=run)
            sup._container_engine = lambda: SimpleNamespace(argv=lambda a: ["docker", *a])  # type: ignore[method-assign]
            return sup.audit_containers(), calls

    @staticmethod
    def rows(names: list[str]) -> str:
        return json.dumps([{"Name": f"/{n}", "HostConfig": {"Privileged": n == "b"}} for n in names])

    def test_one_call_for_all_containers(self) -> None:
        res, calls = self.audit(lambda argv, names: subprocess.CompletedProcess(argv, 0, self.rows(names), ""))
        self.assertEqual([c[0] for c in calls], ["ps", "inspect"])
        self.assertEqual([c["name"] for c in res["containers"]], ["a", "b", "c"])
        self.assertEqual(["running privileged" in c["issues"] for c in res["containers"]], [False, True, False])

    def test_a_container_that_just_vanished_does_not_hide_the_others(self) -> None:
        def answer(argv, names):
            here = [n for n in names if n != "b"]
            return subprocess.CompletedProcess(argv, int(here != names), self.rows(here), "no such container")

        self.assertEqual([c["name"] for c in self.audit(answer)[0]["containers"]], ["a", "c"])

    def test_an_engine_that_hangs_is_waited_for_once(self) -> None:
        def answer(argv, names):
            raise subprocess.TimeoutExpired(argv, 8)

        self.assertEqual(len(self.audit(answer)[1]), 2)


class StopTests(unittest.TestCase):
    def test_apps_stop_together_and_databases_after_them(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sup = ServiceSupervisor(SimpleNamespace(node_id="n1"), state_dir=Path(td))
            for name, category in (("adb", "databases"), ("web", "web"), ("mail", "web")):
                sup._services[name] = SimpleNamespace(name=name, adapter="tier1_termux", manifest={"category": category})
            together = threading.Barrier(2, timeout=5)
            stopped: list[str] = []

            def stop(name: str) -> None:
                if name != "adb":
                    together.wait()  # breaks unless both apps are being stopped at the same time
                stopped.append(name)

            sup._stop_local_supervisor_thread = stop  # type: ignore[method-assign]
            sup.stop()
        self.assertEqual((sorted(stopped[:2]), stopped[2:]), (["mail", "web"], ["adb"]))


class TemplateTests(unittest.TestCase):
    """A template on a cluster where one phone is switched off."""

    def setUp(self) -> None:
        cfg = ClusterConfig("home", "local-test-token-0123456789",
                            [NodeConfig(id="on", host="192.168.7.11", tier=3), NodeConfig(id="off", host="192.168.7.12", tier=3)])
        self.ctrl = MasterController(cfg)
        profiles = {n: validate_profile({"name": n, "adapters": {"tier3_docker": {"image": f"{n}:1"}}}) for n in "abc"}
        profiles["abc-stack"] = validate_profile(
            {"name": "abc-stack", "type": "stack", "services": [{"app": "a"}, {"app": "b"}, {"app": "c", "node": "off"}]})
        self.profiles = profiles
        self.online = {"on": True, "off": False}
        self.polled: list[str] = []
        self.sent: list[tuple[str, str]] = []
        for obj, attr, fake in ((self.ctrl.apps.catalog, "get_profile", profiles.__getitem__),
                                (self.ctrl, "check_node_health", self.health), (self.ctrl.apps, "_worker_request", self.worker)):
            patcher = mock.patch.object(obj, attr, side_effect=fake)
            patcher.start()
            self.addCleanup(patcher.stop)

    def health(self, node) -> NodeSnapshot:
        self.polled.append(node.id)
        up = self.online[node.id]
        return NodeSnapshot(node=node, online=up, health={"tools": {"docker": True}} if up else {}, unreachable=not up)

    def worker(self, node, method, path, payload=None, **_kw):
        if path == "/services/deploy":
            self.sent.append((payload["name"], node.id))
            self.online["off"] = len(self.sent) >= 2  # the other phone comes back while the template deploys
        return 200, {"deployed": True, "service": {"name": (payload or {}).get("name"), "status": "running"}}

    def test_a_phone_that_is_off_is_waited_for_once_and_used_when_it_is_needed(self) -> None:
        res = self.ctrl.apps.deploy("abc-stack", expose=False)
        self.assertTrue(res["ok"], res)
        self.assertEqual(self.sent, [("a", "on"), ("b", "on"), ("c", "off")])
        self.assertEqual(self.polled.count("off"), 2)  # at the start, and because "c" can only run there

    def test_the_error_still_names_the_phone_that_is_off(self) -> None:
        with mock.patch.dict(self.online), mock.patch.object(self.ctrl.apps, "_worker_request", return_value=(
                200, {"deployed": True, "service": {}})), self.assertRaisesRegex(ValueError, "off: offline"):
            self.ctrl.apps.deploy("abc-stack", expose=False)

    def test_an_app_for_one_phone_does_not_wait_for_the_others(self) -> None:
        self.assertTrue(self.ctrl.apps.deploy("a", expose=False, target_node="on")["ok"])
        self.assertEqual(set(self.polled), {"on"})
        with self.assertRaisesRegex(ValueError, "off: offline"):
            self.online["off"] = False
            self.ctrl.apps.deploy("a", expose=False, target_node="off")


class UnchangedBackupTests(ClusterFixture):
    """The phone need not send an archive the Master already has. Any doubt means a full backup."""

    def setUp(self) -> None:
        super().setUp()
        self.place("db", "w1", {"docker-data/a.txt": b"one"})
        self.replies: list[dict] = []
        self.tamper = lambda reply: reply
        real = self.cluster.request

        def request(node, method, path, payload=None, **kw):
            if path != "/backup/snapshot":
                return real(node, method, path, payload, **kw)
            sup = _FakeSupervisor(self.root, self.cluster.services[node.id], self.cluster.data[node.id])
            res = create_worker_state_snapshot(
                snapshot_id=payload["snapshot_id"], node_id=node.id, supervisor=sup, backup_dir=None, store_local=False,
                return_archive_b64=True, app_filter=payload["app_filter"], known_fingerprint=payload.get("known_fingerprint", ""))
            res = self.tamper(res) if res.get("unchanged") else res
            self.replies.append(res)
            return 200, {**res, "ok": True}

        self.ctrl.apps._worker_request.side_effect = request

    def archives(self) -> list[dict]:
        return self.backups.store().load()["apps"]["db"]["archives"]

    def backup(self) -> tuple[dict, list[bool]]:
        """The result, and for each reply whether it carried an archive."""
        self.replies.clear()
        self.clock.advance(60)
        return self.backups.run_backup("db"), ["archive_b64" in r for r in self.replies]

    def test_only_changed_data_is_sent(self) -> None:
        first, sent = self.backup()
        self.assertEqual((first["ok"], first["unchanged"], sent), (True, False, [True]))
        for _ in range(5):  # more often than the retention: the one good archive stays
            again, sent = self.backup()
            self.assertEqual((again["ok"], again["unchanged"], sent), (True, True, [False]))
            self.assertEqual((again["snapshot_id"], again["data_files"]), (first["snapshot_id"], 1))
        self.assertEqual(len(self.archives()), 1)
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.cluster.data["w1"]["db"]["docker-data/a.txt"] = b"two"
        changed, sent = self.backup()
        self.assertEqual((changed["unchanged"], sent, len(self.archives())), (False, [True], 2))

    def test_a_missing_or_damaged_archive_is_made_again(self) -> None:
        self.backup()
        for spoil in (lambda p: p.write_bytes(p.read_bytes()[:-1] + b"?"), lambda p: p.unlink()):
            spoil(Path(self.archives()[-1]["path"]))
            res, sent = self.backup()
            self.assertEqual((res["ok"], res["unchanged"], sent), (True, False, [False, True]))
            self.assertTrue(self.backups.run_verify("db")["ok"])

    def test_a_failed_verification_asks_for_everything(self) -> None:
        self.backup()
        self.backups.store().update_app("db", lambda e: e["archives"][-1].update(verified_ok=False))
        res, sent = self.backup()
        self.assertEqual((res["ok"], res["unchanged"], sent), (True, False, [True]))

    def test_a_reply_that_proves_too_little_is_not_believed(self) -> None:
        self.backup()

        def other_files(r):
            return {**r, "manifest": {**r["manifest"], "files": {**r["manifest"]["files"], "appdata/db/docker-data/b": "0" * 64}}}

        doubts = {
            "other files": other_files,
            "no settings": lambda r: {k: v for k, v in r.items() if k != "app_meta_b64"},
            "other settings": lambda r: {**r, "app_meta_b64": base64.b64encode(b"{}").decode()},
            "warnings": lambda r: {**r, "warnings": ["skipped a folder"]},
            "no report": lambda r: {**r, "manifest": {**r["manifest"], "app_collection": {}}},
            "other phone": lambda r: {**r, "manifest": {**r["manifest"], "node_id": "w2"}},
            "other request": lambda r: {**r, "manifest": {**r["manifest"], "snapshot_id": "snap-old"}},
            "no manifest": lambda r: {**r, "manifest": None},
        }
        for why, self.tamper in doubts.items():
            with self.subTest(why):
                res, sent = self.backup()
                self.assertEqual((res["ok"], sent), (True, [False, True]))

    def test_another_deployment_is_an_error_as_before(self) -> None:
        self.ctrl.apps._record_app_state("db", node_id="w1", adapter="tier3_docker", tier=3, env_overrides={}, expose=False,
                                         ports=[], config_path=self.cfg_path, deployment_id="dep-1")
        self.assertTrue(self.backup()[0]["ok"])
        with self.ctrl.apps._edit_apps_state(self.cfg_path) as records:
            records["db"]["deployment_id"] = "dep-2"
        res, sent = self.backup()
        self.assertFalse(res["ok"])
        self.assertEqual(sent, [False, True])
        self.assertIn("differs from the Master record", res["error"])

    def test_the_phone_packs_everything_when_files_were_left_out(self) -> None:
        self.backup()
        known = self.archives()[-1]["fingerprint"]
        sup = _FakeSupervisor(self.root, self.cluster.services["w1"], self.cluster.data["w1"])
        whole = sup.collect_app_backup_entries

        def partly(name, *, max_bytes, report=None):
            entries = whole(name, max_bytes=max_bytes, report=report)[0]
            report["complete"] = False
            return entries, False, ""

        kw = {"snapshot_id": "snap-x", "node_id": "w1", "supervisor": sup, "backup_dir": None, "store_local": False,
              "return_archive_b64": True, "app_filter": "db", "known_fingerprint": known}
        reply = create_worker_state_snapshot(**kw)
        self.assertTrue(reply["unchanged"])
        self.assertEqual(content_fingerprint(reply["manifest"]["files"], "db"), known)
        sup.collect_app_backup_entries = partly  # type: ignore[method-assign]
        self.assertIn("archive_b64", create_worker_state_snapshot(**kw))
        self.assertIn("archive_b64", create_worker_state_snapshot(**{**kw, "known_fingerprint": "0" * 64}))


if __name__ == "__main__":
    unittest.main()
