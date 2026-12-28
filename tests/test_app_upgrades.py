"""Upgrades of deployed apps: the phone's side, the Master's steps, going back, CLI and API.

The Master talks to a real `ServiceSupervisor` in this process; only its container engine is a fake. Time is
injected, so nothing sleeps.
"""

from __future__ import annotations

import io
import json
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import app_upgrades, attention, supervisor
from phonecluster.app_upgrades import AppUpgradeManager, UpgradeRefused, compare_images
from phonecluster.apps import validate_profile
from phonecluster.config import AutoUpdateConfig, ClusterConfig, IngressRouteConfig, NodeConfig, load_config, save_config
from phonecluster.master import MasterController, NodeSnapshot
from phonecluster.state_vault import create_worker_state_snapshot
from phonecluster.supervisor import SERVICE_FEATURES, ServiceSupervisor

sys.path.insert(0, str(Path(__file__).resolve().parent))
from free_ports import free_port  # noqa: E402

PASSWORD = "hunter2-only-on-the-phone"


class Engine:
    """A container engine that keeps its containers in a dict. `images` says how each image behaves."""

    label = kind = "docker"
    passes_process_env = True
    socket_path = ""

    def __init__(self) -> None:
        self.here: set[str] = set()
        self.calls: list[str] = []
        self.containers: dict[str, dict] = {}
        self.behaviour: dict[str, dict] = {}
        self.pull_error = ""
        self.info: dict[str, dict] = {}  # what `image inspect` says about an image
        self.gate = threading.Event()
        self.gate.set()

    def argv(self, args: list[str]) -> list[str]:
        return ["docker", *args]

    def __call__(self, argv, **kw):
        verb, last = argv[1], argv[-1]
        out = SimpleNamespace(returncode=0, stdout="c0ffee", stderr="")
        if verb == "image" and argv[2] == "rm":
            self.calls.append(f"image {' '.join(argv[2:])}")
            if any(c["image"] == last for c in self.containers.values()):
                return SimpleNamespace(returncode=1, stdout="", stderr="image is in use")
            self.here.discard(last)
        elif verb == "image":
            out.returncode = 0 if last in self.here else 1
            if "--format" not in argv:
                out.stdout = json.dumps([self.info.get(i, {}) for i in argv[3:]])
        elif verb == "pull":
            self.calls.append(f"pull {last}")
            self.gate.wait(5)
            if self.pull_error:
                return SimpleNamespace(returncode=1, stdout="", stderr=self.pull_error)
            self.here.add(last)
        elif verb == "run":
            name = argv[argv.index("--name") + 1]
            image = next(a for a in argv if a in self.here)
            how = {"state": "running", "restarts": 0, "health": "", "answers": True, **self.behaviour.get(image, {})}
            self.calls.append(f"run {image}")
            if how.get("run_error"):
                return SimpleNamespace(returncode=125, stdout="", stderr=how["run_error"])
            self.containers[name] = {"image": image, "argv": argv, **how}
        elif verb in ("stop", "rm"):
            self.calls.append(verb)
            self.containers.pop(last, None)
        elif verb == "inspect" and "--type" in argv and last in self.containers:
            c = self.containers[last]
            out.stdout = f"{c['state']}|{c['restarts']}|{c['health']}"
        elif verb == "inspect":
            out.returncode = 1
        return out


def payload(image: str, **extra) -> dict:
    return {"name": "web", "adapter": "tier3_docker", "adapters": {"tier3_docker": {"image": image}}, **extra}


class WorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.eng = Engine()
        self.sup = self.start()

    def start(self) -> ServiceSupervisor:
        sup = ServiceSupervisor(SimpleNamespace(node_id="n1", on_battery=False), state_dir=self.dir,
                                docker_data_root=self.dir / "data", cmd_runner=self.eng)
        sup._container_engine = lambda: self.eng  # type: ignore[method-assign]
        return sup

    def upgrade(self, image: str, old: str, new: str = "b" * 32, *, keep=(), known=(), **extra):
        return self.sup.deploy_service(payload(image, upgrade={
            "from_deployment_id": old, "deployment_id": new, "keep_env": None if keep is None else list(keep), "known_env": list(known)}, **extra))

    def first(self, **extra) -> str:
        code, reply = self.sup.deploy_service(payload("web:1", **extra))
        self.assertEqual(code, 200, reply)
        return reply["service"]["deployment_id"]

    def test_an_upgrade_keeps_the_old_definition_and_rollback_returns_to_it(self) -> None:
        old = self.first(env={"TZ": "UTC", "DB_PASSWORD": PASSWORD}, user_note="old")
        code, reply = self.upgrade("web:2", old, keep=["DB_PASSWORD"], env={"TZ": "CET"})
        self.assertEqual((code, reply["service"]["kept_env"]), (200, ["DB_PASSWORD"]), reply)
        self.assertNotIn(PASSWORD, json.dumps(reply))
        self.assertEqual(self.sup._services["web"].env, {"TZ": "CET", "DB_PASSWORD": PASSWORD})
        self.assertEqual(reply["service"]["previous"], {"deployment_id": old, "image": "web:1"})
        self.assertNotIn("upgrade", self.sup._services["web"].manifest)
        self.assertEqual(stat.S_IMODE(self.sup.services_file.stat().st_mode), 0o600)

        self.sup = self.start()  # a restarted worker still has it
        ask = {"action": "rollback", "if_deployment_id": "b" * 32, "to_deployment_id": old, "deployment_id": "c" * 32}
        self.assertEqual(self.sup.service_action("web", {**ask, "to_deployment_id": "other"})[0], 409)
        self.assertEqual(self.sup.service_action("web", {**ask, "deployment_id": "short"})[0], 400)
        self.assertEqual(self.sup.service_action("web", {**ask, "if_deployment_id": old})[0], 409)
        code, reply = self.sup.service_action("web", ask)
        self.assertEqual(code, 200, reply)
        svc = self.sup._services["web"]
        self.assertEqual((svc.image, svc.env, svc.manifest["user_note"]), ("web:1", {"TZ": "UTC", "DB_PASSWORD": PASSWORD}, "old"))
        self.assertEqual(reply["service"]["deployment_id"], "c" * 32)
        self.assertNotIn("previous", reply["service"])
        self.assertEqual(self.sup.service_action("web", {**ask, "if_deployment_id": "c" * 32})[0], 409)  # used up
        self.assertNotIn("previous", json.loads(self.sup.services_file.read_text()))

    def told(self, image: str, version: str = "", built: str = "2026-12-01T10:00:00Z") -> None:
        labels = {"org.opencontainers.image.version": version} if version else None
        self.eng.info[image] = {"Created": built, "Config": {"Labels": labels}}

    def replace_latest(self, image: str, **kw) -> tuple[int, dict, str]:
        """Deploy web:latest with data, then `image` over it: (code, answer, the image that runs afterwards)."""
        docker, first = {"mounts": [{"subpath": "data", "container": "/data"}]}, kw.pop("first", "web:latest")
        code, reply = self.sup.deploy_service(payload(first, adapters={"tier3_docker": {"image": first, **docker}}))
        self.assertEqual(code, 200, reply)
        if kw.pop("upgrade", False):
            kw["upgrade"] = {"from_deployment_id": reply["service"]["deployment_id"], "deployment_id": "b" * 32, "keep_env": []}
        code, reply = self.sup.deploy_service(payload(image, adapters={"tier3_docker": {"image": image, **docker, **kw.pop("docker", {})}}, **kw))
        return code, reply, self.eng.containers["pc-app-web"]["image"]

    def test_an_app_on_latest_never_goes_back_to_an_older_version(self) -> None:
        self.told("web:latest", "2.6.0")
        self.told("web:2.5.1", "2.5.1", built="2026-12-20T10:00:00Z")  # rebuilt later, and still the older version
        code, reply, runs = self.replace_latest("web:2.5.1", env={"TZ": "CET"}, docker={"pids_limit": 64})
        self.assertEqual((code, runs, reply["service"]["image"]), (200, "web:latest", "web:latest"), reply)
        self.assertIn("newer version (2.6.0) than 2.5.1", reply["service"]["image_kept"])
        self.assertEqual(self.sup._services["web"].env["TZ"], "CET")  # the new settings still count
        self.assertIn("64", self.eng.containers["pc-app-web"]["argv"])
        code, reply, runs = self.replace_latest("web:2.5.1", upgrade=True)
        self.assertEqual((code, runs), (409, "web:latest"))
        self.assertIn("newer version (2.6.0)", reply["error"])

    def test_an_app_on_latest_moves_to_a_version_that_is_not_older(self) -> None:
        self.told("web:latest", "2.5.1", built="2026-12-20T10:00:00Z")
        for version in ("2.5.1", "2.10.0"):
            self.told(f"web:{version}", version)
            code, reply, runs = self.replace_latest(f"web:{version}")
            self.assertEqual((code, runs), (200, f"web:{version}"), reply)
            self.assertNotIn("image_kept", reply["service"])

    def test_a_tag_for_a_whole_line_moves_too(self) -> None:
        for tag, version, runs in (("web:2", "2.6.0", "web:2"), ("web:2.5", "2.5.0", "web:2.5.1"), ("web:3", "3.0.0", "web:2.5.1"),
                                   ("web:2.6.0", "2.6.0", "web:2.5.1")):  # a fixed version is the Master's to judge
            with self.subTest(tag=tag):
                self.sup.service_action("web", {"action": "remove"})
                self.told(tag, version)
                self.told("web:2.5.1", "2.5.1")
                self.assertEqual(self.replace_latest("web:2.5.1", first=tag)[2], runs)

    def test_without_a_version_on_the_image_the_newer_build_counts_as_newer(self) -> None:
        for latest, label, built, kept in (
            ("", "", "2026-12-02T10:00:00Z", True), ("", "", "2026-11-30T10:00:00Z", False), ("main", "2.5.1", "2026-12-02T10:00:00Z", True),
            ("24.4", "24.4", "2026-12-02T10:00:00Z", True),  # the label of the system below the app, on both
            ("", "", "1980-01-01T00:00:00Z", False), ("", "", "", False),  # nothing to go by
        ):
            with self.subTest(latest=latest, built=built):
                self.told("web:latest", latest, built)
                self.told("web:2.5.1", label)
                _code, reply, runs = self.replace_latest("web:2.5.1")
                self.assertEqual((runs, "image_kept" in reply["service"]), ("web:latest" if kept else "web:2.5.1", kept), reply)
        self.told("web:latest", "", "2026-12-02T10:00:00Z")
        code, reply, runs = self.replace_latest("web:2.5.1", docker={"mounts": []})
        self.assertEqual(runs, "web:latest")  # the running one has data
        self.eng.info.clear()
        self.assertEqual(self.replace_latest("web:2.5.1")[2], "web:2.5.1")

    def test_an_upgrade_of_another_deployment_or_without_its_password_changes_nothing(self) -> None:
        old = self.first()
        self.eng.calls.clear()
        self.assertEqual(self.upgrade("web:2", "another")[0], 409)
        code, reply = self.upgrade("web:2", old, keep=["DB_PASSWORD"])
        self.assertEqual((code, "DB_PASSWORD" in reply["error"]), (409, True))
        for bad in ({"deployment_id": "x"}, {"keep_env": "all"}, {"from_deployment_id": 3}):
            ask = {"from_deployment_id": old, "deployment_id": "b" * 32, "keep_env": [], **bad}
            self.assertEqual(self.sup.deploy_service(payload("web:2", upgrade=ask))[0], 400, bad)
        self.assertEqual(self.eng.calls, [])

    def test_unknown_passwords_of_an_older_deployment_are_kept(self) -> None:
        old = self.first(env={"DB_PASSWORD": PASSWORD, "API_KEY": "made-by-master", "HTTP_PROXY": "http://u:p@m:1", "TZ": "UTC"})
        code, reply = self.upgrade("web:2", old, keep=None, known=["API_KEY"], env={"DB_PASSWORD": "from-the-profile", "API_KEY": "new"})
        self.assertEqual((code, reply["service"]["kept_env"]), (200, ["DB_PASSWORD"]))
        self.assertEqual(self.sup._services["web"].env, {"DB_PASSWORD": PASSWORD, "API_KEY": "new"})

    def test_a_deploy_or_removal_forgets_the_previous_definition(self) -> None:
        self.upgrade("web:2", self.first())
        self.assertIn("web", self.sup._previous)
        self.sup.deploy_service(payload("web:3"))
        self.assertEqual(self.sup._previous, {})
        self.upgrade("web:4", self.sup._services["web"].manifest["_deployment_id"])
        self.assertEqual(self.sup.service_action("web", {"action": "remove"})[0], 200)
        self.assertEqual(self.sup._previous, {})

    def test_a_failed_download_keeps_the_running_version(self) -> None:
        old = self.first()
        self.eng.calls.clear()
        self.eng.pull_error = "manifest unknown"
        self.assertEqual(self.upgrade("web:2", old)[0], 500)
        self.assertEqual((self.eng.calls, self.sup._services["web"].image, self.sup._previous), (["pull web:2"], "web:1", {}))

    def test_check_reports_what_the_engine_and_the_port_say(self) -> None:
        self.first(ports=[{"proto": "tcp", "internal": 80, "expose": 18080}])
        self.eng.containers["pc-app-web"].update(restarts=2, health="starting")
        with mock.patch.object(supervisor, "_answers", return_value=False) as probe:
            code, reply = self.sup.service_action("web", {"action": "check"})
        probe.assert_called_once_with(18080)
        self.assertEqual(code, 200)
        self.assertEqual({k: reply["check"][k] for k in ("state", "restarts", "health", "port")},
                         {"state": "running", "restarts": 2, "health": "starting", "port": {"port": 18080, "answers": False}})
        self.eng.containers.clear()
        self.assertEqual(self.sup.service_action("web", {"action": "check"})[1]["check"]["state"], "missing")
        self.sup.service_action("web", {"action": "stop"})
        self.assertEqual(self.sup.service_action("web", {"action": "check"})[1]["check"]["paused"], "stopped by hand")

    def test_a_port_that_drops_connections_at_once_does_not_answer(self) -> None:
        import socket

        with socket.create_server(("127.0.0.1", 0)) as srv:
            port = srv.getsockname()[1]
            held: list = []

            def serve() -> None:
                srv.accept()[0].close()
                held.append(srv.accept()[0])

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            self.assertFalse(supervisor._answers(port, 2.0))
            self.assertTrue(supervisor._answers(port, 0.2))
            t.join(20.0)
            for s in held:
                s.close()
        self.assertFalse(supervisor._answers(port))

    def test_prefetch_can_wait_and_says_how_it_went(self) -> None:
        def ask(wait=5, image="web:1"):
            code, reply = self.sup.prefetch_images({"images": [image], "wait_sec": wait})
            self.assertEqual(code, 200)
            return reply["images"][image]

        self.eng.gate.clear()
        self.assertEqual(ask(0), {"state": "downloading"})
        self.eng.gate.set()
        self.assertEqual(ask(), {"state": "present"})
        self.eng.pull_error = "manifest unknown"
        self.assertEqual(ask(image="web:9"), {"state": "error", "error": "manifest unknown"})
        # A download that fails between two questions is reported once and then tried again.
        self.eng.gate.clear()
        self.assertEqual(ask(0, "web:9"), {"state": "downloading"})
        pull = self.sup._pulls["web:9"]
        self.eng.gate.set()
        self.assertTrue(pull.done.wait(20.0))
        pulls = len(self.eng.calls)
        self.assertEqual((ask(image="web:9")["state"], len(self.eng.calls)), ("error", pulls))
        self.eng.pull_error = ""
        self.assertEqual(ask(image="web:9"), {"state": "present"})
        self.sup.worker_state.on_battery = True
        self.assertEqual(ask()["state"], "error")
        for bad in (-1, 61, "5", True):
            self.assertEqual(self.sup.prefetch_images({"images": ["web:1"], "wait_sec": bad})[0], 400, bad)


class CompareTests(unittest.TestCase):
    def check(self, old: str, new: str, status: str, major: bool, *, stateful: bool = True) -> str:
        got = compare_images(old, new, stateful=stateful)
        self.assertEqual((got["status"], got["major"]), (status, major), (old, new, got))
        return got["reason"]

    def test_versions(self) -> None:
        self.check("postgres:16.4", "postgres:16.4", "current", False)
        self.check("postgres:16.4-alpine", "postgres:16.6-alpine", "update", False)
        self.check("postgres:16", "postgres:16.4", "update", False)
        self.assertIn("may not be able to read", self.check("postgres:16.4", "postgres:17.2", "update", True))
        self.check("traefik/whoami:v1.10.0", "traefik/whoami:v2.0.0", "update", False, stateful=False)
        self.check("app:0.23.1", "app:0.24.0", "update", True)  # below 1.0 the second number counts
        self.check("app:0.23.1", "app:0.23.2", "update", False)

    def test_what_cannot_be_sized_counts_as_a_big_step(self) -> None:
        self.check("postgres:16.4-alpine", "postgres:16.6", "update", True)  # other system libraries, other sorting
        self.check("postgres:16", "ghcr.io/x/postgres:16", "update", True)
        a, b = "app@sha256:" + "a" * 64, "app@sha256:" + "b" * 64
        self.check(a, b, "update", True)
        self.check(a, b, "update", False, stateful=False)

    def test_moving_tags_are_not_compared_and_older_is_called_older(self) -> None:
        for old, new in (("app:latest", "app:latest"), ("app", "app:1.2"), ("app:1.2", "app:stable")):
            self.assertIn("no fixed version", self.check(old, new, "unknown", True))
        self.assertIn("keeps the running one if that is newer than 1.2", self.check("app:latest", "app:1.2", "unknown", True))
        self.assertIn("older version", self.check("app:2.1", "app:2.0", "downgrade", True))
        self.check("app:2.1", "app:2.0", "downgrade", False, stateful=False)
        self.check("not an image", "app:1", "unknown", False)


class Clock:
    def __init__(self) -> None:
        self.t = 1_800_000_000.0

    def __call__(self) -> float:
        return self.t

    def sleep(self, sec: float) -> None:
        self.t += sec


def app_profile(name: str, image: str, **extra) -> dict:
    docker = {"image": image, **extra.pop("docker", {})}
    return validate_profile({"name": name, "adapters": {"tier3_docker": docker}, **extra})


class MasterFixture(unittest.TestCase):
    """One Master and the phone `w1`. The phone's supervisor is real."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg_path = self.root / "config" / "cluster.json"
        self.cfg_path.parent.mkdir()
        cfg = ClusterConfig(
            cluster_name="up", auth_token="local-test-token-0123456789",
            nodes=[NodeConfig(id="master", host="127.0.0.1", role="master"), NodeConfig(id="w1", host="127.0.0.11", tier=3),
                   NodeConfig(id="w2", host="127.0.0.12", tier=3)],
            auto_update=AutoUpdateConfig(master_backup_dir=str(self.root / "backups"),
                                         extra_backup_roots=[str(self.root)], min_free_disk_mb=1),
        )
        save_config(cfg, self.cfg_path)
        self.ctrl = MasterController(load_config(self.cfg_path))
        self.ctrl.alerts = mock.Mock()
        self.ctrl.app_backups._config_path = self.cfg_path
        self.ctrl.failover._config_path = self.cfg_path
        self.clock = Clock()
        self.up = AppUpgradeManager(self.ctrl, sleep=self.clock.sleep, clock=self.clock, now=self.clock)
        self.ctrl.app_upgrades = self.up
        self.hold = ""
        self.ctrl.ups_guard.hold_reason = lambda **_k: self.hold  # type: ignore[method-assign]

        self.eng = Engine()
        self.sup = ServiceSupervisor(SimpleNamespace(node_id="w1", on_battery=False), state_dir=self.root / "phone",
                                     docker_data_root=self.root / "phone" / "data", cmd_runner=self.eng)
        self.sup._container_engine = lambda: self.eng  # type: ignore[method-assign]
        self.features = list(SERVICE_FEATURES)
        self.health = {"mem_available_mb": 4096, "disk_free_gb": 20.0, "disk_total_gb": 64.0}
        self.online = True
        self.calls: list[tuple[str, dict]] = []
        self.before = None  # hook(path, payload) -> reply or None
        self.after = None  # hook(path, payload, reply) -> reply
        self.patch(self.ctrl.apps, "_worker_request", side_effect=self.phone)
        self.patch(self.ctrl, "poll_health", side_effect=self.poll)
        self.patch(self.ctrl, "probe_tcp_endpoint", return_value={"reachable": True})
        self.patch(supervisor, "_answers", side_effect=lambda *_a: self.container().get("answers", False))
        self.profiles = {
            "web": app_profile("web", "web:1.0", ports=[{"proto": "tcp", "internal": 80, "expose": 18080}]),
            "db": app_profile("db", "db:16.1", move_requires_restore=True, docker={"mounts": [{"subpath": "data", "container": "/data"}]}),
        }
        self.patch(self.ctrl.apps.catalog, "get_profile", side_effect=lambda n: json.loads(json.dumps(self.profiles[n])))

    def patch(self, obj, attr, **kw):
        p = mock.patch.object(obj, attr, **kw)
        self.addCleanup(p.stop)
        return p.start()

    def container(self) -> dict:
        return next(iter(self.eng.containers.values()), {})

    def poll(self, *_a, node_ids=None, **_k) -> list[NodeSnapshot]:
        out = []
        for n in self.ctrl.config.nodes:
            if node_ids is None or n.id in node_ids:
                health = {**self.health, "service_features": self.features, "managed_services": self.sup.list_services() if n.id == "w1" else []}
                out.append(NodeSnapshot(node=n, online=self.online, health=health if self.online else {}))
        return out

    def phone(self, node, method, path, payload=None, **_kw):
        payload = json.loads(json.dumps(payload or {}))
        if not self.online or node.id != "w1":
            return 503, {"error": "worker unreachable"}
        if method == "POST":
            self.calls.append((path, payload))
        if self.before is not None:
            reply = self.before(path, payload)
            if reply is not None:
                return reply
        code, reply = self.answer(method, path, payload)
        if UPGRADE not in self.features:
            for svc in [reply.get("service"), *(reply.get("services") or [])]:
                if svc:
                    svc.pop("image", None)
                    svc.pop("previous", None)
        return self.after(path, payload, (code, reply)) if self.after is not None else (code, reply)

    def answer(self, method, path, payload):
        if method == "GET" and path == "/services":
            return 200, {"services": self.sup.list_services()}
        if path == "/services/deploy":
            if UPGRADE not in self.features:
                payload.pop("upgrade", None)
            return self.sup.deploy_service(payload)
        if path == "/services/prefetch":
            if UPGRADE not in self.features:
                payload.pop("wait_sec", None)
                return 200, {"ok": True, "queued": 1}
            return self.sup.prefetch_images(payload)
        if path.startswith("/services/"):
            return self.sup.service_action(path.split("/")[2], payload)
        if path == "/backup/snapshot":
            res = create_worker_state_snapshot(
                snapshot_id=payload["snapshot_id"], node_id="w1", supervisor=self.sup, backup_dir=None, store_local=False,
                return_archive_b64=True, app_filter=payload["app_filter"])
            return 200, {**res, "ok": True}
        return 404, {"error": "Not found"}

    def deploy(self, app: str, **kw) -> dict:
        res = self.ctrl.apps.deploy(app, target_node="w1", config_path=self.cfg_path, **kw)
        self.assertTrue(res["ok"], res)
        if app == "db":
            (self.root / "phone" / "data" / "db" / "data" / "rows.txt").write_text("before the upgrade")
        self.eng.calls.clear()
        self.calls.clear()
        return self.record(app)

    def record(self, app: str) -> dict:
        return self.ctrl.apps.load_apps_state(config_path=self.cfg_path)[app]

    def history(self, app: str) -> dict:
        return self.up.history().load().get(app) or {}

    def pin(self, app: str, image: str, **docker) -> None:
        self.profiles[app]["adapters"]["tier3_docker"].update(image=image, **docker)

    def row(self, app: str) -> dict:
        return next(r for r in self.up.check_deployed_upgrades() if r["app"] == app)

    def refused(self, *a, **kw) -> str:
        with self.assertRaises(UpgradeRefused) as cm:
            self.up.upgrade_app(*a, **kw)
        return str(cm.exception)


UPGRADE = app_upgrades.UPGRADE_FEATURE


class DriftTests(MasterFixture):
    def test_one_row_per_app(self) -> None:
        self.deploy("web")
        self.deploy("db")
        self.assertEqual((self.row("web")["up_to_date"], self.row("web")["update_available"]), (True, False))
        self.pin("web", "web:1.1")
        self.pin("db", "db:17.0")
        self.calls.clear()
        web, db = self.row("web"), self.row("db")
        self.assertEqual({k: web[k] for k in ("node_id", "running_image", "target_image", "stateful", "up_to_date", "update_available", "major")},
                         {"node_id": "w1", "running_image": "web:1.0", "target_image": "web:1.1", "stateful": False,
                          "up_to_date": False, "update_available": True, "major": False})
        self.assertEqual((db["stateful"], db["major"], db["update_available"]), (True, True, True))
        self.assertEqual(self.calls, [])
        self.pin("web", "web:0.9")
        self.assertEqual((self.row("web")["downgrade"], self.row("web")["update_available"]), (True, False))
        self.pin("web", "web:latest")
        self.assertEqual((self.row("web")["up_to_date"], self.row("web")["update_available"]), (None, False))

    def test_a_newer_latest_is_kept_and_the_record_says_so(self) -> None:
        self.profiles["db"]["move_requires_restore"] = False  # else the Master already asks for the version that runs
        self.pin("db", "db:latest")
        self.deploy("db")
        self.pin("db", "db:16.1")
        for image, version in (("db:latest", "17.0"), ("db:16.1", "16.1")):
            self.eng.info[image] = {"Created": "2026-12-01T10:00:00Z", "Config": {"Labels": {"org.opencontainers.image.version": version}}}
        res = self.ctrl.apps.deploy("db", target_node="w1", config_path=self.cfg_path)
        self.assertIn("runs a newer version (17.0) than 16.1", " ".join(res["warnings"]))
        self.assertEqual((self.row("db")["running_image"], self.container()["image"]), ("db:latest", "db:latest"))
        with self.assertRaisesRegex(UpgradeRefused, "runs a newer version"):
            self.up.upgrade_app("db", allow_major=True, skip_backup=True)
        self.assertEqual(self.container()["image"], "db:latest")

    def test_a_record_without_an_image_asks_the_phone_once(self) -> None:
        self.deploy("web")
        with self.ctrl.apps._edit_apps_state(self.cfg_path) as records:
            del records["web"]["image"]
        with mock.patch.object(self.ctrl.apps, "list_deployed", wraps=self.ctrl.apps.list_deployed) as asked:
            self.assertEqual((self.row("web")["running_image"], self.row("web")["up_to_date"]), ("web:1.0", True))
        asked.assert_called_once()
        self.up._seen_images.clear()
        self.online = False
        row = self.row("web")
        self.assertEqual((row["running_image"], row["up_to_date"]), ("", None))
        self.assertIn("did not say", row["reason"])

    def test_other_apps_and_missing_profiles_do_not_break_the_list(self) -> None:
        self.deploy("web")
        for name, adapter in (("gone", "tier3_docker"), ("mqtt", "tier2_debian")):
            self.ctrl.apps._record_app_state(name, node_id="w1", adapter=adapter, tier=3, env_overrides={}, expose=False,
                                             image="x:1", config_path=self.cfg_path)
        rows = {r["app"]: r for r in self.up.check_deployed_upgrades()}
        self.assertEqual((rows["mqtt"]["applicable"], rows["mqtt"]["up_to_date"]), (False, None))
        self.assertIn("no profile", rows["gone"]["reason"])
        self.assertTrue(rows["web"]["up_to_date"])
        self.up.history().path.write_text("{broken")
        self.assertIn("history", self.row("web")["history_error"])


class UpgradeTests(MasterFixture):
    def test_an_app_without_data_is_upgraded_in_place(self) -> None:
        old = self.deploy("web", env_overrides={"TZ": "UTC", "ADMIN_PASSWORD": PASSWORD}, limits={"max_ram_mb": 300})
        self.assertEqual(old["private_env"], ["ADMIN_PASSWORD"])
        self.pin("web", "web:1.1")
        steps: list[str] = []
        res = self.up.upgrade_app("web", progress=steps.append)
        self.assertEqual((res["ok"], res["result"], res["snapshot_id"], res["warnings"]), (True, "upgraded", "", []), res)
        self.assertEqual(self.eng.calls[0], "pull web:1.1")
        self.assertEqual(self.eng.calls[-1], "run web:1.1")
        new = self.record("web")
        for key in ("installation_id", "env", "expose", "ports", "limits", "node_id", "private_env"):
            self.assertEqual(new[key], old[key], key)
        self.assertEqual(new["image"], "web:1.1")
        self.assertNotEqual(new["deployment_id"], old["deployment_id"])
        self.assertEqual(self.sup._services["web"].env["ADMIN_PASSWORD"], PASSWORD)
        self.assertEqual(self.sup._services["web"].ram_mb_reserved, 300)
        entry = self.history("web")
        self.assertEqual((entry["last"]["result"], entry["last"]["from_image"], "pending" in entry), ("upgraded", "web:1.0", False))
        self.assertEqual(stat.S_IMODE(self.up.history().path.stat().st_mode), 0o600)
        self.assertNotIn(PASSWORD, self.up.history().path.read_text() + (self.cfg_path.parent / "apps_state.json").read_text())
        self.assertEqual(self.up.upgrade_app("web")["result"], "current")
        self.assertIn("Checking that 1.1 works", steps)

    def test_dry_run_changes_nothing(self) -> None:
        self.deploy("db")
        self.pin("db", "db:16.2")
        plan = self.up.upgrade_app("db", dry_run=True)
        self.assertEqual((plan["dry_run"], plan["backup"], len(plan["steps"])), (True, True, 5))
        self.assertEqual((self.eng.calls, self.calls, self.history("db")), ([], [], {}))
        self.assertFalse(any(k.startswith("_") for k in plan))

    def test_an_app_with_data_is_backed_up_and_checked_first(self) -> None:
        self.deploy("db")
        self.pin("db", "db:16.2")
        res = self.up.upgrade_app("db")
        self.assertTrue(res["ok"], res)
        entry = self.ctrl.app_backups.store().load()["apps"]["db"]
        self.assertEqual((entry["last_verified_ok_snapshot_id"], res["snapshot_id"]), (res["snapshot_id"], entry["archives"][-1]["snapshot_id"]))
        paths = [p for p, _ in self.calls]
        self.assertLess(paths.index("/backup/snapshot"), paths.index("/services/deploy"))
        self.assertFalse(self.ctrl.app_backups._job_lock.locked())

    def test_a_failed_backup_or_check_stops_before_anything_is_touched(self) -> None:
        rec = self.deploy("db")
        self.pin("db", "db:16.2")
        self.before = lambda path, _p: (500, {"error": "storage full"}) if path == "/backup/snapshot" else None
        self.assertIn("storage full", self.refused("db"))
        self.before = None
        with mock.patch("phonecluster.app_backups.verify_archive_by_restore", side_effect=ValueError("the database is damaged")):
            self.assertIn("the database is damaged", self.refused("db"))
        self.assertEqual(([c for c in self.eng.calls if not c.startswith("pull")], self.record("db")), ([], rec))
        self.assertNotIn("pending", self.history("db"))
        res = self.up.upgrade_app("db", skip_backup=True)
        self.assertEqual((res["ok"], res["snapshot_id"]), (True, ""))

    def test_a_failed_download_leaves_the_old_version_alone(self) -> None:
        rec = self.deploy("web")
        self.pin("web", "web:9.9")
        self.eng.pull_error = "manifest unknown"
        said = self.refused("web")
        self.assertIn("manifest unknown", said)
        self.assertIn("keeps running", said)
        self.assertEqual((self.eng.calls, self.record("web"), self.container()["image"]), (["pull web:9.9"], rec, "web:1.0"))

    def test_a_version_that_crashes_goes_back_to_the_previous_definition(self) -> None:
        rec = self.deploy("db", env_overrides={"DB_PASSWORD": PASSWORD})
        old = json.loads(json.dumps(self.sup._services["db"].manifest))
        # The new profile differs in more than its image.
        self.pin("db", "db:16.2", mounts=[{"subpath": "other", "container": "/var/lib/db"}], command=["--new-flag"])
        self.eng.behaviour["db:16.2"] = {"state": "restarting", "restarts": 7}
        res = self.up.upgrade_app("db")
        self.assertEqual((res["ok"], res["result"]), (False, "rolled_back"), res)
        self.assertIn("keeps crashing", res["error"])
        svc = self.sup._services["db"]
        self.assertEqual({**svc.manifest, "_deployment_id": ""}, {**old, "_deployment_id": ""})
        self.assertEqual((self.container()["image"], svc.env["DB_PASSWORD"]), ("db:16.1", PASSWORD))
        now = self.record("db")
        self.assertEqual({**now, "deployment_id": "", "revision": "", "updated_at": 0}, {**rec, "deployment_id": "", "revision": "", "updated_at": 0})
        self.assertEqual(now["deployment_id"], svc.manifest["_deployment_id"])
        warning = " ".join(res["warnings"])
        archive = self.ctrl.app_backups.latest_archive("db")
        self.assertIn(archive["snapshot_id"], warning)
        self.assertIn(archive["path"], warning)
        self.assertEqual((self.root / "phone" / "data" / "db" / "data" / "rows.txt").read_text(), "before the upgrade")
        self.assertEqual((self.history("db")["last"]["result"], "pending" in self.history("db"), "rollback" in self.history("db")),
                         ("rolled_back", False, False))

    def test_a_container_that_cannot_start_a_silent_port_and_a_failing_health_check_go_back(self) -> None:
        for how, why in (({"run_error": "exec format error"}, "exec format error"), ({"answers": False}, "does not answer"),
                         ({"health": "unhealthy"}, "health check fails")):
            self.eng.behaviour = {"web:1.1": how}
            self.pin("web", "web:1.0")
            self.deploy("web")
            self.pin("web", "web:1.1")
            res = self.up.upgrade_app("web", health_timeout_sec=60)
            self.assertEqual((res["result"], res["warnings"], self.container()["image"]), ("rolled_back", [], "web:1.0"), res)
            self.assertIn(why, res["error"])

    def test_a_slow_start_is_given_time(self) -> None:
        self.deploy("web")
        self.pin("web", "web:1.1")
        self.eng.behaviour["web:1.1"] = {"answers": False}
        start = self.clock.t

        def ready_later(path, payload):
            if payload.get("action") == "check" and self.clock.t - start > 200:
                self.container()["answers"] = True

        self.before = ready_later
        self.assertTrue(self.up.upgrade_app("web")["ok"])
        self.assertGreater(self.clock.t - start, 200)

    def test_the_new_version_is_watched_for_ten_seconds_and_not_longer(self) -> None:
        self.deploy("web")
        self.pin("web", "web:1.1")
        slept: list[float] = []
        self.up._sleep = lambda sec: (slept.append(sec), self.clock.sleep(sec))
        self.assertTrue(self.up.upgrade_app("web")["ok"])
        self.assertAlmostEqual(sum(slept), app_upgrades.STABLE_SEC)
        self.assertEqual(sum(p.endswith("/action") for p, _ in self.calls), 7)  # before, after, and five times until it is stable

    def test_a_port_that_never_answered_is_not_held_against_the_new_version(self) -> None:
        self.eng.behaviour = {"web:1.0": {"answers": False}, "web:1.1": {"answers": False}}
        self.deploy("web")
        self.pin("web", "web:1.1")
        res = self.up.upgrade_app("web")
        self.assertTrue(res["ok"])
        self.assertIn("did not answer before", res["warnings"][0])

    def test_when_the_old_version_does_not_come_back_that_is_said_and_can_be_retried(self) -> None:
        self.deploy("db")
        self.pin("db", "db:16.2")
        self.eng.behaviour = {"db:16.1": {"run_error": "no space left"}, "db:16.2": {"run_error": "bad"}}
        res = self.up.upgrade_app("db")
        self.assertEqual((res["ok"], res["result"]), (False, "uncertain"))
        self.assertIn("no space left", res["error"])
        self.assertIn("pending", self.history("db"))
        self.ctrl.alerts.dispatch.assert_called_once()
        self.assertTrue(self.row("db")["interrupted"])
        self.assertIn("Finish that first", self.refused("db"))
        self.eng.behaviour = {}
        res = self.up.rollback_app("db")
        self.assertEqual((res["ok"], res["result"], self.container()["image"]), (True, "rolled_back", "db:16.1"), res)
        self.assertNotIn("pending", self.history("db"))

    def test_big_steps_need_a_yes(self) -> None:
        self.deploy("db")
        self.pin("db", "db:17.0")
        self.assertIn("--allow-major", self.refused("db"))
        self.assertEqual(self.eng.calls, [])
        self.assertTrue(self.up.upgrade_app("db", allow_major=True)["ok"])

    def test_reasons_to_wait(self) -> None:
        self.deploy("web")
        self.pin("web", "web:1.1")

        def expect(text: str) -> None:
            for dry in (True, False):
                self.assertIn(text, self.refused("web", dry_run=dry))
            self.assertEqual(self.eng.calls, [])

        self.hold = "a power cut is in progress"
        expect("power cut")
        self.hold = ""
        self.health["disk_free_gb"] = 0.4
        expect("0.4 GB")
        self.health.update(disk_free_gb=0.0, disk_total_gb=0.0)  # unknown is not "full"
        self.assertTrue(self.up.upgrade_app("web", dry_run=True)["ok"])
        self.health["overheated"] = True
        expect("w1")
        self.health["overheated"] = False
        self.online = False
        expect("not reachable")
        self.online = True
        state = {"pending": {"web": {"uncertain_target": "w2"}}}
        with mock.patch.object(type(self.ctrl.failover.store()), "load", return_value=state):
            expect("pc failover reconcile web")
        for key in ("pending_move", "previous_copy"):
            with self.ctrl.apps._edit_apps_state(self.cfg_path) as records:
                records["web"][key] = {"node_id": "w2"}
            expect("unfinished move" if key == "pending_move" else "pc apps remove web --node w2")
            with self.ctrl.apps._edit_apps_state(self.cfg_path) as records:
                del records["web"][key]
        self.sup.service_action("web", {"action": "stop"})
        self.eng.calls.clear()
        expect("Start it first")
        self.assertIn("not deployed", self.refused("nothing"))

    def test_an_unreadable_history_stops_upgrades_and_rollback(self) -> None:
        self.deploy("web")
        self.pin("web", "web:1.1")
        for content in ("{broken", '{"schema_version": 1, "apps": {"web": {"pending": 3}}}'):
            self.up.history().path.write_text(content)
            self.assertIn("Cannot read the upgrade history", self.refused("web"))
            with self.assertRaises(UpgradeRefused):
                self.up.rollback_app("web")
            self.assertEqual(self.up.history().path.read_text(), content)

    def test_the_history_stays_small(self) -> None:
        with mock.patch.object(app_upgrades, "MAX_HISTORY_APPS", 3):
            for i in range(6):
                with self.up.history().edit(f"app{i}") as entry:
                    entry.update({"last": {"at": i}}, **({"pending": {"at": 0}} if i == 0 else {}))
        self.assertEqual(sorted(self.up.history().load()), ["app0", "app4", "app5"])

    def test_a_change_in_between_is_noticed(self) -> None:
        self.deploy("db")
        self.pin("db", "db:16.2")

        def redeploy_meanwhile(path, _payload):
            if path == "/services/prefetch":  # the lock is not held during the download
                self.before = None
                self.ctrl.apps.deploy("db", target_node="w1", config_path=self.cfg_path, env_overrides={"TZ": "CET"})

        self.before = redeploy_meanwhile
        self.assertIn("changed by something else", self.refused("db"))
        self.assertEqual(self.record("db")["env"], {"TZ": "CET"})

        def replaced_on_the_phone(path, _payload):
            if path == "/backup/snapshot":
                self.after = swap

        def swap(path, _payload, reply):
            self.after = self.before = None
            self.sup._services["db"].manifest["_deployment_id"] = "f" * 32
            return reply

        self.pin("db", "db:16.3")
        self.before = replaced_on_the_phone
        self.assertIn("another deployment", self.refused("db"))

    def test_nobody_else_can_change_the_app_during_the_upgrade(self) -> None:
        self.deploy("web")
        self.pin("web", "web:1.1")
        busy: list[bool] = []

        def try_it(path, _payload):
            if path == "/services/deploy":
                def other() -> None:
                    try:
                        with self.ctrl.apps._app_operation("web", self.cfg_path):
                            busy.append(False)
                    except (ValueError, OSError, RuntimeError):
                        busy.append(True)
                t = threading.Thread(target=other, daemon=True)
                t.start()
                t.join(0.3)
                busy.append(t.is_alive() or busy[-1:] == [True])

        self.before = try_it
        self.assertTrue(self.up.upgrade_app("web")["ok"])
        self.assertTrue(busy[0])

    def test_a_lost_reply_is_resolved_by_looking(self) -> None:
        for lost_after in (True, False):
            self.pin("web", "web:1.0")
            self.deploy("web")
            self.pin("web", "web:1.1")
            lost = lambda path, _p, reply=None: (503, {"error": "connection reset"}) if path == "/services/deploy" else reply  # noqa: E731
            self.after, self.before = (lost, None) if lost_after else (None, lost)
            if lost_after:
                res = self.up.upgrade_app("web")
                self.assertEqual((res["result"], self.record("web")["image"]), ("upgraded", "web:1.1"), res)
                self.assertEqual(self.record("web")["deployment_id"], self.sup._services["web"].manifest["_deployment_id"])
            else:
                self.assertIn("did not start", self.refused("web"))
                self.assertEqual((self.container()["image"], "pending" in self.history("web")), ("web:1.0", False))
            self.after = self.before = None

    def test_a_phone_that_vanishes_leaves_an_open_end_that_the_next_command_closes(self) -> None:
        self.deploy("web")
        self.pin("web", "web:1.1")

        def unplug(path, _payload, reply):
            if path == "/services/deploy":
                self.online = False
            return reply

        self.after = unplug
        res = self.up.upgrade_app("web", health_timeout_sec=60)
        self.assertEqual(res["result"], "uncertain", res)
        self.assertIn("pc apps rollback web", res["error"])
        self.after, self.online = None, True
        res = self.up.upgrade_app("web")
        self.assertEqual((res["result"], self.container()["image"]), ("upgraded", "web:1.1"))

    def test_a_master_that_died_halfway(self) -> None:
        class Died(BaseException):
            pass

        def die_at(where: str, late: bool):
            def hook(path, _payload, reply=None):
                if path == where:
                    raise Died
                return reply
            self.before, self.after = (None, hook) if late else (hook, None)
            with self.assertRaises(Died):
                self.up.upgrade_app("db")
            self.before = self.after = None

        self.deploy("db")
        self.pin("db", "db:16.2")
        die_at("/services/deploy", late=False)
        self.assertTrue(self.row("db")["interrupted"])
        self.assertTrue(self.up.upgrade_app("db", dry_run=True)["interrupted"])
        res = self.up.rollback_app("db")
        self.assertEqual((res["result"], "changed nothing" in res["message"]), ("current", True))
        die_at("/services/deploy", late=True)  # the phone runs the new version, the record names the old one
        self.assertEqual((self.record("db")["image"], self.container()["image"]), ("db:16.1", "db:16.2"))
        res = self.up.upgrade_app("db")
        self.assertEqual((res["result"], self.record("db")["image"]), ("upgraded", "db:16.2"), res)
        self.assertEqual(self.record("db")["deployment_id"], self.sup._services["db"].manifest["_deployment_id"])
        self.pin("db", "db:16.3")
        die_at("/services/deploy", late=True)
        res = self.up.rollback_app("db")
        self.assertEqual((res["result"], self.container()["image"], self.record("db")["image"]), ("rolled_back", "db:16.2", "db:16.2"))

    def test_an_upgrade_that_was_cut_short_needs_attention(self) -> None:
        """The Master died after the phone got a version that does not run, so nobody watched it and nobody was told."""
        def cut(path, _payload, reply):
            if path == "/services/deploy":
                raise KeyboardInterrupt
            return reply

        def listed() -> dict:
            rows = self.up.check_deployed_upgrades(ask_workers=False)
            return {i["id"]: i for i in attention.collect(login_required=True, upgrades=rows)}

        self.deploy("web")
        self.pin("web", "web:1.1")
        self.assertNotIn("upgrade:web", listed())
        self.after = cut
        with self.assertRaises(KeyboardInterrupt):
            self.up.upgrade_app("web")
        self.after = None
        with mock.patch.object(app_upgrades, "_process_alive", return_value=False):
            item = listed()["upgrade:web"]
        self.assertEqual((item["severity"], item["command"], item["tab"]), ("bad", "pc apps upgrade web", "apps"))
        self.assertTrue(self.up.upgrade_app("web")["ok"])
        self.assertNotIn("upgrade:web", listed())

    def test_a_new_deploy_ends_an_upgrade_that_was_cut_short(self) -> None:
        """It is what the refusal tells people to do, so it must help."""
        def unplug(path, _payload, reply):
            if path == "/services/deploy":
                self.online = False
            return reply

        self.deploy("web")
        self.pin("web", "web:1.1")
        self.after = unplug
        self.assertEqual(self.up.upgrade_app("web")["result"], "uncertain")
        self.after, self.online = None, True
        self.deploy("web")
        self.assertFalse(self.row("web").get("interrupted"))
        self.pin("web", "web:1.2")
        self.assertNotIn("interrupted", self.up.upgrade_app("web", dry_run=True))
        self.assertEqual(self.up.upgrade_app("web")["result"], "upgraded")
        self.assertNotIn("pending", self.history("web"))

    def test_other_ports_open_new_routes_and_going_back_restores_the_old_ones(self) -> None:
        manager = mock.Mock()
        manager.expose.side_effect = lambda route, **_k: {"ok": True}
        manager.release_app_ports.return_value = 0
        how = {"ingress_manager": manager, "save_config_fn": lambda *_a: None, "start_ingress_listener": False}
        self.deploy("web")
        route = IngressRouteConfig(listen_port=19090, target_node="w1", target_port=18080, bind_host="127.0.0.1", app_name="web", max_connections=7)
        self.ctrl.config.ingress_routes = [route]
        self.pin("web", "web:1.1")
        self.assertTrue(self.up.upgrade_app("web", **how)["ok"])
        manager.expose.assert_not_called()  # a changed route stays as it is
        self.profiles["web"]["ports"] = [{"proto": "tcp", "internal": 8080, "expose": 18080}]
        self.pin("web", "web:1.2")
        self.eng.behaviour["web:1.2"] = {"answers": False}
        res = self.up.upgrade_app("web", health_timeout_sec=60, **how)
        self.assertEqual(res["result"], "rolled_back", res)
        manager.unexpose_for_app.assert_called_once()
        self.assertEqual(manager.expose.call_args.args[0], route)
        self.assertEqual(self.record("web")["ports"][0]["internal"], 80)

    def test_port_restrictions_stay(self) -> None:
        old = [{"proto": "tcp", "internal": 80, "expose": 9000, "allow_from": ["10.0.0.5"]}]
        self.assertEqual(app_upgrades._merged_ports([{"proto": "tcp", "internal": 80, "expose": 80}], old), old)
        self.assertEqual(app_upgrades._merged_ports([{"proto": "tcp", "internal": 81, "expose": 81}], old),
                         [{"proto": "tcp", "internal": 81, "expose": 81, "allow_from": ["10.0.0.5"]}])


    def test_a_restricted_port_stays_restricted(self) -> None:
        port = free_port()
        self.profiles["web"]["ports"] = [{"proto": "tcp", "internal": 80, "expose": port}]
        self.addCleanup(self.sup.service_action, "web", {"action": "remove"})
        self.deploy("web", allow_from=["127.0.0.1"])
        self.pin("web", "web:1.1")
        self.assertEqual(self.up.upgrade_app("web")["result"], "upgraded")
        self.assertEqual(self.sup._services["web"].ports[0]["allow_from"], ["127.0.0.1"])
        self.pin("web", "web:1.2")
        self.eng.behaviour["web:1.2"] = {"run_error": "bad"}
        self.assertEqual(self.up.upgrade_app("web")["result"], "rolled_back")
        self.assertEqual((self.record("web")["ports"][0]["allow_from"], len(self.sup._guards["web"])), (["127.0.0.1"], 1))

    def test_secrets_from_the_store_are_sent_again_on_the_way_back(self) -> None:
        store = mock.Mock()
        store.resolve_env_secrets.side_effect = lambda env: ({k: PASSWORD if str(v).startswith("secret://") else v for k, v in env.items()}, ["db-pass"])
        self.ctrl.secrets_store = store
        rec = self.deploy("web", env_overrides={"DB_PASSWORD": "secret://db-pass"})
        self.pin("web", "web:1.1")
        self.eng.behaviour["web:1.1"] = {"run_error": "bad"}
        self.assertEqual(self.up.upgrade_app("web")["result"], "rolled_back")
        self.assertEqual(self.sup._services["web"]._runtime_secret_env, {"DB_PASSWORD": PASSWORD})
        self.assertEqual(self.record("web")["secret_refs"], rec["secret_refs"])
        for path in self.root.rglob("*.json*"):
            self.assertNotIn(PASSWORD, path.read_text(), path)


class OlderWorkerTests(MasterFixture):
    def setUp(self) -> None:
        super().setUp()
        self.features = ["port_allow_from", "power_hold"]
        self.sup._undo_failed_deploy = lambda *_: ""  # an older worker left the failed version in place

    def test_upgrade_and_way_back(self) -> None:
        self.deploy("web")
        self.pin("web", "web:1.1")
        self.assertIn("older", " ".join(self.up.upgrade_app("web", dry_run=True)["warnings"]))
        self.assertEqual(self.up.upgrade_app("web")["result"], "upgraded")
        self.pin("web", "web:1.2")
        self.eng.behaviour["web:1.2"] = {"run_error": "bad image"}
        res = self.up.upgrade_app("web")
        self.assertEqual((res["result"], self.container()["image"], self.record("web")["image"]), ("rolled_back", "web:1.1", "web:1.1"), res)
        self.assertIn("today's profile", res["warnings"][0])

    def test_a_password_only_the_phone_knows_is_not_lost(self) -> None:
        self.deploy("web", env_overrides={"ADMIN_PASSWORD": PASSWORD})
        self.pin("web", "web:1.1")
        self.assertIn("pc sync", self.refused("web"))


class RollbackTests(MasterFixture):
    def test_back_to_the_version_before(self) -> None:
        self.deploy("db")
        with self.assertRaisesRegex(UpgradeRefused, "No earlier version"):
            self.up.rollback_app("db")
        self.pin("db", "db:16.2")
        made = self.up.upgrade_app("db")
        self.assertEqual(self.row("db")["rollback"]["image"], "db:16.1")
        plan = self.up.rollback_app("db", dry_run=True)
        self.assertEqual((plan["dry_run"], self.container()["image"]), (True, "db:16.2"))
        res = self.up.rollback_app("db")
        self.assertEqual((res["ok"], self.container()["image"], self.record("db")["image"]), (True, "db:16.1", "db:16.1"))
        self.assertIn(made["snapshot_id"], " ".join(res["warnings"]))
        self.assertNotIn("rollback", self.row("db"))

    def test_not_after_a_new_deploy_or_a_power_cut(self) -> None:
        self.deploy("web")
        self.pin("web", "web:1.1")
        self.up.upgrade_app("web")
        self.hold = "a power cut is in progress"
        with self.assertRaisesRegex(UpgradeRefused, "power cut"):
            self.up.rollback_app("web")
        self.hold = ""
        self.deploy("web")
        self.assertNotIn("rollback", self.row("web"))
        with self.assertRaisesRegex(UpgradeRefused, "deployed again"):
            self.up.rollback_app("web")
        self.assertEqual(self.container()["image"], "web:1.1")


class AllTests(MasterFixture):
    def setUp(self) -> None:
        super().setUp()
        self.profiles["aux"] = app_profile("aux", "aux:1.0")
        for app in ("aux", "db", "web"):
            self.deploy(app)
        self.patch(supervisor, "_answers", return_value=True)
        self.pin("aux", "aux:1.1")
        self.pin("web", "web:1.1")
        self.pin("db", "db:17.0")

    def test_one_after_another_without_big_steps(self) -> None:
        res = self.up.upgrade_all()
        self.assertEqual(([r["app"] for r in res["apps"]], res["ok"]), (["aux", "web"], True))
        self.assertEqual([s["app"] for s in res["skipped"]], ["db"])
        self.assertIn("--allow-major", res["skipped"][0]["reason"])
        self.assertEqual(self.record("db")["image"], "db:16.1")

    def test_stops_at_the_first_failure(self) -> None:
        self.eng.behaviour["aux:1.1"] = {"run_error": "bad"}
        res = self.up.upgrade_all()
        self.assertEqual(([(r["app"], r["result"]) for r in res["apps"]], res["ok"]), ([("aux", "rolled_back")], False))
        self.assertEqual(self.record("web")["image"], "web:1.0")

    def test_a_phone_that_is_off_does_not_stop_the_rest(self) -> None:
        self.eng.pull_error = "no route"
        res = self.up.upgrade_all()
        self.assertEqual((res["apps"], sorted(s["app"] for s in res["skipped"])), ([], ["aux", "db", "web"]))


class SeveralPhonesTests(MasterFixture):
    """`w2` runs apps too. Behind both is the same fake phone; what matters is who is asked for what, and when."""

    def setUp(self) -> None:
        self.asked: list[tuple[str, str]] = []
        super().setUp()
        self.patch(supervisor, "_answers", return_value=True)
        for app in ("aux", "cam", "dup"):
            self.profiles[app] = app_profile(app, f"{app}:1.0")
        for app in ("aux", "cam", "dup", "web"):
            self.deploy(app)
            self.pin(app, f"{app}:1.1")
        with self.ctrl.apps._edit_apps_state(self.cfg_path) as records:
            for app in ("cam", "dup"):
                records[app]["node_id"] = "w2"
        self.asked.clear()

    def phone(self, node, method, path, payload=None, **kw):
        if path in ("/services/prefetch", "/services/deploy"):
            early = path.endswith("prefetch") and "wait_sec" not in payload
            self.asked.append((node.id, f"early {payload['images'][0]}" if early else path.rsplit("/", 1)[1]))
        return super().phone(self.ctrl.config.get_node("w1"), method, path, payload, **kw)

    def upgrade_all(self, **kw) -> dict:
        """With each early download asked for before the upgrade beside it goes on, so the order is always the same."""
        def at_once(pool, fn, *args):
            fn(*args)

        with mock.patch.object(app_upgrades.ThreadPoolExecutor, "submit", at_once):
            return self.up.upgrade_all(**kw)

    def test_another_phone_downloads_its_next_app_while_one_is_upgraded(self) -> None:
        res = self.upgrade_all()
        self.assertEqual(([r["app"] for r in res["apps"]], res["ok"]), (["aux", "cam", "dup", "web"], True), res)
        self.assertEqual(self.asked, [
            ("w2", "early cam:1.1"), ("w1", "prefetch"), ("w1", "deploy"),  # aux; not dup too: one image per phone
            ("w1", "early web:1.1"), ("w2", "prefetch"), ("w2", "deploy"),  # cam; not dup: its phone is busy
            ("w2", "prefetch"), ("w2", "deploy"), ("w1", "prefetch"), ("w1", "deploy")])

    def test_no_early_download_where_an_upgrade_would_be_refused(self) -> None:
        for change in ({"overheated": True}, {"disk_free_gb": 0.4}):
            with mock.patch.dict(self.health, change):
                self.up._download_ahead("w1", self.up.check_deployed_upgrades(), set(), False)
        self.hold = "a power cut is in progress"
        self.up._download_ahead("w1", self.up.check_deployed_upgrades(), set(), False)
        self.assertEqual(self.asked, [])
        self.hold = ""
        self.pin("cam", "cam:0.9")
        self.pin("dup", "dup:1.0")
        self.up._download_ahead("w1", self.up.check_deployed_upgrades(), set(), False)
        self.assertEqual(self.asked, [])

    def test_a_failed_early_download_is_tried_again(self) -> None:
        self.up._download_ahead("w1", self.up.check_deployed_upgrades(), set(), False)
        answers = [{"state": "error", "error": "no route"}, {"state": "present"}]
        self.before = lambda path, p: (200, {"images": {p["images"][0]: answers.pop(0)}}) if path == "/services/prefetch" else None
        node = self.ctrl.config.get_node("w2")
        self.up._download(node, "cam:1.1", asked_before=True)
        self.assertEqual(answers, [])
        answers.append({"state": "error", "error": "no route"})
        with self.assertRaisesRegex(UpgradeRefused, "no route"):
            self.up._download(node, "cam:1.1")

    def test_a_dry_run_only_looks_and_keeps_the_order(self) -> None:
        res = self.up.upgrade_all(dry_run=True)
        self.assertEqual([r["app"] for r in res["apps"]], ["aux", "cam", "dup", "web"])
        self.assertEqual((self.asked, self.eng.calls, self.calls), ([], [], []))


class CliTests(MasterFixture):
    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        from phonecluster import cli

        out, err = io.StringIO(), io.StringIO()
        cli._load_modules("apps", "master", "ingress")
        with mock.patch.object(cli, "MasterController", return_value=self.ctrl), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--config", str(self.cfg_path), "apps", *argv])
        self.assertNotIn(PASSWORD, out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def test_list_upgrade_and_rollback(self) -> None:
        self.deploy("db", env_overrides={"DB_PASSWORD": PASSWORD})
        self.pin("db", "db:16.2")
        for argv in (["upgrade"], ["upgrade", "--check"], ["upgrade", "db", "--check"]):
            code, out, _err = self.run_cli(*argv)
            self.assertEqual((code, "16.1 → 16.2" in out), (0, True), out)
        code, out, _err = self.run_cli("upgrade", "--json")
        self.assertEqual((code, json.loads(out)["apps"][0]["target_image"]), (0, "db:16.2"))
        code, out, _err = self.run_cli("upgrade", "db", "--dry-run")
        self.assertEqual((code, "1. Download 16.2" in out, self.eng.calls), (0, True, []))
        code, out, _err = self.run_cli("upgrade", "db")
        self.assertEqual((code, "db now runs 16.2 on w1" in out, "Backing up" in out), (0, True, True), out)
        code, out, _err = self.run_cli("rollback", "db", "--dry-run", "--json")
        self.assertEqual((code, json.loads(out)["image"]), (0, "db:16.1"))
        code, out, _err = self.run_cli("rollback", "db")
        self.assertEqual((code, "runs 16.1 again" in out, "NOTE: The app keeps data" in out), (0, True, True), out)

    def test_exit_codes(self) -> None:
        self.assertEqual(self.run_cli("upgrade", "--all")[0], 0)
        self.deploy("db")
        self.pin("db", "db:17.0")
        code, _out, err = self.run_cli("upgrade", "db")
        self.assertEqual((code, "--allow-major" in err), (2, True))
        code, out, _err = self.run_cli("upgrade", "--all")
        self.assertEqual((code, "Left out db" in out), (0, True))
        for bad in (["upgrade", "db", "--all"], ["upgrade", "--all", "--allow-major"], ["upgrade", "db", "--wait", "5"],
                    ["upgrade", "nothing", "--check"], ["rollback", "db"]):
            self.assertEqual(self.run_cli(*bad)[0], 2, bad)
        self.eng.behaviour["db:17.0"] = {"run_error": "bad"}
        code, out, _err = self.run_cli("upgrade", "db", "--allow-major", "--json")
        self.assertEqual((code, json.loads(out[out.index("{"):])["result"]), (3, "rolled_back"))
        self.eng.behaviour["db:16.1"] = {"run_error": "bad"}
        self.assertEqual(self.run_cli("upgrade", "db", "--allow-major")[0], 1)


class ApiTests(MasterFixture):
    TOKEN = "local-test-token-0123456789"

    def setUp(self) -> None:
        super().setUp()
        from phonecluster.dashboard import DashboardHTTPServer

        self.srv = DashboardHTTPServer(("127.0.0.1", 0), self.ctrl, config_path=self.cfg_path, enable_usb_watchdog=False,
                                       enable_transport_prober=False, enable_ingress=False, enable_alerts=False)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.ctrl.config.dashboard_require_auth = True

    def req(self, path: str, body=None, **headers) -> tuple[int, dict]:
        data = None if body is None else json.dumps(body).encode()
        headers = {"Authorization": f"Bearer {self.TOKEN}", "Content-Type": "application/json", **headers}
        request = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_address[1]}{path}", data=data,
                                         headers={k: v for k, v in headers.items() if v})
        try:
            with self.opener.open(request, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read() or b"{}")

    def finished(self) -> dict:
        end = time.monotonic() + 60
        while True:
            job = self.req("/api/apps/upgrades")[1]["jobs"][0]
            if job["state"] != "running":
                return job
            self.assertLess(time.monotonic(), end)
            time.sleep(0.01)

    def test_login_origin_and_input_are_checked(self) -> None:
        self.deploy("web")
        self.pin("web", "web:1.1")
        for path, body in (("/api/apps/upgrades", None), ("/api/apps/upgrade", {"app": "web"}), ("/api/apps/rollback", {"app": "web"})):
            self.assertEqual(self.req(path, body, Authorization="")[0], 401, path)
            self.assertEqual(self.req(path, body, Authorization="Bearer wrong-token-wrong-token")[0], 401, path)
            if body:
                self.assertEqual(self.req(path, body, Origin="http://evil.example")[0], 403, path)
                self.assertEqual(self.req(path, {"app": "../etc"})[0], 400, path)
        self.assertEqual(self.req("/api/apps/upgrade", {"app": "web", "allow_major": "yes"})[0], 400)
        self.assertEqual(self.eng.calls, [])

    def test_without_dashboard_login_only_looking_is_allowed(self) -> None:
        self.deploy("web")
        self.pin("web", "web:1.1")
        self.ctrl.config.dashboard_require_auth = False
        self.assertEqual(self.req("/api/apps/upgrades")[0], 200)
        self.assertEqual(self.req("/api/apps/upgrade", {"app": "web", "dry_run": True})[0], 200)
        for path in ("/api/apps/upgrade", "/api/apps/rollback"):
            code, reply = self.req(path, {"app": "web"})
            self.assertEqual((code, "dashboard login" in reply["error"]), (403, True), path)
        self.assertEqual(self.eng.calls, [])

    def test_an_upgrade_runs_in_the_background_and_its_result_stays(self) -> None:
        self.deploy("web", env_overrides={"ADMIN_PASSWORD": PASSWORD})
        self.pin("web", "web:1.1")
        self.assertTrue(self.req("/api/apps/upgrades")[1]["apps"][0]["update_available"])
        code, plan = self.req("/api/apps/upgrade", {"app": "web", "dry_run": True})
        self.assertEqual((code, plan["target_version"], self.eng.calls), (200, "1.1", []))
        self.eng.gate.clear()
        code, reply = self.req("/api/apps/upgrade", {"app": "web"})
        self.assertEqual((code, reply["started"]), (202, True))
        for path in ("/api/apps/upgrade", "/api/backup/run"):
            self.assertEqual(self.req(path, {"app": "web"})[0], 409, path)
        self.eng.gate.set()
        job = self.finished()
        self.assertEqual((job["state"], job["result"], job["message"]), ("done", "upgraded", "web now runs 1.1 on w1."))
        code, view = self.req("/api/apps/upgrades")
        self.assertEqual((view["apps"][0]["up_to_date"], view["apps"][0]["rollback"]["version"]), (True, "1.0"))
        self.assertNotIn(PASSWORD, json.dumps(view))
        self.assertEqual(self.req("/api/apps/rollback", {"app": "web"})[0], 202)
        self.assertEqual(self.finished()["result"], "rolled_back")
        self.assertEqual(self.container()["image"], "web:1.0")

    def test_a_refusal_says_why(self) -> None:
        self.deploy("db")
        self.pin("db", "db:17.0")
        self.assertEqual(self.req("/api/apps/upgrade", {"app": "db"})[0], 202)
        job = self.finished()
        self.assertEqual((job["state"], "may not be able to read" in job["message"]), ("failed", True))
        self.hold = "a power cut is in progress"
        code, reply = self.req("/api/apps/upgrade", {"app": "db", "dry_run": True})
        self.assertEqual((code, "power cut" in reply["error"]), (409, True))

    def test_one_quiet_notice_for_all_outdated_apps(self) -> None:
        self.deploy("web")
        self.deploy("db")
        items = lambda: {i["id"]: i for i in self.req("/api/attention")[1]["items"]}  # noqa: E731
        self.assertNotIn("app-updates", items())
        self.pin("web", "web:1.1")
        self.pin("db", "db:17.0")
        item = items()["app-updates"]
        self.assertEqual((item["severity"], item["title"], item["detail"], item["tab"]), ("info", "2 apps have updates", "db, web", "apps"))
        self.assertEqual(attention.summary_line([item]), "")


if __name__ == "__main__":
    unittest.main()
