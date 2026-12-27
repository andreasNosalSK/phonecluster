"""What a person reads when an app cannot be deployed or does not stay up, and that the state shown is the true one."""

from __future__ import annotations

import errno
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from phonecluster.apps import select_node_for_app
from phonecluster.engine_errors import explain
from test_app_lifecycle import WorkerFixture
from test_app_placement_again import PhonesThatRemember

# (what the engine or the system wrote, what a person must be told)
SEEN = (
    ("Error: pasta failed with exit code 1:\ninotify_init1(): Too many open files, use a timer\nListen failed for HOST TCP port "
     "127.0.0.12/28181: Address already in use\nCouldn't listen on requested ports", "Port 28181 is already used by another program"),
    ("Error response from daemon: driver failed programming external connectivity on endpoint x (ab12): Bind for 0.0.0.0:8080 "
     "failed: port is already allocated.", "Port 8080 is already used"),
    ("failed to bind host port for 0.0.0.0:1883:172.17.0.2:1883/tcp: address already in use", "Port 1883 is already used"),
    ("allow_from guard: could not open guarded port tcp:28180: [Errno 98] Address already in use", "Port 28180 is already used"),
    ("write /var/lib/docker/tmp/GetImageBlob1: no space left on device", "storage is full"),
    ("[Errno 28] No space left on device: '/data/x'", "storage is full"),
    ("no matching manifest for linux/arm/v7 in the manifest list entries", "no version for this phone's processor"),
    ("exec /bin/app: exec format error", "no version for this phone's processor"),
    ("manifest for busybox:0.0.0 not found: manifest unknown", "does not exist where it is downloaded from"),
    ("toomanyrequests: You have reached your pull rate limit", "Try again in an hour"),
    ("Get \"https://registry.example/v2/\": dial tcp: lookup registry.example on 127.0.0.53:53: no such host", "could not reach the internet"),
    ("Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?", "Docker does not answer"),
    ("OCI runtime create failed: cannot allocate memory", "too little free memory"),
)

LATE = {"state": "running", "restarts": 0, "health": "", "port": {"port": 80, "answers": False}}


class PlainWordsTests(unittest.TestCase):
    def test_known_problems_are_explained_and_the_original_text_stays(self) -> None:
        for raw, plain in SEEN:
            with self.subTest(raw):
                text = explain(raw)
                self.assertIn(plain, text)
                self.assertIn("(Details: ", text)
                self.assertIn(" ".join(raw.split())[-40:], text)

    def test_the_app_that_uses_the_port_is_named(self) -> None:
        text = explain(SEEN[1][0], port_user=lambda port: "web" if port == 8080 else "")
        self.assertIn("Port 8080 is already used by 'web' on this phone. Stop that app (`pc apps stop web`)", text)

    def test_an_unknown_problem_stays_as_it_is_but_short(self) -> None:
        self.assertEqual(explain("strange\n thing"), "strange thing")
        self.assertEqual(len(explain("x" * 5000)), 203)


class PlacementTests(PhonesThatRemember):
    def refusal(self, **health) -> str:
        profile = self.profiles["broker"]
        snap = SimpleNamespace(node=self.ctrl.config.get_node("p1"), online=health.pop("online", True),
                               health={"tools": {"docker": True}, "mem_available_mb": 4000, "effective_tier": 3, **health})
        with self.assertRaises(ValueError) as caught:
            select_node_for_app({**profile, "min_ram_mb": 3000}, [snap], self.ctrl.config)
        return str(caught.exception)

    def test_every_refusal_ends_with_a_next_step(self) -> None:
        self.assertIn("`pc status` shows whether it answers", self.refusal(online=False))
        self.assertIn("Let the phone cool down", self.refusal(overheated=True, temp_c=48.0))
        self.assertIn("pc apps stop <app>", self.refusal(mem_available_mb=100))

    def test_a_phone_that_goes_silent_during_the_deploy(self) -> None:
        lost = (503, {"error": "Remote end closed connection without response", "no_reply": True})
        real = self.worker
        with mock.patch.object(self.apps, "_worker_request", side_effect=lambda node, method, path, *a, **k: (
                lost if path == "/services/deploy" else real(node, method, path, *a, **k))):
            res = self.deploy("broker", target_node="p1")
        self.assertFalse(res["ok"])
        self.assertRegex(res["error"], "p1 stopped answering during the deploy.*pc status.*run the same command again")


class TrueStateTests(WorkerFixture):
    def refresh(self, stdout: str = "", stderr: str = "") -> tuple[str, str]:
        self.sup._cmd_runner = lambda argv, **_kw: SimpleNamespace(returncode=1 if stderr else 0, stdout=stdout, stderr=stderr)
        self.sup._refresh_docker_status("web")
        svc = self.sup._services["web"]
        return svc.status, svc.last_error

    def test_an_app_that_podman_gave_up_on_is_not_shown_as_running(self) -> None:
        self.deploy("web")
        self.assertEqual(self.refresh("running|0|abc|1"), ("running", ""))
        status, error = self.refresh("created|2|abc|0")
        self.assertEqual(status, "failed")
        self.assertIn("pc apps logs web", error)
        self.assertEqual(self.refresh("running|2|abc|1"), ("running", ""))

    def test_a_container_that_somebody_removed_is_not_shown_as_running(self) -> None:
        self.deploy("web")
        status, error = self.refresh(stderr="Error: No such object: pc-app-web")
        self.assertEqual(status, "failed")
        self.assertIn("pc apps start web", error)

    def test_an_engine_that_does_not_answer_says_nothing_about_the_app(self) -> None:
        self.deploy("web")
        self.assertEqual(self.refresh(stderr="Cannot connect to the Docker daemon"), ("running", ""))

    def test_the_uptime_starts_again_when_the_engine_restarted_the_app(self) -> None:
        self.deploy("web")
        self.refresh("running|0|abc|1")
        svc = self.sup._services["web"]
        svc.started_at = 1.0
        self.refresh("running|0|abc|1")
        self.assertEqual(svc.started_at, 1.0)
        self.refresh("running|1|abc|2")
        self.assertGreater(svc.started_at, 1.0)

    def test_a_taken_port_names_the_app_that_has_it(self) -> None:
        self.deploy("web")
        real = self.eng.__call__

        def run(argv, **kw):
            if argv[1] == "run":
                return SimpleNamespace(returncode=125, stdout="", stderr="Bind for 0.0.0.0:8080 failed: port is already allocated.")
            return real(argv, **kw)

        self.sup._cmd_runner = run
        code, reply = self.sup.deploy_service({"name": "blog", "adapter": "tier3_docker", "ports": [{"internal": 80, "expose": 8080, "proto": "tcp"}],
                                               "adapters": {"tier3_docker": {"image": "blog:1"}}})
        self.assertEqual(code, 500)
        self.assertIn("Port 8080 is already used by 'web'", reply["error"])
        self.assertIn("'blog' was not installed", reply["error"])


class FullStorageTests(WorkerFixture):
    """A phone without any free space: what runs keeps running, and removing an app still works."""

    def fill(self) -> None:
        """Every write fails until the reserve is given up; then there is room for one small file."""
        real = os.fdopen
        full = OSError(errno.ENOSPC, "No space left on device")

        def fdopen(fd, *args, **kw):
            fh = real(fd, *args, **kw)
            if args and "w" in args[0] and (self.sup._reserve_file.exists() or "run-" in os.readlink(f"/proc/self/fd/{fd}")):
                fh.close()
                raise full
            return fh

        patch = mock.patch("phonecluster.supervisor.os.fdopen", side_effect=fdopen)
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_running_app_survives_a_change_that_cannot_be_written(self) -> None:
        self.deploy("web")
        self.fill()
        self.eng.calls.clear()
        code, reply = self.sup.deploy_service({"name": "web", "adapter": "tier3_docker", "ports": [], "env": {"A": "2"},
                                               "adapters": {"tier3_docker": {"image": "web:1"}}})
        self.assertEqual(code, 507)
        self.assertRegex(reply["error"], "storage is full.*pc apps remove <app> --purge-data.*Nothing was changed")
        for action in ("restart", "start"):
            self.assertEqual(self.sup.service_action("web", {"action": action})[0], 507)
        self.assertFalse({"stop", "rm", "run"} & set(self.eng.verbs()), self.eng.calls)
        self.assertEqual(self.sup._services["web"].status, "running")

    def test_an_app_can_be_removed_to_make_room(self) -> None:
        self.deploy("web")
        self.assertEqual(self.sup._reserve_file.stat().st_size, 256 * 1024)
        self.fill()
        code, reply = self.sup.service_action("web", {"action": "remove", "purge_data": True})
        self.assertEqual(code, 200, reply)
        self.assertEqual((self.sup._services, self.eng.box), ({}, {}))
        self.assertNotIn('"web"', self.sup.services_file.read_text())

    def test_an_app_without_a_container_can_be_stopped(self) -> None:
        self.deploy("web")
        self.eng.box.clear()
        self.sup._services["web"].status = "failed"
        real = self.eng.__call__
        self.sup._cmd_runner = lambda argv, **kw: (SimpleNamespace(returncode=1, stdout="", stderr="No such container: pc-app-web")
                                                   if argv[1] == "stop" else real(argv, **kw))
        self.assertEqual(self.sup.service_action("web", {"action": "stop"})[0], 200)
        self.assertEqual(self.restart(), [])


class FirstLookTests(PhonesThatRemember):
    """`pc apps deploy` looks whether the app stays up before it says goodbye."""

    def look(self, *replies) -> tuple[list[str], list[str]]:
        queue = list(replies)
        clock = [0.0]

        def worker(_node, _method, _path, **_kw):
            seen = queue.pop(0) if len(queue) > 1 else queue[0]
            return seen if isinstance(seen, tuple) else (200, {"ok": True, "check": seen})

        with mock.patch.object(self.apps, "_worker_request", side_effect=worker), \
                mock.patch("phonecluster.apps.time.monotonic", side_effect=lambda: clock[0]), \
                mock.patch("phonecluster.apps.time.sleep", side_effect=lambda sec: clock.__setitem__(0, clock[0] + sec)):
            return self.apps.first_look({"ok": True, "name": "web", "adapter": "tier3_docker", "node_id": "p1"})

    def test_an_app_that_answers_is_confirmed(self) -> None:
        up = {**LATE, "port": {"port": 80, "answers": True}}
        self.assertEqual(self.look(LATE, (503, {"error": "busy"}), up), (["'web' runs and answers on port 80"], []))
        self.assertEqual(self.look({"state": "running", "restarts": 0}), (["'web' runs"], []))

    def test_problems_are_named(self) -> None:
        for reply, words in (
            (LATE, "does not answer on port 80 yet"),
            ({**LATE, "restarts": 3, "state": "restarting"}, "keeps stopping"),
            ({"state": "created", "restarts": 1}, "keeps stopping"),
            ({**LATE, "health": "unhealthy"}, "health check fails"),
            ({**LATE, "health": "starting"}, "health check has not passed yet"),
            ({"state": "exited", "paused": "too hot"}, "p1 is too hot"),
            ((503, {"error": "busy"}), "could not say yet"),
        ):
            with self.subTest(words):
                good, bad = self.look(reply)
                self.assertEqual((good, len(bad)), ([], 1))
                self.assertIn(words, bad[0])

    def test_an_older_worker_is_not_waited_for(self) -> None:
        self.assertEqual(self.look((400, {"error": "unknown action"})), ([], []))


if __name__ == "__main__":
    unittest.main()
