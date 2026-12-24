"""A phone that is off does not hold up the doctor, the logs and the status API, and still counts as off."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from phonecluster import dashboard, doctor
from phonecluster.apps import AppManager
from phonecluster.config import ClusterConfig, NodeConfig, save_config
from phonecluster.master import MasterController, NodeSnapshot

TOKEN = "off-phones-token-0123456789"


def health() -> dict:
    return {"ready_for_jobs": True, "cpu_cores": 8, "mem_total_mb": 6000, "mem_available_mb": 4000, "temp_c": 31.0,
            "docker_volume_root": "/home/someone/data"}


class OffPhonesTest(unittest.TestCase):
    def setUp(self) -> None:
        # Nothing here sends anything: every way to ask a phone is a fake.
        self.ctrl = MasterController(ClusterConfig(
            cluster_name="off", auth_token=TOKEN,
            nodes=[NodeConfig(id=i, host=f"192.0.2.{k}", tier=3, auth_token=f"token-of-{i}-0123456789")
                   for k, i in enumerate(("up", "down", "odd"), 1)],
        ))
        self.answers = {"up": "online", "down": "unreachable", "odd": "unreadable"}
        self.asked: list[str] = []
        self.audited: list[str] = []
        for target, name, fake in (
            (MasterController, "check_node_health", lambda _c, n: self._health(n)),
            (self.ctrl, "check_node_health_and_jobs", lambda n: (self._health(n), {"node_id": n.id})),
            (self.ctrl, "get_node_jobs", self._jobs),
            (MasterController, "_connect_error", mock.Mock(return_value="off")),
            (AppManager, "_worker_request", lambda _m, *a, **k: self._worker_request(*a)),
        ):
            patcher = mock.patch.object(target, name, fake)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = Path(self.dir.name) / "cluster.json"
        save_config(self.ctrl.config, self.path)
        self.server = dashboard.DashboardHTTPServer(
            ("127.0.0.1", 0), self.ctrl, enable_pairing_beacon=False, enable_usb_watchdog=False,
            enable_transport_prober=False, enable_ingress=False, enable_alerts=False,
        )
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.server.sample_live_in_background = True  # as with the sampler, which the tests drive by hand

    def _health(self, node: NodeConfig) -> NodeSnapshot:
        self.asked.append(node.id)
        kind = self.answers[node.id]
        return NodeSnapshot(node=node, online=kind == "online", error="" if kind == "online" else kind,
                            health=health() if kind == "online" else {}, unreachable=kind == "unreachable")

    def _jobs(self, node: NodeConfig) -> dict:
        self.asked.append(node.id)
        return {"node_id": node.id, "online": True, "active": [], "recent": []}

    def _worker_request(self, node: NodeConfig, _method: str, path: str) -> tuple[int, dict]:
        if path == "/services/audit":
            self.audited.append(node.id)
            return 200, {"node_id": node.id, "containers_checked": 1,
                         "containers": [{"container": f"pc-app-{node.id}", "issues": ["no memory cap"]}]}
        self.asked.append(node.id)
        return 200, {"services": [], "ok": True, "logs": ""}

    def sample(self) -> None:
        self.server.get_live_snapshot(fresh=True)
        self.asked.clear()

    def make_sample_old(self) -> None:
        self.server._live_sampled_mono -= dashboard.SAMPLE_REUSE_SEC + 1

    def get(self, path: str, token: str = TOKEN, **headers: str) -> tuple[bytes, dict]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.server.server_address[1]}{path}",
            headers={"Authorization": f"Bearer {token}", **{k.replace("_", "-"): v for k, v in headers.items()}},
        )
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=20) as resp:
            return resp.read(), dict(resp.headers)

    # -- doctor -----------------------------------------------------------------

    def run_doctor(self, **kwargs) -> dict[str, dict]:
        with (
            mock.patch.object(doctor, "_adb_enrollment_check", return_value=None),
            mock.patch.object(doctor, "_release_check", return_value=doctor.CheckResult("PhoneCluster Release", "ok", "")),
        ):
            return {c["name"]: c for c in doctor.run_doctor(self.path, **kwargs)["checks"]}

    def test_doctor_audits_every_phone_but_the_one_that_is_off(self) -> None:
        for controller in (None, self.ctrl):
            with self.subTest(own_controller=controller is None):
                self.audited.clear()
                checks = self.run_doctor(controller=controller)
                self.assertEqual(sorted(self.audited), ["odd", "up"])  # an unreadable answer is no proof it is off
                self.assertIn("1/3 online", checks["Cluster Nodes"]["detail"])
                self.assertIn("offline: down, odd", checks["Cluster Nodes"]["detail"])
                self.assertEqual(checks["Worker Setup: down"]["status"], "warn")
                self.assertIn("up:pc-app-up", checks["Container Security Hardening"]["detail"])

    def test_doctor_gives_a_phone_that_was_off_a_chance_and_does_not_wait_for_it(self) -> None:
        self.ctrl._unreachable["down"] = 0.0
        self.answers["down"] = "online"  # it just came back
        self.assertIn("2/3 online", self.run_doctor(controller=self.ctrl)["Cluster Nodes"]["detail"])

        blocked = threading.Event()
        self.addCleanup(blocked.set)
        real = self._health

        def slow(node: NodeConfig) -> NodeSnapshot:
            if node.id == "down":
                blocked.wait(30)  # a phone that is off does not answer at all
            return real(node)

        with mock.patch.object(MasterController, "check_node_health", lambda _c, n: slow(n)):
            checks = self.run_doctor(controller=self.ctrl)
        self.assertFalse(blocked.is_set())
        self.assertIn("offline: down, odd", checks["Cluster Nodes"]["detail"])

    def test_doctor_uses_the_running_master_only_for_the_same_phones(self) -> None:
        other = MasterController(ClusterConfig("other", TOKEN, [NodeConfig(id="else", host="192.0.2.9")]))
        with mock.patch.object(other, "_poll_for_dispatch", side_effect=AssertionError("asked the wrong phones")):
            self.assertIn("1/3 online", self.run_doctor(controller=other)["Cluster Nodes"]["detail"])

    def test_the_audit_does_not_change_the_running_master(self) -> None:
        before = list(self.ctrl.config.nodes)
        self.run_doctor(controller=self.ctrl)
        self.assertEqual(self.ctrl.config.nodes, before)

    # -- status API and logs ------------------------------------------------------

    def test_status_comes_from_the_live_sample_until_it_is_old(self) -> None:
        self.sample()
        first = json.loads(self.get("/api/status")[0])
        self.assertEqual({n["id"]: n["online"] for n in first["nodes"]}, {"up": True, "down": False, "odd": False})
        self.assertIn("worker_tls", first)
        self.assertEqual(self.asked, [])
        self.assertIn(b"docker_volume_root", self.get("/api/status")[0])
        self.assertNotIn(b"docker_volume_root", self.get("/api/status", token="")[0])

        self.answers["down"] = "online"
        self.make_sample_old()
        again = json.loads(self.get("/api/status")[0])
        self.assertEqual(sorted(self.asked), ["down", "odd", "up"])
        self.assertTrue(next(n for n in again["nodes"] if n["id"] == "down")["online"])

    def test_jobs_and_services_do_not_wait_for_a_phone_that_is_off(self) -> None:
        self.sample()
        jobs = {j["node_id"]: j for j in json.loads(self.get("/api/jobs")[0])["nodes"]}
        self.assertEqual(sorted(self.asked), ["odd", "up"])
        self.assertEqual(list(jobs), ["up", "down", "odd"])
        self.assertEqual(jobs["down"], {"node_id": "down", "online": False, "error": "unreachable", "active": [],
                                        "recent": []})
        self.asked.clear()
        self.assertIn("pools", json.loads(self.get("/api/services")[0]))
        self.assertEqual(sorted(self.asked), ["odd", "up"])

    def test_logs_ask_only_phones_that_may_answer(self) -> None:
        self.sample()
        self.get("/api/logs/recent")
        self.assertEqual(sorted(self.asked), ["odd", "up"])
        self.asked.clear()
        self.get("/api/logs/recent?node_id=down")
        self.assertEqual(self.asked, [])
        self.make_sample_old()
        self.get("/api/logs/recent?node_id=down")
        self.assertEqual(self.asked, ["down"])

    def test_the_whole_catalog_gets_the_same_details_without_reading_files_again(self) -> None:
        catalog = self.ctrl.apps.catalog
        profiles = catalog.list_profiles(read_only=True)
        enrich = self.server._enrich_catalog_profiles
        expected = enrich(catalog, profiles)
        with mock.patch.object(type(catalog), "get_profile", side_effect=AssertionError("read a file again")):
            self.assertEqual(enrich(catalog, profiles, complete=True), expected)


if __name__ == "__main__":
    unittest.main()
