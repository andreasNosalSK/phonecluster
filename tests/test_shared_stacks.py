"""Templates that share apps with each other and spread over several phones. No phone is contacted."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from phonecluster.app_browser import build_app_info, render_app_info, summarize_deploy
from phonecluster.apps import validate_profile
from phonecluster.config import ClusterConfig, NodeConfig, save_config
from phonecluster.master import MasterController, NodeSnapshot

PHONES = ("p1", "p2", "p3")


def _app(name: str, port: int, **more: object) -> dict:
    return validate_profile({"name": name, "adapters": {"tier3_docker": {"image": f"{name}:1"}}, "min_ram_mb": 64, "max_ram_mb": 256,
                             "ports": [{"proto": "tcp", "internal": port, "expose": port}], **more})


def _stack(name: str, *steps: dict, **more: object) -> dict:
    return validate_profile({"name": name, "type": "stack", "services": list(steps), **more})


class Cluster(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "cluster.json"
        self.cfg = ClusterConfig(cluster_name="home", auth_token="local-test-token-0123456789", nodes=[
            NodeConfig(id=n, host=f"192.168.7.{i}", role="worker", tier=3) for i, n in enumerate(PHONES, 11)])
        save_config(self.cfg, self.path)
        self.ctrl = MasterController(self.cfg)
        self.apps = self.ctrl.apps
        self.profiles = {p["name"]: p for p in (
            _app("broker", 1884), _app("flows", 1880), _app("alerts", 2586), _app("notes", 2700), _app("big", 2701, min_ram_mb=3000, max_ram_mb=3000),
            _stack("first-stack", {"app": "broker"}, {"app": "alerts"}),
            _stack("second-stack", {"app": "broker"}, {"app": "flows", "env": {"MQTT": "{{service:broker}}"}}),
            _stack("setting-stack", {"app": "broker", "env": {"MODE": "strict"}}, {"app": "notes"}),
            _stack("wide-stack", {"app": "broker"}, {"app": "flows"}, {"app": "alerts"}, {"app": "notes"}, spread=True),
            _stack("one-stack", {"app": "broker"}, {"app": "flows"}, {"app": "notes"}, same_node=True),
        )}
        self.patch(self.apps.catalog, "get_profile", side_effect=lambda name: self.profiles[name])
        self.patch(self.ctrl, "poll_health", side_effect=lambda *a, **k: [self.health(n) for n in self.cfg.nodes
                                                                         if k.get("node_ids") is None or n.id in k["node_ids"]])
        self.patch(self.ctrl, "check_node_health", side_effect=self.health)
        self.patch(self.apps, "_worker_request", side_effect=self.worker)
        self.patch(self.ctrl, "probe_tcp_endpoint", side_effect=self.answers)  # nothing is contacted
        self.probed: list[tuple[list[str], str, int]] = []  # apps sent so far, host, port
        self.silent = 0  # so many probes stay without an answer
        self.off: set[str] = set()
        self.temp = dict.fromkeys(PHONES, 30.0)
        self.free = dict.fromkeys(PHONES, 2048)
        self.running: dict[str, dict[str, str]] = {n: {} for n in PHONES}  # phone -> {app: status}
        self.sent: list[tuple[str, str, dict]] = []

    def patch(self, obj: object, attr: str, **kwargs: object) -> None:
        patcher = mock.patch.object(obj, attr, **kwargs)
        self.addCleanup(patcher.stop)
        patcher.start()

    def health(self, node: NodeConfig) -> NodeSnapshot:
        if node.id in self.off:
            return NodeSnapshot(node=node, online=False, health={})
        return NodeSnapshot(node=node, online=True, health={
            "mem_available_mb": self.free[node.id], "temp_c": self.temp[node.id], "tools": {"docker": True},
            "service_features": ["port_allow_from"],
            "managed_services": [{"name": a, "status": s} for a, s in self.running[node.id].items()]})

    def answers(self, host: str, port: int, **_: object) -> dict:
        self.probed.append(([a for _, a, _ in self.sent], host, port))
        self.silent -= 1
        return {"reachable": self.silent < 0}

    def worker(self, node, method, path, payload=None, **_):
        if path != "/services/deploy":
            return 200, {"services": []}
        self.sent.append((node.id, payload["name"], payload))
        self.running[node.id][payload["name"]] = "running"
        return 200, {"deployed": True, "service": {"name": payload["name"], "status": "running", "ports": payload["ports"],
                                                   "port_guards": [{"port": p["expose"], "proto": p["proto"], "allow_from": p["allow_from"], "listening": True}
                                                                   for p in payload["ports"] if p.get("allow_from")]}}

    def deploy(self, name: str, **kwargs: object) -> dict:
        self.sent.clear()
        return self.apps.deploy(name, expose=False, config_path=self.path, **kwargs)

    def where(self) -> dict[str, str]:
        return {a: r["node_id"] for a, r in self.apps.load_apps_state(config_path=self.path).items()}


class RedeployTests(Cluster):
    def test_an_app_that_is_deployed_again_stays_where_its_data_is(self) -> None:
        self.temp["p1"] = 20.0
        self.deploy("broker")
        self.temp["p1"] = 38.0  # another phone would win now
        self.free["p1"] = 10  # its own memory comes back when it is replaced
        self.assertEqual(self.deploy("broker")["node_id"], "p1")
        self.assertEqual(self.where(), {"broker": "p1"})
        self.assertEqual(self.deploy("broker", target_node="p2")["node_id"], "p2", "a named phone still counts")

    def test_nothing_starts_elsewhere_while_that_phone_is_off(self) -> None:
        self.temp["p1"] = 20.0
        self.deploy("broker")
        self.off = {"p1"}
        with self.assertRaisesRegex(ValueError, "p1: offline.*stays on p1.*Nothing was changed.*--node"):
            self.deploy("broker")
        self.assertEqual((self.sent, self.where()), ([], {"broker": "p1"}))

    def test_an_app_of_a_phone_that_left_the_cluster_gets_a_new_one(self) -> None:
        self.temp["p1"] = 20.0
        self.deploy("broker")
        self.cfg.nodes = self.cfg.nodes[1:]
        self.assertTrue(self.deploy("broker")["ok"])
        self.assertNotEqual(self.where()["broker"], "p1")


class SharedAppTests(Cluster):
    def test_a_second_template_uses_the_app_that_runs_already(self) -> None:
        self.temp["p1"] = 25.0
        self.assertTrue(self.deploy("first-stack")["ok"])
        self.temp = {"p1": 35.0, "p2": 20.0, "p3": 30.0}  # another phone would win now
        res = self.deploy("second-stack")
        self.assertTrue(res["ok"], res)
        self.assertEqual([(n, a) for n, a, _ in self.sent], [("p2", "flows")], "the broker is left alone")
        self.assertTrue(res["services"][0]["shared"])
        self.assertEqual(self.where()["broker"], "p1")
        self.assertEqual(self.sent[0][2]["env"]["MQTT"], "192.168.7.11:1884")
        self.assertIn("was already running", "\n".join(summarize_deploy(res)[0]))

    def test_a_template_that_changes_a_setting_redeploys_it_in_place(self) -> None:
        self.temp["p3"] = 20.0
        self.deploy("broker", env_overrides={"KEEP": "me"}, limits={"max_ram_mb": 200})
        self.temp["p3"] = 38.0
        self.free["p3"] = 10  # its own memory comes back when it is replaced
        res = self.deploy("setting-stack")
        self.assertTrue(res["ok"], res)
        node, name, payload = self.sent[0]
        self.assertEqual((node, name, payload["max_ram_mb"]), ("p3", "broker", 200))
        self.assertEqual({k: payload["env"][k] for k in ("KEEP", "MODE")}, {"KEEP": "me", "MODE": "strict"})

    def test_an_app_that_stopped_or_is_outdated_is_started_where_its_data_is(self) -> None:
        self.temp["p2"] = 20.0
        self.deploy("broker")
        self.temp["p2"] = 38.0
        self.running["p2"]["broker"] = "stopped"
        self.deploy("second-stack")
        self.assertEqual(self.sent[0][:2], ("p2", "broker"))
        self.profiles["broker"]["adapters"]["tier3_docker"]["image"] = "broker:2"
        self.deploy("second-stack")
        self.assertEqual([(n, a) for n, a, _ in self.sent], [("p2", "broker")])

    def test_a_restricted_app_stays_restricted(self) -> None:
        self.deploy("broker", allow_from=["192.168.7.50"])
        self.deploy("setting-stack")
        payload = next(p for _, a, p in self.sent if a == "broker")
        self.assertEqual(payload["ports"][0]["allow_from"], ["192.168.7.50"])

    def test_nothing_starts_while_the_phone_with_the_data_is_off(self) -> None:
        self.temp["p1"] = 20.0
        self.deploy("broker")
        self.off = {"p1"}
        with self.assertRaisesRegex(ValueError, "'broker' belongs to p1.*Nothing was started"):
            self.deploy("second-stack")
        self.assertEqual(self.sent, [])
        self.assertIn("p1", self.apps.preview_placement("second-stack", config_path=self.path)[0]["error"])

    def test_an_app_of_a_removed_phone_gets_a_new_one(self) -> None:
        self.temp["p1"] = 20.0
        self.deploy("broker")
        self.cfg.nodes[:] = [n for n in self.cfg.nodes if n.id != "p1"]
        self.assertTrue(self.deploy("second-stack")["ok"])
        self.assertNotEqual(self.where()["broker"], "p1")

    def test_a_phone_that_is_named_is_obeyed(self) -> None:
        self.temp["p1"] = 20.0
        self.deploy("broker")
        self.deploy("second-stack", target_node="p2")
        self.assertEqual([n for n, _, _ in self.sent], ["p2", "p2"])

    def test_one_device_templates_join_the_app_that_runs(self) -> None:
        self.temp["p3"] = 20.0
        self.deploy("broker")
        self.free["p1"] = 4096
        self.assertTrue(self.deploy("one-stack")["ok"])
        self.assertEqual([(n, a) for n, a, _ in self.sent], [("p3", "flows"), ("p3", "notes")])


class WaitTests(Cluster):
    def test_an_app_that_gets_the_address_of_another_waits_for_it(self) -> None:
        self.silent = 1  # the broker needs a moment
        self.assertTrue(self.deploy("second-stack")["ok"])
        self.assertEqual(self.probed, [(["broker"], self.probed[0][1], 1884)] * 2, "asked twice, before flows started")
        self.assertEqual([a for _, a, _ in self.sent], ["broker", "flows"])

    def test_apps_without_a_link_do_not_wait(self) -> None:
        self.assertTrue(self.deploy("first-stack")["ok"])
        self.assertEqual(self.probed, [])

    def test_a_silent_app_does_not_stop_the_template(self) -> None:
        with mock.patch("phonecluster.scheduling_rules.wait_for_dependencies_healthy", return_value={"ok": False, "unhealthy": ["broker"]}) as wait:
            self.assertTrue(self.deploy("second-stack")["ok"])
        self.assertEqual(wait.call_args.args[0], ["broker"])


class SpreadTests(Cluster):
    def test_each_app_on_another_phone_then_they_share(self) -> None:
        self.temp["p2"] = 20.0  # the coolest phone would get all of them otherwise
        self.assertTrue(self.deploy("wide-stack")["ok"])
        nodes = [n for n, _, _ in self.sent]
        self.assertEqual(set(nodes[:3]), set(PHONES))
        self.assertEqual(nodes[0], "p2")
        self.assertEqual(nodes[3], "p2")

    def test_the_hungriest_app_gets_the_strongest_phone(self) -> None:
        self.profiles["heavy-stack"] = _stack("heavy-stack", {"app": "broker"}, {"app": "notes"}, {"app": "big"}, spread=True)
        self.free = {"p1": 1000, "p2": 4000, "p3": 1500}
        self.temp = {"p1": 25.0, "p2": 33.0, "p3": 30.0}  # the strongest phone is not the coolest, and "big" starts last
        self.deploy("heavy-stack")
        self.assertEqual({a: n for n, a, _ in self.sent}, {"big": "p2", "broker": "p3", "notes": "p1"})

    def test_a_phone_that_fills_up_meanwhile_is_replaced(self) -> None:
        with mock.patch.object(self.apps, "_plan_spread", return_value={"broker": "p1", "flows": "gone"}):
            self.free["p1"] = 10
            self.deploy("wide-stack")
        self.assertNotIn("p1", {n for n, _, _ in self.sent})

    def downloads(self, name: str = "wide-stack", before=lambda: None) -> tuple[dict, list[tuple[str, str]]]:
        """Deploy with phones that report downloads: the result, and what was asked for or started, in order."""
        seen: list[tuple[str, str]] = []
        self.states = {"broker:1": ["downloading", "downloading", "present"]}

        def worker(node, method, path, payload=None, **kw):
            if path != "/services/prefetch":
                if path == "/services/deploy":
                    seen.append(("start", payload["name"]))
                    before()
                return self.worker(node, method, path, payload, **kw)
            image, = payload["images"]
            if "wait_sec" not in payload:
                seen.append((node.id, image))
                return 200, {"ok": True, "queued": 1}
            seen.append(("wait", image))
            return 200, {"ok": True, "images": {image: {"state": (self.states.get(image) or ["present"]).pop(0)}}}

        with mock.patch.object(self.apps, "_worker_request", side_effect=worker):
            return self.deploy(name), seen

    def test_the_next_phones_download_while_an_app_starts(self) -> None:
        res, seen = self.downloads()
        self.assertTrue(res["ok"], res)
        nodes = {a: n for n, a, _ in self.sent}
        asked = [(n, i) for n, i in seen if n in PHONES]
        self.assertEqual(asked, [(nodes[a], f"{a}:1") for a in ("broker", "flows", "alerts", "notes")], "each once, on the phone that gets it")
        self.assertEqual(seen.index(asked[2]), 2, "two ahead of the first app")
        self.assertGreater(seen.index(asked[3]), seen.index(("start", "broker")), "and no more than two")
        self.assertEqual(seen[3:7], [("wait", "broker:1")] * 3 + [("start", "broker")], "a slow download does not count against the start")

    def test_a_phone_that_filled_up_meanwhile_does_not_download(self) -> None:
        with mock.patch.object(self.apps, "_plan_spread", return_value={"broker": "p1", "flows": "p2", "alerts": "p2", "notes": "p3"}):
            res, seen = self.downloads(before=lambda: self.free.update(p3=10))  # full by the time it would be asked
        self.assertTrue(res["ok"], res)
        self.assertNotIn(("p3", "notes:1"), seen)
        self.assertNotEqual({a: n for n, a, _ in self.sent}["notes"], "p3")

    def test_only_spread_templates_download_on_several_phones(self) -> None:
        self.assertEqual([s for s in self.downloads("second-stack")[1] if s[0] != "start"], [])

    def test_without_spread_the_coolest_phone_gets_all(self) -> None:
        self.temp["p2"] = 20.0
        self.deploy("second-stack")
        self.assertEqual([n for n, _, _ in self.sent], ["p2", "p2"])

    def test_one_phone_is_enough(self) -> None:
        self.off = {"p1", "p3"}
        self.assertTrue(self.deploy("wide-stack")["ok"])
        self.assertEqual({n for n, _, _ in self.sent}, {"p2"})

    def test_a_phone_without_room_is_not_used_for_the_sake_of_spreading(self) -> None:
        self.free["p1"] = 10
        self.assertTrue(self.deploy("wide-stack")["ok"])
        self.assertEqual({n for n, _, _ in self.sent}, {"p2", "p3"})

    def test_apps_that_run_already_count(self) -> None:
        self.temp["p2"] = 20.0
        self.deploy("notes")
        self.deploy("wide-stack")
        self.assertEqual({n for n, _, _ in self.sent[:2]}, {"p1", "p3"})

    def test_the_preview_tells_the_same(self) -> None:
        self.temp["p2"] = 20.0
        self.deploy("notes")
        seen = self.apps.preview_placement("wide-stack", config_path=self.path)
        self.assertTrue(next(p for p in seen if p["app"] == "notes")["shared"])
        self.assertEqual({p["node_id"] for p in seen}, set(PHONES))
        self.deploy("wide-stack")
        self.assertEqual({a: n for n, a, _ in self.sent}, {p["app"]: p["node_id"] for p in seen if not p.get("shared")})

    def test_no_phone_fits(self) -> None:
        self.profiles["wide-stack"]["services"].append({"app": "big", "env": {}, "node": None, "tier": None})
        with self.assertRaisesRegex(ValueError, "insufficient RAM"):
            self.deploy("wide-stack")

    def test_refused_values_and_what_people_read(self) -> None:
        with self.assertRaisesRegex(ValueError, "true or false"):
            _stack("x-stack", {"app": "broker"}, spread="yes")
        with self.assertRaisesRegex(ValueError, "not both"):
            _stack("x-stack", {"app": "broker"}, spread=True, same_node=True)
        text = "\n".join(render_app_info(build_app_info(self.profiles["wide-stack"], get_profile=self.profiles.__getitem__)))
        self.assertIn("best with 4 phones, works with fewer", text)


if __name__ == "__main__":
    unittest.main()
