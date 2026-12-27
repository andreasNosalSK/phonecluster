"""Apps that are deployed again: on the same phone, or on another one than before. No phone is contacted."""

from __future__ import annotations

import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from phonecluster.app_browser import summarize_deploy
from phonecluster.apps import DataElsewhere, validate_profile
from phonecluster.dashboard import DashboardHTTPServer
from phonecluster.stack_sync import apply_cluster_stack
from test_shared_stacks import Cluster, _app, _stack


class PhonesThatRemember(Cluster):
    """Workers that keep what was deployed, as real ones do, and report it."""

    def setUp(self) -> None:
        super().setUp()
        self.box: dict[tuple[str, str], dict] = {}
        self.ids = 0
        self.keeps = True  # a worker that knows `keep`
        self.refuses_removal = False
        self.profiles["diary"] = validate_profile({**_app("diary", 2800), "adapters": {"tier3_docker": {
            "image": "diary:1", "mounts": [{"subpath": "d", "container": "/d"}]}}, "move_requires_restore": True, "env_defaults": {"PASSWORD": "{{secret:pw}}", "HELLO": "hi"}})
        self.profiles["diary-stack"] = _stack("diary-stack", {"app": "flows"}, {"app": "diary"})

    def worker(self, node, method, path, payload=None, **_):
        if node.id in self.off:
            return 503, {"error": "unreachable"}
        if path == "/services":
            return 200, {"services": [dict(s) for (n, _a), s in self.box.items() if n == node.id]}
        if path == "/services/deploy":
            old = self.box.get((node.id, payload["name"]))
            code, resp = super().worker(node, method, path, payload)
            self.ids += 1
            env = dict(payload["env"])
            kept = []
            if self.keeps and old and payload.get("keep"):
                names = payload["keep"]["keep_env"]
                kept = [k for k in (old["env"] if names is None else names) if k in old["env"] and (names is not None or k == "PASSWORD")]
                env.update({k: old["env"][k] for k in kept})
            resp["service"].update(deployment_id=f"{self.ids:032x}", image=payload["adapters"]["tier3_docker"]["image"], env=env)
            self.box[(node.id, payload["name"])] = dict(resp["service"])
            if kept:
                resp["service"]["kept_env"] = kept
            return code, resp
        if payload["action"] == "remove":
            if self.refuses_removal:
                return 503, {"error": "Docker could not confirm the removal"}
            self.box.pop((node.id, path.split("/")[2]), None)
            return 200, {"ok": True}
        return 200, {"ok": True}

    def copies(self, app: str) -> list[str]:
        return sorted(n for n, a in self.box if a == app)

    def record(self, app: str) -> dict:
        return self.apps.load_apps_state(config_path=self.path)[app]


class AnotherPhoneTests(PhonesThatRemember):
    def test_an_app_without_data_leaves_no_copy_behind(self) -> None:
        self.deploy("broker", target_node="p1")
        res = self.deploy("broker", target_node="p2")
        self.assertTrue(res["ok"], res)
        self.assertEqual((self.copies("broker"), self.where()["broker"]), (["p2"], "p2"))
        self.assertNotIn("previous_copy", self.record("broker"))
        self.assertIn("The old copy on p1 was removed.", "\n".join(summarize_deploy(res)[0]))

    def test_an_old_copy_that_cannot_be_removed_is_named_and_comes_first_next_time(self) -> None:
        self.deploy("broker", target_node="p1")
        self.refuses_removal = True
        res = self.deploy("broker", target_node="p2")
        self.assertTrue(res["ok"], res)
        self.assertRegex(res["warnings"][-1], "old copy on p1 could not be removed.*Two copies may run.*pc apps remove broker --node p1")
        self.assertEqual(self.record("broker")["previous_copy"]["node_id"], "p1")
        with self.assertRaisesRegex(ValueError, "pc apps remove broker --node p1"):
            self.deploy("broker")
        self.refuses_removal = False
        self.assertTrue(self.apps.service_action("broker", "remove", node_id="p1", config_path=self.path)["ok"])
        self.assertTrue(self.deploy("broker")["ok"])
        self.assertEqual(self.copies("broker"), ["p2"])

    def test_the_old_copy_of_a_phone_that_is_off_goes_when_it_is_back(self) -> None:
        self.deploy("broker", target_node="p1")
        self.off = {"p1"}
        res = self.deploy("broker", target_node="p2")
        self.assertIn("p1 does not answer. Its old copy is removed when it is back", "\n".join(res["notes"]))
        self.assertNotIn("previous_copy", self.record("broker"))
        self.off = set()
        self.assertEqual([r["action"] for r in self.ctrl.failover.fence_node("p1")], ["remove"])
        self.assertEqual((self.copies("broker"), self.where()["broker"]), (["p2"], "p2"))

    def test_a_deploy_that_fails_keeps_the_copy_that_runs(self) -> None:
        self.deploy("broker", target_node="p1")
        real = self.worker
        with mock.patch.object(self.apps, "_worker_request", side_effect=lambda node, method, path, *a, **k: (
                (500, {"error": "no space left"}) if path == "/services/deploy" else real(node, method, path, *a, **k))):
            self.assertFalse(self.deploy("broker", target_node="p2")["ok"])
        self.assertEqual((self.copies("broker"), self.where()["broker"]), (["p1"], "p1"))

    def test_an_app_with_data_is_not_started_empty_by_accident(self) -> None:
        self.deploy("diary", target_node="p1")
        with self.assertRaises(DataElsewhere) as told:
            self.deploy("diary", target_node="p2")
        for part in ("data is on p1", "nothing was changed", "pc apps move diary --to p2 --prepare", "--node p2 --start-empty", "stays on p1"):
            self.assertIn(part, str(told.exception))
        self.off = {"p1"}
        with self.assertRaisesRegex(DataElsewhere, "p1 does not answer.*pc failover restore diary --to p2"):
            self.deploy("diary", target_node="p2")
        self.assertEqual((self.sent, self.copies("diary")), ([], ["p1"]))
        self.assertIn("data is on p1", self.apps.preview_placement("diary", target_node="p2", config_path=self.path)[0]["error"])

    def test_starting_empty_on_purpose_is_another_installation(self) -> None:
        self.deploy("diary", target_node="p1")
        first = self.record("diary")["installation_id"]
        res = self.deploy("diary", target_node="p2", start_empty=True)
        self.assertIn("The old copy on p1 was removed. Its data stays there.", res["notes"])
        self.assertEqual(self.copies("diary"), ["p2"])
        self.assertNotEqual(self.record("diary")["installation_id"], first, "else its empty backups push out the real ones")
        self.off = {"p2"}
        self.deploy("diary", target_node="p3", start_empty=True)
        self.off = set()
        self.assertEqual([r["action"] for r in self.ctrl.failover.fence_node("p2")], ["remove"])
        self.assertEqual(self.copies("diary"), ["p3"])

    def test_a_phone_that_left_the_cluster_took_the_data_along(self) -> None:
        self.deploy("diary", target_node="p1")
        first = self.record("diary")["installation_id"]
        self.cfg.nodes = self.cfg.nodes[1:]
        res = self.deploy("diary")
        self.assertRegex("\n".join(res["notes"]), "starts empty.*p1, which is no longer part.*pc backup status")
        self.assertNotEqual(self.record("diary")["installation_id"], first)

    def test_a_template_is_refused_before_its_first_app_starts(self) -> None:
        self.deploy("diary", target_node="p1")
        with self.assertRaisesRegex(DataElsewhere, "'diary' keeps data"):
            self.deploy("diary-stack", target_node="p2")
        self.assertEqual(self.sent, [])
        self.assertTrue(self.deploy("diary-stack", target_node="p2", start_empty=True)["ok"])
        self.assertEqual(self.copies("diary"), ["p2"])

    def test_a_written_down_cluster_moves_the_app_instead(self) -> None:
        self.deploy("diary", target_node="p1")
        doc = {"schema_version": 1, "apps": [{"app": "diary", "node": "p2"}], "ingress_routes": []}
        rows = [{"name": "diary", "node_id": "p1", "status": "running", "ports": self.record("diary")["ports"]}]
        with mock.patch.object(self.apps, "list_deployed", return_value=rows):
            res = apply_cluster_stack(self.ctrl, doc, config_path=self.path)
        self.assertIn("pc apps move diary --to p2 --prepare", " ".join(res["errors"]))
        self.assertEqual(self.copies("diary"), ["p1"])

    def test_an_app_without_a_record_is_taken_over_where_it_is(self) -> None:
        self.deploy("diary", target_node="p2", env_overrides={"PASSWORD": "mine"})
        (self.path.parent / "apps_state.json").unlink()
        res = self.deploy("diary")
        self.assertEqual((res["node_id"], self.copies("diary")), ("p2", ["p2"]))
        self.assertIn("p2 had it already", " ".join(res["notes"]))
        self.assertEqual(self.box[("p2", "diary")]["env"]["PASSWORD"], "mine")
        self.running["p1"]["diary"] = "running"
        (self.path.parent / "apps_state.json").unlink()
        with self.assertRaisesRegex(ValueError, "on p1 and p2.*pc apps remove diary --node"):
            self.deploy("diary")

    def test_the_preview_names_the_phone_it_stays_on(self) -> None:
        self.deploy("broker", target_node="p3")
        self.temp["p1"], self.free["p3"] = 20.0, 10
        self.assertEqual(self.apps.preview_placement("broker", config_path=self.path)[0]["node_id"], "p3")
        self.assertIn("copy on p3 is removed", self.apps.preview_placement("broker", target_node="p1", config_path=self.path)[0]["reason"])


class DashboardTests(PhonesThatRemember):
    def post(self, body: dict) -> tuple[int, dict]:
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), method="POST", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {self.cfg.auth_token}"})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=20) as resp:
                return resp.status, json.load(resp)
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.load(exc)

    def test_the_page_can_ask_before_it_starts_an_app_empty(self) -> None:
        srv = DashboardHTTPServer(("127.0.0.1", 0), self.ctrl, config_path=self.path, enable_pairing_beacon=False, enable_usb_watchdog=False,
                                  enable_transport_prober=False, enable_ingress=False, enable_alerts=False)
        self.url = f"http://127.0.0.1:{srv.server_address[1]}/api/apps/deploy"
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.assertEqual(self.post({"name": "diary", "node_id": "p1", "env": {"HELLO": "you"}, "expose": False})[0], 200)
        code, body = self.post({"name": "diary", "node_id": "p2"})
        self.assertEqual((code, body["code"], self.copies("diary")), (409, "data_elsewhere", ["p1"]))
        code, body = self.post({"name": "diary", "node_id": "p2", "start_empty": True, "reset_settings": True})
        self.assertEqual((code, self.copies("diary"), self.record("diary")["env"]), (200, ["p2"], {}))


class SamePhoneTests(PhonesThatRemember):
    def test_deploying_again_keeps_what_was_set_before(self) -> None:
        self.apps.deploy("diary", target_node="p1", expose=False, config_path=self.path, limits={"max_ram_mb": 100},
                         env_overrides={"PASSWORD": "mine", "HELLO": "you"}, allow_from=["10.0.0.0/8"])
        res = self.apps.deploy("diary", config_path=self.path)
        sent = self.sent[-1][2]
        self.assertEqual((sent["env"]["HELLO"], sent["max_ram_mb"], sent["ports"][0]["allow_from"]), ("you", 100, ["10.0.0.0/8"]))
        self.assertEqual(self.box[("p1", "diary")]["env"]["PASSWORD"], "mine")
        self.assertNotIn("mine", str(sent) + str(res["notes"]), "the Master does not know that value")
        rec = self.record("diary")
        self.assertEqual((rec["expose"], rec["private_env"], rec["env"], rec["limits"]), (False, ["PASSWORD"], {"HELLO": "you"}, {"max_ram_mb": 100}))
        told = "\n".join(summarize_deploy(res)[0])
        self.assertIn("Kept from before: HELLO, PASSWORD", told)
        self.assertNotIn("Login:", told)  # `pc apps credentials` would show another password
        self.assertIn("only open to 10.0.0.0/8", told)

    def test_new_values_win_and_everything_can_be_forgotten(self) -> None:
        self.deploy("diary", target_node="p1", env_overrides={"PASSWORD": "mine", "HELLO": "you"}, allow_from=["10.0.0.0/8"])
        self.deploy("diary", env_overrides={"PASSWORD": "newer"}, allow_from=["10.1.0.0/16"])
        self.assertEqual((self.box[("p1", "diary")]["env"]["PASSWORD"], self.sent[-1][2]["env"]["HELLO"]), ("newer", "you"))
        self.assertEqual(self.sent[-1][2]["ports"][0]["allow_from"], ["10.1.0.0/16"])
        self.deploy("diary", keep_settings=False)
        self.assertEqual(self.box[("p1", "diary")]["env"]["HELLO"], "hi")
        self.assertNotIn(self.box[("p1", "diary")]["env"]["PASSWORD"], ("mine", "newer"))
        self.assertFalse(self.sent[-1][2]["ports"][0].get("allow_from"))

    def test_a_phone_that_cannot_keep_a_password_is_named(self) -> None:
        self.deploy("diary", target_node="p1", env_overrides={"PASSWORD": "mine"})
        self.keeps = False  # an older worker
        res = self.deploy("diary")
        self.assertRegex(res["warnings"][-1], "without the values you gave before for PASSWORD.*pc apps deploy diary --env PASSWORD=")

    def test_only_an_upgrade_changes_the_version_of_an_app_with_data(self) -> None:
        self.deploy("diary", target_node="p1")
        self.deploy("broker", target_node="p1")
        for name in ("diary", "broker"):
            self.profiles[name]["adapters"]["tier3_docker"]["image"] = f"{name}:2"
        res = self.deploy("diary")
        self.assertEqual((self.box[("p1", "diary")]["image"], self.record("diary")["image"]), ("diary:1", "diary:1"))
        self.assertIn("It keeps its version (1). For the one in the catalog: pc apps upgrade diary", res["notes"])
        self.deploy("broker")
        self.assertEqual(self.box[("p1", "broker")]["image"], "broker:2")
        self.deploy("diary-stack")
        self.assertEqual([a for _, a, _ in self.sent], ["flows"], "a template does not restart it for that either")


if __name__ == "__main__":
    unittest.main()
