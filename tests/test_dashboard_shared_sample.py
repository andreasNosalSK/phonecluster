"""The dashboard's panels reuse the live sample: which phones are asked, when, and who may see the result."""
from __future__ import annotations

import gzip
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from phonecluster import dashboard
from phonecluster.config import ClusterConfig, NodeConfig
from phonecluster.master import MasterController, MetricsHistory, NodeSnapshot

TOKEN = "shared-sample-token-0123456789"


class SharedSampleTest(unittest.TestCase):
    def setUp(self) -> None:
        cfg = ClusterConfig(
            cluster_name="shared", auth_token=TOKEN,
            nodes=[NodeConfig(id=i, host=f"192.168.7.{k}", tier=3) for k, i in enumerate(("up", "down", "odd"), 1)],
        )
        self.ctrl = MasterController(cfg)
        self.asked: list[str] = []
        self.answers = {"up": "online", "down": "unreachable", "odd": "unreadable"}
        self.temp = 31.0
        for name, fake in (
            ("check_node_health", self._health),
            ("check_node_health_and_jobs", lambda n: (self._health(n), {"node_id": n.id, "active": [], "recent": []})),
        ):
            patcher = mock.patch.object(self.ctrl, name, fake)
            patcher.start()
            self.addCleanup(patcher.stop)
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
        if kind != "online":
            return NodeSnapshot(node=node, online=False, error=kind, unreachable=kind == "unreachable")
        return NodeSnapshot(node=node, online=True, latency_ms=2.0, unreachable=False, health={
            "ready_for_jobs": True, "cpu_cores": 8, "mem_total_mb": 6000, "mem_available_mb": 4000, "temp_c": self.temp,
            "tools": {"docker": True}, "services": {}, "docker_volume_root": "/home/someone/data",
            "docker_socket_accessible": True, "arch": "aarch64", "service_features": ["port_allow_from"],
        })

    def sample(self) -> None:
        self.server.get_live_snapshot(fresh=True)
        self.asked.clear()

    def new_sample(self) -> None:
        self.server._live_sampled_mono = 0.0  # one taken a moment ago is used again
        self.sample()

    def make_sample_old(self) -> None:
        self.server._live_sampled_mono -= dashboard.SAMPLE_REUSE_SEC + 1

    def get(self, path: str, *, token: str = TOKEN, **headers: str) -> tuple[int, Any, bytes]:
        hdrs = {k.replace("_", "-"): v for k, v in headers.items()}
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(f"http://127.0.0.1:{self.server.server_address[1]}{path}", headers=hdrs)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=10) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, exc.headers, exc.read()

    def get_json(self, path: str) -> dict[str, Any]:
        status, _headers, body = self.get(path)
        self.assertEqual(status, 200, body)
        return json.loads(body)

    # -- which phones are asked -------------------------------------------------

    def test_reading_panels_use_the_sample_until_it_is_old_or_something_changed(self) -> None:
        self.sample()
        with mock.patch.object(self.ctrl.apps, "list_deployed", return_value=[]):
            placement = self.get_json("/api/apps/info?name=it-tools")["placement"]
            self.assertEqual(placement[0].get("node_id"), "up", placement)
            self.assertEqual(len(self.get_json("/api/power")["nodes"]), 3)
            self.assertEqual(self.asked, [])

            self.make_sample_old()
            self.get_json("/api/power")
            self.assertEqual(sorted(self.asked), ["down", "odd", "up"])

            self.asked.clear()
            self.answers["up"] = "unreachable"
            self.server.invalidate_live()  # what every change made in the dashboard does
            self.assertIn("error", self.get_json("/api/apps/info?name=it-tools")["placement"][0])
            self.assertEqual(sorted(self.asked), ["down", "odd", "up"])

    def test_a_changed_config_is_not_answered_from_the_old_sample(self) -> None:
        self.sample()
        self.ctrl.config.nodes.append(NodeConfig(id="new", host="192.168.7.9"))
        self.answers["new"] = "online"
        self.assertEqual([s.node.id for s in self.server.sampled_phones()], ["up", "down", "odd", "new"])
        self.assertIn("new", self.asked)

    def test_scans_ask_every_phone_but_the_one_just_found_unreachable(self) -> None:
        for path in ("/api/thermal", "/api/workloads", "/api/network/audit"):
            with self.subTest(path=path):
                self.sample()
                self.temp += 1
                self.get_json(path)
                self.assertEqual(sorted(self.asked), ["odd", "up"])  # an unreadable answer is no proof it is off
                self.make_sample_old()
                self.asked.clear()
                self.get_json(path)
                self.assertEqual(sorted(self.asked), ["down", "odd", "up"])
        self.sample()
        self.temp = 39.5
        rows = {n["id"]: n for n in self.get_json("/api/thermal")["nodes"]}
        self.assertEqual(list(rows), ["up", "down", "odd"])
        self.assertEqual(rows["up"]["temp_c"], 39.5)  # read now, not taken from the sample
        self.assertFalse(rows["down"]["online"])

    def test_app_list_leaves_out_only_phones_that_are_off(self) -> None:
        with mock.patch.object(self.ctrl.apps, "list_deployed", return_value=[]) as listed:
            for path in ("/api/apps/deployed", "/api/stack/export", "/api/stack/plan"):
                self.sample()
                self.get_json(path)
                listed.assert_called_once_with(node_ids=["up", "odd"])
                listed.reset_mock()
            self.server.invalidate_live()
            self.get_json("/api/apps/deployed")
            listed.assert_called_once_with()

    def test_without_a_sampler_every_request_asks_the_phones(self) -> None:
        self.sample()
        self.server.sample_live_in_background = False
        self.server.sampled_phones()
        self.server.polled_phones()
        self.assertEqual(sorted(self.asked), ["down", "down", "odd", "odd", "up", "up"])

    # -- /api/live ----------------------------------------------------------------

    def test_an_unchanged_sample_is_not_sent_again(self) -> None:
        self.sample()
        for encoding in ("identity", "gzip"):
            status, headers, body = self.get("/api/live", Accept_Encoding=encoding)
            self.assertEqual((status, bool(body)), (200, True))
            with self.assertLogs("phonecluster.dashboard", "INFO") as logs:
                dashboard.LOG.info("only this line")  # repeated polls do not fill the journal
                status, again, body = self.get("/api/live", Accept_Encoding=encoding, If_None_Match=headers["ETag"])
            self.assertEqual(len(logs.output), 1)
            self.assertEqual((status, body), (304, b""))
            self.assertEqual(again["ETag"], headers["ETag"])
            self.assertGreaterEqual(float(again["X-PhoneCluster-Sample-Age"]), 0.0)
            self.assertTrue(again["Date"])
            for hdrs in (headers, again):
                self.assertEqual(hdrs["Cache-Control"], "no-store")  # browsers still keep no copy
                self.assertEqual(hdrs["X-Content-Type-Options"], "nosniff")
        self.server.invalidate_live()
        status, newer, body = self.get("/api/live", Accept_Encoding="gzip", If_None_Match=headers["ETag"])
        self.assertEqual(status, 200)
        self.assertNotEqual(newer["ETag"], headers["ETag"])

    def test_a_page_gets_only_the_chart_points_it_does_not_have(self) -> None:
        def history(**headers: str) -> tuple[str, dict[str, Any]]:
            status, hdrs, body = self.get("/api/live?history=new", **headers)
            self.assertEqual(status, 200)
            return hdrs["ETag"], json.loads(body)["history"]

        def join(have: dict[str, Any], add: dict[str, Any]) -> dict[str, Any]:
            self.assertTrue(add["added"])
            keep = add["keep"]
            return {"cluster": (have["cluster"] + add["cluster"])[-keep:],
                    "nodes": {i: (have["nodes"].get(i, []) + points)[-keep:] for i, points in add["nodes"].items()}}

        self.ctrl.metrics_history = MetricsHistory(maxlen=4)
        self.new_sample()
        tag, shown = history()
        self.assertNotIn("added", shown)
        for behind in (1, 1, 2, 3, 1, 1):  # the ring is full after the fourth sample
            for _ in range(behind):
                self.temp += 0.5
                self.new_sample()
            tag, new = history(If_None_Match=tag)
            self.assertEqual(len(new["cluster"]), behind)
            shown = join(shown, new)
            self.assertEqual(shown, self.ctrl.metrics_history.snapshot())
            self.assertEqual(self.get("/api/live?history=new", If_None_Match=tag)[0], 304)

        # a phone that left and one that came
        gone, kept = self.ctrl.config.nodes[0], self.ctrl.config.nodes[1:]
        self.ctrl.config.nodes = kept
        self.new_sample()
        tag, new = history(If_None_Match=tag)
        shown = join(shown, new)
        self.assertEqual(shown, self.ctrl.metrics_history.snapshot())
        self.ctrl.config.nodes = [gone, *kept]
        self.new_sample()
        tag, new = history(If_None_Match=tag)
        self.assertEqual(join(shown, new), self.ctrl.metrics_history.snapshot())

        # everything for clients that do not ask for less, that are too far behind, or that saw another history
        old = tag
        self.new_sample()
        whole = json.loads(self.get("/api/live", If_None_Match=old)[2])["history"]
        self.assertEqual(whole, self.ctrl.metrics_history.snapshot())
        self.assertEqual(history(If_None_Match=old.replace("-all", "-public"))[1], whole)
        self.assertEqual(history(If_None_Match='"other-1-all"')[1], whole)
        self.ctrl.metrics_history = MetricsHistory(maxlen=4)
        self.new_sample()
        self.assertNotIn("added", history(If_None_Match=old)[1])
        for _ in range(10):
            self.new_sample()
        self.assertNotIn("added", history(If_None_Match=tag)[1])

    def test_an_etag_opens_nothing(self) -> None:
        self.sample()
        _status, full, _body = self.get("/api/live")
        status, public, body = self.get("/api/live", token="", If_None_Match=full["ETag"])
        self.assertEqual(status, 200)
        self.assertNotEqual(public["ETag"], full["ETag"])
        self.assertNotIn(b"docker_volume_root", body)
        self.ctrl.config.dashboard_require_auth = True
        self.sample()
        _status, full, _body = self.get("/api/live")
        for token in ("", "wrong"):
            status, headers, body = self.get("/api/live", token=token, If_None_Match=full["ETag"])
            self.assertEqual(status, 401)
            self.assertIsNone(headers["ETag"])
            self.assertNotIn(b"summary", body)

    def test_without_a_login_nobody_reads_commands_and_their_output(self) -> None:
        job = {"job_id": "j1", "command": "mysql -psecret-word", "last_output": "secret-word accepted"}
        feed = {"node_id": "up", "online": True, "active": [job], "recent": [job]}
        health = self._health

        def busy(node: NodeConfig) -> NodeSnapshot:
            snap = health(node)
            if snap.online:
                snap.health["active_job_list"] = [job]
            return snap

        with mock.patch.object(self.ctrl, "check_node_health", busy), \
                mock.patch.object(self.ctrl, "check_node_health_and_jobs", lambda n: (busy(n), dict(feed, node_id=n.id))), \
                mock.patch.object(self.ctrl, "get_node_jobs", lambda n: dict(feed, node_id=n.id)):
            self.sample()
            for path in ("/api/live", "/api/live?history=new", "/api/jobs", "/api/status"):
                status, _headers, body = self.get(path, token="")
                self.assertEqual(status, 200, path)
                self.assertIn(b"j1", body, path)
                self.assertNotIn(b"secret-word", body, path)
                self.assertIn(b"secret-word", self.get(path)[2], path)

    def test_login_and_lockout_come_before_any_kept_answer(self) -> None:
        self.ctrl.config.dashboard_require_auth = True
        self.sample()
        _status, full, _body = self.get("/api/live")
        self.server.image_digest_report()
        paths = ("/api/apps/info?name=it-tools", "/api/power", "/api/thermal", "/api/workloads", "/api/network/audit",
                 "/api/apps/deployed", "/api/stack/export", "/api/storage/audit", "/api/apps/digests")
        for path in paths:
            self.assertEqual(self.get(path, token="wrong")[0], 401, path)
        self.assertEqual(self.asked, [])
        self.assertEqual(self.get("/api/live", token="wrong", If_None_Match=full["ETag"])[0], 401)
        # The tenth failure blocks this address, also with the right token and a current ETag.
        for path in ("/api/live", *paths):
            status, headers, body = self.get(path, If_None_Match=full["ETag"])
            self.assertEqual(status, 429, path)
            self.assertIsNone(headers["ETag"])
            self.assertNotIn(b"summary", body)

    def test_a_cross_site_request_gets_no_kept_answer(self) -> None:
        self.sample()
        _status, full, _body = self.get("/api/live")
        status, headers, _body = self.get("/api/live", If_None_Match=full["ETag"], Sec_Fetch_Site="cross-site",
                                          Sec_Fetch_Mode="cors", Origin="https://evil.example")
        self.assertEqual(status, 403)
        self.assertIsNone(headers["ETag"])

    def test_a_poll_right_after_a_change_waits_for_the_new_sample(self) -> None:
        status, _headers, _body = self.get("/api/live")
        self.assertEqual(status, 503)  # nothing sampled yet
        self.assertEqual(self.asked, [])
        self.sample()
        self.server.invalidate_live()
        status, _headers, body = self.get("/api/live")
        self.assertEqual(status, 200, body)
        self.assertEqual(len(json.loads(body)["summary"]["nodes"]), 3)

    # -- storage audit --------------------------------------------------------------

    def test_image_report_follows_the_profile_files(self) -> None:
        def profile(image: str) -> str:
            return json.dumps({"name": "demo", "adapters": {"tier3_docker": {"image": image}}})

        with tempfile.TemporaryDirectory() as td, mock.patch("phonecluster.apps.default_apps_dir", lambda: Path(td)):
            demo = Path(td, "demo.json")
            demo.write_text(profile("demo:latest"), encoding="utf-8")
            first = self.server.image_digest_report()
            self.assertEqual(first["mutable_latest"], 1)
            self.assertIs(self.server.image_digest_report(), first)
            demo.write_text(profile("demo:1.2.3-final"), encoding="utf-8")
            self.assertEqual(self.server.image_digest_report()["mutable_latest"], 0)
            demo.write_text("{", encoding="utf-8")
            broken = self.server.image_digest_report()
            self.assertEqual(broken["exit_code"], 1)
            self.assertIsNot(self.server.image_digest_report(), broken)  # tried again: it may be readable now

    def test_storage_audit_is_compressed_only_for_clients_that_ask(self) -> None:
        status, headers, plain = self.get("/api/storage/audit")
        self.assertEqual((status, headers["Content-Encoding"]), (200, None))
        status, headers, packed = self.get("/api/storage/audit", Accept_Encoding="gzip")
        self.assertEqual((status, headers["Content-Encoding"], headers["Cache-Control"]), (200, "gzip", "no-store"))
        self.assertEqual(json.loads(gzip.decompress(packed))["digests"], json.loads(plain)["digests"])
        self.assertEqual(self.get("/api/storage/audit", token="", Accept_Encoding="gzip")[0], 401)


if __name__ == "__main__":
    unittest.main()
