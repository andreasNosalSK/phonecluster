"""Less traffic and fewer wake-ups: compressed live data, slower polls when nobody looks, page revalidation."""

from __future__ import annotations

import gzip
import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

from phonecluster import dashboard, worker
from phonecluster.auth import build_auth_headers
from phonecluster.config import ClusterConfig, NodeConfig, save_config
from phonecluster.failover import RECOVERING, NodeWatch
from phonecluster.master import MasterController


def _summary(**node: object) -> dict:
    health = {"battery_status": node.pop("battery", "CHARGING")}
    return {"summary": {"nodes": [{"id": "a", "online": True, "health": health, **node}], "total_active_jobs": 0}}


class DashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "cluster.json"
        cfg = ClusterConfig(cluster_name="quiet", auth_token="local-test-token-0123456789", nodes=[NodeConfig(id="a", host="127.0.0.1")])
        save_config(cfg, path)
        self.ctrl = MasterController(cfg)
        self.srv = dashboard.DashboardHTTPServer(
            ("127.0.0.1", 0), self.ctrl, config_path=path, enable_pairing_beacon=False, enable_usb_watchdog=False,
            enable_transport_prober=False, enable_ingress=False)
        self.srv.sample_live_in_background = True
        self.addCleanup(self.srv.server_close)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.srv.shutdown)

    def get(self, path: str, **headers: str):
        req = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_address[1]}{path}",
                                     headers={**build_auth_headers("local-test-token-0123456789"),
                                              **{k.replace("_", "-"): v for k, v in headers.items()}})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=20.0) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, exc.headers, exc.read()

    def settle(self, live: dict) -> None:
        """As if `live` had been the state of the fleet for a long time and nobody had looked."""
        self.srv.next_sample_delay(live, 4.0)
        self.srv._fleet_changed_mono = self.srv._last_viewer_mono = float("-inf")

    def test_live_data_is_compressed_once_per_sample(self) -> None:
        self.srv.latest_live = {**_summary(), "jobs": [], "history": {"cluster": [{"cpu_pct": 1.5}] * 60, "nodes": {}}}
        _, plain_headers, plain = self.get("/api/live")
        self.assertIsNone(plain_headers.get("Content-Encoding"))
        _, headers, packed = self.get("/api/live", Accept_Encoding="gzip")
        self.assertEqual((headers["Content-Encoding"], headers["Vary"], headers["Cache-Control"]), ("gzip", "Accept-Encoding", "no-store"))
        self.assertEqual(int(headers["Content-Length"]), len(packed))
        self.assertEqual(json.loads(gzip.decompress(packed)), json.loads(plain))
        self.assertLess(len(packed) * 4, len(plain))
        body = self.srv.get_live_json_bytes(is_authed=False)
        self.assertIs(self.srv.gzip_live(body), self.srv.gzip_live(body))
        for i in range(5):
            self.srv.gzip_live(b"sample %d" % i)
        self.assertLessEqual(len(self.srv._live_gzip_cache), 2)

    def test_page_and_app_list_are_downloaded_once(self) -> None:
        for path in ("/", "/api/apps/catalog"):
            with self.subTest(path):
                code, headers, body = self.get(path, Accept_Encoding="gzip")
                self.assertEqual((code, headers["Cache-Control"]), (200, "private, no-cache"))
                code, again, empty = self.get(path, Accept_Encoding="gzip", If_None_Match=headers["ETag"])
                self.assertEqual((code, empty, again["ETag"]), (304, b"", headers["ETag"]))
                self.assertEqual(again["X-Frame-Options"], "DENY")
                self.assertEqual(self.get(path, If_None_Match=headers["ETag"])[0], 200)  # that tag names the gzip form
                self.assertEqual(self.get(path, Accept_Encoding="gzip", If_None_Match='"other"')[2], body)

    def test_other_answers_are_never_kept(self) -> None:
        self.srv.latest_live = _summary()
        self.assertEqual(self.get("/api/live")[1]["Cache-Control"], "no-store")
        self.assertEqual(self.get("/nothing")[1]["Cache-Control"], "no-store")

    def test_polls_slow_down_only_when_nobody_looks_and_nothing_happens(self) -> None:
        live = _summary()
        self.assertEqual(self.srv.next_sample_delay(live, 4.0), 4.0)  # just started
        self.settle(live)
        self.assertEqual(self.srv.next_sample_delay(live, 4.0), dashboard.QUIET_SAMPLE_SEC)
        self.assertEqual(self.srv.next_sample_delay(live, 60.0), 60.0)  # never faster than asked for
        self.srv.note_viewer()
        self.assertEqual(self.srv.next_sample_delay(live, 4.0), 4.0)

    def test_any_change_brings_back_quick_polls(self) -> None:
        for change in ({"online": False}, {"overheated": True}, {"battery": "DISCHARGING"}):
            with self.subTest(change):
                self.settle(_summary())
                self.assertEqual(self.srv.next_sample_delay(_summary(**change), 4.0), 4.0)
                self.assertEqual(self.srv.next_sample_delay(_summary(**change), 4.0), 4.0)  # and they last a while

    def test_running_jobs_failover_and_power_checks_keep_polls_quick(self) -> None:
        live = _summary()
        self.settle(live)
        busy = {"summary": {**live["summary"], "total_active_jobs": 1}}
        self.assertEqual(self.srv.next_sample_delay(busy, 4.0), 4.0)
        self.ctrl.failover.tracker.nodes["a"] = NodeWatch(state=RECOVERING)
        self.assertEqual(self.srv.next_sample_delay(live, 4.0), 4.0)
        self.ctrl.failover.tracker.nodes.clear()
        self.ctrl.ups_guard._discharging_streak = 1
        self.assertEqual(self.srv.next_sample_delay(live, 4.0), 4.0)
        self.ctrl.ups_guard._state = "blackout"  # decided: now the phones' batteries matter more
        self.assertEqual(self.srv.next_sample_delay(live, 4.0), dashboard.QUIET_SAMPLE_SEC)

    def test_opening_a_dashboard_asks_for_a_new_sample(self) -> None:
        self.srv._live_refresh_event.clear()
        self.srv._live_sampled_mono = time.monotonic() - 12
        self.srv.note_viewer()
        self.assertTrue(self.srv._live_refresh_event.is_set())
        self.srv._live_refresh_event.clear()
        self.srv.note_viewer()  # the same viewer again
        self.assertFalse(self.srv._live_refresh_event.is_set())


class WorkerTests(unittest.TestCase):
    def state(self) -> SimpleNamespace:
        st = SimpleNamespace(on_battery=False, lock=threading.Lock(), active_jobs={}, thermal_gate=SimpleNamespace(is_overheated=False),
                             _health_asked_mono=float("-inf"), _health_watched_until=float("-inf"), _health_wakeup=threading.Event())
        st.interval = lambda: worker.WorkerState.health_sample_interval(st)
        st.asked = lambda: worker.WorkerState.note_health_request(st)
        return st

    def test_follows_the_master_s_pace(self) -> None:
        st = self.state()
        self.assertEqual(st.interval(), worker.HEALTH_SAMPLE_QUIET_INTERVAL_SEC)
        st.asked()  # one question alone, as from a quiet Master
        self.assertEqual(st.interval(), worker.HEALTH_SAMPLE_QUIET_INTERVAL_SEC)
        self.assertFalse(st._health_wakeup.is_set())
        st.asked()  # and another right after it: a dashboard is open
        self.assertEqual(st.interval(), worker.HEALTH_SAMPLE_INTERVAL_SEC)
        self.assertTrue(st._health_wakeup.is_set())

    def test_heat_and_jobs_are_watched_closely(self) -> None:
        st = self.state()
        st.thermal_gate.is_overheated = True
        self.assertEqual(st.interval(), worker.HEALTH_SAMPLE_INTERVAL_SEC)
        st.thermal_gate.is_overheated = False
        st.active_jobs["j"] = object()
        self.assertEqual(st.interval(), worker.HEALTH_SAMPLE_INTERVAL_SEC)
        st.on_battery = True
        self.assertEqual(st.interval(), worker.HEALTH_SAMPLE_BATTERY_INTERVAL_SEC)

    def test_a_quiet_sample_never_counts_as_stale(self) -> None:
        self.assertLess(worker.HEALTH_SAMPLE_QUIET_INTERVAL_SEC * 1.5, worker.HEALTH_SAMPLE_MAX_AGE_SEC)
        self.assertGreater(dashboard.QUIET_SAMPLE_SEC, worker.HEALTH_WATCHED_GAP_SEC)
        self.assertLess(dashboard.LIVE_SAMPLE_SEC, worker.HEALTH_WATCHED_GAP_SEC)


if __name__ == "__main__":
    unittest.main()
