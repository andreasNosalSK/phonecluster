"""Phone page details: recovery readiness and the connection timeline, from Master records only."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from test_failover_backups import ClusterFixture, _sqlite_bytes
from test_usb_hardening import _create_fake_usb_device, _make_usb_cluster_config

from phonecluster import dashboard, phone_details
from phonecluster import transport as transport_mod
from phonecluster.master import MasterController
from phonecluster.usb_watchdog import UsbFreezeWatchdog


class RecoveryDetailsTests(ClusterFixture):
    def setUp(self) -> None:
        super().setUp()
        self.ctrl.app_backups = self.backups
        self.ctrl.failover = self.fo

    def details(self, node: str = "w1") -> tuple[dict, dict]:
        self.cluster.calls.clear()
        out = phone_details.build(self.ctrl, node)
        self.assertEqual(self.cluster.calls, [])  # Master records only: no phone is asked
        json.dumps(out)  # the endpoint must be able to send it
        return {a["app"]: a for a in out["recovery"]["apps"]}, out

    def backed_up_db(self) -> None:
        self.place("db", "w1", {"docker-data/app.db": _sqlite_bytes()})
        self.assertTrue(self.backups.run_backup("db")["ok"])
        self.assertTrue(self.backups.run_verify("db")["ok"])

    def test_a_recent_failed_backup_is_told_apart_from_an_older_usable_one(self):
        self.backed_up_db()
        verified_at = self.clock()
        self.place("web", "w1")
        self.place("sensor", "w2")
        self.clock.advance(3600)
        self.cluster.online["w1"] = False
        self.assertFalse(self.backups.run_backup("db")["ok"])
        apps, out = self.details()
        self.assertEqual(sorted(apps), ["db", "web"])  # only apps recorded on this phone
        b = apps["db"]["backup"]
        self.assertEqual(b["usable"]["created_at"], int(verified_at))
        self.assertTrue(b["usable"]["from_this_phone"])
        self.assertTrue(b["last_attempt_failed"])
        self.assertTrue(b["last_error"])
        self.assertTrue(b["last_verify_ok"])
        self.assertIn("The last backup attempt failed", b["note"])
        self.assertIn("A restore would use the older verified backup from 60 min ago", b["note"])
        self.assertEqual((apps["db"]["mode"], apps["db"]["automatic"]), ("manual", "blocked"))
        self.assertIn("not moved automatically", apps["db"]["why"])
        self.assertEqual((apps["web"]["mode"], apps["web"]["automatic"]), ("auto", "ready"))
        self.assertEqual(out["recovery"]["node_state"]["state"], "unknown")

    def test_no_usable_backup_and_an_unchecked_newer_one(self):
        self.place("db", "w1", {"docker-data/app.db": _sqlite_bytes()})
        self.assertTrue(self.backups.run_backup("db")["ok"])
        apps, _ = self.details()
        self.assertIsNone(apps["db"]["backup"]["usable"])
        self.assertIn("not checked yet", apps["db"]["backup"]["note"])
        self.assertIn("no verified backup", apps["db"]["why"])
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.cluster.data["w1"]["db"]["docker-data/new.txt"] = b"changed"
        self.clock.advance(7200)
        self.assertTrue(self.backups.run_backup("db")["ok"])
        apps, _ = self.details()
        self.assertIn("The newest backup is not checked yet. A restore would use the verified backup from 2 h ago",
                      apps["db"]["backup"]["note"])

    def test_auto_restore_readiness_follows_fencing_and_backup_age(self):
        self.ctrl.config.failover.update(apps={"db": {"mode": "auto_restore"}}, auto_restore_max_age_hours=6)
        self.backed_up_db()
        apps, _ = self.details()
        self.assertEqual(apps["db"]["automatic"], "blocked")
        self.assertIn('"fencing": "operator"', apps["db"]["why"])
        self.ctrl.config.failover["apps"]["db"]["fencing"] = "operator"
        apps, _ = self.details()
        self.assertEqual(apps["db"]["automatic"], "ready")
        self.clock.advance(7 * 3600)
        apps, _ = self.details()
        self.assertEqual(apps["db"]["automatic"], "blocked")
        self.assertIn("7 h old (limit 6 h)", apps["db"]["why"])
        self.ctrl.config.failover["enabled"] = False
        apps, _ = self.details()
        self.assertEqual(apps["db"]["automatic"], "off")

    def test_a_down_phone_shows_the_waiting_restore_command(self):
        self.backed_up_db()
        self.poll(1)
        self.cluster.online["w1"] = False
        self.poll(7)
        apps, out = self.details()
        self.assertEqual(out["recovery"]["node_state"]["state"], "down")
        self.assertEqual(apps["db"]["waiting"]["command"], "pc failover restore db --to w2")

    def test_unknown_phone_is_a_key_error(self):
        with self.assertRaises(KeyError):
            phone_details.build(self.ctrl, "nope")


class ConnectionTimelineTests(unittest.TestCase):
    def test_replay_usb_failure_wifi_fallback_and_usb_recovery(self):
        cfg = _make_usb_cluster_config(watchdog_enabled=True, allow_uhubctl=False, dual_plane=True)
        ctrl = MasterController(cfg)
        worker_calls = mock.Mock(return_value=(200, {"ok": True}))
        ctrl.apps._worker_request = worker_calls
        clock = [1_800_000_000.0]
        fake_time = types.SimpleNamespace(time=lambda: clock[0], monotonic=time.monotonic, sleep=time.sleep)
        with tempfile.TemporaryDirectory() as td, mock.patch.object(transport_mod, "time", fake_time):
            root = Path(td)
            sys_usb = root / "sys_usb"
            _create_fake_usb_device(sys_usb, "1-1.1", vid="18d1", pid="4ee1", serial="SERL3001")
            sock_calls: list[dict] = []
            commands: list = []
            wd = UsbFreezeWatchdog(
                ctrl, state_dir=root / "state", sys_bus_usb=sys_usb,
                socket_call_fn=lambda _sp, payload, _to: (sock_calls.append(payload) or {"ok": False, "detail": "link still down"}),
                cmd_runner=lambda *a, **k: commands.append(a) or {"ok": True},
                wifi_reconcile_fn=lambda _n: {"ok": True},
                now_fn=lambda: clock[0],
            )
            tr = ctrl.transport
            for plane in ("usb", "wifi"):
                tr.record_probe("usb1", plane, True, latency_ms=5)
            start = phone_details.connection_details(ctrl, "usb1", watchdog=wd)
            self.assertEqual((start["state"], start["control_plane"], start["data_plane"]), ("dual_plane", "usb", "wifi"))
            self.assertIsNone(start["fallback"])

            # The USB link fails twice in a row: the Master falls back to Wi-Fi for control too.
            for _ in range(2):
                clock[0] += 10
                tr.record_probe("usb1", "usb", False, error="timed out")
            fell_back_at = clock[0]
            clock[0] += 10
            tr.record_probe("usb1", "wifi", True, latency_ms=40)
            # The watchdog tries its first, gentle stage.
            wd._manual_fail_counts["usb1"] = 4
            self.assertEqual(wd.evaluate_node(cfg.get_node("usb1"))["action"], "stage1_link_bounce")
            mid = phone_details.connection_details(ctrl, "usb1", watchdog=wd)
            self.assertEqual((mid["control_plane"], mid["data_plane"]), ("wifi", "wifi"))
            self.assertEqual(mid["fallback"]["since"], int(fell_back_at))
            self.assertIn("usb plane failed", mid["fallback"]["cause"])
            self.assertEqual(mid["usb"]["status"], "down")
            self.assertEqual(mid["usb"]["last_ok_ts"], int(fell_back_at - 20))
            self.assertEqual(mid["wifi"]["last_ok_ts"], int(clock[0]))

            # USB answers again three minutes later.
            clock[0] += 180
            tr.record_probe("usb1", "usb", True, latency_ms=6)
            clock[0] += 10
            tr.record_probe("usb1", "usb", True, latency_ms=6)
            done = phone_details.connection_details(ctrl, "usb1", watchdog=wd)
            self.assertEqual((done["state"], done["control_plane"], done["data_plane"]), ("dual_plane", "usb", "wifi"))
            self.assertIsNone(done["fallback"])
            self.assertEqual(done["last_recovery"]["after_sec"], int(clock[0] - fell_back_at))
            self.assertIn("usb plane failed", done["last_recovery"]["cause"])
            kinds = [e["kind"] for e in done["timeline"]]
            self.assertEqual(kinds[:3], ["recovery", "stage1_link_bounce", "failover"])
            self.assertEqual((kinds.count("failover"), kinds.count("recovery")), (1, 1))
            self.assertIn("did not help", done["timeline"][1]["text"])
            # Opening the page again changes nothing and repeats nothing.
            self.assertEqual(phone_details.connection_details(ctrl, "usb1", watchdog=wd)["timeline"], done["timeline"])

        # No app was touched and no hub port was power-cycled.
        worker_calls.assert_not_called()
        self.assertEqual([p.get("stage") for p in sock_calls], [1])
        self.assertFalse([c for c in commands if "uhubctl" in str(c)])

    def test_recovery_time_covers_the_whole_episode(self):
        events = [  # newest first, as the transport manager keeps them
            {"kind": "recovery", "ts": 1000},
            {"kind": "failover", "ts": 900, "reason": "usb back, wifi still down"},
            {"kind": "offline", "ts": 800, "reason": "all links down"},
            {"kind": "failover", "ts": 600, "reason": "usb plane failed"},
            {"kind": "recovery", "ts": 500},
            {"kind": "failover", "ts": 100, "reason": "an older episode"},
        ]
        self.assertEqual(phone_details._last_recovery(events), {"at": 1000, "after_sec": 400, "cause": "usb plane failed"})
        self.assertIsNone(phone_details._last_recovery([{"kind": "failover", "ts": 1}]))

    def test_single_link_phone_without_events_has_nothing_to_explain(self):
        cfg = _make_usb_cluster_config()
        ctrl = MasterController(cfg)
        out = phone_details.connection_details(ctrl, "usb2")
        self.assertTrue(out["available"])
        self.assertFalse(out["has_dual_plane"])
        self.assertEqual(out["timeline"], [])


class PhoneDetailsEndpointTests(ClusterFixture):
    def test_endpoint_needs_auth_validates_the_node_and_asks_no_phone(self):
        self.ctrl.app_backups = self.backups
        self.ctrl.failover = self.fo
        self.place("web", "w1")
        dash = dashboard.DashboardHTTPServer(
            ("127.0.0.1", 0), self.ctrl, config_path=self.cfg_path, enable_pairing_beacon=False,
            enable_usb_watchdog=False, enable_transport_prober=False, enable_ingress=False, enable_alerts=False,
        )
        th = threading.Thread(target=dash.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        th.start()
        self.addCleanup(dash.server_close)
        self.addCleanup(dash.shutdown)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        url = f"http://127.0.0.1:{dash.server_address[1]}/api/phone/details"

        def get(suffix: str, auth: bool = True) -> tuple[int, dict]:
            headers = {"Authorization": "Bearer local-test-token-0123456789"} if auth else {}
            try:
                resp = opener.open(urllib.request.Request(url + suffix, headers=headers), timeout=20.0)
            except urllib.error.HTTPError as error:
                resp = error
            with resp:
                return resp.code, json.load(resp)

        self.cluster.calls.clear()
        self.assertEqual(get("?node_id=w1", auth=False)[0], 401)
        for bad in ("", "?node_id=", "?node_id=bad/id", "?node_id=w1&node_id=w2"):
            self.assertEqual(get(bad)[0], 400, bad)
        self.assertEqual(get("?node_id=nope")[0], 404)
        code, payload = get("?node_id=w1")
        self.assertEqual(code, 200)
        self.assertEqual(payload["node_id"], "w1")
        self.assertEqual([a["app"] for a in payload["recovery"]["apps"]], ["web"])
        self.assertIn("connection", payload)
        self.assertEqual(self.cluster.calls, [])


if __name__ == "__main__":
    unittest.main()
