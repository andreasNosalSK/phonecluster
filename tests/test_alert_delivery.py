"""Alerts that matter must arrive: after a router restart, a clock jump, and from a cluster with accents in its name."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
from email.header import decode_header, make_header
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import alerts
from phonecluster.config import AlertsConfig, ClusterConfig, NodeConfig


class AlertTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def manager(self, *, name: str = "home", opener=None, services=None, **cfg) -> alerts.AlertManager:
        config = ClusterConfig(cluster_name=name, auth_token="local-test-token-0123456789", custom_services=services or {},
                               nodes=[NodeConfig(id="master", host="127.0.0.1", role="master")])
        config.alerts = AlertsConfig(enabled=True, **cfg)
        mgr = alerts.AlertManager(SimpleNamespace(config=config, config_lock=threading.RLock()), state_dir=self.dir, opener=opener)
        self.addCleanup(mgr.stop)
        return mgr


class HeaderTests(AlertTests):
    def test_a_name_with_accents_reaches_ntfy_and_the_dead_mans_switch(self) -> None:
        got: list = []

        class Handler(BaseHTTPRequestHandler):
            def answer(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                got.append(self.headers)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST = answer

            def log_message(self, *_a) -> None:
                pass

        httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(httpd.server_close)
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(httpd.shutdown)
        url = f"http://127.0.0.1:{httpd.server_port}/alerts"
        mgr = self.manager(name="Domácnosť", services={"ntfy": url}, ntfy_url=url)
        sent = mgr.dispatch("k", "Power\ncut", "text", severity="critical", wait=True)
        self.assertEqual(sent["record"]["channels"], {"ntfy": {"ok": True, "detail": "HTTP 200"}})
        self.assertEqual(str(make_header(decode_header(got[0]["Title"]))), "[Domácnosť] Power cut")

        mgr.controller.config.alerts.deadman_ping_url = url
        with mock.patch.object(alerts, "validate_alert_url", return_value=url), \
                mock.patch.object(alerts, "_http_post_bytes", side_effect=lambda u, b, **kw: real(u, b, **{**kw, "allow_loopback": True})):
            self.assertEqual(mgr.ping_deadman_once()["detail"], "HTTP 200")


class ClockTests(AlertTests):
    def test_a_clock_set_back_by_hours_silences_nothing(self) -> None:
        wall, steady = [1_800_000_000.0], [50.0]
        opener = mock.Mock()
        opener.open.side_effect = lambda *_a, **_k: mock.MagicMock(__enter__=lambda _s: SimpleNamespace(status=200))
        with mock.patch.object(alerts.time, "time", lambda: wall[0]), mock.patch.object(alerts.time, "monotonic", lambda: steady[0]):
            mgr = self.manager(opener=opener, webhook_url="https://192.0.2.1/x", cooldown_sec=300,
                               deadman_ping_url="https://192.0.2.1/ping", deadman_interval_sec=300)
            self.assertTrue(mgr.dispatch("k", "Hot", "", wait=True)["dispatched"])
            self.assertEqual(mgr.dispatch("k", "Hot", "", wait=True)["reason"], "cooldown_active")
            self.assertTrue(mgr._deadman_due(300))
            mgr.ping_deadman_once()
            self.assertFalse(mgr._deadman_due(300))
            wall[0] -= 6 * 3600
            steady[0] += 301
            self.assertTrue(mgr.dispatch("k", "Hot", "", wait=True)["dispatched"])
            self.assertTrue(mgr._deadman_due(300))


class RetryTests(AlertTests):
    """The router is off for a while: exactly then there is something to report."""

    def send(self, answers: list, *dispatches: dict) -> tuple[alerts.AlertManager, list]:
        bodies: list = []
        done = threading.Event()

        def open_(req, timeout=0):
            bodies.append(json.loads(req.data)["message"])
            answer = answers.pop(0)
            if not answers:
                done.set()
            if isinstance(answer, Exception):
                raise answer
            return mock.MagicMock(__enter__=lambda _s: SimpleNamespace(status=answer))

        mgr = self.manager(opener=SimpleNamespace(open=open_), webhook_url="https://192.0.2.1/x", min_severity="info")
        with mock.patch.object(alerts, "RETRY_DELAYS_SEC", (0.0, 0.0)):
            for i, extra in enumerate(dispatches):
                mgr.dispatch(f"k{i}", "Power cut", f"text {i}", **{"severity": "critical", **extra})
            self.assertTrue(done.wait(20))
            worker = mgr._worker_thread
            mgr.stop()
            worker.join(20)
        self.assertFalse(worker.is_alive())
        return mgr, bodies

    def test_a_critical_alert_is_sent_again_until_it_arrives(self) -> None:
        mgr, bodies = self.send([urllib.error.URLError("unreachable"), OSError("timed out"), 200], {})
        self.assertEqual(bodies[0], "text 0")
        for late in bodies[1:]:
            self.assertRegex(late, r"^text 0\n\(From \d\d:\d\d\. It could not be sent then\.\)$")
        self.assertEqual([(r["message"], r["delivered"]) for r in mgr.history()], [("text 0", True)])

    def test_it_gives_up_in_the_end_and_leaves_lesser_or_refused_alerts(self) -> None:
        down = urllib.error.URLError("unreachable")
        refused = urllib.error.HTTPError("https://192.0.2.1/x", 401, "no", None, None)  # type: ignore[arg-type]
        _mgr, bodies = self.send([down, refused, down, down, down], {"severity": "warning"}, {}, {})
        self.assertEqual([b.split("\n")[0] for b in bodies], ["text 0", "text 1", "text 2", "text 2", "text 2"])


real = alerts._http_post_bytes

if __name__ == "__main__":
    unittest.main()
