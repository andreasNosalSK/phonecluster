"""Tests for /api/live JSON byte caching and capability-advertised combined /health-jobs reads."""
from __future__ import annotations

import io
import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from phonecluster import btop, dashboard, master
from phonecluster.auth import build_signed_auth_headers, safe_json_dumps
from phonecluster.config import ClusterConfig, NodeConfig, SafetyConfig, save_config
from phonecluster.worker import WorkerState, create_worker_server


class TestLiveCacheAndCombinedHealthJobs(unittest.TestCase):
    @staticmethod
    def _direct_opener() -> urllib.request.OpenerDirector:
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _start_worker(
        self,
        td: Path,
        node_id: str,
        token: str,
        *,
        jobs_error: bool = False,
        legacy: bool = False,
    ) -> tuple[Any, WorkerState, threading.Event, threading.Thread]:
        state = WorkerState(
            node_id,
            "worker",
            token,
            SafetyConfig(),
            max_concurrency=2,
            workdir=td / node_id,
            supervisor_dir=td / f"sup-{node_id}",
            health_provider=lambda nid=node_id: {
                "ready_for_jobs": True,
                "cpu_cores": 4,
                "cpu_pct": 18.5,
                "mem_total_mb": 4096,
                "mem_available_mb": 2048,
                "temp_c": 32.0,
                "active_jobs": 0,
                "tier": 1,
                "pool": "compute",
                "max_concurrency": 2,
                "services": {},
                "tools": {},
            },
        )
        if jobs_error:
            state.list_jobs = mock.Mock(side_effect=RuntimeError("jobs subsystem unavailable"))  # type: ignore[method-assign]
        srv, _guard, stop = create_worker_server("127.0.0.1", 0, state)
        if legacy:
            orig_cls = srv.RequestHandlerClass

            class _LegacyHandler(orig_cls):  # type: ignore[valid-type, misc]
                def _build_health_payload(self) -> dict[str, Any]:
                    h = super()._build_health_payload()
                    h.pop("worker_capabilities", None)
                    return h

                def _handle_get(self) -> None:
                    if self.path.split("?", 1)[0] == "/health-jobs":
                        self._send_json(404, {"error": "not found"})
                        return
                    super()._handle_get()

            srv.RequestHandlerClass = _LegacyHandler
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        th.start()
        return srv, state, stop, th

    def test_phone_inventory_contacts_only_one_node_and_distinguishes_failure_from_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            token = "inventory-test-token-0123456789abcdef"
            path = Path(td) / "cluster.json"
            nodes = [NodeConfig(id=f"phone-{i}", host=f"192.0.2.{i}", role="worker") for i in range(1, 21)]
            cfg = ClusterConfig("inventory", token, nodes)
            save_config(cfg, path)
            ctrl = master.MasterController(cfg)
            query = mock.Mock(return_value=(200, {"services": [{"name": "web", "node_id": "wrong"}]}))
            ctrl.apps._worker_request = query
            dash = dashboard.DashboardHTTPServer(
                ("127.0.0.1", 0), ctrl, config_path=path, enable_pairing_beacon=False,
                enable_usb_watchdog=False, enable_transport_prober=False, enable_ingress=False, enable_alerts=False,
            )
            th = threading.Thread(target=dash.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
            th.start()
            opener = self._direct_opener()
            url = f"http://127.0.0.1:{dash.server_address[1]}/api/apps/deployed"

            def get(suffix: str, auth: bool = True) -> tuple[int, dict]:
                headers = {"Authorization": f"Bearer {token}"} if auth else {}
                try:
                    resp = opener.open(urllib.request.Request(url + suffix, headers=headers), timeout=20.0)
                except urllib.error.HTTPError as error:
                    resp = error
                with resp:
                    return resp.code, json.load(resp)

            try:
                one = "?node_id=phone-4"
                code, payload = get(one)
                self.assertEqual(code, 200)
                self.assertEqual([s["node_id"] for s in payload["services"]], ["phone-4"])
                query.assert_called_once_with(nodes[3], "GET", "/services", timeout_sec=mock.ANY)
                query.reset_mock()
                self.assertEqual(get(one, auth=False)[0], 401)
                for bad in ("?node_id=", "?node_id=bad/id", one + "&node_id=phone-2"):
                    self.assertEqual(get(bad)[0], 400)
                self.assertEqual(get("?node_id=unknown")[0], 404)
                query.assert_not_called()
                for reply in ((503, {"error": "private detail"}), (200, {"services": None})):
                    query.return_value = reply
                    status, payload = get(one)
                    self.assertEqual(status, 502)
                    self.assertNotIn("private detail", str(payload))
                query.return_value = (200, {"services": []})
                self.assertEqual(get(one), (200, {"services": []}))
                query.reset_mock()
                self.assertEqual(get(""), (200, {"services": []}))
                self.assertEqual(query.call_count, len(nodes))
            finally:
                dash.shutdown()
                dash.server_close()
                th.join(timeout=20.0)

    def test_api_live_caches_strict_json_bytes_per_generation_and_access_level(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            token = "live-cache-test-token-0123456789abcdef"
            cfg_path = Path(td) / "cluster.json"
            nodes = [
                NodeConfig(id="node0", host="192.0.2.10", role="master", ssh_user="secretadmin"),
                NodeConfig(id="node1", host="192.0.2.11", role="worker", ssh_user="u0_a999"),
            ]
            cfg = ClusterConfig("live-cache", token, nodes)
            save_config(cfg, cfg_path)
            ctrl = master.MasterController(cfg)
            snaps = [
                master.NodeSnapshot(
                    n,
                    True,
                    health={
                        "ready_for_jobs": True,
                        "cpu_cores": 4,
                        "mem_total_mb": 4096,
                        "mem_available_mb": 2048,
                        "temp_c": 33.0,
                        "docker_volume_root": "/home/secretadmin/docker-data",
                        "top_processes": [{"pid": 12, "user": "root", "command": "secret-cmd --flag"}],
                    },
                )
                for n in nodes
            ]
            ctrl.poll_health = mock.Mock(return_value=snaps)
            ctrl.get_all_jobs = mock.Mock(return_value=[{"node_id": n.id, "online": True, "active": [], "recent": []} for n in nodes])
            dash = dashboard.DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl,
                config_path=cfg_path,
                enable_pairing_beacon=False,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
                enable_alerts=False,
            )
            dash.sample_live_in_background = True
            th = threading.Thread(target=dash.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
            th.start()
            opener = self._direct_opener()
            url = f"http://127.0.0.1:{dash.server_address[1]}/api/live"
            try:
                # 1. Startup 503 preserved before first sample exists
                with self.assertRaises(urllib.error.HTTPError) as ctx503:
                    opener.open(url, timeout=20.0)
                self.assertEqual(ctx503.exception.code, 503)
                self.assertIsNone(ctx503.exception.headers.get("X-PhoneCluster-Sample-Age"))

                # 2. Populate one sample (history & battery guard run ONCE per sample)
                with mock.patch.object(ctrl.battery_guard, "process_snapshots", wraps=ctrl.battery_guard.process_snapshots) as guard_spy:
                    snap = dash.get_live_snapshot(fresh=True)
                    self.assertIsNotNone(snap)
                    self.assertEqual(guard_spy.call_count, 1)
                    self.assertEqual(len(ctrl.metrics_history.snapshot().get("cluster", [])), 1)

                # 3. 10 viewers (5 authed + 5 unauthed) hit /api/live:
                #    <= 2 JSON encodes total (1 authed + 1 redacted), 0 extra guard/history ticks!
                with mock.patch.object(dashboard, "safe_json_dumps", wraps=safe_json_dumps) as dumps_spy, \
                        mock.patch.object(ctrl.battery_guard, "process_snapshots", wraps=ctrl.battery_guard.process_snapshots) as guard_spy:
                    age = 0.0
                    for i in range(10):
                        headers = {"Authorization": f"Bearer {token}"} if i % 2 == 0 else {}
                        req = urllib.request.Request(url, headers=headers)
                        with opener.open(req, timeout=20.0) as resp:
                            self.assertEqual(resp.status, 200)
                            self.assertEqual(resp.headers.get("Content-Type"), "application/json")
                            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                            self.assertEqual(resp.headers.get("Cross-Origin-Resource-Policy"), "same-origin")
                            current_age = float(resp.headers["X-PhoneCluster-Sample-Age"])
                            self.assertGreaterEqual(current_age, age)
                            age = current_age
                            self.assertIn("no-store", str(resp.headers.get("Cache-Control") or ""))
                            body = json.loads(resp.read().decode("utf-8"))
                        raw_text = json.dumps(body)
                        if i % 2 == 0:
                            self.assertIn("secretadmin", raw_text)
                            self.assertIn("secret-cmd", raw_text)
                        else:
                            self.assertNotIn("secretadmin", raw_text)
                            self.assertNotIn("u0_a999", raw_text)
                            self.assertNotIn("secret-cmd", raw_text)
                            self.assertNotIn("docker_volume_root", raw_text)
                        self.assertIn("worker_tls", body["summary"])
                    self.assertEqual(dumps_spy.call_count, 2)
                    self.assertGreater(age, 0)
                    self.assertEqual(guard_spy.call_count, 0)
                    self.assertEqual(len(ctrl.metrics_history.snapshot().get("cluster", [])), 1)

                # 4. Token rotation / --require-auth change immediately enforces auth on every request
                with ctrl.config_lock:
                    ctrl.config.dashboard_require_auth = True
                with self.assertRaises(urllib.error.HTTPError) as ctx401:
                    opener.open(url, timeout=20.0)
                self.assertEqual(ctx401.exception.code, 401)
                with ctrl.config_lock:
                    ctrl.config.dashboard_require_auth = False

                # 5. Stale in-flight sample cannot repopulate invalidated data
                entered = threading.Event()
                release = threading.Event()
                real_collect = dashboard._collect_live

                def slow_collect(c: Any) -> dict[str, Any]:
                    entered.set()
                    release.wait(timeout=60.0)
                    return real_collect(c)

                dash.invalidate_live()
                self.assertIsNone(dash.latest_live)
                with mock.patch.object(dashboard, "_collect_live", side_effect=slow_collect):
                    stop_bg = threading.Event()
                    bg = dashboard._start_background_sampler(dash, stop_bg, interval_sec=10.0)
                    self.assertTrue(entered.wait(timeout=20.0))
                    # Invalidate while slow sample is in flight
                    dash.invalidate_live()
                    release.set()
                    time.sleep(0.05)
                    stop_bg.set()
                    dash._live_refresh_event.set()
                    bg.join(timeout=20.0)
                # The invalidated in-flight sample must have been discarded (next loop ran fresh or stopped)
                self.assertEqual(dash._live_json_cache, {})
            finally:
                dash.shutdown()
                dash.server_close()
                th.join(timeout=20.0)

    def test_combined_health_jobs_negotiation_mixed_fleet_downgrade_partial_failure_and_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            token = "combined-test-token-0123456789abcdef"
            root = Path(td)
            srv_new, _st1, stop1, th1 = self._start_worker(root, "w-new", token)
            srv_old, _st2, stop2, th2 = self._start_worker(root, "w-old", token, legacy=True)
            srv_partial, _st3, stop3, th3 = self._start_worker(root, "w-part", token, jobs_error=True)
            try:
                nodes = [
                    NodeConfig(id="w-new", host="127.0.0.1", worker_port=srv_new.server_port),
                    NodeConfig(id="w-old", host="127.0.0.1", worker_port=srv_old.server_port),
                    NodeConfig(id="w-part", host="127.0.0.1", worker_port=srv_partial.server_port),
                ]
                ctrl = master.MasterController(ClusterConfig("mixed", token, nodes))
                paths_seen: list[tuple[int, str]] = []
                orig_open = master._DIRECT_OPENER.open

                def spy_open(req: Any, *a: Any, **kw: Any) -> Any:
                    parsed = urllib.parse.urlsplit(req.full_url)
                    paths_seen.append((int(parsed.port or 0), parsed.path))
                    return orig_open(req, *a, **kw)

                with mock.patch.object(master._DIRECT_OPENER, "open", side_effect=spy_open):
                    # Sample 1: negotiation via /health + /jobs (2 requests/node, zero 404s on legacy)
                    sum1, jobs1 = ctrl.cluster_summary_and_jobs(record_history=True)
                    self.assertEqual(sum1["nodes_online"], 3)
                    self.assertEqual([j["node_id"] for j in jobs1], ["w-new", "w-old", "w-part"])
                    self.assertEqual(len(paths_seen), 6)
                    self.assertFalse(any(p == "/health-jobs" for _, p in paths_seen))

                    # Sample 2: w-new and w-part use 1 request (/health-jobs), w-old stays on /health + /jobs!
                    paths_seen.clear()
                    sum2, jobs2 = ctrl.cluster_summary_and_jobs(record_history=True)
                    self.assertEqual(sum2["nodes_online"], 3)
                    by_port = {p: [sel for pt, sel in paths_seen if pt == p] for p in (srv_new.server_port, srv_old.server_port, srv_partial.server_port)}
                    self.assertEqual(by_port[srv_new.server_port], ["/health-jobs"])
                    self.assertEqual(by_port[srv_old.server_port], ["/health", "/jobs"])
                    self.assertEqual(by_port[srv_partial.server_port], ["/health-jobs"])

                    # Partial failure on w-part: health stayed ONLINE while jobs reported offline cleanly!
                    part_node = next(n for n in sum2["nodes"] if n["id"] == "w-part")
                    part_jobs = next(j for j in jobs2 if j["node_id"] == "w-part")
                    self.assertTrue(part_node["online"])
                    self.assertFalse(part_jobs["online"])
                    self.assertIn("unavailable", part_jobs["error"])

                    # Cross-surface parity: status, dashboard live, and btop TopModel agree
                    status_only = ctrl.cluster_summary(record_history=False)
                    self.assertEqual(status_only["nodes_online"], sum2["nodes_online"])
                    self.assertEqual(status_only["total_cores"], sum2["total_cores"])
                    top_model = btop.TopModel()
                    top_model.ingest(sum2, jobs2)
                    self.assertEqual(top_model.summary["nodes_online"], sum2["nodes_online"])
                    self.assertEqual(len(top_model.jobs), 3)

                    # In-place downgrade on w-new -> HTTP 404 falls back WITHOUT recording a transport failure
                    orig_cls = srv_new.RequestHandlerClass

                    class _DowngradedHandler(orig_cls):  # type: ignore[valid-type, misc]
                        def _build_health_payload(self) -> dict[str, Any]:
                            h = super()._build_health_payload()
                            h.pop("worker_capabilities", None)
                            return h

                        def _handle_get(self) -> None:
                            if self.path.split("?", 1)[0] == "/health-jobs":
                                self._send_json(404, {"error": "not found"})
                                return
                            super()._handle_get()

                    srv_new.RequestHandlerClass = _DowngradedHandler
                    with mock.patch.object(ctrl.transport, "record_probe", wraps=ctrl.transport.record_probe) as probe_spy:
                        sum3, jobs3 = ctrl.cluster_summary_and_jobs(record_history=False)
                    self.assertEqual(sum3["nodes_online"], 3)
                    self.assertTrue(jobs3[0]["online"])
                    # Zero false transport failures recorded during downgrade fallback
                    failed_probes = [c for c in probe_spy.call_args_list if c.args[0] == "w-new" and c.args[2] is False]
                    self.assertEqual(failed_probes, [])
            finally:
                for stop_ev, srv, th in ((stop1, srv_new, th1), (stop2, srv_old, th2), (stop3, srv_partial, th3)):
                    stop_ev.set()
                    srv.shutdown()
                    srv.server_close()
                    th.join(timeout=20.0)

    def test_batteryless_override_survives_negotiation_and_partial_jobs_failure(self) -> None:
        node = NodeConfig(id="pixel", host="127.0.0.1", no_battery=True)
        ctrl = master.MasterController(ClusterConfig("fixture", "battery-test-0123456789", [node]))
        health = {"has_battery": True, "battery_pct": 0, "battery_health": "DEAD",
                  "worker_capabilities": ["combined_health_jobs"], "temp_c": 48, "overheated": True}
        replies = [health, {"active": [], "recent": []}, {"health": health, "jobs": {}},
                   {"health": health, "jobs_ok": False}, {"health": health, "jobs": {}}]
        with mock.patch.object(master._DIRECT_OPENER, "open", side_effect=[
            io.BytesIO(json.dumps(payload).encode()) for payload in replies
        ]) as calls, mock.patch.object(ctrl.alerts, "dispatch") as alerts:
            for online in (True, True, False):
                snap, jobs = ctrl.check_node_health_and_jobs(node)
                self.assertTrue(snap.online)
                self.assertEqual(jobs["online"], online)
                report = ctrl.battery_guard.process_snapshots([snap])[node.id]
                self.assertEqual(report["risk_level"], "ok")
                self.assertTrue(snap.health["no_battery"])
                self.assertFalse(snap.health["has_battery"])
                self.assertTrue(snap.health["overheated"])
                self.assertFalse(node.cordoned)
            alerts.assert_not_called()
            node.no_battery = False
            snap, _ = ctrl.check_node_health_and_jobs(node)
            self.assertTrue(snap.health["has_battery"])
            self.assertEqual(ctrl.battery_guard.evaluate_node_health(node.id, snap.health)["risk_level"], "critical")
        self.assertEqual([c.args[0].selector for c in calls.call_args_list],
                         ["/health", "/jobs", "/health-jobs", "/health-jobs", "/health-jobs"])

    def test_combined_endpoint_separates_auth_and_transport_errors_and_enforces_size_bounds(self) -> None:
        node = NodeConfig(id="w0", host="127.0.0.1", worker_port=18765)
        ctrl = master.MasterController(ClusterConfig("bounds", "bounds-token-0123456789", [node]))
        # Pre-seed negotiated capability
        ctrl._combined_caps["w0"] = ("127.0.0.1", 18765, True)

        # 1. HTTP 401 auth failure must NOT fall back to /health and records failure ONCE
        err_401 = urllib.error.HTTPError("http://127.0.0.1:18765/health-jobs", 401, "Unauthorized", {}, io.BytesIO(b'{"error":"bad token"}'))
        with mock.patch.object(master._DIRECT_OPENER, "open", side_effect=[err_401]) as open_spy, \
                mock.patch.object(ctrl.transport, "record_probe", wraps=ctrl.transport.record_probe) as probe_spy:
            snap, jobs = ctrl.check_node_health_and_jobs(node)
        self.assertFalse(snap.online)
        self.assertFalse(jobs["online"])
        self.assertEqual(open_spy.call_count, 1)
        self.assertEqual(len([c for c in probe_spy.call_args_list if c.args[2] is False]), 1)
        # Capability was NOT wrongly cleared on auth failure
        self.assertTrue(ctrl._supports_combined_health_jobs(node))

        # 2. Oversized jobs payload (> 512 KiB) preserves valid health and rejects only jobs
        big_jobs_body = json.dumps({
            "health": {"ready_for_jobs": True, "worker_capabilities": ["combined_health_jobs"]},
            "jobs_ok": True,
            "jobs": {"active": [], "recent": [{"job_id": "big", "blob": "x" * (520 * 1024)}]},
        }).encode("utf-8")
        with mock.patch.object(master._DIRECT_OPENER, "open", return_value=io.BytesIO(big_jobs_body)):
            snap2, jobs2 = ctrl.check_node_health_and_jobs(node)
        self.assertTrue(snap2.online)
        self.assertFalse(jobs2["online"])
        self.assertIn("512 KiB", jobs2["error"])

        # 3. Oversized health payload (> 256 KiB) is rejected
        big_health_body = json.dumps({
            "health": {"ready_for_jobs": True, "blob": "y" * (260 * 1024)},
            "jobs_ok": True,
            "jobs": {"active": [], "recent": []},
        }).encode("utf-8")
        with mock.patch.object(master._DIRECT_OPENER, "open", return_value=io.BytesIO(big_health_body)):
            snap3, jobs3 = ctrl.check_node_health_and_jobs(node)
        self.assertFalse(snap3.online)
        self.assertFalse(jobs3["online"])

    def test_scales_cleanly_for_1_6_and_20_workers_one_request_per_worker_after_negotiation(self) -> None:
        for count in (1, 6, 20):
            with self.subTest(workers=count):
                nodes = [NodeConfig(id=f"w{i}", host=f"192.0.2.{i+1}", worker_port=8765) for i in range(count)]
                ctrl = master.MasterController(ClusterConfig("scale", "scale-token-0123456789", nodes))
                req_paths: list[str] = []

                def fake_open(req: Any, timeout: float = 2.0) -> io.BytesIO:
                    req_paths.append(req.selector)
                    health = {"ready_for_jobs": True, "cpu_cores": 4, "mem_total_mb": 4096, "mem_available_mb": 2048,
                              "temp_c": 32.0, "worker_capabilities": ["combined_health_jobs"]}
                    jobs = {"active": [], "recent": []}
                    if req.selector == "/health":
                        return io.BytesIO(json.dumps(health).encode("utf-8"))
                    if req.selector == "/jobs":
                        return io.BytesIO(json.dumps(jobs).encode("utf-8"))
                    if req.selector == "/health-jobs":
                        return io.BytesIO(json.dumps({"health": health, "jobs_ok": True, "jobs": jobs}).encode("utf-8"))
                    raise AssertionError(f"Unexpected path {req.selector}")

                with mock.patch.object(master._DIRECT_OPENER, "open", side_effect=fake_open):
                    s1, j1 = ctrl.cluster_summary_and_jobs(record_history=True)
                    self.assertEqual(s1["nodes_online"], count)
                    self.assertEqual(len(j1), count)
                    self.assertEqual(len(req_paths), 2 * count)  # initial negotiation

                    req_paths.clear()
                    s2, j2 = ctrl.cluster_summary_and_jobs(record_history=True)
                    self.assertEqual(s2["nodes_online"], count)
                    self.assertEqual(len(j2), count)
                    self.assertEqual(len(req_paths), count)  # strictly 1 request per worker!
                    self.assertTrue(all(p == "/health-jobs" for p in req_paths))
