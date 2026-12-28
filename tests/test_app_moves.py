"""Regression coverage for moving app registrations, master routes and operator-restored data."""
from __future__ import annotations

import concurrent.futures
import contextlib
import io
import json
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from dataclasses import replace
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from phonecluster.apps import AppCatalog, validate_profile
from phonecluster.battery_guard import drain_node
from phonecluster.cli import main
from phonecluster.config import ClusterConfig, IngressRouteConfig, NodeConfig, SafetyConfig, load_config, save_config
from phonecluster.ingress import IngressManager
from phonecluster.master import MasterController, NodeSnapshot
from phonecluster.stack_sync import apply_cluster_stack
from phonecluster.supervisor import ManagedService, ServiceSupervisor
from phonecluster.telemetry import BatteryInfo
from phonecluster.worker import WorkerHTTPServer, WorkerState

sys.path.insert(0, str(Path(__file__).resolve().parent))
from calm_host import calm_host as setUpModule  # noqa: E402,F401
from free_ports import free_port  # noqa: E402


class MoveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "cluster.json"
        cfg = ClusterConfig(
            cluster_name="move", auth_token="local-test-token-0123456789",
            nodes=[NodeConfig(id="old", host="127.0.0.1", role="worker", tier=2),
                   NodeConfig(id="new", host="127.0.0.2", role="worker", tier=3)],
        )
        save_config(cfg, self.path)
        self.ctrl = MasterController(cfg)
        self.apps = self.ctrl.apps
        self.manager = IngressManager(self.ctrl)
        self.profile = validate_profile({
            "name": "example", "adapters": {"tier2_debian": {"start_cmd": "true"},
                                           "tier3_docker": {"image": "example:1"}},
            "ports": [{"proto": "tcp", "internal": 8123, "expose": 8123}],
            "healthcheck": {"tcp": 8123},
        })
        self.patch(self.apps.catalog, "get_profile", return_value=self.profile)
        self.patch(self.ctrl, "poll_health", return_value=[
            NodeSnapshot(node=n, online=True, health={"mem_available_mb": 8192}) for n in cfg.nodes])
        self.probe = self.patch(self.ctrl, "probe_tcp_endpoint", return_value={"reachable": True})
        self.ports = [{"proto": "tcp", "internal": 8123, "expose": 18123}]
        self.workers = {"old": {"name": "example", "deployment_id": "original", "status": "running",
                                "adapter": "tier2_debian", "ports": self.ports},
                        "new": None}
        self.posts = []
        self.remove_fails = False
        self.patch(self.apps, "_worker_request", side_effect=self.worker)
        self.patch(sys.modules["phonecluster.apps"], "_MOVE_READY_TIMEOUT", 0.0)
        self.apps._record_app_state("example", node_id="old", adapter="tier2_debian", tier=2,
                                    env_overrides={"TZ": "UTC"}, expose=True, ports=self.ports, config_path=self.path)

    def patch(self, obj, attr, *args, **kwargs):
        patcher = mock.patch.object(obj, attr, *args, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def worker(self, node, method, path, payload=None, **_):
        if method == "GET" and path == "/services":
            svc = self.workers[node.id]
            return 200, {"services": [svc] if svc else []}
        self.posts.append((node.id, path))
        if path == "/services/deploy-new":
            if self.workers[node.id]:
                return 409, {"error": "already registered"}
            self.workers[node.id] = {"name": payload["name"], "adapter": payload["adapter"],
                                     "deployment_id": payload["move_id"], "ports": payload["ports"],
                                     "status": "stopped", "bootstrap_pending": True}
            return 200, {"deployed": True, "service": self.workers[node.id]}
        if path in {"/services/example/action-if-current", "/services/example/action"}:
            svc = self.workers[node.id]
            if svc is None:
                return 404, {"error": "missing"}
            if path.endswith("if-current") and payload["if_deployment_id"] != svc["deployment_id"]:
                return 409, {"error": "deployment changed"}
            if payload["action"] == "start":
                svc.update(status="running", bootstrap_pending=False)
                return 200, {"ok": True, "service": svc.copy()}
            if payload["action"] == "remove":
                if self.remove_fails:
                    return 503, {"error": "worker offline"}
                self.workers[node.id] = None
                return 200, {"ok": True}
        self.fail(f"Unexpected {method} {path}")

    def move(self, **kw):
        return self.apps.move_app("example", config_path=self.path, ingress_manager=self.manager, **kw)

    def record(self):
        return self.apps.load_apps_state(config_path=self.path)["example"]

    def route(self, port, **kw):
        return IngressRouteConfig(listen_port=port, target_node="old", target_port=8123,
                                  bind_host="127.0.0.1", app_name="example", **kw)

    def test_scoped_cleanup_keeps_destination_routes_and_record(self):
        route = self.route(29120, enabled=True, tls=True, max_connections=7)
        disabled = self.route(29121, enabled=False)
        unrelated = replace(route, app_name="another", listen_port=29122)
        self.ctrl.config.ingress_routes = [route, disabled, unrelated]
        res = self.move()
        self.assertEqual(res["phase"], "awaiting_ingress", res)
        self.assertFalse(res["ok"])
        self.assertIsNotNone(self.workers["old"])
        self.probe.assert_any_call("127.0.0.2", 18123, timeout_sec=mock.ANY)
        self.apps.service_action("example", "remove", node_id="old", config_path=self.path,
                                 ingress_manager=self.manager)
        self.assertEqual(self.record()["node_id"], "new")
        self.assertEqual(self.record()["ports"], self.ports)
        self.assertEqual(load_config(self.path).ingress_routes, [
            replace(route, target_node="new", target_port=18123),
            replace(disabled, target_node="new", target_port=18123), unrelated])

    def test_refused_health_check_then_finish_without_redeploy(self):
        self.probe.return_value = {"reachable": False}
        res = self.move()
        self.assertEqual(res["phase"], "readiness", res)
        self.assertFalse(res["ok"])
        self.assertEqual(self.record()["node_id"], "old")
        self.assertIsNotNone(self.workers["old"])
        self.workers["new"]["status"] = "stopped"
        self.assertFalse(self.move(finish=True)["ok"])
        self.workers["new"]["status"] = "running"
        self.probe.return_value = {"reachable": True}
        # A staged service already occupies RAM. Finishing must not allocate a second time.
        self.ctrl.poll_health.side_effect = AssertionError("finish must use the prepared node")
        res = self.move(finish=True)
        self.assertEqual(res["phase"], "complete", res)
        self.assertIsNone(self.workers["old"])
        self.assertEqual(self.posts.count(("new", "/services/deploy-new")), 1)

    def test_second_tcp_upstream_failure_keeps_both_routes_on_source(self):
        routes = [self.route(29241), replace(self.route(29242), target_port=9998)]
        self.ctrl.config.ingress_routes = routes
        save_config(self.ctrl.config, self.path)
        self.probe.side_effect = lambda host, port, **kwargs: {"reachable": port != 9998}
        result = self.move()
        self.assertEqual(result["phase"], "ingress", result)
        self.assertIn("9998", result["error"])
        self.assertEqual(load_config(self.path).ingress_routes, routes)
        self.assertIsNotNone(self.workers["old"])

    def test_configuration_save_failure_retains_all_old_routes_and_source(self):
        routes = [self.route(29250, tls=True), self.route(29251, enabled=False)]
        self.ctrl.config.ingress_routes = routes
        save_config(self.ctrl.config, self.path)
        self.assertTrue(self.move(prepare=True)["ok"])
        res = self.move(finish=True, save_config_fn=mock.Mock(side_effect=OSError("disk full")))
        self.assertEqual(res["phase"], "ingress", res)
        self.assertFalse(res["ok"])
        self.assertEqual(load_config(self.path).ingress_routes, routes)
        self.assertEqual(self.ctrl.config.ingress_routes, routes)
        self.assertEqual(self.record()["node_id"], "old")
        self.assertIsNotNone(self.workers["old"])

    def test_placement_save_failure_can_retry_after_route_commit(self):
        self.ctrl.config.ingress_routes = [self.route(29255, enabled=False)]
        self.assertTrue(self.move(prepare=True)["ok"])
        with mock.patch.object(self.apps, "_save_apps_state", side_effect=OSError("disk full")):
            res = self.move(finish=True)
        self.assertEqual(res["phase"], "save_placement", res)
        self.assertEqual(load_config(self.path).ingress_routes[0].target_node, "new")
        self.assertEqual(self.record()["node_id"], "old")
        self.assertIsNotNone(self.workers["old"])
        cancel = self.move(cancel=True)
        self.assertFalse(cancel["ok"])
        self.assertIsNotNone(self.workers["new"])
        self.assertTrue(self.move(finish=True)["ok"])
        self.assertEqual(self.record()["node_id"], "new")

    def test_existing_destination_rejected_and_source_cleanup_failure_is_reported(self):
        self.workers["new"] = {"name": "example", "status": "running"}
        self.assertFalse(self.move()["ok"])
        self.assertEqual(self.workers["new"], {"name": "example", "status": "running"})
        self.assertNotIn("pending_move", self.record())
        self.workers["new"] = None
        self.remove_fails = True
        res = self.move()
        self.assertEqual(res["phase"], "source_cleanup", res)
        self.assertFalse(res["ok"])
        self.assertEqual(self.record()["node_id"], "new")
        self.assertIn("worker offline", res["error"])

    def test_stateful_drain_needs_restore_and_prepare_can_be_cancelled(self):
        self.profile["move_requires_restore"] = True
        self.assertTrue(self.move(dry_run=True)["requires_restore"])
        res = self.move()
        self.assertEqual(res["phase"], "requires_restore", res)
        self.assertFalse(res["ok"])
        self.assertEqual(self.posts, [])
        with self.assertRaisesRegex(ValueError, "purge-source"):
            self.move(purge_source=True)
        self.assertTrue(self.move(prepare=True, env_overrides={"API_TOKEN": "fixture-sensitive", "TZ": "CET"})["ok"])
        self.assertNotIn("fixture-sensitive", self.path.with_name("apps_state.json").read_text())
        self.assertEqual(self.record()["pending_move"]["env"]["TZ"], "CET")
        with self.assertRaisesRegex(ValueError, "already staged"):
            self.move(prepare=True)
        self.assertTrue(self.move(cancel=True)["ok"])
        self.assertEqual(self.record()["node_id"], "old")
        self.assertNotIn("pending_move", self.record())

    def test_an_app_that_moves_with_its_data_keeps_the_version_that_wrote_it(self):
        self.profile["move_requires_restore"] = True
        self.profile["adapters"]["tier3_docker"]["image"] = "example:2"  # the catalog has moved on
        self.workers["old"].update(adapter="tier3_docker", image="example:1")
        self.apps._record_app_state("example", node_id="old", adapter="tier3_docker", tier=3, env_overrides={},
                                    expose=True, ports=self.ports, image="example:1", config_path=self.path)
        sent = []

        def worker(node, method, path, payload=None, **kw):
            if path == "/services/deploy-new":
                sent.append(payload["adapters"]["tier3_docker"]["image"])
            return self.worker(node, method, path, payload=payload, **kw)
        self.apps._worker_request.side_effect = worker
        self.assertTrue(self.move(prepare=True)["ok"])
        self.assertEqual(sent, ["example:1"])
        self.assertTrue(self.move(finish=True)["ok"])
        self.assertEqual((self.record()["node_id"], self.record()["image"]), ("new", "example:1"))

    def test_changed_destination_ports_block_cutover(self):
        self.assertTrue(self.move(prepare=True)["ok"])
        self.workers["new"]["ports"] = []
        res = self.move(finish=True)
        self.assertFalse(res["ok"])
        self.assertEqual(res["phase"], "readiness")
        self.assertIsNotNone(self.workers["old"])

    def test_replaced_destination_cannot_be_adopted_by_name(self):
        self.assertTrue(self.move(prepare=True)["ok"])
        self.workers["new"]["deployment_id"] = "replacement-id"
        res = self.move(finish=True)
        self.assertFalse(res["ok"])
        self.assertIn("replaced", res["error"])
        self.assertIsNotNone(self.workers["old"])

    def test_stack_apply_respects_failed_and_pending_moves(self):
        route = self.route(29300, tls=True)
        self.ctrl.config.ingress_routes = [route]
        self.profile["move_requires_restore"] = True
        desired = {"apps": [{"app": "example", "node": "new"}],
                   "ingress_routes": [{"listen_port": 29300, "target_node": "new", "target_port": 18123}]}
        for staged in (False, True):
            if staged:
                self.assertTrue(self.move(prepare=True)["ok"])
            result = apply_cluster_stack(self.ctrl, desired, config_path=self.path, ingress_manager=self.manager)
            self.assertFalse(result["ok"])
            self.assertEqual(self.ctrl.config.ingress_routes, [route])
            self.assertIsNotNone(self.workers["old"])
            self.assertEqual(result["exposed"], [])
        self.assertEqual(self.record()["pending_move"]["to_node"], "new")

    def test_cli_prepare_and_unreachable_finish_report_distinct_outcomes(self):
        with mock.patch("phonecluster.cli.MasterController", return_value=self.ctrl):
            def invoke(*args):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(["--config", str(self.path), "apps", "move", "example", "--json", *args])
                return code, json.loads(out.getvalue())
            code, result = invoke("--to", "new", "--prepare", "--env", "TZ=CET")
            self.assertEqual((code, result["phase"]), (0, "prepared"))
            self.probe.return_value = {"reachable": False}
            code, result = invoke("--finish")
            self.assertEqual((code, result["phase"]), (1, "readiness"))

    def test_older_destination_returns_upgrade_hint_without_fallback_deploy(self):
        worker = self.worker
        def old_worker(node, method, path, **kwargs):
            if path == "/services/deploy-new":
                return 404, {"error": "not found"}
            return worker(node, method, path, **kwargs)
        self.apps._worker_request.side_effect = old_worker
        res = self.move()
        self.assertFalse(res["ok"])
        self.assertIn("Sync", res["error"])
        self.assertIsNotNone(self.workers["old"])
        self.assertIsNone(self.workers["new"])

    def test_legacy_record_and_concurrent_independent_updates(self):
        state = self.path.with_name("apps_state.json")
        state.write_text(json.dumps({"legacy": {"node_id": "old"}}))
        gate = threading.Barrier(8)
        def record(i):
            gate.wait(timeout=60.0)
            self.apps._record_app_state(f"app-{i}", node_id="new", adapter="tier3_docker", tier=3,
                                        env_overrides={}, expose=False, config_path=self.path)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(record, range(8)))
        records = self.apps.load_apps_state(config_path=self.path)
        self.assertEqual(set(records), {"legacy"} | {f"app-{i}" for i in range(8)})
        state.write_text("{incomplete")
        with self.assertRaises(ValueError):
            self.apps._remove_app_state("legacy", node_id="old", config_path=self.path)
        self.assertEqual(state.read_text(), "{incomplete")

    def test_protected_catalog_profiles_and_invalid_flag(self):
        catalog = AppCatalog()
        for name in ("homeassistant", "mosquitto", "go2rtc-camera-hub", "nodered-plc-lab",
                     "zigbee2mqtt", "postgres-db", "vaultwarden", "wyoming-piper", "kiwix-offline-wiki"):
            self.assertTrue(catalog.get_profile(name)["move_requires_restore"], name)
        self.assertFalse(catalog.get_profile("adminer-ui")["move_requires_restore"])
        with self.assertRaisesRegex(ValueError, "boolean"):
            validate_profile({**self.profile, "move_requires_restore": "false"})

    def test_drain_reports_required_restore_during_preview_and_apply(self):
        self.profile["move_requires_restore"] = True
        for dry_run in (True, False):
            res = drain_node(self.ctrl, "old", target_node="new", dry_run=dry_run, config_path=self.path)
            self.assertEqual(res["migrated"], [])
            self.assertEqual(res["unmigratable"][0]["phase"], "requires_restore", res)
            self.assertEqual(self.posts, [])

    def test_stack_skips_worker_wide_backup_restore_on_a_prepared_destination(self):
        self.assertTrue(self.move(prepare=True)["ok"])
        desired = {"apps": [{"app": "other", "node": "new"}]}
        with mock.patch.object(self.apps, "deploy", return_value={"ok": True, "node_id": "new"}), \
                mock.patch.object(self.apps, "list_backups") as backups:
            res = apply_cluster_stack(self.ctrl, desired, config_path=self.path, restore_latest_backup=True)
        backups.assert_not_called()
        self.assertTrue(any("worker-wide backup" in msg for msg in res["errors"]), res)

    def test_finish_winning_race_prevents_cancel_from_removing_active_destination(self):
        self.assertTrue(self.move(prepare=True)["ok"])
        probing, release, cancelling = threading.Event(), threading.Event(), threading.Event()
        def wait_for_finish(*args, **kwargs):
            probing.set()
            self.assertTrue(release.wait(20.0))
            return {"reachable": True}
        def cancel():
            cancelling.set()
            return self.move(cancel=True)
        self.probe.side_effect = wait_for_finish
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            finish = pool.submit(self.move, finish=True)
            self.assertTrue(probing.wait(20.0))
            cancellation = pool.submit(cancel)
            self.assertTrue(cancelling.wait(20.0))
            release.set()
            self.assertTrue(finish.result(timeout=5)["ok"])
            with self.assertRaisesRegex(ValueError, "No matching"):
                cancellation.result(timeout=5)
        self.assertIsNotNone(self.workers["new"])

    def test_lost_reply_recovers_by_recorded_id_and_only_starts_on_finish(self):
        def lose_reply(node, method, path, **kwargs):
            code, data = self.worker(node, method, path, **kwargs)
            if path == "/services/deploy-new":
                self.assertEqual(self.record()["pending_move"]["deployment_id"], data["service"]["deployment_id"])
                return 503, {"error": "reply lost"}
            return code, data
        self.apps._worker_request.side_effect = lose_reply
        self.assertTrue(self.move(prepare=True)["ok"])
        self.assertEqual(self.workers["new"]["status"], "stopped")
        self.assertTrue(self.move(finish=True)["ok"])
        self.assertEqual(self.workers["new"]["status"], "running")
        self.assertNotIn("previous_copy", self.record())

    def test_cancel_uncertain_reservation_and_preserve_unrelated_replacement(self):
        def unreachable(node, method, path, **kwargs):
            if node.id == "new":
                return 503, {"error": "reply lost"}
            return self.worker(node, method, path, **kwargs)
        self.apps._worker_request.side_effect = unreachable
        self.assertFalse(self.move(prepare=True)["ok"])
        self.assertIn("pending_move", self.record())
        self.apps._worker_request.side_effect = self.worker
        replacement = {"name": "example", "deployment_id": "other", "status": "running"}
        self.workers["new"] = replacement
        res = self.move(cancel=True)
        self.assertTrue(res["expected_instance_absent"], res)
        self.assertEqual(self.workers["new"], replacement)
        self.assertNotIn("pending_move", self.record())

    def test_a_running_dashboard_switches_the_route_and_the_old_copy_goes(self):
        from phonecluster.dashboard import DashboardHTTPServer

        port, listen = free_port(), free_port()
        self.ctrl.config.dashboard_port = port
        self.ctrl.config.ingress_routes = [self.route(listen)]
        save_config(self.ctrl.config, self.path)
        dash = DashboardHTTPServer(("127.0.0.1", port), MasterController(load_config(self.path)), config_path=self.path,
                                   enable_usb_watchdog=False, enable_ingress=True)
        self.addCleanup(dash.server_close)
        self.addCleanup(dash.shutdown)
        threading.Thread(target=dash.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        res = self.move()
        self.assertEqual((res["ok"], res["phase"]), (True, "complete"), res)
        self.assertIsNone(self.workers["old"])
        proxy = dash.ingress_manager._proxies[("tcp", listen)]
        self.assertEqual((proxy.route.target_node, proxy.is_running), ("new", True))

    def test_another_program_on_the_dashboard_port_never_sees_the_token(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer

        seen = []

        class Other(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"routes": []}')

            def log_message(self, *_):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Other)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.ctrl.config.dashboard_port = srv.server_address[1]
        self.ctrl.config.ingress_routes = [self.route(29702)]
        self.assertEqual(self.move()["phase"], "awaiting_ingress")
        self.assertEqual(seen, [("/api/auth/status", None)])
        self.assertIsNotNone(self.workers["old"])

    def test_unowned_route_and_replaced_old_source_require_scoped_cleanup(self):
        route = replace(self.route(29701), app_name="")
        self.ctrl.config.ingress_routes = [route]
        res = self.move()
        self.assertEqual(res["phase"], "awaiting_ingress", res)
        self.assertEqual(res["ports_to_verify"], [29701])
        self.assertEqual(load_config(self.path).ingress_routes, [route])
        self.workers["old"]["deployment_id"] = "replacement"
        result = self.apps.service_action("example", "remove", node_id="old", config_path=self.path)
        self.assertTrue(result["expected_instance_absent"])
        self.assertIsNotNone(self.workers["old"])

    def test_move_intent_save_failure_and_older_source_leave_workers_untouched(self):
        with mock.patch.object(self.apps, "_save_apps_state", side_effect=OSError("disk full")):
            self.assertFalse(self.move(prepare=True)["ok"])
        self.assertEqual(self.posts, [])
        self.workers["old"].pop("deployment_id")
        result = self.move(prepare=True)
        self.assertIn("Sync", result["error"])
        self.assertEqual(self.posts, [])

    def test_existing_udp_client_uses_new_upstream_after_route_change(self):
        with ExitStack() as stack:
            old, new, client = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                                for _ in range(3)]
            for sock, host in ((old, "127.0.0.1"), (new, "127.0.0.2"), (client, "127.0.0.1")):
                sock.bind((host, 0))
                sock.settimeout(20.0)
            public = free_port()
            route = IngressRouteConfig(listen_port=public, target_node="old", target_port=old.getsockname()[1],
                                       proto="udp", bind_host="127.0.0.1", app_name="example")
            save = lambda: save_config(self.ctrl.config, self.path)
            self.manager.expose(route, save_fn=save)
            stack.callback(self.manager.stop_all)
            def exchange(server, expected):
                client.sendto(b"get", ("127.0.0.1", public))
                request, peer = server.recvfrom(1024)
                self.assertEqual(request, b"get")
                server.sendto(expected, peer)
                self.assertEqual(client.recv(1024), expected)
            exchange(old, b"old")
            self.assertEqual(self.manager.retarget_app("example", "old", "new", {
                ("udp", old.getsockname()[1]): new.getsockname()[1]}, save_fn=save), [])
            exchange(new, b"new")


class LocalWorkerMoveTest(unittest.TestCase):
    def test_worker_restart_preserves_dormant_registration_and_bundled_installer(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            worker = mock.Mock(node_id="new")
            sup = ServiceSupervisor(worker, state_dir=root, load_persisted=False)
            payload = {"name": "example", "mode": "toolchain", "adapter": "tier1_termux",
                       "adapters": {"tier1_termux": {}}, "move_id": "f" * 32,
                       "_install_script_name": "example.sh", "_install_script_content": "#!/bin/sh\nexit 0\n"}
            code, info = sup.deploy_service(payload, create_only=True)
            self.assertEqual(code, 200, info)
            script = root / "services" / "example" / "example.sh"
            self.assertFalse(script.exists())
            after_restart = ServiceSupervisor(worker, state_dir=root)
            self.assertTrue(after_restart.reconcile_from_disk()["services"][0]["bootstrap_pending"])
            self.assertFalse(script.exists())
            code, info = after_restart.service_action("example", {"action": "start", "if_deployment_id": "f" * 32})
            self.assertEqual(code, 200, info)
            self.assertEqual(script.read_text(), payload["_install_script_content"])
            self.assertFalse(info["service"]["bootstrap_pending"])
            self.assertNotIn("_install_script_content", after_restart.services_file.read_text())

    def test_first_docker_start_and_cancel_preserve_conflicting_unmanaged_container(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            commands = []
            def run(args, **kwargs):
                commands.append(args)
                if args[1] == "ps":
                    self.assertIn("label=org.phonecluster.deployment=" + "a" * 32, args)
                    return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
                if args[1] == "run":
                    return subprocess.CompletedProcess(args, 125, stdout="", stderr="container name is in use")
                self.fail(f"Unexpected Docker operation {args}")
            sup = ServiceSupervisor(mock.Mock(node_id="new"), state_dir=root, docker_data_root=root / "volumes",
                                    cmd_runner=run, load_persisted=False)
            payload = {"name": "example", "adapter": "tier3_docker", "move_id": "a" * 32,
                       "adapters": {"tier3_docker": {"image": "example:1"}}}
            with mock.patch("phonecluster.supervisor.find_executable", return_value="/usr/bin/docker"):
                self.assertEqual(sup.deploy_service(payload, create_only=True)[0], 200)
                self.assertEqual(commands, [])
                self.assertEqual(sup.service_action("example", {"action": "start"})[0], 500)
                self.assertEqual(sup.service_action("example", {"action": "remove"})[0], 200)
            self.assertEqual([cmd[1] for cmd in commands], ["ps", "run", "ps"])

    def test_worker_keeps_registration_on_docker_or_storage_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sup = ServiceSupervisor(mock.Mock(node_id="old"), state_dir=root, docker_data_root=root / "volumes",
                                    load_persisted=False)
            svc = ManagedService(name="example", adapter="tier3_docker", manifest={"_deployment_id": "original"})
            sup._services[svc.name] = svc
            home = root / "services" / svc.name
            home.mkdir(parents=True)
            data = home / "settings"
            data.write_text("keep")
            remove = {"action": "remove", "purge_data": True}
            with mock.patch.object(sup, "_docker_action", return_value=False) as docker:
                self.assertEqual(sup.service_action("example", {**remove, "if_deployment_id": "replacement"})[0], 409)
                with mock.patch.object(sup, "_atomic_write_json", side_effect=OSError("disk full")):
                    self.assertEqual(sup.service_action("example", remove)[0], 507)
                docker.assert_not_called()
                self.assertEqual(sup.service_action("example", remove)[0], 503)
            self.assertIs(sup._services["example"], svc)
            self.assertEqual(data.read_text(), "keep")

    def test_operator_restored_file_served_through_live_route_after_finish(self):
        with tempfile.TemporaryDirectory() as td, ExitStack() as cleanup:
            cleanup.enter_context(mock.patch(
                "phonecluster.telemetry.read_battery_info",
                return_value=BatteryInfo(percentage=80, temperature_c=30.0, status="CHARGING", health="GOOD", plugged="AC"),
            ))
            root = Path(td)
            token = "local-worker-test-0123456789"
            nodes = []
            for name, host in (("old", "127.0.0.1"), ("new", "127.0.0.2")):
                sup_dir = root / name
                state = WorkerState(node_id=name, role="worker", auth_token=token, safety=SafetyConfig(),
                                    workdir=root, supervisor_dir=sup_dir, require_signed_requests=True)
                server = WorkerHTTPServer((host, 0), state)
                threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
                cleanup.callback(server.server_close)
                cleanup.callback(server.shutdown)
                cleanup.callback(state.supervisor.stop)
                nodes.append(NodeConfig(id=name, host=host, role="worker", tier=1,
                                        worker_port=server.server_port, auth_token=token))
            cfg = ClusterConfig(cluster_name="loopback", auth_token=token, nodes=nodes)
            path = root / "cluster.json"
            save_config(cfg, path)
            ctrl = MasterController(cfg)
            manager = IngressManager(ctrl)
            cleanup.callback(manager.stop_all)
            catalog = AppCatalog(custom_dir=root / "catalog")
            ctrl.apps.catalog = catalog
            internal, public = free_port(), free_port()
            profile = {"name": "file-reader", "move_requires_restore": True, "preferred_tiers": [1],
                       "ports": [{"proto": "tcp", "internal": internal, "expose": internal}],
                       "healthcheck": {"tcp": internal},
                       "adapters": {"tier1_termux": {"start_cmd": (
                           f'exec {shlex.quote(sys.executable)} -m http.server {internal} --bind "$BIND_ADDR"')}}}
            catalog.import_profile(profile, dry_run=False)
            ports = [{"proto": "tcp", "internal": internal, "expose": public}]
            res = ctrl.apps.deploy("file-reader", target_node="old", ports_override=ports, expose=False,
                                   env_overrides={"BIND_ADDR": nodes[0].host}, config_path=path)
            self.assertTrue(res["ok"], res)
            source = root / "old" / "services" / "file-reader" / "state.txt"
            source.write_bytes(b"known state before moving")
            route = IngressRouteConfig(listen_port=public, target_node="old", target_port=internal,
                                       bind_host="127.0.0.1", app_name="file-reader", max_connections=9)
            manager.expose(route, save_fn=lambda: save_config(cfg, path))
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            url = f"http://127.0.0.1:{public}/state.txt"
            def get_public():
                deadline = time.monotonic() + 60
                while True:
                    try:
                        with opener.open(url, timeout=20.0) as response:
                            return response.read()
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.05)

            self.assertEqual(get_public(), source.read_bytes())
            res = ctrl.apps.move_app("file-reader", target_node="new", prepare=True, config_path=path,
                                     env_overrides={"BIND_ADDR": nodes[1].host}, ingress_manager=manager)
            self.assertEqual(res.get("phase"), "prepared", res)
            dest = root / "new" / "services" / "file-reader" / "state.txt"
            self.assertEqual(ctrl.apps.list_deployed(node_ids=["new"])[0]["status"], "stopped")
            with socket.socket() as sock:
                self.assertNotEqual(sock.connect_ex((nodes[1].host, internal)), 0)
            self.assertFalse(dest.exists())
            shutil.copyfile(source, dest)  # The operator's app-native restore step.
            source.write_bytes(b"old worker still serves here")
            self.assertEqual(get_public(), source.read_bytes())
            # A second create-only request to a real worker cannot replace the restored instance.
            collision = ctrl.apps.deploy("file-reader", target_node="new", create_only=True, expose=False,
                                         ports_override=ports, env_overrides={"BIND_ADDR": nodes[1].host})
            self.assertFalse(collision["ok"])
            self.assertIn("already exists", collision["error"])
            res = ctrl.apps.move_app("file-reader", finish=True, config_path=path, ingress_manager=manager)
            self.assertEqual(res.get("phase"), "complete", res)
            self.assertEqual(get_public(), b"known state before moving")
            self.assertEqual(source.read_bytes(), b"old worker still serves here")
            self.assertEqual(load_config(path).ingress_routes, [replace(route, target_node="new")])
            self.assertEqual([(x["node_id"], x["ports"]) for x in ctrl.apps.list_deployed()], [("new", ports)])
            # Clean up before the temporary service directories are removed.
            ctrl.apps.service_action("file-reader", "remove", node_id="new")
