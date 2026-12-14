"""Destination-specific discovery for single-job and batch dispatch."""
from __future__ import annotations

import unittest
from unittest import mock

from phonecluster import master
from phonecluster.config import AdbNodeConfig, ClusterConfig, GatewayConfig, NodeConfig, TransportConfig
from phonecluster.routing import build_cross_tier_env
from phonecluster.usbhub import USB_MESH_DEFAULT_PORTS


class TestDispatchEnv(unittest.TestCase):
    def setUp(self):
        self.nodes = [
            NodeConfig(id=f"node{i}", host=f"192.0.2.{i+1}", tags=["work"] if i < 2 else [])
            for i in range(3)
        ]
        self.controller = master.MasterController(ClusterConfig("fixture", "local-test-token-987654", self.nodes))
        self.snapshots = [
            master.NodeSnapshot(n, True, health={"ready_for_jobs": True, "tier": 1})
            for n in self.nodes
        ]
        self.snapshots[2].health.update(services={"redis_6379": True})
        self.controller.poll_health = mock.Mock(return_value=self.snapshots)
        self.execute = mock.Mock(return_value=("ok", {"returncode": 0}))
        self.controller.exec_on_node = self.execute
        self.job = master.JobSpec(0, "job", command="echo ok", env={"CUSTOM": "preserved"})
        builder = mock.patch.object(master, "build_cross_tier_env", wraps=master.build_cross_tier_env)
        self.build = builder.start()
        self.addCleanup(builder.stop)

    def test_select_one_but_keep_discovery_sources_outside_the_tag_filter(self):
        result = self.controller.run_single(self.job, target="best", tags=["work"])[0]
        self.assertTrue(result.ok)
        self.build.assert_called_once()
        node, job = self.execute.call_args.args
        self.assertEqual(self.build.call_args.kwargs["for_node"].id, node.id)
        self.assertIn(self.nodes[2].host, job.env["PHONECLUSTER_REDIS_URL"])
        self.assertEqual(job.env["CUSTOM"], "preserved")
        self.assertEqual(self.job.env, {"CUSTOM": "preserved"})

    def test_rejection_prepares_the_next_destination_once(self):
        self.execute.side_effect = [("retryable", {"error": "busy"}), ("ok", {"returncode": 0})]
        result = self.controller.run_single(self.job, target="best")[0]
        self.assertTrue(result.ok)
        self.assertEqual(result.attempts, 2)
        attempted = [c.args[0].id for c in self.execute.call_args_list]
        self.assertEqual(len(set(attempted)), 2)
        self.assertEqual([c.kwargs["for_node"].id for c in self.build.call_args_list], attempted)
        for call in self.execute.call_args_list:
            node, job = call.args
            self.assertEqual(job.env["PHONECLUSTER_DATA_HOST"], node.host)

    def test_no_candidate_builds_nothing(self):
        result = self.controller.run_single(self.job, target="tier:3")[0]
        self.assertFalse(result.ok)
        self.execute.assert_not_called()
        self.build.assert_not_called()

    def test_broadcast_prepares_only_chosen_nodes(self):
        self.snapshots[2].health.update(ready_for_jobs=False)
        results = self.controller.run_single(self.job, target="all")
        self.assertEqual([r.node_id for r in results], ["node0", "node1"])
        self.assertEqual(self.build.call_count, 2)
        for call in self.execute.call_args_list:
            node, job = call.args
            self.assertEqual(job.env["PHONECLUSTER_DATA_HOST"], node.host)

    def test_explicit_node_gets_its_own_environment(self):
        result = self.controller.run_single(self.job, target="node1")[0]
        self.assertTrue(result.ok)
        self.build.assert_called_once()
        self.assertEqual(self.build.call_args.kwargs["for_node"].id, "node1")

    def test_adb_peer_mesh_ports_and_secret_isolation(self):
        adb_nodes = [
            NodeConfig(id="master0", host="127.0.0.1", role="master"),
            NodeConfig(
                id="usb1",
                host="127.0.0.1",
                worker_port=18765,
                adb=AdbNodeConfig(
                    serial="SER1111",
                    remote_worker_port=8765,
                    remote_ssh_port=8022,
                    mesh_base_port=21000,
                    peer_mesh=True,
                ),
            ),
            NodeConfig(
                id="usb2",
                host="127.0.0.1",
                worker_port=18766,
                adb=AdbNodeConfig(
                    serial="SER2222",
                    remote_worker_port=8765,
                    remote_ssh_port=8022,
                    mesh_base_port=22000,
                    peer_mesh=True,
                ),
            ),
        ]
        cfg = ClusterConfig(
            "adb-mesh",
            "local-test-token-987654",
            adb_nodes,
            app_secret_key="test-app-secret-key-0123456789",
        )
        ctl = master.MasterController(cfg)
        snaps = [
            master.NodeSnapshot(adb_nodes[0], True, health={"ready_for_jobs": True, "tier": 1}),
            master.NodeSnapshot(adb_nodes[1], True, health={"ready_for_jobs": True, "tier": 1, "services": {"mosquitto_1883": True}}),
            master.NodeSnapshot(adb_nodes[2], True, health={"ready_for_jobs": True, "tier": 1}),
        ]
        ctl.poll_health = mock.Mock(return_value=snaps)
        captured: list[tuple[str, dict[str, str]]] = []
        ctl.exec_on_node = mock.Mock(side_effect=lambda n, s: (captured.append((n.id, dict(s.env))), ("ok", {"returncode": 0}))[1])
        res = ctl.run_single(master.JobSpec(0, "j-adb", command="echo ok"), target="usb2")[0]
        self.assertTrue(res.ok)
        expected_mqtt_port = 21000 + USB_MESH_DEFAULT_PORTS.index(1883)
        self.assertEqual(captured[0][1]["PHONECLUSTER_MQTT_HOST"], "127.0.0.1")
        self.assertEqual(captured[0][1]["PHONECLUSTER_MQTT_PORT"], str(expected_mqtt_port))
        # Job gets MQTT credentials via _with_node_env, while public build_cross_tier_env never exposes them
        self.assertTrue(captured[0][1].get("PHONECLUSTER_MQTT_PASSWORD"))
        self.assertTrue(captured[0][1].get("PHONECLUSTER_MQTT_USERNAME"))
        pub_env = build_cross_tier_env(snaps, cfg, for_node=adb_nodes[2], transport_manager=ctl.transport)
        self.assertNotIn("PHONECLUSTER_MQTT_PASSWORD", pub_env)
        self.assertNotIn("PHONECLUSTER_MQTT_USERNAME", pub_env)

    def test_rndis_ipv6_and_gateway_override_precedence(self):
        nodes = [
            NodeConfig(id="master0", host="192.0.2.10", role="master"),
            NodeConfig(id="usb1", host="10.77.1.2", usb_host="10.77.1.2"),
            NodeConfig(id="v6node", host="fd00::20"),
        ]
        cfg = ClusterConfig(
            "rndis-v6",
            "local-test-token-987654",
            nodes,
            gateway=GatewayConfig(enabled=True, port=8888, inject_proxy_env=True),
        )
        ctl = master.MasterController(cfg)
        snaps = [
            master.NodeSnapshot(nodes[0], True, health={"ready_for_jobs": True, "tier": 1}),
            master.NodeSnapshot(nodes[1], True, health={"ready_for_jobs": True, "tier": 1}),
            master.NodeSnapshot(nodes[2], True, health={"ready_for_jobs": True, "tier": 1, "services": {"redis_6379": True}}),
        ]
        ctl.poll_health = mock.Mock(return_value=snaps)
        captured: dict[str, str] = {}
        ctl.exec_on_node = mock.Mock(side_effect=lambda n, s: (captured.update(s.env), ("ok", {"returncode": 0}))[1])
        spec = master.JobSpec(0, "j-v6", command="echo ok", env={"HTTP_PROXY": "http://spoof:9999", "USER_KEY": "ok"})
        res = ctl.run_single(spec, target="usb1")[0]
        self.assertTrue(res.ok)
        self.assertEqual(captured["PHONECLUSTER_REDIS_URL"], "redis://[fd00::20]:6379")
        self.assertIn("10.77.1.1:8888", captured["HTTP_PROXY"])
        self.assertEqual(captured["USER_KEY"], "ok")

    def test_map_jobs_lazy_cache_invalidates_on_usb_to_wifi_switch_and_config_reload(self):
        nodes = [
            NodeConfig(id="master0", host="192.0.2.1", role="master", max_concurrency=1),
            NodeConfig(
                id="dual1",
                host="192.0.2.11",
                usb_host="10.77.1.2",
                wifi_host="192.0.2.11",
                max_concurrency=1,
            ),
        ]
        cfg = ClusterConfig(
            "dual-cache",
            "local-test-token-987654",
            nodes,
            transport=TransportConfig(mode="dual_plane", auto_failover=True, failover_threshold=1),
        )
        ctl = master.MasterController(cfg)
        snaps = [
            master.NodeSnapshot(nodes[0], True, health={"ready_for_jobs": False}),
            master.NodeSnapshot(nodes[1], True, health={"ready_for_jobs": True, "tier": 1}),
        ]
        ctl.poll_health = mock.Mock(return_value=snaps)
        seen_envs: list[dict[str, str]] = []

        def exec_side_effect(node, spec):
            seen_envs.append(dict(spec.env))
            idx = len(seen_envs)
            if idx == 1:
                # Simulate Wi-Fi failure -> data plane switches to USB (transport generation bumps)
                ctl.transport.record_probe("dual1", "wifi", False, error="wifi down", force_immediate=True)
            elif idx == 2:
                # Simulate config reload changing custom_services & cluster name
                with ctl.config_lock:
                    ctl.config = ClusterConfig(
                        "dual-cache-v2",
                        "local-test-token-987654",
                        nodes,
                        transport=cfg.transport,
                        custom_services={"metrics": "http://192.0.2.99:9090"},
                    )
            return "ok", {"returncode": 0}

        ctl.exec_on_node = exec_side_effect
        jobs = [master.JobSpec(i, f"j{i}", command="echo ok") for i in range(4)]
        with mock.patch.object(master, "build_cross_tier_env", wraps=build_cross_tier_env) as build_spy:
            results = ctl.map_jobs(jobs, target="dual1", retries=0, wait_for_ready_sec=0, health_refresh_sec=60)
        self.assertTrue(all(r.ok for r in results))
        # Build 1: initial dual_plane (wifi data); Build 2: after wifi->usb switch;
        # Build 3: after config reload (reused by job 3 and job 4 -> total 3 builds, NOT 4 or 8!)
        self.assertEqual(build_spy.call_count, 3)
        self.assertEqual(seen_envs[0]["PHONECLUSTER_DATA_PLANE"], "wifi")
        self.assertEqual(seen_envs[1]["PHONECLUSTER_DATA_PLANE"], "usb")
        self.assertEqual(seen_envs[1]["PHONECLUSTER_DATA_HOST"], "10.77.1.2")
        self.assertEqual(seen_envs[2]["PHONECLUSTER_CLUSTER_NAME"], "dual-cache-v2")
        self.assertEqual(seen_envs[2]["PHONECLUSTER_SVC_METRICS"], "http://192.0.2.99:9090")
        self.assertEqual(seen_envs[3]["PHONECLUSTER_SVC_METRICS"], "http://192.0.2.99:9090")
