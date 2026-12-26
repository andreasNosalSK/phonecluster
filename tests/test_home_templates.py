"""Home templates for one computer (Raspberry Pi 5), and what they rest on: app addresses, memory caps, host advice."""

from __future__ import annotations

import json
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from phonecluster.apps import AppCatalog, analyze_profile_security, apply_limits, validate_limits, validate_profile
from phonecluster.config import ClusterConfig, IngressRouteConfig, NodeConfig, save_config
from phonecluster.master import MasterController, NodeSnapshot
from phonecluster.host_tuning import host_advice, memory_limits_enforced, undervoltage
from phonecluster.ingress import IngressManager
from phonecluster.service_refs import resolve_service_refs, service_refs

APPS = Path(__file__).resolve().parents[1] / "apps"
RAW = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in APPS.glob("*.json")}
STACKS = {n: d for n, d in RAW.items() if d["type"] == "stack"}
ONE_DEVICE = {n: d for n, d in STACKS.items() if d.get("same_node")}


class PlaceholderTests(unittest.TestCase):
    ADDR = staticmethod(lambda app, port: ("192.168.1.9", port or 8075))

    def fill(self, value: str, master: str = "192.168.1.2") -> str:
        return resolve_service_refs({"K": value}, self.ADDR, lambda: master)["K"]

    def test_every_form(self) -> None:
        self.assertEqual(self.fill("http://{{service:influxdb}}/x"), "http://192.168.1.9:8075/x")
        self.assertEqual(self.fill("{{service:influxdb:host}}"), "192.168.1.9")
        self.assertEqual(self.fill("{{service:influxdb:port}}"), "8075")
        self.assertEqual(self.fill("{{service:postgres-db:5432}}"), "192.168.1.9:5432")
        self.assertEqual(self.fill("tcp://{{master:host}}:6638"), "tcp://192.168.1.2:6638")
        self.assertEqual(self.fill("plain {{secret:mqtt}}"), "plain {{secret:mqtt}}")

    def test_ipv6_addresses_get_brackets(self) -> None:
        out = resolve_service_refs({"K": "http://{{service:a}}"}, lambda a, p: ("fd00::1", 80), lambda: "")
        self.assertEqual(out["K"], "http://[fd00::1]:80")
        self.assertEqual(self.fill("tcp://{{master:host}}:1", "fd00::2"), "tcp://[fd00::2]:1")

    def test_misspelled_ones_are_refused(self) -> None:
        for bad in ("{{service:}}", "{{ service:a }}", "{{service:a:hots}}", "{{master:port}}", "{{service:a"):
            with self.subTest(bad), self.assertRaises(ValueError):
                service_refs({"K": bad})

    def test_unknown_master_address_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            self.fill("{{master:host}}", "")


class LimitTests(unittest.TestCase):
    def test_caps_replace_the_app_s_own_and_lower_its_minimum(self) -> None:
        app = {"min_ram_mb": 512, "max_ram_mb": 2048, "max_cpus": 2.0}
        out = apply_limits(app, {"max_ram_mb": 384, "max_cpus": 1})
        self.assertEqual((out["min_ram_mb"], out["max_ram_mb"], out["max_cpus"]), (384, 384, 1.0))
        self.assertEqual(app["max_ram_mb"], 2048)  # the catalog's copy stays as it was
        self.assertIs(apply_limits(app, None), app)

    def test_bad_limits(self) -> None:
        for bad in ([], {"ram": 1}, {"max_ram_mb": 8}, {"max_ram_mb": True}, {"max_ram_mb": "512"}, {"max_cpus": 0}):
            with self.subTest(bad), self.assertRaises(ValueError):
                validate_limits(bad)

    def test_same_node_must_be_a_boolean(self) -> None:
        with self.assertRaises(ValueError):
            validate_profile({"name": "x-stack", "type": "stack", "same_node": "yes", "services": [{"app": "mosquitto"}]})


class DeployTests(unittest.TestCase):
    """The Master's side, with a worker that only writes down what it is sent."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "cluster.json"
        self.cfg = ClusterConfig(
            cluster_name="home", auth_token="local-test-token-0123456789",
            nodes=[NodeConfig(id="small", host="192.168.7.11", role="worker", tier=3),
                   NodeConfig(id="big", host="192.168.7.12", role="worker", tier=3)])
        save_config(self.cfg, self.path)
        self.ctrl = MasterController(self.cfg)
        self.apps = self.ctrl.apps
        app = {"adapters": {"tier3_docker": {"image": "example:1"}}, "min_ram_mb": 256, "max_ram_mb": 1024}
        profiles = {
            "broker": validate_profile({**app, "name": "broker", "ports": [{"proto": "tcp", "internal": 1883, "expose": 1884}]}),
            "flows": validate_profile({**app, "name": "flows", "ports": [{"proto": "tcp", "internal": 1880, "expose": 1880}]}),
            "home-stack": validate_profile({
                "name": "home-stack", "type": "stack", "same_node": True,
                "services": [{"app": "broker", "limits": {"max_ram_mb": 512}},
                             {"app": "flows", "env": {"MQTT": "{{service:broker}}"}}]}),
        }
        self.patch(self.apps.catalog, "get_profile", side_effect=lambda name: profiles[name])
        self.free = {"small": 600, "big": 4096}
        self.patch(self.ctrl, "poll_health", side_effect=lambda *a, **k: [
            NodeSnapshot(node=n, online=True, health={"mem_available_mb": self.free[n.id], "tools": {"docker": True}})
            for n in self.cfg.nodes])
        self.sent: list[tuple[str, dict]] = []
        self.prefetched: list[tuple[str, list[str]]] = []
        self.prefetch_answer: tuple[int, dict] = (200, {"ok": True})
        self.patch(self.apps, "_worker_request", side_effect=self.worker)
        self.patch(self.ctrl, "probe_tcp_endpoint", return_value={"reachable": True})  # nothing is contacted

    def patch(self, obj: object, attr: str, **kwargs: object) -> mock.Mock:
        patcher = mock.patch.object(obj, attr, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def worker(self, node, method, path, payload=None, **_):
        if method == "GET":
            return 200, {"services": []}
        if path == "/services/prefetch":
            self.prefetched.append((node.id, payload["images"]))
            return self.prefetch_answer
        self.sent.append((node.id, payload))
        return 200, {"deployed": True, "service": {"name": payload.get("name"), "status": "running", "ports": payload.get("ports")}}

    def deploy(self) -> dict:
        return self.apps.deploy("home-stack", expose=False, config_path=self.path)

    def test_one_device_with_room_for_all_gets_every_app(self) -> None:
        res = self.deploy()
        self.assertTrue(res["ok"], res)
        self.assertEqual([n for n, _ in self.sent], ["big", "big"])
        self.assertEqual([p["max_ram_mb"] for _, p in self.sent], [512, 1024])

    def test_the_later_images_are_downloaded_ahead(self) -> None:
        self.deploy()
        self.assertEqual(self.prefetched, [("big", ["example:1"])])

    def test_an_older_worker_without_early_downloads_still_works(self) -> None:
        self.prefetch_answer = (404, {"error": "not found"})
        self.assertTrue(self.deploy()["ok"])

    def test_no_early_download_when_the_phone_is_not_decided_yet(self) -> None:
        steps = [{"app": "broker"}, {"app": "flows"}]
        self.apps._prefetch_stack_images(steps, target_node=None, target_tier=None, exclude_nodes=None)
        self.assertEqual(self.prefetched, [])
        self.apps._prefetch_stack_images(steps, target_node=None, target_tier=None, exclude_nodes={"small"})
        self.assertEqual(self.prefetched, [("big", ["example:1"])])

    def test_the_second_app_gets_the_first_one_s_address(self) -> None:
        self.deploy()
        self.assertEqual(self.sent[1][1]["env"]["MQTT"], "192.168.7.12:1884")

    def test_the_record_keeps_placeholder_and_caps_for_a_move(self) -> None:
        self.deploy()
        state = self.apps.load_apps_state(config_path=self.path)
        self.assertEqual(state["flows"]["env"], {"MQTT": "{{service:broker}}"})
        self.assertEqual(state["broker"]["limits"], {"max_ram_mb": 512})

    def test_nothing_starts_when_no_device_has_room(self) -> None:
        self.free = {"small": 300, "big": 300}
        with self.assertRaisesRegex(ValueError, "none has room"):
            self.deploy()
        self.assertEqual(self.sent, [])

    def test_missing_app_is_named(self) -> None:
        with self.assertRaisesRegex(ValueError, "pc apps deploy broker"):
            self.apps.service_address("broker", config_path=self.path)


class DirectRouteTests(unittest.TestCase):
    """An app on the Master itself holds its port; a listener beside it would relay to itself."""

    def setUp(self) -> None:
        cfg = ClusterConfig(cluster_name="home", auth_token="local-test-token-0123456789",
                            nodes=[NodeConfig(id="node0", host="127.0.0.1", role="worker", tier=3),
                                   NodeConfig(id="phone", host="192.168.7.20", role="worker", tier=3)])
        self.manager = IngressManager(MasterController(cfg))
        self.addCleanup(self.manager.stop_all)

    def route(self, node: str, listen: int, target: int, **kw: object) -> IngressRouteConfig:
        return IngressRouteConfig(listen_port=listen, target_node=node, target_port=target, app_name="x", **kw)

    def test_only_same_port_on_this_computer(self) -> None:
        self.assertTrue(self.manager.served_directly(self.route("node0", 8123, 8123)))
        self.assertFalse(self.manager.served_directly(self.route("node0", 8123, 8124)))
        self.assertFalse(self.manager.served_directly(self.route("phone", 8123, 8123)))
        self.assertFalse(self.manager.served_directly(self.route("node0", 8123, 8123, tls=True)))
        self.assertFalse(self.manager.served_directly(self.route("gone", 8123, 8123)))


class HostAdviceTests(unittest.TestCase):
    PI = "Raspberry Pi 5 Model B Rev 1.0"

    def topics(self, **facts: object) -> list[str]:
        return [a[0] for a in host_advice(facts)]

    def test_quiet_when_all_is_well(self) -> None:
        self.assertEqual(host_advice(None), [])
        self.assertEqual(self.topics(model=self.PI, page_kb=4, memory_limits=True, undervoltage=False, sd_card=False), [])

    def test_each_problem_has_a_fix(self) -> None:
        found = host_advice({"model": self.PI, "page_kb": 16, "memory_limits": False, "undervoltage": True, "sd_card": True})
        self.assertEqual([a[0] for a in found], ["Power Supply", "Memory Limits", "Memory Pages", "App Storage"])
        self.assertIn("cmdline.txt", found[1][3])
        self.assertTrue(all(a[3] for a in found))

    def test_few_file_watchers(self) -> None:
        self.assertEqual(self.topics(file_watchers=128), ["File Watchers"])
        self.assertEqual(self.topics(file_watchers=1024), [])

    def test_a_phone_is_not_told_to_edit_pi_files(self) -> None:
        found = host_advice({"model": "Pixel", "page_kb": 16, "memory_limits": False, "sd_card": True})
        self.assertNotIn("/boot/firmware", str(found))
        self.assertNotIn("App Storage", str(found))

    def test_reads_the_kernel_s_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertIsNone(memory_limits_enforced(root))
            self.assertIsNone(undervoltage(root))
            (root / "sys/fs/cgroup").mkdir(parents=True)
            (root / "sys/fs/cgroup/cgroup.controllers").write_text("cpuset cpu io pids\n")
            self.assertIs(memory_limits_enforced(root), False)
            (root / "sys/fs/cgroup/cgroup.controllers").write_text("cpuset cpu io memory pids\n")
            self.assertIs(memory_limits_enforced(root), True)
            hwmon = root / "sys/class/hwmon/hwmon2"
            hwmon.mkdir(parents=True)
            (hwmon / "name").write_text("rpi_volt\n")
            (hwmon / "in0_lcrit_alarm").write_text("1\n")
            self.assertIs(undervoltage(root), True)


class BridgeMqttTests(unittest.TestCase):
    def test_both_bridges_publish_without_mosquitto_pub(self) -> None:
        import importlib.util
        import socket
        import sys

        for name in ("usb_pm_sds011_bridge", "tuya_local_bridge"):
            with self.subTest(name):
                spec = importlib.util.spec_from_file_location(f"home_{name}", APPS.parent / "scripts/apps" / f"{name}.py")
                mod = importlib.util.module_from_spec(spec)
                sys.modules[spec.name] = mod
                self.addCleanup(sys.modules.pop, spec.name, None)
                spec.loader.exec_module(mod)
                got = bytearray()
                with socket.create_server(("127.0.0.1", 0)) as srv:
                    def broker() -> None:
                        conn, _ = srv.accept()
                        with conn:
                            got.extend(conn.recv(4096))
                            conn.sendall(b"\x20\x02\x00\x00")
                            while chunk := conn.recv(4096):
                                got.extend(chunk)
                    t = threading.Thread(target=broker, daemon=True)
                    t.start()
                    body = b"x" * 300  # longer than one length byte can say
                    mod.mqtt_publish_direct("127.0.0.1", srv.getsockname()[1], "user", "word", "a/b", body, retain=True)
                    t.join(20.0)
                self.assertIn(b"\x00\x04user\x00\x04word", got)
                self.assertTrue(bytes(got).endswith(b"\x31\xb1\x02\x00\x03a/b" + body + b"\xe0\x00"))


class TemplateTests(unittest.TestCase):
    def test_there_are_enough_for_one_computer(self) -> None:
        self.assertGreaterEqual(len(ONE_DEVICE), 60)
        self.assertGreaterEqual(len(STACKS), 390)

    def test_all_valid(self) -> None:
        cat = AppCatalog()
        for name, raw in STACKS.items():
            with self.subTest(name):
                self.assertTrue(analyze_profile_security(raw)["valid"])
                cat.get_profile(name)
                self.assertLessEqual(len(raw["hardware_notes"]), 300)

    def test_addresses_point_back_at_apps_of_the_same_template(self) -> None:
        for name, raw in STACKS.items():
            done: set[str] = set()
            for step in raw["services"]:
                with self.subTest(template=name, app=step["app"]):
                    self.assertLessEqual(service_refs(step.get("env") or {}), done, "its target must be deployed first")
                    for app, port in re.findall(r"\{\{service:([a-z0-9._-]+):(\d+)\}\}", json.dumps(step.get("env") or {})):
                        self.assertIn(int(port), [p["internal"] for p in RAW[app]["ports"]])
                    done.add(step["app"])

    def test_wired_settings_exist_in_the_app(self) -> None:
        """A misspelled variable would leave an app unconnected without an error."""
        known = {"open-webui": {"OLLAMA_BASE_URL", "ENABLE_OPENAI_API", "ENABLE_WEB_SEARCH", "WEB_SEARCH_ENGINE", "SEARXNG_QUERY_URL",
                                "CONTENT_EXTRACTION_ENGINE", "TIKA_SERVER_URL"},
                 "owntracks-recorder": {"OTR_HOST", "OTR_USER", "OTR_PASS"},
                 "zigbee2mqtt": {"ZIGBEE2MQTT_CONFIG_SERIAL_PORT"},
                 "homepage-portal": {"HOMEPAGE_ALLOWED_HOSTS"}}
        for name, raw in STACKS.items():
            for step in raw["services"]:
                env = {k for k, v in (step.get("env") or {}).items() if "{{service:" in v or "{{master:" in v}
                app = RAW[step["app"]]
                text = json.dumps([app.get("env_defaults"), app["adapters"]]) if app["type"] == "app" else ""
                for script in re.findall(r"scripts/apps/[a-z0-9_]+\.(?:sh|py)", text):
                    text += (APPS.parent / script).read_text(encoding="utf-8")
                for key in env - known.get(step["app"], set()):
                    with self.subTest(template=name, app=step["app"], key=key):
                        self.assertIn(key, text)

    def test_a_recorder_is_always_connected_at_both_ends(self) -> None:
        for name, raw in STACKS.items():
            for step in raw["services"]:
                if step["app"] == "mqtt-recorder":
                    with self.subTest(name):
                        self.assertLessEqual({"MQTT_HOST", "MQTT_PORT", "INFLUXDB_URL"}, set(step["env"]))

    def test_one_device_templates_fit_the_pi_they_name(self) -> None:
        for name, raw in ONE_DEVICE.items():
            with self.subTest(name):
                total, ports = 0, []
                for step in raw["services"]:
                    app = RAW[step["app"]]
                    self.assertIn("arm64", app.get("arches") or ["arm64"])
                    self.assertIn("tier3_docker", app["adapters"])
                    cap = (step.get("limits") or {}).get("max_ram_mb")
                    if cap is not None:
                        self.assertGreaterEqual(cap, app["min_ram_mb"], step["app"])
                    total += cap or app["max_ram_mb"]
                    ports += [(p["proto"], p["expose"]) for p in app["ports"]]
                self.assertEqual(len(ports), len(set(ports)), "two apps want the same port")
                text = raw["description"] + raw["hardware_notes"]
                self.assertLessEqual(total, 14000 if "16 GB" in text else 6800)

    def test_the_smart_home_template_is_whole(self) -> None:
        apps = [s["app"] for s in RAW["pi5-smart-home-stack"]["services"]]
        for app in ("mosquitto", "homeassistant", "influxdb", "mqtt-recorder", "grafana", "ntfy-alerts"):
            self.assertIn(app, apps)
        self.assertTrue(RAW["pi5-smart-home-stack"]["same_node"])

    def test_new_apps_have_container_checks(self) -> None:
        import tests.container_apps as ca

        for name in ("mqtt-recorder", "matter-server", "music-assistant"):
            self.assertIsNotNone(ca.SPECS[name].check, name)
        for name, trigger in ca.STACK_TRIGGERS.items():
            self.assertIn(name, ca.STACK_CHECKS)
            self.assertIn(trigger, [s["app"] for s in RAW[name]["services"]])


class ContainerLogTests(unittest.TestCase):
    def test_log_size_is_capped(self) -> None:
        text = (APPS.parent / "phonecluster/supervisor.py").read_text(encoding="utf-8")
        for option in ("max-size=10m", "max-file=3"):
            self.assertIn(option, text)


if __name__ == "__main__":
    unittest.main()
