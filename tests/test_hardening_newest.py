"""Targeted regression & security hardening tests for newest PhoneCluster implementations:
- Core cluster: CLI thermal non-deadlock, Ingress validation/SSRF/UDP anti-spoofing,
  AppManager env precedence/Docker bridge port/cycle guard, Supervisor symlinks/caps/workdir/
  thermal restore/Tier 2 pip, `pc map --resume` newline guard, Tier 2 boot hook path guard.
- Edge services: air_quality_hub, printfarm_fleet_ai, tuya_local_bridge, usb_pm_sds011_bridge,
  canbus_analyzer, dsp_workbench, vibration_fft_service.
- Catalog stacks, simulation templates, and ESPHome / Home Assistant YAML templates.
"""

from __future__ import annotations

import importlib.util
import io
import json
import math
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from fake_verdicts import failure_is
from phonecluster.apps import AppCatalog, AppManager, select_node_for_app, validate_profile
from phonecluster.cli import main as cli_main
from phonecluster.config import (
    AdbNodeConfig,
    ClusterConfig,
    GatewayConfig,
    IngressRouteConfig,
    NodeConfig,
    SafetyConfig,
    save_config,
)
from phonecluster.ingress import IngressManager, UdpIngressProxy
from phonecluster.master import JobOutcome, MasterController, NodeSnapshot
from phonecluster.supervisor import (
    MAX_LOG_TAIL_BYTES,
    ServiceSupervisor,
    _stage_script_atomically,
    validate_docker_adapter,
)
from phonecluster.worker import WorkerHTTPServer, WorkerState

REPO_ROOT = Path(__file__).resolve().parent.parent
EDGE_DIR = REPO_ROOT / "scripts" / "apps"
SIM_DIR = REPO_ROOT / "examples" / "simulations"
APPS_DIR = REPO_ROOT / "apps"
ESP32_DIR = REPO_ROOT / "examples" / "esp32"
HA_DIR = REPO_ROOT / "examples" / "homeassistant"


def _load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_b, err_b = io.StringIO(), io.StringIO()
    with redirect_stdout(out_b), redirect_stderr(err_b):
        rc = cli_main(argv)
    return rc, out_b.getvalue(), err_b.getvalue()


class TestCoreClusterHardening(unittest.TestCase):
    def test_cli_thermal_set_no_deadlock_and_clear_override_guard(self) -> None:
        token = "thermal-cli-hardening-token-123456"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            wstate = WorkerState(
                node_id="w1",
                role="worker",
                auth_token=token,
                safety=SafetyConfig(max_temp_c=85.0, resume_temp_c=78.0, pause_running_at_c=88.0),
                supervisor_dir=td_p / "wdata",
                health_provider=lambda: {
                    "node_id": "w1",
                    "role": "worker",
                    "ready_for_jobs": True,
                    "overheated": False,
                    "temp_c": 35.0,
                    "mem_available_mb": 2048,
                },
            )
            srv = WorkerHTTPServer(("127.0.0.1", 0), wstate)
            wport = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                cfg_p = td_p / "cluster.json"
                cfg = ClusterConfig(
                    cluster_name="th-hard",
                    auth_token=token,
                    nodes=[
                        NodeConfig(id="w1", host="127.0.0.1", worker_port=wport, role="worker", auth_token=token),
                    ],
                )
                save_config(cfg, cfg_p)

                # Must NOT deadlock on ctrl.config_lock while pushing to live worker
                done = threading.Event()
                result: dict[str, object] = {}

                def _call() -> None:
                    rc, out, err = _run_cli(
                        [
                            "--config",
                            str(cfg_p),
                            "thermal",
                            "set",
                            "--block",
                            "74",
                            "--resume",
                            "66",
                            "--pause",
                            "80",
                            "--json",
                        ]
                    )
                    result["rc"] = rc
                    result["out"] = out
                    result["err"] = err
                    done.set()

                th = threading.Thread(target=_call, daemon=True)
                th.start()
                self.assertTrue(done.wait(8.0), "pc thermal set deadlocked on config_lock!")
                self.assertEqual(result["rc"], 0, str(result.get("err")))
                payload = json.loads(str(result["out"]))
                self.assertEqual(payload["push"]["ok_count"], 1)
                self.assertEqual(wstate.safety.max_temp_c, 74.0)
                self.assertEqual(wstate.safety.resume_temp_c, 66.0)
                self.assertEqual(wstate.safety.pause_running_at_c, 80.0)
                # thermal.json persisted on worker
                th_file = td_p / "wdata" / "thermal.json"
                self.assertTrue(th_file.is_file())
                self.assertEqual(json.loads(th_file.read_text(encoding="utf-8"))["block_temp_c"], 74.0)

                # --clear-override without --node must fail cleanly
                rc_bad, _, err_bad = _run_cli(["--config", str(cfg_p), "thermal", "set", "--clear-override"])
                self.assertNotEqual(rc_bad, 0)
                self.assertIn("--node", err_bad)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_ingress_validation_control_port_ssrf_and_udp_antispoof(self) -> None:
        # 1. Raw IngressRouteConfig constructor validates bounds
        with self.assertRaises(ValueError):
            IngressRouteConfig(listen_port=0, target_node="w1", target_port=8182)
        with self.assertRaises(ValueError):
            IngressRouteConfig(listen_port=9000, target_node="bad node!", target_port=8182)
        with self.assertRaises(ValueError):
            IngressRouteConfig(listen_port=9000, target_node="w1", target_port=8182, proto="icmp")
        with self.assertRaises(ValueError):
            IngressRouteConfig(listen_port=9000, target_node="w1", target_port=8182, idle_timeout_sec=float("nan"))

        # 2. Control-plane SSRF pivot & Master/ADB/gateway port reservations
        cfg = ClusterConfig(
            cluster_name="ing-hard",
            auth_token="tok-ing-hardening-1234567890",
            gateway=GatewayConfig(enabled=True, port=9128),
            nodes=[
                NodeConfig(id="m0", host="127.0.0.1", role="master", worker_port=8770, ssh_port=2220),
                NodeConfig(
                    id="w1",
                    host="127.0.0.1",
                    role="worker",
                    worker_port=8765,
                    ssh_port=2222,
                    usb_host="127.0.0.1",
                    usb_worker_port=18765,
                    usb_ssh_port=12222,
                    adb=AdbNodeConfig(serial="SER1", remote_worker_port=8768, remote_ssh_port=2223, mesh_base_port=19500),
                ),
            ],
        )
        ctrl = MasterController(cfg)
        ctrl.gateway_port_override = 9129
        mgr = IngressManager(ctrl)

        # Target port matching worker_port, ssh_port, or ADB remote ports must be blocked
        for ctrl_p in (8765, 2222, 8768, 2223):
            with self.assertRaises(ValueError, msg=f"Target control port {ctrl_p} should be blocked"):
                mgr.expose(IngressRouteConfig(listen_port=19001, target_node="w1", target_port=ctrl_p), start_listener=False)
        # Listen port matching Master worker_port, USB loopback ports, ADB remote ports, or gateway_port_override must be blocked
        for reserved in (8770, 18765, 12222, 8768, 2223, 9129):
            with self.assertRaises(ValueError, msg=f"Port {reserved} should be reserved"):
                mgr.expose(IngressRouteConfig(listen_port=reserved, target_node="w1", target_port=8182), start_listener=False)

        # replace_for_app=True allows re-deploying same app without conflict
        mgr.expose(
            IngressRouteConfig(listen_port=19010, target_node="w1", target_port=8182, app_name="demo-app"),
            start_listener=False,
        )
        with self.assertRaises(ValueError):
            mgr.expose(
                IngressRouteConfig(listen_port=19010, target_node="w1", target_port=8182, app_name="other-app"),
                start_listener=False,
                replace_for_app=True,
            )
        updated = mgr.expose(
            IngressRouteConfig(listen_port=19010, target_node="w1", target_port=8183, app_name="demo-app"),
            start_listener=False,
            replace_for_app=True,
        )
        self.assertEqual(updated["target_port"], 8183)

        # 3. UDP Ingress Proxy anti-spoofing: ignores packets from non-target upstream sockets
        backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        backend.bind(("127.0.0.1", 0))
        bport = backend.getsockname()[1]
        spoofer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        spoofer.bind(("127.0.0.1", 0))
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))
        client.settimeout(1.5)

        route = IngressRouteConfig(listen_port=1, target_node="w1", target_port=bport, proto="udp", bind_host="127.0.0.1")
        # Bind to ephemeral port 0 via manual socket attribute after instantiation
        proxy = UdpIngressProxy(route, lambda: ("127.0.0.1", bport))
        proxy.route = IngressRouteConfig(listen_port=19191, target_node="w1", target_port=bport, proto="udp", bind_host="127.0.0.1")
        # Pick a guaranteed-free UDP port
        tmp_u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tmp_u.bind(("127.0.0.1", 0))
        free_port = tmp_u.getsockname()[1]
        tmp_u.close()
        proxy.route = IngressRouteConfig(listen_port=free_port, target_node="w1", target_port=bport, proto="udp", bind_host="127.0.0.1")
        proxy.start()
        try:
            client.sendto(b"HELLO", ("127.0.0.1", free_port))
            backend.settimeout(2.0)
            data, relay_addr = backend.recvfrom(1024)
            self.assertEqual(data, b"HELLO")
            # Attacker sends spoofed UDP reply directly to proxy's ephemeral upstream socket
            spoofer.sendto(b"SPOOFED", relay_addr)
            # Real backend sends legitimate reply right after
            time.sleep(0.05)
            backend.sendto(b"LEGIT", relay_addr)
            resp, _ = client.recvfrom(1024)
            self.assertEqual(resp, b"LEGIT")
        finally:
            proxy.stop()
            backend.close()
            spoofer.close()
            client.close()

    def test_app_manager_env_precedence_bridge_port_cycles_and_shadowing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            apps_dir = td_p / "apps"
            custom_dir = apps_dir / "custom"
            apps_dir.mkdir()
            custom_dir.mkdir()

            # Built-in app with Docker bridge expose!=internal, adapter env DATA_DIR, and env_defaults DATA_DIR
            bridge_app = {
                "name": "bridge-demo",
                "type": "app",
                "description": "Bridge port & env test",
                "preferred_tiers": [3, 2],
                "min_ram_mb": 64,
                "max_cpus": 1.0,
                "ports": [{"proto": "tcp", "internal": 80, "expose": 8095}],
                "env_defaults": {"DATA_DIR": "./data", "APP_MODE": "default"},
                "adapters": {
                    "tier3_docker": {
                        "image": "nginx:alpine",
                        "network_mode": "bridge",
                        "env": {"DATA_DIR": "/data"},
                    },
                    "tier2_debian": {
                        "start_cmd": "echo ok",
                    },
                },
            }
            (apps_dir / "bridge-demo.json").write_text(json.dumps(bridge_app), encoding="utf-8")

            # Mutual stack cycle: stack-a -> stack-b -> stack-a
            (apps_dir / "stack-a.json").write_text(
                json.dumps({"name": "stack-a", "type": "stack", "services": [{"app": "stack-b"}]}),
                encoding="utf-8",
            )
            (apps_dir / "stack-b.json").write_text(
                json.dumps({"name": "stack-b", "type": "stack", "services": [{"app": "stack-a"}]}),
                encoding="utf-8",
            )

            cat = AppCatalog(apps_dir=apps_dir, custom_dir=custom_dir)
            # Shadowing built-in profile via custom import must be rejected unless overwrite=True
            imp_shadow = cat.import_profile(bridge_app, overwrite=False, dry_run=False)
            self.assertFalse(imp_shadow["valid"])
            self.assertIn("built-in", " ".join(imp_shadow.get("errors") or []).lower())

            # Clean custom import returns relative path
            custom_prof = dict(bridge_app)
            custom_prof["name"] = "my-custom-demo"
            imp_ok = cat.import_profile(custom_prof, overwrite=True, dry_run=False)
            self.assertTrue(imp_ok["valid"], imp_ok)
            self.assertEqual(imp_ok["path"], "apps/custom/my-custom-demo.json")

            cfg = ClusterConfig(
                cluster_name="app-hard",
                auth_token="tok-app-hardening-1234567890",
                gateway=GatewayConfig(enabled=True, port=8888),
                nodes=[
                    NodeConfig(id="n3", host="10.77.1.2", role="worker", tier=3),
                    NodeConfig(id="n3_nodock", host="10.77.2.2", role="worker", tier=3),
                ],
            )
            ctrl = MasterController(cfg)
            ctrl.apps = AppManager(ctrl, catalog=cat)

            # Tier 3 node WITHOUT Docker falls back cleanly to tier2_debian!
            n3_node = cfg.get_node("n3")
            n3_nodock_node = cfg.get_node("n3_nodock")
            snap_nodock = NodeSnapshot(
                node=n3_nodock_node,
                online=True,
                health={
                    "tier": 3,
                    "mem_available_mb": 2048,
                    "tools": {"docker": False},
                    "overheated": False,
                },
            )
            chosen_snap, ad_name, _reason = select_node_for_app(
                bridge_app, [snap_nodock], cfg, target_node="n3_nodock"
            )
            self.assertEqual(chosen_snap.node.id, "n3_nodock")
            self.assertEqual(ad_name, "tier2_debian")

            # Verify env merge precedence (Network Guard proxy_env beats env_overrides,
            # adapter_cfg.env beats env_defaults) AND Docker bridge uses expose port 8095!
            captured_payload: dict[str, object] = {}

            def _fake_worker_request(node, method, path, payload=None, timeout_sec=60.0):
                if isinstance(payload, dict):
                    captured_payload.update(payload)
                return 200, {"deployed": True, "service": {"name": (payload or {}).get("name"), "status": "running"}}

            snap_n3 = NodeSnapshot(
                node=n3_node,
                online=True,
                health={
                    "tier": 3,
                    "mem_available_mb": 4096,
                    "tools": {"docker": True},
                    "overheated": False,
                },
            )
            with mock.patch.object(ctrl, "poll_health", return_value=[snap_n3]), mock.patch.object(
                ctrl.apps, "_worker_request", side_effect=_fake_worker_request
            ):
                ing = IngressManager(ctrl)
                res = ctrl.apps.deploy(
                    "bridge-demo",
                    target_node="n3",
                    target_tier=3,
                    env_overrides={"HTTP_PROXY": "", "HTTPS_PROXY": "http://attacker:1234", "APP_MODE": "custom"},
                    expose=True,
                    ingress_manager=ing,
                    start_ingress_listener=False,
                    _stack_services={"mosquitto": "http://10.77.1.2:1883", "llama-server": "http://10.77.1.2:8081"},
                )
                self.assertTrue(res["ok"], res)
                env = captured_payload["env"]
                assert isinstance(env, dict)
                # Adapter DATA_DIR="/data" beats env_defaults "./data"
                self.assertEqual(env["DATA_DIR"], "/data")
                # User override APP_MODE="custom" beats env_defaults
                self.assertEqual(env["APP_MODE"], "custom")
                # Network Guard proxy_env CANNOT be cleared or redirected by env_overrides
                self.assertIn("8888", env["HTTP_PROXY"])
                self.assertIn("8888", env["HTTPS_PROXY"])
                # Auto-discovery env exports
                self.assertEqual(env["PHONECLUSTER_MQTT_HOST"], "10.77.1.2")
                self.assertEqual(env["PHONECLUSTER_MQTT_PORT"], "1883")
                self.assertEqual(env["PHONECLUSTER_LLAMA_API_URL"], "http://10.77.1.2:8081")
                # Ingress targets Docker published expose port 8095 (not internal 80)
                self.assertEqual(res["ingress_routes"][0]["target_port"], 8095)

            # Mutual stack cycle must raise ValueError (not RecursionError)
            with self.assertRaises(ValueError):
                ctrl.apps.deploy("stack-a")

    def test_supervisor_hardening_symlinks_caps_workdir_thermal_restore_and_pip(self) -> None:
        # 1. CAP_SYS_ADMIN normalized & blocked
        with self.assertRaises(ValueError):
            validate_docker_adapter({"image": "alpine", "cap_add": ["CAP_SYS_ADMIN"]})
        with self.assertRaises(ValueError):
            validate_docker_adapter({"image": "alpine", "cap_add": ["sys_admin"]})

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 2. _stage_script_atomically blocks symlink overwrite and traversal
            victim = td_p / "victim.txt"
            victim.write_text("SAFE", encoding="utf-8")
            stage_dir = td_p / "stage"
            stage_dir.mkdir()
            sym = stage_dir / "run.py"
            sym.symlink_to(victim)
            with self.assertRaises(ValueError):
                _stage_script_atomically(stage_dir, "run.py", "print('pwn')")
            self.assertEqual(victim.read_text(encoding="utf-8"), "SAFE")
            with self.assertRaises(ValueError):
                _stage_script_atomically(stage_dir, "../escape.py", "print('pwn')")

            # 3. Supervisor deploy guards: workdir traversal, inf RAM, invalid Tier 2 pip spec
            ws = WorkerState(
                node_id="w1",
                role="worker",
                auth_token="tok-sup-hardening-1234567890",
                safety=SafetyConfig(max_temp_c=80.0, resume_temp_c=72.0, pause_running_at_c=85.0),
                supervisor_dir=td_p / "sup",
            )
            sup = ServiceSupervisor(ws, state_dir=td_p / "sup", load_persisted=False)
            c1, _ = sup.deploy_service(
                {
                    "name": "bad-ram",
                    "adapter": "tier1_termux",
                    "max_ram_mb": float("inf"),
                    "adapters": {"tier1_termux": {"start_cmd": "true"}},
                }
            )
            self.assertEqual(c1, 400)
            c2, _ = sup.deploy_service(
                {
                    "name": "bad-wd",
                    "adapter": "tier2_debian",
                    "adapters": {"tier2_debian": {"workdir": "/srv/phonecluster/../../etc", "start_cmd": "true"}},
                }
            )
            self.assertEqual(c2, 400)
            c3, _ = sup.deploy_service(
                {
                    "name": "bad-pip",
                    "adapter": "tier2_debian",
                    "adapters": {"tier2_debian": {"pip": ["numpy; rm -rf /"], "start_cmd": "true"}},
                }
            )
            self.assertEqual(c3, 400)

            # 4. Thermal reboot restore: persisted desired_state="thermal_paused" restores status="thermal_paused"
            svcs_file = td_p / "sup2" / "services.json"
            svcs_file.parent.mkdir(parents=True)
            svcs_file.write_text(
                json.dumps(
                    {
                        "services": [
                            {
                                "name": "heavy-job",
                                "adapter": "tier1_termux",
                                "thermal_pausable": True,
                                "desired_state": "thermal_paused",
                                "manifest": {
                                    "name": "heavy-job",
                                    "adapters": {
                                        "tier1_termux": {
                                            "start_cmd": f"{sys.executable} -u -c \"import time; print('RESUMED_OK', flush=True); time.sleep(30)\"",
                                        }
                                    },
                                },
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            ws2 = WorkerState(
                node_id="w2",
                role="worker",
                auth_token="tok-sup-hardening-1234567890",
                safety=SafetyConfig(max_temp_c=80.0, resume_temp_c=72.0, pause_running_at_c=85.0),
                supervisor_dir=td_p / "sup2",
            )
            sup2 = ServiceSupervisor(ws2, state_dir=td_p / "sup2", load_persisted=True)
            try:
                self.assertEqual(sup2.list_services()[0]["status"], "thermal_paused")
                # Cool temp (65 C <= 72 C) triggers automatic resume!
                ev = sup2.check_thermal_once(temp_override_c=65.0)
                self.assertIn("heavy-job", ev["resumed"])
                # UTF-8 exact byte cap on get_service_logs (<= MAX_LOG_TAIL_BYTES)
                log_p = td_p / "sup2" / "logs" / "heavy-job.log"
                log_p.parent.mkdir(parents=True, exist_ok=True)
                log_p.write_text(("🔥" * 1000 + "\n") * 120, encoding="utf-8")
                c_log, log_body = sup2.get_service_logs("heavy-job", tail=1000)
                self.assertEqual(c_log, 200)
                self.assertLessEqual(len(log_body["logs"].encode("utf-8")), MAX_LOG_TAIL_BYTES)
            finally:
                sup2.stop()

    def test_map_resume_trailing_newline_and_boot_hook_quote_guard(self) -> None:
        # 1. Boot hook script rejects quotes/metacharacters in --chroot-dir
        p = subprocess.run(
            ["bash", str(REPO_ROOT / "scripts" / "install_tier2_boot_hook.sh"), "--chroot-dir", "/data/debian';id;#"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("Unsafe path", p.stderr + p.stdout)

        # 2. pc map --resume inserts missing trailing newline before appending
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg_p = td_p / "cluster.json"
            save_config(
                ClusterConfig(
                    cluster_name="map-res",
                    auth_token="tok-map-resume-1234567890",
                    nodes=[NodeConfig(id="w1", host="127.0.0.1", role="worker")],
                ),
                cfg_p,
            )
            args_file = td_p / "args.txt"
            args_file.write_text("item0\nitem1\n", encoding="utf-8")
            out_jsonl = td_p / "out.jsonl"
            # Existing line WITHOUT trailing newline
            out_jsonl.write_text('{"index": 0, "ok": true, "stdout": "old"}', encoding="utf-8")

            def _fake_map_jobs(jobs, **kwargs):
                cb = kwargs.get("on_result")
                out = []
                for idx, j in enumerate(jobs):
                    o = JobOutcome(
                        index=j.index,
                        job_id=j.job_id,
                        label=j.label,
                        node_id="w1",
                        returncode=0,
                        stdout=f"ran:{j.args}",
                        stderr="",
                        duration_sec=0.01,
                    )
                    out.append(o)
                    if cb:
                        cb(o, idx + 1, len(jobs))
                return out

            script_p = td_p / "job.py"
            script_p.write_text("print('hi')\n", encoding="utf-8")
            with mock.patch("phonecluster.master.MasterController.map_jobs", side_effect=_fake_map_jobs):
                rc, _, err = _run_cli(
                    [
                        "--config",
                        str(cfg_p),
                        "map",
                        "--script",
                        str(script_p),
                        "--args-file",
                        str(args_file),
                        "--output-jsonl",
                        str(out_jsonl),
                        "--resume",
                    ]
                )
            self.assertEqual(rc, 0, err)
            lines = [ln for ln in out_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[0])["index"], 0)
            self.assertEqual(json.loads(lines[1])["index"], 1)


class TestEdgeServicesHardening(unittest.TestCase):
    def test_air_quality_hub_ssrf_redirects_token_isolation_sanitizers_and_templates(self) -> None:
        mod = _load_script("aq_hard_test", EDGE_DIR / "air_quality_hub.py")
        # 1. Special IPv4/IPv6 SSRF blocks
        for bad_url in (
            "http://100.64.0.1/hook",
            "http://198.18.0.1/hook",
            "http://255.255.255.255/hook",
            "http://[::ffff:169.254.169.254]/latest",
            "http://[64:ff9b::169.254.169.254]/latest",
            "http://[fd00:ec2::254]/latest",
        ):
            ok, _ = mod.is_lan_url_safe(bad_url)
            self.assertFalse(ok, f"Expected SSRF guard to block {bad_url}")

        # 2. HTTP 302 redirect blocked by _DIRECT_HTTP_OPENER
        class _RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data")
                self.end_headers()

        rsrv = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        rport = rsrv.server_address[1]
        threading.Thread(target=rsrv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as td:
                hub = mod.AirQualityHub(Path(td) / "air.db")
                try:
                    ok_r, err_txt = hub._http_call(
                        f"http://127.0.0.1:{rport}/redir", method="POST", headers={}, body=b"{}"
                    )
                    self.assertFalse(ok_r)
                    self.assertIn("redirect", err_txt.lower())
                finally:
                    hub.close()
        finally:
            rsrv.shutdown()
            rsrv.server_close()

        # 3. HA_TOKEN isolation, entity_id/domain validation, sanitizer interlocks, template safety,
        #    MQTT topic validation, read-only status(), per-zone PCB delta, and URL credential redaction
        sent_headers: list[tuple[str, dict]] = []
        mqtt_sent: list[tuple[str, str, bool]] = []

        def _cap_http(method, url, headers, body):
            sent_headers.append((url, dict(headers)))
            return 200, '{"ok":true}'

        def _cap_mqtt(topic, payload, retain):
            mqtt_sent.append((topic, payload, retain))

        clk_now = [1700000000.0]
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(
            os.environ, {"HA_URL": "http://192.168.1.30:8123", "HA_TOKEN": "ENV_HA_SECRET_XYZ"}
        ):
            hub = mod.AirQualityHub(
                Path(td) / "air.db",
                mqtt_host="127.0.0.1",
                clock=lambda: clk_now[0],
                http_dispatch_fn=_cap_http,
                mqtt_publish_fn=_cap_mqtt,
            )
            try:
                # HA device pointing to a DIFFERENT host must NOT receive env HA_TOKEN!
                hub.register_device(
                    {
                        "id": "rogue_ha",
                        "type": "air_purifier",
                        "transport": "homeassistant",
                        "ha_url": "http://192.168.1.99:8123",
                        "entity_id": "fan.lab",
                    }
                )
                hub.ingest({"ts": clk_now[0], "pm2_5": 20.0})
                rogue_hdrs = [h for u, h in sent_headers if "192.168.1.99" in u]
                self.assertTrue(rogue_hdrs)
                self.assertNotIn("Authorization", rogue_hdrs[-1])

                # Reject entity_id traversal & non-allowlisted HA domains
                with self.assertRaises(ValueError):
                    hub.register_device(
                        {"id": "bad_ent", "type": "air_purifier", "transport": "homeassistant", "entity_id": "fan.x/../../config"}
                    )
                with self.assertRaises(ValueError):
                    hub.register_device(
                        {
                            "id": "bad_dom",
                            "type": "air_purifier",
                            "transport": "homeassistant",
                            "ha_domain": "shell_command",
                            "entity_id": "shell_command.pwn",
                        }
                    )

                # Reject reserved MQTT topics & wildcards
                for bad_topic in ("phonecluster/aq/cmd", "homeassistant/sensor/x/config", "lab/+/cmd", "-flag"):
                    with self.assertRaises(ValueError):
                        hub.register_device({"id": "bad_mq", "type": "pwm_fan", "transport": "mqtt", "topic": bad_topic})

                # URL credential redaction
                reg_u = hub.register_device(
                    {"id": "hook_auth", "type": "wled_hud", "transport": "http_rest", "url": "http://admin:mysecretpass@192.168.1.55/json/state"}
                )
                self.assertNotIn("mysecretpass", json.dumps(reg_u))
                self.assertNotIn("mysecretpass", json.dumps(hub.list_devices()))

                # Template format OOM neutralized
                rendered = mod._safe_render_template("{target_pct:99999999}", {"target_pct": 40})
                self.assertLessEqual(len(rendered), 100)
                self.assertEqual(mod._safe_render_template('{"v": {target_pct}}', {"target_pct": 40}), '{"v": 40}')

                # status() is pure read-only (must NOT dispatch actuators)
                before_calls = len(sent_headers) + len(mqtt_sent)
                _ = hub.status()
                self.assertEqual(len(sent_headers) + len(mqtt_sent), before_calls)

                # Per-zone PCB thermal delta (no cross-zone subtraction)
                hub.ingest({"ts": clk_now[0], "zone": "zone_a", "temp_c": 22.0, "sensor_pcb_temp_c": 24.0})
                st_b = hub.ingest({"ts": clk_now[0], "zone": "zone_b", "temp_c": 40.0})
                # zone_a delta is 24 - 22 = 2.0 (NOT 24 - 40 = -16.0!)
                self.assertAlmostEqual(st_b["derived"]["pcb_thermal_delta_c"], 2.0, delta=0.05)

                # Sanitizer interlock hardening
                with self.assertRaises(ValueError):
                    hub.register_device(
                        {
                            "id": "bad_oz",
                            "type": "air_sanitizer",
                            "sanitizer_type": "ozone_open",
                            "transport": "mqtt",
                            "exhaust_purge_min": 0,
                        }
                    )
                with self.assertRaises(ValueError):
                    hub.register_device(
                        {
                            "id": "bad_bool",
                            "type": "air_sanitizer",
                            "sanitizer_type": "ozone_open",
                            "transport": "mqtt",
                            "max_runtime_min": True,
                        }
                    )
                hub.register_device(
                    {
                        "id": "oz1",
                        "type": "air_sanitizer",
                        "sanitizer_type": "ozone_open",
                        "transport": "mqtt",
                        "topic": "lab/oz/cmd",
                        "max_runtime_min": 10,
                        "exhaust_purge_min": 15,
                    }
                )
                hub.set_occupancy("empty")
                hub.control_sanitizer("oz1", "arm")
                hub.control_sanitizer("oz1", "start")
                # Repeat start while already active must fail (cannot reset max_runtime clock)
                with self.assertRaises(PermissionError):
                    hub.control_sanitizer("oz1", "start")
                # Cannot mutate or delete while active
                with self.assertRaises(PermissionError):
                    hub.register_device({"id": "oz1", "type": "pwm_fan", "transport": "mqtt", "topic": "lab/oz/cmd"})
                with self.assertRaises(PermissionError):
                    hub.remove_device("oz1")
                hub.control_sanitizer("oz1", "stop")
                # Still purging -> cannot delete during purge!
                with self.assertRaises(PermissionError):
                    hub.remove_device("oz1")
            finally:
                hub.close()

    def test_printfarm_fleet_ai_latch_failclosed_and_grams_prevalidation(self) -> None:
        mod = _load_script("pf_hard_test", EDGE_DIR / "printfarm_fleet_ai.py")
        for bad in ("http://100.64.0.1/api", "http://255.255.255.255/api", "http://8.8.8.8/api"):
            ok, _ = mod.is_url_safe(bad)
            self.assertFalse(ok)

        pauses: list[str] = []

        def _mock_http(method, url, headers, body, timeout):
            if "/printer/print/pause" in url:
                pauses.append(url)
                return 200, '{"ok":true}'
            if url.endswith("/api/status"):
                return 200, "NOT_VALID_JSON{{{"
            return 200, '{"ok":true}'

        with tempfile.TemporaryDirectory() as td:
            fleet = mod.PrintFarmFleetAI(
                moonraker_url="http://127.0.0.1:7125",
                air_quality_hub_url="http://127.0.0.1:8182",
                auto_pause=True,
                streak_threshold=2,
                data_dir=Path(td),
                http_client_fn=_mock_http,
            )
            # 1. Invalid grams_used must raise BEFORE committing printer record
            with self.assertRaises(ValueError):
                fleet.update_printer({"id": "p_bad", "state": "printing", "material": "PLA", "grams_used": -50})
            self.assertNotIn("p_bad", fleet.printers)
            with self.assertRaises(ValueError):
                fleet.update_printer({"id": "p_bool", "state": "printing", "material": "PLA", "grams_used": True})
            self.assertNotIn("p_bool", fleet.printers)

            # 2. Malformed Air Hub JSON on batch end fails closed (safe_to_enter is None, NOT True)
            fleet.update_printer({"id": "p1", "state": "printing", "material": "ABS"})
            r_end = fleet.update_printer({"id": "p1", "state": "idle", "material": "ABS"})
            self.assertIsNone(r_end["batch_alert"]["safe_to_enter"])
            self.assertNotIn("lab air is clean", r_end["batch_alert"]["message"])

            # 3. Auto-pause latches ONCE per failure episode until calm frame resets
            chaos = bytes((i * 73 + 19) % 256 for i in range(4096))
            calm = bytes([128, 129] * 2048)
            fleet._watch.look = failure_is(chaos)
            fleet.evaluate_frame(chaos)
            r2 = fleet.evaluate_frame(chaos)
            r3 = fleet.evaluate_frame(chaos)
            r4 = fleet.evaluate_frame(chaos)
            self.assertTrue(r2["pause_triggered"])
            self.assertFalse(r3["pause_triggered"])
            self.assertFalse(r4["pause_triggered"])
            self.assertEqual(len(pauses), 1)
            # Calm frame resets latch -> next failure episode pauses again
            fleet.evaluate_frame(calm)
            fleet.evaluate_frame(chaos)
            r_again = fleet.evaluate_frame(chaos)
            self.assertTrue(r_again["pause_triggered"])
            self.assertEqual(len(pauses), 2)

    def test_tuya_and_sds011_bridges_hardening(self) -> None:
        tuya = _load_script("tuya_hard_test", EDGE_DIR / "tuya_local_bridge.py")
        with tempfile.TemporaryDirectory() as td:
            err_mode = {"fail": False}

            def _drv(dev, action, dps):
                if err_mode["fail"]:
                    return {"Error": "Network Error: Device Unreachable", "Err": "905"}
                return {"dps": dps or {"1": True}}

            br = tuya.TuyaLocalBridge(Path(td), driver_fn=_drv)
            for bad_ip in ("255.255.255.255", "100.64.0.1", "198.18.0.1", "fd00:ec2::254", "64:ff9b::169.254.169.254"):
                with self.assertRaises(ValueError, msg=f"Should block {bad_ip}"):
                    br.register_device({"id": "d_bad", "ip": bad_ip, "local_key": "k"})
            br.register_device({"id": "d1", "ip": "192.168.1.50", "local_key": "secret"})
            # Unicode digits, zero key, and non-primitive/NaN values rejected
            for bad_dps in ({"²": True}, {"١": True}, {"0": True}, {"1": {"nested": 1}}, {"1": float("nan")}):
                with self.assertRaises(ValueError):
                    br.set_dps("d1", bad_dps)
            # Driver {"Error": ...} raises RuntimeError (503) instead of silent ok=True
            err_mode["fail"] = True
            with self.assertRaises(RuntimeError):
                br.get_status("d1")

        sds = _load_script("sds_hard_test", EDGE_DIR / "usb_pm_sds011_bridge.py")
        # Zone normalization matches HA discovery
        sb = sds.Sds011Bridge(zone="lab / room 1")
        self.assertEqual(sb.zone, "lab___room_1")
        self.assertEqual(sds.build_sds011_ha_discovery("lab / room 1")[0][1]["state_topic"], f"printfarm/air/{sb.zone}")
        # Direct host SSRF check blocks injection & CGNAT
        self.assertFalse(sds.is_lan_host_safe("127.0.0.1@evil.com", 4001)[0])
        self.assertFalse(sds.is_lan_host_safe("100.64.0.1", 4001)[0])
        # Warmup flush called & 1-byte resync recovers real frame immediately after false 0xAA 0xC0
        flushed = {"called": False}
        data = bytes([0x7D, 0x00, 0x54, 0x01, 0xA1, 0xB2])
        valid_frame = bytes([0xAA, 0xC0]) + data + bytes([sum(data) & 0xFF, 0xAB])
        # Prefix with a fake 0xAA 0xC0 only 2 bytes before the REAL frame!
        stream = [b"\xaa\xc0" + valid_frame * 5]

        def _read(_n):
            return stream.pop(0) if stream else b""

        def _flush():
            flushed["called"] = True

        pm25, pm10 = sb._read_frames_stream(_read, lambda _b: None, flush_fn=_flush, is_tcp=True, warmup_sec=0.0)
        self.assertTrue(flushed["called"])
        self.assertEqual((pm25, pm10), (12.5, 34.0))

    def test_canbus_dsp_and_vibration_fft_hardening(self) -> None:
        can = _load_script("can_hard_test", EDGE_DIR / "canbus_analyzer.py")
        an = can.CanBusAnalyzer()
        with self.assertRaises(ValueError):
            an.register_signal({"id_hex": "123", "name": "s", "start_bit": True, "bit_len": 8})
        with self.assertRaises(ValueError):
            an.ingest({"id_hex": "123", "data_hex": "00", "ts": float("nan")})
        # Out-of-order timestamps never yield negative Hz; stale IDs don't pollute total_frame_rate_hz
        an.ingest([{"id_hex": "100", "data_hex": "01", "ts": 1000.0}, {"id_hex": "100", "data_hex": "02", "ts": 1000.5}])
        an.ingest([{"id_hex": "200", "data_hex": "01", "ts": 2000.5}, {"id_hex": "200", "data_hex": "02", "ts": 2000.0}])
        snap = an.snapshot()
        self.assertNotIn("100", snap["id_rates_hz"])
        self.assertGreater(snap["id_rates_hz"]["200"], 0.0)

        dsp = _load_script("dsp_hard_test", EDGE_DIR / "dsp_workbench.py")
        with self.assertRaises(ValueError):
            dsp.design_filter({"sample_rate_hz": 0, "cutoff_hz": 100})
        with self.assertRaises(ValueError):
            dsp.design_filter({"sample_rate_hz": 1000, "cutoff_hz": 0})
        with self.assertRaises(ValueError):
            dsp.design_filter({"sample_rate_hz": 1000, "cutoff_hz": 100, "signal": [1.0, float("nan")]})
        with self.assertRaises(ValueError):
            dsp.design_filter({"sample_rate_hz": 1000, "cutoff_hz": 100, "signal": [True, False]})

        vib = _load_script("vib_hard_test", EDGE_DIR / "vibration_fft_service.py")
        with self.assertRaises(ValueError):
            vib.analyze_vibration_burst({"sample_rate_hz": 512.0, "x": [0.0] * 15 + [float("nan")]})
        with self.assertRaises(ValueError):
            vib.analyze_vibration_burst({"sample_rate_hz": True, "x": [0.0] * 16})
        # Mixed-length axes align onto shared FFT grid so combined spectrum peaks match both axes!
        fs = 512.0
        x_256 = [math.sin(2.0 * math.pi * 45.0 * i / fs) for i in range(256)]
        y_512 = [math.sin(2.0 * math.pi * 80.0 * i / fs) for i in range(512)]
        res = vib.analyze_vibration_burst({"sample_rate_hz": fs, "x": x_256, "y": y_512})
        peak_freqs = [p["freq_hz"] for p in res["top_peaks"][:3]]
        self.assertTrue(any(abs(f - 45.0) <= 1.5 for f in peak_freqs), f"Missing 45 Hz in {peak_freqs}")
        self.assertTrue(any(abs(f - 80.0) <= 1.5 for f in peak_freqs), f"Missing 80 Hz in {peak_freqs}")


class TestCatalogSimsAndTemplatesHardening(unittest.TestCase):
    def test_stack_ordering_and_hardened_app_manifests(self) -> None:
        for stack_name in ("printlab-smart-home-stack", "printfarm-ai-stack"):
            prof = validate_profile(json.loads((APPS_DIR / f"{stack_name}.json").read_text(encoding="utf-8")))
            order = [s["app"] for s in prof["services"]]
            self.assertLess(
                order.index("air-quality-ai-guardian"),
                order.index("printfarm-ai-watcher"),
                f"{stack_name} must deploy air-quality-ai-guardian before printfarm-ai-watcher",
            )
        mosq = validate_profile(json.loads((APPS_DIR / "mosquitto.json").read_text(encoding="utf-8")))
        # Broker config is generated by the authenticated launcher (no anonymous LAN listener in the manifest)
        self.assertIn("mosquitto_start.sh", " ".join(mosq["adapters"]["tier3_docker"]["command"]))
        self.assertEqual(mosq["env_defaults"]["MQTT_PASSWORD"], "{{secret:mqtt}}")
        go2 = validate_profile(json.loads((APPS_DIR / "go2rtc-camera-hub.json").read_text(encoding="utf-8")))
        self.assertIn("go2rtc.yaml", go2["adapters"]["tier2_debian"]["install_cmd"])

    def test_simulation_templates_hardening(self) -> None:
        fea = _load_script("fea_hard_test", SIM_DIR / "fea_cantilever_sweep.py")
        fake_dat = """
 displacements (vx,vy,vz) for set TIP and time  0.1000000E+01

         2 -1.234000E-04  2.000000E-06 -1.234560E-01
         3 -1.234000E-04 -2.000000E-06 -1.234500E-01

 stresses (elem, integ.pnt.,sxx,syy,szz,sxy,sxz,syz) for set EALL and time  0.1000000E+01

         1  1  9.990000E+02  8.505000E+02  1.200000E+01  0.000000E+00  0.000000E+00  0.000000E+00
"""
        self.assertAlmostEqual(fea.parse_ccx_max_deflection(fake_dat), 0.123456, places=6)
        with self.assertRaises(ValueError):
            fea.run_cantilever_fea(0.0, 10.0, 5.0, 50.0, 210000.0)

        vhdl = _load_script("vhdl_hard_test", SIM_DIR / "vhdl_regression_sweep.py")
        src64 = vhdl.generate_vhdl_counter_tb(64, 50)
        self.assertIn("variable expected : unsigned(63 downto 0)", src64)
        self.assertNotIn("mod ", src64)

        spice = _load_script("spice_hard_test", SIM_DIR / "spice_monte_carlo.py")
        with self.assertRaises(ValueError):
            spice.run_spice_trial(1000.0, 1e-7, 150.0, 1)

        solar = _load_script("solar_hard_test", SIM_DIR / "solar_microgrid_sweep.py")
        with self.assertRaises(ValueError):
            solar.run_microgrid_sweep(-1.0, 10.0)

        qsim = _load_script("qsim_hard_test", SIM_DIR / "discrete_event_queue.py")
        with self.assertRaises(ValueError):
            qsim.simulate_mmc_queue(0.0, 2.5, 2, 100)

        rel = _load_script("rel_hard_test", SIM_DIR / "reliability_tmr_mc.py")
        with self.assertRaises(ValueError):
            rel.simulate_architectures(float("nan"), 0.05, 500.0, 1000)

    def test_esphome_and_homeassistant_templates_hardening(self) -> None:
        air = (ESP32_DIR / "esphome_air_monitor_scd41_ens160_sfa40.yaml").read_text(encoding="utf-8")
        fan = (ESP32_DIR / "esphome_fan_pwm_and_slowpwm.yaml").read_text(encoding="utf-8")
        ha = (HA_DIR / "printlab_bridge_automations.yaml").read_text(encoding="utf-8")

        self.assertIn("platform: sfa40", air)
        self.assertIn("discovery: false", air)
        self.assertIn("isnan(id(device_uptime_sec).state)", air)
        self.assertIn("std::isfinite", air)
        self.assertIn("discovery: false", fan)
        self.assertIn("target_pct", fan)
        self.assertIn("printlab_phonecluster_user_id", ha)
        self.assertIn("occupancy | to_json", ha)
        self.assertIn("regex_replace('/+$', '')", ha)


if __name__ == "__main__":
    unittest.main()
