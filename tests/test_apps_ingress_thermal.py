"""Comprehensive regression tests for Unified Apps, Service Supervisor, Master TCP/UDP Ingress,
Custom Profile 2-Step Import, Custom Thermal Controls, Tier 2 Chroot, `# pc-requires:`, and `pc map --resume`.
"""

from __future__ import annotations

import io
import json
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
from pathlib import Path
from unittest import mock

from phonecluster.apps import (
    MAX_PROFILE_BYTES,
    AppCatalog,
    analyze_profile_security,
    select_node_for_app,
    validate_profile,
)
from phonecluster.auth import build_auth_headers, build_signed_auth_headers
from phonecluster.cli import main as cli_main
from phonecluster.config import (
    ClusterConfig,
    IngressRouteConfig,
    NodeConfig,
    SafetyConfig,
    load_config,
    save_config,
    validate_app_name,
    validate_chroot_path,
    validate_thermal_policy,
)
from phonecluster.dashboard import DASHBOARD_HTML, DashboardHTTPServer
from phonecluster.ingress import IngressManager, reserved_cluster_ports
from phonecluster.master import MasterController, NodeSnapshot
from phonecluster.supervisor import (
    ServiceSupervisor,
    build_chroot_shell_command,
    parse_script_requires,
    resolve_snap_safe_data_dir,
    validate_docker_adapter,
    validate_env_map,
)
from phonecluster.worker import WorkerHTTPServer, WorkerState

sys.path.insert(0, str(Path(__file__).resolve().parent))
from calm_host import calm_host as setUpModule  # noqa: E402,F401
from free_ports import free_port  # noqa: E402
from waiting import wait_until  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


def _http_req(
    url: str,
    *,
    method: str = "GET",
    body: bytes | dict | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 60.0,
) -> tuple[int, dict]:
    hdrs = dict(headers or {})
    raw_body: bytes | None = None
    if isinstance(body, dict):
        raw_body = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, (bytes, bytearray)):
        raw_body = bytes(body)
    req = urllib.request.Request(url, data=raw_body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            txt = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), (json.loads(txt) if txt.strip() else {})
    except urllib.error.HTTPError as exc:
        try:
            txt = exc.read().decode("utf-8", errors="replace")
            parsed = json.loads(txt) if txt.strip().startswith("{") else {"raw": txt}
            return int(exc.code), parsed
        finally:
            exc.close()


class _TcpEchoServer:
    """Minimal loopback TCP echo server for testing Master TCP Ingress."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                conn.settimeout(20.0)
                data = conn.recv(4096)
                if data:
                    conn.sendall(b"ECHO:" + data)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.shutdown(socket.SHUT_RDWR)  # ends the wait for the next client at once
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=20.0)


class _UdpEchoServer:
    """Minimal loopback UDP echo server for testing Master UDP Ingress."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                self._sock.sendto(b"UDPECHO:" + data, addr)
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.shutdown(socket.SHUT_RDWR)  # ends the wait for the next client at once
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=20.0)


class TestAppsIngressThermal(unittest.TestCase):
    def test_validation_snap_confinement_and_forbidden_docker_flags(self) -> None:
        self.assertEqual(validate_app_name("minecraft-paper_1"), "minecraft-paper_1")
        for bad in ("", "../evil", "BadUpper", "a;id", "-leading", "x" * 49, "a/b"):
            with self.assertRaises(ValueError):
                validate_app_name(bad)

        self.assertEqual(validate_env_map({"EULA": "TRUE", "_FOO_1": "bar"}), {"EULA": "TRUE", "_FOO_1": "bar"})
        for bad_env in ({"1BAD": "x"}, {"A;id": "x"}, {"OK": "bad\x00val"}):
            with self.assertRaises(ValueError):
                validate_env_map(bad_env)

        with tempfile.TemporaryDirectory() as td:
            base_root = Path(td) / "phonecluster" / "docker-data"
            safe_dir = resolve_snap_safe_data_dir("minecraft/world", base_root=base_root)
            self.assertEqual(safe_dir, (base_root / "minecraft" / "world").resolve())
            for bad_path in ("/etc/passwd", "../escape", "a/../../etc", ""):
                with self.assertRaises(ValueError):
                    resolve_snap_safe_data_dir(bad_path, base_root=base_root)

        # Valid bridge & host Docker adapters pass
        dk_ok = validate_docker_adapter(
            {"image": "itzg/minecraft-server:latest", "network_mode": "bridge", "volumes": ["data:/data"]}
        )
        self.assertEqual(dk_ok["network_mode"], "bridge")
        dk_host = validate_docker_adapter(
            {"image": "ghcr.io/home-assistant/home-assistant:stable", "network_mode": "host"}
        )
        self.assertEqual(dk_host["network_mode"], "host")

        # Forbidden Docker security escalations MUST be hard-blocked
        forbidden_cases = [
            {"image": "alpine", "privileged": True},
            {"image": "alpine", "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]},
            {"image": "alpine", "volumes": ["/etc:/hostetc"]},
            {"image": "alpine", "volumes": ["../escape:/data"]},
            {"image": "alpine", "cap_add": ["ALL"]},
            {"image": "alpine", "cap_add": ["SYS_ADMIN"]},
            {"image": "alpine", "extra_args": ["--privileged"]},
            {"image": "alpine", "network_mode": "container:other"},
            {"image": "-evil-flag"},
        ]
        for bad_dk in forbidden_cases:
            with self.assertRaises(ValueError, msg=f"Should reject {bad_dk}"):
                validate_docker_adapter(bad_dk)

    def test_starter_catalog_valid_and_2step_custom_import(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            custom_dir = Path(td) / "custom"
            catalog = AppCatalog(apps_dir=REPO_ROOT / "apps", custom_dir=custom_dir)
            profiles = catalog.list_profiles()
            names = {p["name"] for p in profiles}
            expected = {
                "minecraft-paper",
                "velocity-proxy",
                "homeassistant",
                "mosquitto",
                "homestack",
                "code-server",
                "terraria-tshock",
                "luanti",
                "cpu-compute-worker",
            }
            self.assertTrue(expected.issubset(names), f"Missing starter profiles: {expected - names}")

            miner = catalog.get_profile("cpu-compute-worker")
            self.assertTrue(miner["thermal_pausable"])
            self.assertTrue(miner["opt_in"])

            luanti = catalog.get_profile("luanti")
            self.assertEqual(luanti["ports"][0]["proto"], "udp")
            self.assertEqual(luanti["ports"][0]["internal"], 30000)

            homestack = catalog.get_profile("homestack")
            self.assertEqual(homestack["type"], "stack")
            self.assertEqual([s["app"] for s in homestack["services"]], ["mosquitto", "homeassistant"])

            # 2-Step Custom Profile Import: Step 1 dry_run=True
            candidate = {
                "name": "my-custom-echo",
                "type": "app",
                "description": "Custom test HTTP daemon",
                "preferred_tiers": [1, 2],
                "min_ram_mb": 128,
                "max_ram_mb": 256,
                "ports": [{"internal": 9191, "expose": 9191, "proto": "tcp"}],
                "adapters": {
                    "tier1_termux": {
                        "start_cmd": "python3 -m http.server 9191",
                    }
                },
            }
            rev = catalog.import_profile(candidate, dry_run=True)
            self.assertTrue(rev["valid"])
            self.assertFalse(rev["saved"])
            self.assertFalse((custom_dir / "my-custom-echo.json").exists())
            self.assertTrue(rev["summary"]["commands"])

            # Step 2: dry_run=False saves atomically with 0600 permissions
            saved = catalog.import_profile(candidate, dry_run=False)
            self.assertTrue(saved["saved"])
            saved_path = custom_dir / "my-custom-echo.json"
            self.assertTrue(saved_path.is_file())
            self.assertEqual(saved_path.stat().st_mode & 0o777, 0o600)

            # Duplicate without overwrite is rejected
            dup = catalog.import_profile(candidate, overwrite=False, dry_run=False)
            self.assertFalse(dup["saved"])
            self.assertFalse(dup["valid"])

            # Malicious custom profile is blocked
            evil = {
                "name": "evil-app",
                "type": "app",
                "adapters": {
                    "tier3_docker": {
                        "image": "alpine",
                        "volumes": ["/var/run/docker.sock:/var/run/docker.sock"],
                    }
                },
            }
            sec = analyze_profile_security(evil)
            self.assertFalse(sec["valid"])
            self.assertEqual(sec["risk_level"], "blocked")

            # Delete custom profile
            self.assertTrue(catalog.delete_custom_profile("my-custom-echo"))
            self.assertFalse(saved_path.exists())

    def test_smart_placement_ram_thermal_and_tier_scoring(self) -> None:
        cfg = ClusterConfig(
            cluster_name="place-test",
            auth_token="tok-1234567890",
            safety=SafetyConfig(max_temp_c=40.0, resume_temp_c=37.0, pause_running_at_c=45.0),
            nodes=[
                NodeConfig(id="n_hot", host="10.0.0.1", tier=3),
                NodeConfig(id="n_lowram", host="10.0.0.2", tier=3),
                NodeConfig(id="n_cool_t3", host="10.0.0.3", tier=3),
                NodeConfig(id="n_cool_t2", host="10.0.0.4", tier=2),
            ],
        )
        snaps = [
            NodeSnapshot(
                node=cfg.nodes[0],
                online=True,
                health={"overheated": True, "temp_c": 43.0, "mem_available_mb": 4096, "tools": {"docker": True}},
            ),
            NodeSnapshot(
                node=cfg.nodes[1],
                online=True,
                health={
                    "overheated": False,
                    "temp_c": 31.0,
                    "mem_available_mb": 2000,
                    "ram_reserved_mb": 1200,  # only 800 MB effective free < 1536 required!
                    "tools": {"docker": True},
                },
            ),
            NodeSnapshot(
                node=cfg.nodes[2],
                online=True,
                health={
                    "overheated": False,
                    "temp_c": 32.0,
                    "mem_available_mb": 3000,
                    "ram_reserved_mb": 256,
                    "cpu_pct": 12.0,
                    "tools": {"docker": True},
                },
            ),
            NodeSnapshot(
                node=cfg.nodes[3],
                online=True,
                health={
                    "overheated": False,
                    "temp_c": 29.0,
                    "mem_available_mb": 3500,
                    "ram_reserved_mb": 0,
                    "cpu_pct": 5.0,
                    "os_env": "debian-chroot",
                },
            ),
        ]
        profile = validate_profile(
            {
                "name": "mc-test",
                "type": "app",
                "preferred_tiers": [3, 2],
                "min_ram_mb": 1536,
                "adapters": {
                    "tier3_docker": {"image": "itzg/minecraft-server:latest"},
                    "tier2_debian": {"start_cmd": "java -jar paper.jar"},
                },
            }
        )
        chosen, adapter, reason = select_node_for_app(profile, snaps, cfg)
        self.assertEqual(chosen.node.id, "n_cool_t3")
        self.assertEqual(adapter, "tier3_docker")
        self.assertIn("Tier 3", reason)

        # Explicitly requesting tier 2 selects n_cool_t2
        chosen2, adapter2, _ = select_node_for_app(profile, snaps, cfg, target_tier=2)
        self.assertEqual(chosen2.node.id, "n_cool_t2")
        self.assertEqual(adapter2, "tier2_debian")

    def test_linux_phone_without_the_debian_folder_starts_programs_directly(self) -> None:
        cfg = ClusterConfig(cluster_name="t", auth_token="t" * 32, nodes=[NodeConfig(id="pmos", role="worker", host="127.0.0.1", tier=2)])
        profile = validate_profile({
            "name": "echo", "type": "app", "preferred_tiers": [1, 2, 3],
            "adapters": {"tier1_termux": {"start_cmd": "python3 echo.py"},
                         "tier2_debian": {"start_cmd": "python3 /srv/echo.py"}},
        })

        def adapter_for(**health: object) -> str:
            snap = NodeSnapshot(node=cfg.nodes[0], online=True, health={"mem_available_mb": 3000, "tier": 2, **health})
            return select_node_for_app(profile, [snap], cfg)[1]

        self.assertEqual(adapter_for(os_env="alpine-3.22.8", chroot_installed=False), "tier1_termux")
        self.assertEqual(adapter_for(os_env="debian-13", chroot_installed=True), "tier2_debian")
        self.assertEqual(adapter_for(os_env="termux", chroot_installed=False), "tier2_debian")
        self.assertEqual(adapter_for(os_env="debian-13"), "tier2_debian")

    def test_chroot_command_escaping_and_script_requires_parsing(self) -> None:
        self.assertEqual(validate_chroot_path("/data/local/linux/debian13"), "/data/local/linux/debian13")
        for bad in ("relative/path", "/data/../etc", "/data/bad;rm", "/data/bad space"):
            with self.assertRaises(ValueError):
                validate_chroot_path(bad)

        cmd_str = build_chroot_shell_command("/data/local/linux/debian13", "echo 'hello; id'")
        self.assertIn("mountpoint -q", cmd_str)
        self.assertIn("R=/data/local/linux/debian13", cmd_str)
        self.assertIn('exec chroot "$R"', cmd_str)
        self.assertIn("hello; id", cmd_str)

        script = (
            "#!/usr/bin/env python3\n"
            "# pc-requires: pip:requests apt:jq pkg:curl\n"
            "print('ok')\n"
        )
        reqs = parse_script_requires(script)
        self.assertEqual(reqs["pip"], ["requests"])
        self.assertEqual(reqs["apt"], ["jq"])
        self.assertEqual(reqs["pkg"], ["curl"])
        with self.assertRaises(ValueError):
            parse_script_requires("# pc-requires: pip:bad;evil\nprint(1)\n")

    def test_worker_supervisor_lifecycle_logs_and_thermal_autopause(self) -> None:
        token = "worker-sup-test-token-1234567890"
        with tempfile.TemporaryDirectory() as td:
            sup_dir = Path(td) / "sup"
            state = WorkerState(
                node_id="node1",
                role="worker",
                auth_token=token,
                safety=SafetyConfig(max_temp_c=40.0, resume_temp_c=37.0, pause_running_at_c=44.0),
                max_concurrency=2,
                workdir=Path(td),
                supervisor_dir=sup_dir,
                load_persisted_supervisor=True,
            )
            srv = WorkerHTTPServer(("127.0.0.1", 0), state)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                # Auth guard check on new worker endpoints
                code_unauth, _ = _http_req(f"{base}/services")
                self.assertEqual(code_unauth, 401)

                # Deploy a real lightweight supervised process (thermal_pausable=True)
                deploy_body = {
                    "name": "heavy-worker",
                    "adapter": "tier1_termux",
                    "persistent_dir": "heavy-worker",
                    "min_ram_mb": 256,
                    "thermal_pausable": True,
                    "autostart": True,
                    "ports": [{"internal": 9901, "expose": 9901, "proto": "tcp"}],
                    "adapters": {
                        "tier1_termux": {
                            "start_cmd": f"{sys.executable} -u -c \"import time; print('BOOT_OK', flush=True); time.sleep(60)\"",
                        }
                    },
                }
                raw_dep = json.dumps(deploy_body).encode("utf-8")
                hdrs_dep = build_signed_auth_headers(token, method="POST", path="/services/deploy", body=raw_dep)
                code, res = _http_req(f"{base}/services/deploy", method="POST", body=raw_dep, headers=hdrs_dep)
                self.assertEqual(code, 200, res)
                self.assertTrue(res.get("deployed"))

                # Deploy a second manually-stopped service to verify thermal resume leaves manual stops alone
                deploy_body2 = {
                    "name": "manual-svc",
                    "adapter": "tier1_termux",
                    "persistent_dir": "manual-svc",
                    "min_ram_mb": 64,
                    "thermal_pausable": True,
                    "adapters": {
                        "tier1_termux": {
                            "start_cmd": f"{sys.executable} -u -c \"import time; print('SVC2', flush=True); time.sleep(60)\"",
                        }
                    },
                }
                raw_dep2 = json.dumps(deploy_body2).encode("utf-8")
                hdrs_dep2 = build_signed_auth_headers(token, method="POST", path="/services/deploy", body=raw_dep2)
                code2, _ = _http_req(f"{base}/services/deploy", method="POST", body=raw_dep2, headers=hdrs_dep2)
                self.assertEqual(code2, 200)

                stop_raw = json.dumps({"action": "stop"}).encode("utf-8")
                code_st, res_st = _http_req(
                    f"{base}/services/manual-svc/action",
                    method="POST",
                    body=stop_raw,
                    headers=build_signed_auth_headers(token, method="POST", path="/services/manual-svc/action", body=stop_raw),
                )
                self.assertEqual(code_st, 200, res_st)
                self.assertEqual(res_st["service"]["status"], "stopped")

                def boot_logged() -> bool:
                    code_l, res_l = _http_req(
                        f"{base}/services/heavy-worker/logs?tail=50",
                        headers=build_signed_auth_headers(token, method="GET", path="/services/heavy-worker/logs"),
                    )
                    self.assertEqual(code_l, 200, res_l)
                    return "BOOT_OK" in res_l.get("logs", "")

                wait_until(boot_logged, "BOOT_OK in the log")

                # Verify GET /health reports managed_services_count & ram_reserved_mb
                code_h, res_h = _http_req(
                    f"{base}/health",
                    headers=build_signed_auth_headers(token, method="GET", path="/health"),
                )
                self.assertEqual(code_h, 200)
                self.assertEqual(res_h["managed_services_count"], 2)
                self.assertEqual(res_h["ram_reserved_mb"], 256)

                # Live thermal config update via POST /config/thermal + invalid hysteresis rejection
                bad_th = json.dumps({"block_temp_c": 40.0, "resume_temp_c": 40.0, "pause_running_at_c": 45.0}).encode("utf-8")
                code_bth, _ = _http_req(
                    f"{base}/config/thermal",
                    method="POST",
                    body=bad_th,
                    headers=build_signed_auth_headers(token, method="POST", path="/config/thermal", body=bad_th),
                )
                self.assertEqual(code_bth, 400)

                good_th = json.dumps({"block_temp_c": 82.0, "resume_temp_c": 78.0, "pause_running_at_c": 88.0}).encode("utf-8")
                code_gth, res_gth = _http_req(
                    f"{base}/config/thermal",
                    method="POST",
                    body=good_th,
                    headers=build_signed_auth_headers(token, method="POST", path="/config/thermal", body=good_th),
                )
                self.assertEqual(code_gth, 200, res_gth)
                self.assertEqual(res_gth["thermal"]["pause_running_at_c"], 88.0)
                self.assertTrue((sup_dir / "thermal.json").is_file())

                # Simulate overheat >= 88.0C -> heavy-worker becomes thermal_paused
                paused_res = state.supervisor.check_thermal_once(90.0)
                self.assertEqual(paused_res["paused"], ["heavy-worker"])
                svcs_after_hot = {s["name"]: s for s in state.supervisor.list_services()}
                self.assertEqual(svcs_after_hot["heavy-worker"]["status"], "thermal_paused")
                self.assertEqual(svcs_after_hot["manual-svc"]["status"], "stopped")

                # Simulate cooldown <= 78.0C -> heavy-worker auto-resumes, manual-svc stays stopped!
                resumed_res = state.supervisor.check_thermal_once(75.0)
                self.assertEqual(resumed_res["resumed"], ["heavy-worker"])
                svcs_after_cool = {s["name"]: s for s in state.supervisor.list_services()}
                self.assertEqual(svcs_after_cool["heavy-worker"]["status"], "running")
                self.assertEqual(svcs_after_cool["manual-svc"]["status"], "stopped")

                # Remove both services cleanly
                for sname in ("heavy-worker", "manual-svc"):
                    rm_raw = json.dumps({"action": "remove", "purge_data": True}).encode("utf-8")
                    code_rm, res_rm = _http_req(
                        f"{base}/services/{sname}/action",
                        method="POST",
                        body=rm_raw,
                        headers=build_signed_auth_headers(token, method="POST", path=f"/services/{sname}/action", body=rm_raw),
                    )
                    self.assertEqual(code_rm, 200, res_rm)

                # Verify thermal persistence loads on a fresh worker/supervisor instance
                state2 = WorkerState(
                    node_id="node1",
                    role="worker",
                    auth_token=token,
                    safety=SafetyConfig(),
                    workdir=Path(td),
                    supervisor_dir=sup_dir,
                    load_persisted_supervisor=True,
                )
                self.assertEqual(state2.safety.pause_running_at_c, 88.0)
                self.assertEqual(state2.safety.max_temp_c, 82.0)
            finally:
                state.supervisor.stop()
                srv.shutdown()
                srv.server_close()

    def test_master_ingress_tcp_udp_real_relay_ssrf_and_dos_caps(self) -> None:
        tcp_srv = _TcpEchoServer()
        udp_srv = _UdpEchoServer()
        try:
            cfg = ClusterConfig(
                cluster_name="ing-test",
                auth_token="ing-tok-1234567890",
                nodes=[NodeConfig(id="node1", host="127.0.0.1", role="worker")],
            )
            ctrl = MasterController(cfg)
            mgr = IngressManager(ctrl, extra_reserved_ports={18080})
            try:
                # Reserved port guard
                for res_port in (8080, 8765, 8766, 8888, 18080):
                    with self.assertRaises(ValueError):
                        mgr.expose(IngressRouteConfig(listen_port=res_port, target_node="node1", target_port=tcp_srv.port))

                # SSRF guard: unregistered node rejected
                with self.assertRaises(KeyError):
                    mgr.expose(IngressRouteConfig(listen_port=29111, target_node="unknown_node", target_port=80))

                # SSRF guard: cloud metadata IP rejected even if put in node config
                cfg_meta = ClusterConfig(
                    cluster_name="meta",
                    auth_token="tok-1234567890",
                    nodes=[NodeConfig(id="evil", host="169.254.169.254", role="worker")],
                )
                mgr_meta = IngressManager(MasterController(cfg_meta))
                with self.assertRaises(ValueError):
                    mgr_meta.expose(IngressRouteConfig(listen_port=29112, target_node="evil", target_port=80))

                # Pick two free ports for real TCP & UDP ingress binding
                tcp_listen_port, udp_listen_port = free_port(), free_port()

                # Real TCP Ingress end-to-end relay
                tcp_info = mgr.expose(
                    IngressRouteConfig(
                        listen_port=tcp_listen_port,
                        target_node="node1",
                        target_port=tcp_srv.port,
                        proto="tcp",
                        bind_host="127.0.0.1",
                        app_name="test-tcp",
                    )
                )
                self.assertTrue(tcp_info["running"])
                with socket.create_connection(("127.0.0.1", tcp_listen_port), timeout=20.0) as cli:
                    cli.sendall(b"hello-phonecluster")
                    reply = cli.recv(1024)
                self.assertEqual(reply, b"ECHO:hello-phonecluster")

                # Real UDP Ingress end-to-end relay + max_sessions=2 DoS cap check
                udp_info = mgr.expose(
                    IngressRouteConfig(
                        listen_port=udp_listen_port,
                        target_node="node1",
                        target_port=udp_srv.port,
                        proto="udp",
                        bind_host="127.0.0.1",
                        app_name="test-udp",
                        max_sessions=2,
                        idle_timeout_sec=30.0,
                    )
                )
                self.assertTrue(udp_info["running"])
                u1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u3 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    for u_sock, msg in ((u1, b"pkt1"), (u2, b"pkt2")):
                        u_sock.settimeout(20.0)
                        u_sock.sendto(msg, ("127.0.0.1", udp_listen_port))
                        resp, _ = u_sock.recvfrom(1024)
                        self.assertEqual(resp, b"UDPECHO:" + msg)
                    # 3rd distinct UDP session should be dropped due to max_sessions=2 cap!
                    u3.settimeout(0.35)
                    u3.sendto(b"pkt3-overflow", ("127.0.0.1", udp_listen_port))
                    with self.assertRaises(socket.timeout):
                        u3.recvfrom(1024)
                    wait_until(lambda: any(r["proto"] == "udp" and r["rejected_connections"] for r in mgr.list_routes()),
                               "the refused session")
                finally:
                    u1.close()
                    u2.close()
                    u3.close()

                routes = {r["proto"]: r for r in mgr.list_routes()}
                self.assertGreater(routes["tcp"]["bytes_out"], 0)
                self.assertGreater(routes["udp"]["bytes_out"], 0)
                self.assertGreaterEqual(routes["udp"]["rejected_connections"], 1)

                # Unexpose cleanly
                self.assertTrue(mgr.unexpose(tcp_listen_port, proto="tcp"))
                self.assertTrue(mgr.unexpose(udp_listen_port, proto="udp"))
                self.assertEqual(mgr.list_routes(), [])
            finally:
                mgr.stop_all()
        finally:
            tcp_srv.close()
            udp_srv.close()

    @mock.patch("phonecluster.telemetry.detect_has_battery", new=lambda *_a, **_k: True)  # a phone, also on battery-less CI runners
    def test_dashboard_apps_ingress_thermal_presets_and_pass15_security(self) -> None:
        token = "dash-apps-secret-token-1234567890"
        tcp_srv = _TcpEchoServer()
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            sup_dir = td_path / "worker_sup"
            custom_apps_dir = td_path / "custom_apps"

            # Start real local Worker (high thermal ceiling so host laptop CPU temp never blocks smoke deploy)
            w_state = WorkerState(
                node_id="node1",
                role="worker",
                auth_token=token,
                safety=SafetyConfig(max_temp_c=85.0, resume_temp_c=80.0, pause_running_at_c=90.0),
                max_concurrency=2,
                workdir=td_path,
                supervisor_dir=sup_dir,
                load_persisted_supervisor=True,
            )
            w_srv = WorkerHTTPServer(("127.0.0.1", 0), w_state)
            w_port = w_srv.server_address[1]
            threading.Thread(target=w_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

            cfg_path = td_path / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="dash-test",
                auth_token=token,
                safety=SafetyConfig(max_temp_c=85.0, resume_temp_c=80.0, pause_running_at_c=90.0),
                nodes=[
                    NodeConfig(
                        id="node1",
                        host="127.0.0.1",
                        role="master",
                        tier=1,
                        worker_port=w_port,
                        auth_token=token,
                    )
                ],
            )
            save_config(cfg, cfg_path)
            ctrl = MasterController(cfg)
            ctrl.apps.catalog = AppCatalog(apps_dir=REPO_ROOT / "apps", custom_dir=custom_apps_dir)

            d_srv = DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl,
                config_path=cfg_path,
                enable_pairing_beacon=False,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=True,
            )
            d_port = d_srv.server_address[1]
            threading.Thread(target=d_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

            try:
                base = f"http://127.0.0.1:{d_port}"
                auth_hdrs = build_auth_headers(token)

                # 1. Pass 15 Auth & CSRF guards on all new Dashboard routes
                for ep in ("/api/apps/catalog", "/api/apps/deployed", "/api/ingress", "/api/thermal", "/api/gateway/presets"):
                    c_unauth, _ = _http_req(f"{base}{ep}")
                    self.assertEqual(c_unauth, 401, f"Expected 401 on {ep}")

                for post_ep in ("/api/apps/deploy", "/api/apps/import", "/api/ingress/expose", "/api/thermal", "/api/gateway/presets"):
                    c_csrf, _ = _http_req(
                        f"{base}{post_ep}",
                        method="POST",
                        body={},
                        headers={**auth_hdrs, "Origin": "https://evil.example"},
                    )
                    self.assertEqual(c_csrf, 403, f"Expected 403 CSRF block on {post_ep}")

                # 2. 64 KB body cap on /api/apps/import -> 413 Payload Too Large
                huge_body = b'{"profile": {"name": "' + (b"a" * (MAX_PROFILE_BYTES + 1024)) + b'"}}'
                c_413, _ = _http_req(
                    f"{base}/api/apps/import",
                    method="POST",
                    body=huge_body,
                    headers={**auth_hdrs, "Content-Type": "application/json"},
                )
                self.assertEqual(c_413, 413)

                # 3. 2-Step Custom Profile Import -> Deploy -> Deployed -> Logs -> Remove -> Delete Profile
                custom_prof = {
                    "name": "smoke-daemon",
                    "type": "app",
                    "description": "Smoke test daemon",
                    "preferred_tiers": [1],
                    "min_ram_mb": 32,
                    "adapters": {
                        "tier1_termux": {
                            "start_cmd": f"{sys.executable} -u -c \"import time; print('SMOKE_READY', flush=True); time.sleep(60)\"",
                        }
                    },
                }
                c_rev, r_rev = _http_req(
                    f"{base}/api/apps/import",
                    method="POST",
                    body={"profile": custom_prof, "dry_run": True},
                    headers=auth_hdrs,
                )
                self.assertEqual(c_rev, 200, r_rev)
                self.assertTrue(r_rev["valid"])
                self.assertFalse(r_rev["saved"])

                c_sav, r_sav = _http_req(
                    f"{base}/api/apps/import",
                    method="POST",
                    body={"profile": custom_prof, "dry_run": False},
                    headers=auth_hdrs,
                )
                self.assertEqual(c_sav, 200, r_sav)
                self.assertTrue(r_sav["saved"])

                c_dep, r_dep = _http_req(
                    f"{base}/api/apps/deploy",
                    method="POST",
                    body={"name": "smoke-daemon", "node_id": "node1", "expose": False},
                    headers=auth_hdrs,
                )
                self.assertEqual(c_dep, 200, r_dep)
                self.assertTrue(r_dep["ok"])

                c_ps, r_ps = _http_req(f"{base}/api/apps/deployed", headers=auth_hdrs)
                self.assertEqual(c_ps, 200)
                self.assertTrue(any(s["name"] == "smoke-daemon" for s in r_ps["services"]))

                def ready_logged() -> bool:
                    c_lg, r_lg = _http_req(f"{base}/api/apps/logs?name=smoke-daemon&node_id=node1&tail=50", headers=auth_hdrs)
                    self.assertEqual(c_lg, 200, r_lg)
                    return "SMOKE_READY" in r_lg["logs"]

                wait_until(ready_logged, "SMOKE_READY in the log")

                c_rm, r_rm = _http_req(
                    f"{base}/api/apps/action",
                    method="POST",
                    body={"name": "smoke-daemon", "node_id": "node1", "action": "remove", "purge_data": True},
                    headers=auth_hdrs,
                )
                self.assertEqual(c_rm, 200, r_rm)

                c_dp, r_dp = _http_req(
                    f"{base}/api/apps/profile/delete",
                    method="POST",
                    body={"name": "smoke-daemon"},
                    headers=auth_hdrs,
                )
                self.assertEqual(c_dp, 200, r_dp)
                self.assertTrue(r_dp["deleted"])

                # 4. Dynamic Ingress API + real TCP relay through Dashboard server
                ing_port = free_port()

                c_ex, r_ex = _http_req(
                    f"{base}/api/ingress/expose",
                    method="POST",
                    body={
                        "listen_port": ing_port,
                        "target_node": "node1",
                        "target_port": tcp_srv.port,
                        "proto": "tcp",
                        "bind_host": "127.0.0.1",
                        "app_name": "echo-api",
                    },
                    headers=auth_hdrs,
                )
                self.assertEqual(c_ex, 200, r_ex)
                with socket.create_connection(("127.0.0.1", ing_port), timeout=20.0) as cli:
                    cli.sendall(b"via-dashboard")
                    self.assertEqual(cli.recv(1024), b"ECHO:via-dashboard")

                c_un, r_un = _http_req(
                    f"{base}/api/ingress/unexpose",
                    method="POST",
                    body={"listen_port": ing_port, "proto": "tcp"},
                    headers=auth_hdrs,
                )
                self.assertEqual(c_un, 200, r_un)

                # 5. Thermal API: cluster + per-node override + Li-Po warning + live sync to worker
                c_th, r_th = _http_req(
                    f"{base}/api/thermal",
                    method="POST",
                    body={"node_id": "node1", "block_temp_c": 46.0, "resume_temp_c": 41.0, "pause_running_at_c": 51.0},
                    headers=auth_hdrs,
                )
                self.assertEqual(c_th, 200, r_th)
                self.assertIn("Li-Po", r_th["warning"])
                self.assertEqual(r_th["pushed"]["ok_count"], 1)
                self.assertEqual(w_state.safety.pause_running_at_c, 51.0)

                c_th_clr, r_th_clr = _http_req(
                    f"{base}/api/thermal",
                    method="POST",
                    body={"node_id": "node1", "clear_override": True},
                    headers=auth_hdrs,
                )
                self.assertEqual(c_th_clr, 200, r_th_clr)
                self.assertEqual(w_state.safety.pause_running_at_c, 90.0)

                # 6. Tab 5 Gateway Presets API
                c_gp, r_gp = _http_req(f"{base}/api/gateway/presets", headers=auth_hdrs)
                self.assertEqual(c_gp, 200)
                self.assertIn("minecraft_paper", r_gp["presets"])

                c_gpa, r_gpa = _http_req(
                    f"{base}/api/gateway/presets",
                    method="POST",
                    body={"preset": "minecraft_paper", "action": "add"},
                    headers=auth_hdrs,
                )
                self.assertEqual(c_gpa, 200, r_gpa)
                self.assertIn("api.papermc.io", r_gpa["allowed_domains"])

                c_gpr, r_gpr = _http_req(
                    f"{base}/api/gateway/presets",
                    method="POST",
                    body={"preset": "minecraft_paper", "action": "remove"},
                    headers=auth_hdrs,
                )
                self.assertEqual(c_gpr, 200, r_gpr)
                self.assertNotIn("api.papermc.io", r_gpr["allowed_domains"])

                # 7. Dashboard UI checks (Tab 7, safe textContent log viewer, thermal pause input)
                self.assertIn('id="tab-apps"', DASHBOARD_HTML)
                self.assertIn('id="panel-apps"', DASHBOARD_HTML)
                self.assertIn('id="set-pause-temp"', DASHBOARD_HTML)
                self.assertIn('id="thermal-nodes-table"', DASHBOARD_HTML)
                self.assertIn("viewer.textContent = d.logs", DASHBOARD_HTML)
            finally:
                d_srv.shutdown()
                d_srv.server_close()
                w_state.supervisor.stop()
                w_srv.shutdown()
                w_srv.server_close()
                tcp_srv.close()

    def test_cli_apps_ingress_thermal_map_resume_and_boot_hook(self) -> None:
        token = "cli-test-secret-token-1234567890"
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            w_state = WorkerState(
                node_id="node1",
                role="worker",
                auth_token=token,
                safety=SafetyConfig(max_temp_c=85.0, resume_temp_c=80.0, pause_running_at_c=90.0),
                max_concurrency=2,
                workdir=td_path,
                supervisor_dir=td_path / "sup",
            )
            w_srv = WorkerHTTPServer(("127.0.0.1", 0), w_state)
            w_port = w_srv.server_address[1]
            threading.Thread(target=w_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

            cfg_path = td_path / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="cli-test",
                auth_token=token,
                nodes=[NodeConfig(id="node1", host="127.0.0.1", role="master", worker_port=w_port, auth_token=token)],
            )
            save_config(cfg, cfg_path)

            try:
                def _run_cli(argv: list[str]) -> tuple[int, str, str]:
                    out_buf = io.StringIO()
                    err_buf = io.StringIO()
                    with redirect_stdout(out_buf), redirect_stderr(err_buf):
                        rc = cli_main(["--config", str(cfg_path)] + argv)
                    return rc, out_buf.getvalue(), err_buf.getvalue()

                # pc apps list --json
                rc, out, _ = _run_cli(["apps", "list", "--json"])
                self.assertEqual(rc, 0)
                self.assertIn("minecraft-paper", out)

                # pc expose / ingress list / unexpose
                rc, out, err = _run_cli(["expose", "25565", "node1:25565", "--proto", "tcp", "--json"])
                self.assertEqual(rc, 0, err)
                rc, out, _ = _run_cli(["ingress", "list", "--json"])
                self.assertEqual(rc, 0)
                self.assertIn("25565", out)
                # Reserved port must fail
                rc_bad, _, _ = _run_cli(["expose", "8080", "node1:25565"])
                self.assertEqual(rc_bad, 2)
                rc, _, _ = _run_cli(["unexpose", "25565", "--proto", "tcp", "--json"])
                self.assertEqual(rc, 0)

                # pc thermal set & status
                rc, out, err = _run_cli(
                    ["thermal", "set", "--block", "43", "--resume", "39", "--pause-running", "47", "--no-push", "--json"]
                )
                self.assertEqual(rc, 0, err)
                reloaded = load_config(cfg_path)
                self.assertEqual(reloaded.safety.max_temp_c, 43.0)
                self.assertEqual(reloaded.safety.pause_running_at_c, 47.0)

                # pc map --resume skips already-succeeded index 0 and runs remaining indices 1 and 2
                jobs_file = td_path / "jobs.txt"
                jobs_file.write_text("echo TASK_ZERO\necho TASK_ONE\necho TASK_TWO\n", encoding="utf-8")
                out_jsonl = td_path / "results.jsonl"
                # Pre-seed index 0 as already succeeded, index 1 as previously failed
                out_jsonl.write_text(
                    json.dumps({"index": 0, "ok": True, "returncode": 0, "stdout": "PREV_ZERO\n"}) + "\n"
                    + json.dumps({"index": 1, "ok": False, "returncode": 1, "error": "prev fail"}) + "\n",
                    encoding="utf-8",
                )
                rc, out, err = _run_cli(
                    ["map", "--jobs-file", str(jobs_file), "--output-jsonl", str(out_jsonl), "--resume", "--quiet"]
                )
                self.assertEqual(rc, 0, err)
                lines = [json.loads(ln) for ln in out_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
                # Expect 2 pre-seeded lines + 2 newly executed lines (indices 1 and 2; index 0 skipped!)
                self.assertEqual(len(lines), 4)
                new_indices = {rec["index"] for rec in lines[2:]}
                self.assertEqual(new_indices, {1, 2})
                new_stdouts = "".join(rec.get("stdout", "") for rec in lines[2:])
                self.assertNotIn("TASK_ZERO", new_stdouts)
                self.assertIn("TASK_ONE", new_stdouts)
                self.assertIn("TASK_TWO", new_stdouts)

                # scripts/install_tier2_boot_hook.sh --dry-run
                hook_sh = REPO_ROOT / "scripts" / "install_tier2_boot_hook.sh"
                proc = subprocess.run(
                    ["bash", str(hook_sh), "--node-id", "node2", "--dry-run"],
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("install_tier2_boot_hook.sh", proc.stdout)
                self.assertIn("--node-id 'node2'", proc.stdout)
            finally:
                w_state.supervisor.stop()
                w_srv.shutdown()
                w_srv.server_close()

    def test_stack_deploy_exec_chroot_requires_and_415(self) -> None:
        token = "stack-chroot-test-token-1234567890"
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            w_state = WorkerState(
                node_id="node1",
                role="worker",
                auth_token=token,
                safety=SafetyConfig(max_temp_c=85.0, resume_temp_c=80.0, pause_running_at_c=90.0),
                max_concurrency=2,
                workdir=td_path,
                supervisor_dir=td_path / "sup",
            )
            w_srv = WorkerHTTPServer(("127.0.0.1", 0), w_state)
            w_port = w_srv.server_address[1]
            threading.Thread(target=w_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

            cfg = ClusterConfig(
                cluster_name="stack-test",
                auth_token=token,
                safety=SafetyConfig(max_temp_c=85.0, resume_temp_c=80.0, pause_running_at_c=90.0),
                nodes=[NodeConfig(id="node1", host="127.0.0.1", role="master", tier=1, worker_port=w_port, auth_token=token)],
            )
            ctrl = MasterController(cfg)
            custom_dir = td_path / "custom"
            ctrl.apps.catalog = AppCatalog(apps_dir=REPO_ROOT / "apps", custom_dir=custom_dir)

            d_srv = DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl,
                enable_pairing_beacon=False,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
            )
            d_port = d_srv.server_address[1]
            threading.Thread(target=d_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

            try:
                # 1. Invalid chroot_path rejected cleanly by worker POST /exec
                w_base = f"http://127.0.0.1:{w_port}"
                bad_exec = json.dumps({"command": "id", "chroot": True, "chroot_path": "../escape"}).encode("utf-8")
                code_ce, res_ce = _http_req(
                    f"{w_base}/exec",
                    method="POST",
                    body=bad_exec,
                    headers=build_signed_auth_headers(token, method="POST", path="/exec", body=bad_exec),
                )
                self.assertEqual(code_ce, 400, res_ce)

                # 2. Inline script with `# pc-requires:` invokes bootstrap_script_requires & uses returned venv python
                with mock.patch(
                    "phonecluster.worker.bootstrap_script_requires",
                    return_value=(sys.executable, ["pip:requests"]),
                ) as m_boot:
                    req_script = "#!/usr/bin/env python3\n# pc-requires: pip:requests\nprint('PC_REQUIRES_OK')\n"
                    exec_body = json.dumps({
                        "script_content": req_script,
                        "script_name": "req_demo.py",
                        "interpreter": "python3",
                    }).encode("utf-8")
                    code_re, res_re = _http_req(
                        f"{w_base}/exec",
                        method="POST",
                        body=exec_body,
                        headers=build_signed_auth_headers(token, method="POST", path="/exec", body=exec_body),
                    )
                self.assertEqual(code_re, 200, res_re)
                self.assertEqual(res_re["returncode"], 0)
                self.assertIn("PC_REQUIRES_OK", res_re["stdout"])
                m_boot.assert_called_once()

                # 3. Ordered stack deployment deploys member services sequentially
                for sname in ("stack-a", "stack-b"):
                    ctrl.apps.catalog.import_profile(
                        {
                            "name": sname,
                            "type": "app",
                            "preferred_tiers": [1],
                            "min_ram_mb": 16,
                            "adapters": {
                                "tier1_termux": {
                                    "start_cmd": f"{sys.executable} -u -c \"import time; print('{sname}', flush=True); time.sleep(60)\""
                                }
                            },
                        },
                        dry_run=False,
                    )
                ctrl.apps.catalog.import_profile(
                    {
                        "name": "mini-stack",
                        "type": "stack",
                        "services": [{"app": "stack-a"}, {"app": "stack-b"}],
                    },
                    dry_run=False,
                )
                stack_res = ctrl.apps.deploy("mini-stack", expose=False)
                self.assertTrue(stack_res["ok"], stack_res)
                self.assertEqual([s["name"] for s in stack_res["services"]], ["stack-a", "stack-b"])
                for sname in ("stack-a", "stack-b"):
                    ctrl.apps.service_action(sname, "remove", node_id="node1", purge_data=True)

                # 4. Non-JSON Content-Type on /api/apps/import -> 415 Unsupported Media Type
                c_415, _ = _http_req(
                    f"http://127.0.0.1:{d_port}/api/apps/import",
                    method="POST",
                    body=b'{"profile":{}}',
                    headers={**build_auth_headers(token), "Content-Type": "text/plain"},
                )
                self.assertEqual(c_415, 415)
            finally:
                d_srv.shutdown()
                d_srv.server_close()
                w_state.supervisor.stop()
                w_srv.shutdown()
                w_srv.server_close()


if __name__ == "__main__":
    unittest.main()
