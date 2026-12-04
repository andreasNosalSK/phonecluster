"""Regression tests: every remaining network-facing app requires a login or token by default.

Covers the bundled Python services' write APIs (air-quality hub incl. its TCP port, print-farm
watcher, CAN lab, vibration analyzer) and their callers (SDS011 bridge, watcher -> hub, usage
templates, pipelines), job-env tokens, the Docker `entrypoint` option, and the go2rtc / Syncthing
launchers plus the hardened third-party profiles.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from phonecluster.apps import validate_profile
from phonecluster.appsecrets import BUNDLED_APP_TOKEN_LABELS, derive_app_secret
from phonecluster.config import ClusterConfig, NodeConfig
from phonecluster.dashboard import DASHBOARD_HTML
from phonecluster.master import JobSpec, MasterController
from phonecluster.supervisor import ManagedService, ServiceSupervisor, validate_docker_adapter

REPO_ROOT = Path(__file__).resolve().parent.parent
APPS_DIR = REPO_ROOT / "apps"
EDGE_DIR = REPO_ROOT / "scripts" / "apps"
EXAMPLES = REPO_ROOT / "examples" / "pipelines"
KEY = "s" * 64
TOKEN = "service-auth-master-token-0123456789"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _serve(handler_cls) -> tuple[ThreadingHTTPServer, int]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return srv, srv.server_address[1]


def _call(port: int, method: str, path: str, body: dict | None = None, token: str | None = None) -> int:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        exc.close()
        return exc.code


class _ServiceCase(unittest.TestCase):
    def assert_write_gate(self, make_handler, obj, method: str, path: str, body: dict | None) -> None:
        srv, port = _serve(make_handler(obj, api_token="svc-token"))
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.assertEqual(_call(port, method, path, body), 401)
        self.assertEqual(_call(port, method, path, body, token="wrong"), 401)
        self.assertEqual(_call(port, method, path, body, token="svc-token"), 200)
        closed, closed_port = _serve(make_handler(obj, api_token=""))
        self.addCleanup(closed.server_close)
        self.addCleanup(closed.shutdown)
        self.assertEqual(_call(closed_port, method, path, body, token="anything"), 403)


class TestBundledServiceWriteAuth(_ServiceCase):
    def test_air_quality_hub_http_writes_need_the_token(self) -> None:
        mod = _load("aq_hub_auth", EDGE_DIR / "air_quality_hub.py")
        with tempfile.TemporaryDirectory() as td:
            hub = mod.AirQualityHub(Path(td) / "air.db", logging_enabled=False, http_dispatch_fn=lambda *a: (200, "{}"))
            self.addCleanup(hub.close)
            self.assert_write_gate(mod.make_handler, hub, "POST", "/api/occupancy", {"occupancy": "empty"})
            self.assert_write_gate(mod.make_handler, hub, "DELETE", "/api/override", None)
            srv, port = _serve(mod.make_handler(hub, api_token="svc-token"))
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            self.assertEqual(_call(port, "GET", "/api/status"), 200)
            self.assertEqual(_call(port, "POST", "/api/devices/x/sanitizer", {"action": "start"}), 401)

    def test_air_quality_hub_tcp_write_commands_need_auth(self) -> None:
        mod = _load("aq_hub_tcp_auth", EDGE_DIR / "air_quality_hub.py")
        with tempfile.TemporaryDirectory() as td:
            hub = mod.AirQualityHub(Path(td) / "air.db", logging_enabled=False, http_dispatch_fn=lambda *a: (200, "{}"))
            self.addCleanup(hub.close)
            for token, script, expect in (
                ("tcp-token", b"STATUS\nOVERRIDE 70 5\nAUTH nope\nOCCUPANCY empty\nAUTH tcp-token\nOVERRIDE 70 5\n", "ok"),
                ("", b"OVERRIDE 70 5\nAUTH tcp-token\nINGEST {}\n", "disabled"),
            ):
                srv = mod.AirQualityTcpServer(hub, "127.0.0.1", 0, api_token=token)
                srv.start()
                self.addCleanup(srv.stop)
                with socket.create_connection(("127.0.0.1", srv.bound_port), timeout=5.0) as conn:
                    conn.sendall(script)
                    conn.settimeout(3.0)
                    raw = b""
                    while raw.count(b"\n") < script.count(b"\n"):
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        raw += chunk
                replies = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
                if expect == "ok":
                    self.assertIn("severity", replies[0])
                    self.assertIn("unauthorized", replies[1]["error"])
                    self.assertEqual(replies[2], {"error": "unauthorized"})
                    self.assertIn("unauthorized", replies[3]["error"])
                    self.assertEqual(replies[4], {"auth": "ok"})
                    self.assertEqual(replies[5]["target_pct"], 70)
                else:
                    self.assertIn("disabled", replies[0]["error"])
                    self.assertEqual(replies[1], {"error": "unauthorized"})
                    self.assertIn("disabled", replies[2]["error"])

    def test_printfarm_watcher_writes_need_the_token(self) -> None:
        mod = _load("watcher_auth", EDGE_DIR / "printfarm_fleet_ai.py")
        with tempfile.TemporaryDirectory() as td:
            watcher = mod.PrintFarmFleetAI(data_dir=Path(td))
            self.assert_write_gate(mod.make_handler, watcher, "POST", "/api/materials/usage", {"grams": 1})

    def test_canbus_and_vibration_writes_need_the_token(self) -> None:
        can = _load("can_auth", EDGE_DIR / "canbus_analyzer.py")
        self.assert_write_gate(
            can.make_handler, can.CanBusAnalyzer(), "POST", "/api/signals",
            {"id_hex": "123", "name": "Rpm", "start_bit": 0, "bit_len": 16, "scale": 0.25, "unit": "rpm"},
        )
        vib = _load("vib_auth", EDGE_DIR / "vibration_fft_service.py")
        self.assert_write_gate(
            vib.make_handler, vib.VibrationAnalyzerState(), "POST", "/api/ingest",
            {"sample_rate_hz": 512.0, "x": [0.0, 1.0, 0.0, -1.0] * 32},
        )


class TestCallersSendTokens(unittest.TestCase):
    def test_watcher_pushes_fleet_state_with_the_hub_token(self) -> None:
        mod = _load("watcher_hub_token", EDGE_DIR / "printfarm_fleet_ai.py")
        calls: list[dict] = []

        def _client(method, url, headers, body, timeout):
            calls.append(dict(headers))
            return 200, "{}"

        with tempfile.TemporaryDirectory() as td:
            watcher = mod.PrintFarmFleetAI(
                data_dir=Path(td),
                air_quality_hub_url="http://192.168.1.50:8182",
                air_quality_hub_token="hub-secret",
                http_client_fn=_client,
            )
            watcher._push_fleet_to_air_hub({})
        self.assertEqual(calls[-1].get("Authorization"), "Bearer hub-secret")

    def test_camera_url_credentials_become_basic_auth(self) -> None:
        mod = _load("watcher_basic_auth", EDGE_DIR / "printfarm_fleet_ai.py")
        url, header = mod.split_basic_auth("http://phonecluster:s3cr%40t@192.168.1.60:1984/api/frame.jpeg?src=p1")
        self.assertEqual(url, "http://192.168.1.60:1984/api/frame.jpeg?src=p1")
        self.assertEqual(header, "Basic cGhvbmVjbHVzdGVyOnMzY3JAdA==")
        self.assertEqual(mod.split_basic_auth("http://10.0.0.5/snap.jpg"), ("http://10.0.0.5/snap.jpg", ""))
        url6, _ = mod.split_basic_auth("http://u:p@[fd00::5]:1984/a")
        self.assertEqual(url6, "http://[fd00::5]:1984/a")

    def test_sds011_bridge_sends_the_hub_token(self) -> None:
        mod = _load("sds_hub_token", EDGE_DIR / "usb_pm_sds011_bridge.py")
        bridge = mod.Sds011Bridge(air_hub_url="http://192.168.1.50:8182", air_hub_token="hub-secret")
        seen: list[urllib.request.Request] = []

        class _Resp:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        with mock.patch.object(mod._DIRECT_HTTP_OPENER, "open", side_effect=lambda req, timeout=None: seen.append(req) or _Resp()):
            bridge.publish_reading(12.0, 20.0)
        self.assertEqual(seen[0].get_header("Authorization"), "Bearer hub-secret")


class TestTemplatesCallProtectedEndpoints(unittest.TestCase):
    """Run the pipeline examples and dashboard usage templates against live, token-protected services."""

    def setUp(self) -> None:
        can = _load("can_tpl", EDGE_DIR / "canbus_analyzer.py")
        vib = _load("vib_tpl", EDGE_DIR / "vibration_fft_service.py")
        self.can_srv, can_port = _serve(can.make_handler(can.CanBusAnalyzer(), api_token="can-tok"))
        self.vib_srv, vib_port = _serve(vib.make_handler(vib.VibrationAnalyzerState(), api_token="vib-tok"))
        for srv in (self.can_srv, self.vib_srv):
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        self.services = json.dumps({
            "canbus-automotive-lab": f"http://127.0.0.1:{can_port}",
            "vibration-fft-analyzer": f"http://127.0.0.1:{vib_port}",
        })

    def _run(self, command: str, with_tokens: bool) -> subprocess.CompletedProcess:
        env = {
            k: v for k, v in os.environ.items()
            if not k.startswith("PHONECLUSTER_") and k.lower() not in {"http_proxy", "https_proxy", "all_proxy"}
        }
        env.update(PHONECLUSTER_SERVICES=self.services, PHONECLUSTER_PREV_STDOUT="{}")
        if with_tokens:
            env["PHONECLUSTER_APP_TOKENS"] = json.dumps({"canbus-automotive-lab": "can-tok", "vibration-fft-analyzer": "vib-tok"})
        return subprocess.run(["sh", "-c", command], env=env, capture_output=True, text=True, timeout=30)

    def _commands(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for name, app in (("embedded_can_dsp_regression.json", "canbus-automotive-lab"),
                          ("mechatronics_vibration_and_plc.json", "vibration-fft-analyzer")):
            steps = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))["steps"]
            out[f"pipeline:{app}"] = next(s["command"] for s in steps if app in s["command"])
        for app in ("canbus-automotive-lab", "vibration-fft-analyzer"):
            line = next(ln for ln in DASHBOARD_HTML.splitlines() if "command: 'python3" in ln and app in ln)
            js = line.split("command: '", 1)[1].rsplit("',", 1)[0]
            out[f"dashboard:{app}"] = js.replace("\\'", "'")
        return out

    def test_templates_succeed_with_job_tokens_and_fail_without(self) -> None:
        for label, command in self._commands().items():
            with self.subTest(label):
                ok = self._run(command, with_tokens=True)
                self.assertEqual(ok.returncode, 0, ok.stderr[-400:])
                denied = self._run(command, with_tokens=False)
                self.assertNotEqual(denied.returncode, 0)
                self.assertIn("401", denied.stderr)


class TestJobEnvTokens(unittest.TestCase):
    def test_jobs_get_app_tokens_only_from_a_keyed_master_and_never_via_services_info(self) -> None:
        master = NodeConfig(id="node0", host="127.0.0.1", role="master")
        worker = NodeConfig(id="node1", host="192.0.2.41", role="worker", auth_token="w" * 40)
        ctrl = MasterController(ClusterConfig("svc", TOKEN, [master, worker], app_secret_key=KEY))
        env = ctrl._with_node_env(JobSpec(0, "j", command="true"), worker, {}, master_lan_host="").env
        tokens = json.loads(env["PHONECLUSTER_APP_TOKENS"])
        self.assertEqual(set(tokens), set(BUNDLED_APP_TOKEN_LABELS))
        self.assertEqual(tokens["air-quality-ai-guardian"], derive_app_secret(KEY, "air-quality-hub"))
        keyless = MasterController(ClusterConfig("svc", TOKEN, [master, worker]))
        self.assertNotIn("PHONECLUSTER_APP_TOKENS", keyless._with_node_env(JobSpec(0, "j", command="true"), worker, {}, master_lan_host="").env)
        with mock.patch.object(ctrl, "poll_health", return_value=[]):
            self.assertNotIn(tokens["air-quality-ai-guardian"], json.dumps(ctrl.get_services_info()))

    def test_profiles_and_job_tokens_use_the_same_labels(self) -> None:
        for app, label in BUNDLED_APP_TOKEN_LABELS.items():
            prof = json.loads((APPS_DIR / f"{app}.json").read_text(encoding="utf-8"))
            self.assertEqual(prof["env_defaults"]["APP_API_TOKEN"], f"{{{{secret:{label}}}}}", app)
        for client in ("printfarm-ai-watcher", "usb-pm-sds011-bridge"):
            prof = json.loads((APPS_DIR / f"{client}.json").read_text(encoding="utf-8"))
            self.assertEqual(prof["env_defaults"]["AIR_QUALITY_HUB_TOKEN"], "{{secret:air-quality-hub}}", client)


class TestDockerEntrypointOption(unittest.TestCase):
    def test_entrypoint_is_validated_and_passed_before_the_image(self) -> None:
        base = {"image": "syncthing/syncthing:latest"}
        self.assertEqual(validate_docker_adapter({**base, "entrypoint": "/bin/entrypoint.sh"})["entrypoint"], "/bin/entrypoint.sh")
        self.assertEqual(validate_docker_adapter({**base, "entrypoint": "sh"})["entrypoint"], "sh")
        self.assertNotIn("entrypoint", validate_docker_adapter(base))
        for bad in ("sh -c id", "/bin/../tmp/x", "/bin/$(id)", "-rf", "a;b"):
            with self.assertRaises(ValueError, msg=bad):
                validate_docker_adapter({**base, "entrypoint": bad})

        with tempfile.TemporaryDirectory() as td:
            calls: list[list[str]] = []

            def _fake_run(argv, **_kw):
                calls.append([str(a) for a in argv])
                return subprocess.CompletedProcess(argv, 0, stdout="cid\n", stderr="")

            sup = ServiceSupervisor(
                type("_WS", (), {"node_id": "node1"})(),
                state_dir=Path(td),
                docker_data_root=Path(td) / "docker-data",
                cmd_runner=_fake_run,
                load_persisted=False,
            )
            prof = validate_profile(json.loads((APPS_DIR / "syncthing.json").read_text(encoding="utf-8")))
            sup._services["syncthing"] = ManagedService(
                name="syncthing",
                adapter="tier3_docker",
                manifest={
                    **prof,
                    "_install_script_name": "syncthing_start.sh",
                    "_install_script_content": (EDGE_DIR / "syncthing_start.sh").read_text(encoding="utf-8"),
                },
                ports=prof["ports"],
                persistent_dir="syncthing",
                env={"SYNCTHING_GUI_PASSWORD": "x" * 32},
            )
            with mock.patch("phonecluster.supervisor.shutil.which", return_value="/usr/bin/docker"):
                ok, err = sup._start_docker_service("syncthing")
            self.assertTrue(ok, err)
            run = next(c for c in calls if "run" in c)
            image_at = run.index("syncthing/syncthing:latest")
            self.assertEqual(run[image_at - 2 : image_at], ["--entrypoint", "/bin/entrypoint.sh"])
            self.assertEqual(run[image_at + 1 :], ["/bin/sh", "/var/syncthing/config/syncthing_start.sh", "/var/syncthing/config"])
            staged = Path(td) / "docker-data" / "syncthing" / "config" / "syncthing_start.sh"
            self.assertTrue(staged.is_file())


class _LauncherCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="pc-launch-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()

    def fake(self, name: str, body: str) -> Path:
        exe = self.bin / name
        exe.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        exe.chmod(0o755)
        return exe

    def run_launcher(self, script: str, args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess:
        full = {k: v for k, v in os.environ.items() if not k.startswith(("GO2RTC_", "SYNCTHING_"))}
        full["PATH"] = f"{self.bin}:{full['PATH']}"
        full.update(env)
        return subprocess.run(["sh", str(EDGE_DIR / script), *args], env=full, capture_output=True, text=True, timeout=20)


class TestGo2rtcLauncher(_LauncherCase):
    def test_writes_api_and_rtsp_auth_after_the_user_config(self) -> None:
        self.fake("go2rtc", 'echo "ARGS $*"\n')
        conf = self.tmp / "conf"
        res = self.run_launcher("go2rtc_start.sh", [str(conf)], {"GO2RTC_PASSWORD": "a" * 32})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(f"ARGS -config {conf}/go2rtc.yaml -config {conf}/phonecluster-auth.yaml", res.stdout)
        auth = (conf / "phonecluster-auth.yaml").read_text(encoding="utf-8")
        self.assertIn('api:\n  username: "phonecluster"\n  password: "' + "a" * 32 + '"', auth)
        self.assertIn('rtsp:\n  username: "phonecluster"', auth)
        self.assertIn("allow_paths: [ffmpeg]", auth)
        self.assertEqual((conf / "phonecluster-auth.yaml").stat().st_mode & 0o077, 0)
        self.assertEqual((conf / "go2rtc.yaml").read_text(encoding="utf-8"), "streams: {}\n")

    def test_refuses_to_start_without_a_safe_password(self) -> None:
        self.fake("go2rtc", 'echo "STARTED"\n')
        for pw in ("", "{{secret:go2rtc-camera-hub}}", 'bad"quote', "has space"):
            res = self.run_launcher("go2rtc_start.sh", [str(self.tmp / "c")], {"GO2RTC_PASSWORD": pw})
            self.assertEqual(res.returncode, 1, pw)
            self.assertNotIn("STARTED", res.stdout)


class TestSyncthingLauncher(_LauncherCase):
    def test_sets_gui_login_via_stdin_then_serves(self) -> None:
        log = self.tmp / "calls.log"
        self.fake(
            "syncthing",
            f'if [ "$1" = generate ]; then echo "GEN $* STDIN=$(cat)" >> "{log}"; else echo "SERVE $*" >> "{log}"; fi\n',
        )
        home = self.tmp / "home"
        res = self.run_launcher("syncthing_start.sh", [str(home), "--gui-address=0.0.0.0:8384"], {"SYNCTHING_GUI_PASSWORD": "b" * 32})
        self.assertEqual(res.returncode, 0, res.stderr)
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(calls[0], f"GEN generate --home={home} --gui-user=phonecluster --gui-password=- STDIN={'b' * 32}")
        self.assertEqual(calls[1], f"SERVE serve --no-browser --home={home} --gui-address=0.0.0.0:8384")

    def test_refuses_to_start_without_a_password(self) -> None:
        self.fake("syncthing", 'echo "RAN $*"\n')
        for pw in ("", "{{secret:syncthing}}"):
            res = self.run_launcher("syncthing_start.sh", [str(self.tmp / "h")], {"SYNCTHING_GUI_PASSWORD": pw})
            self.assertEqual(res.returncode, 1)
            self.assertNotIn("RAN", res.stdout)


class TestHardenedThirdPartyProfiles(unittest.TestCase):
    def _env(self, name: str) -> dict:
        return validate_profile(json.loads((APPS_DIR / f"{name}.json").read_text(encoding="utf-8")))["env_defaults"]

    def test_logins_are_generated_for_every_third_party_app_that_supports_one(self) -> None:
        expected = {
            "go2rtc-camera-hub": ("GO2RTC_PASSWORD", "go2rtc-camera-hub"),
            "syncthing": ("SYNCTHING_GUI_PASSWORD", "syncthing"),
            "mediamtx-cam-hub": ("MTX_AUTHINTERNALUSERS_0_PASS", "mediamtx-cam-hub"),
            "stirling-pdf": ("SECURITY_INITIALLOGIN_PASSWORD", "stirling-pdf"),
            "open-webui": ("WEBUI_ADMIN_PASSWORD", "open-webui"),
            "beszel-hub": ("USER_PASSWORD", "beszel-hub"),
            "ntfy-alerts": ("ALERTS_TOPIC", "ntfy-alerts-topic"),
        }
        for name, (key, label) in expected.items():
            self.assertEqual(self._env(name)[key], f"{{{{secret:{label}}}}}", name)
        stirling = self._env("stirling-pdf")
        self.assertEqual((stirling["DOCKER_ENABLE_SECURITY"], stirling["SECURITY_ENABLELOGIN"]), ("true", "true"))
        go2rtc = validate_profile(json.loads((APPS_DIR / "go2rtc-camera-hub.json").read_text(encoding="utf-8")))
        self.assertEqual(go2rtc["adapters"]["tier3_docker"]["command"], ["sh", "/config/go2rtc_start.sh", "/config"])
        self.assertIn("go2rtc_start.sh", go2rtc["adapters"]["tier2_debian"]["start_cmd"])

    def test_minecraft_backend_no_longer_runs_in_offline_mode(self) -> None:
        stack = json.loads((APPS_DIR / "minecraft-network-stack.json").read_text(encoding="utf-8"))
        paper = next(s for s in stack["services"] if s["app"] == "minecraft-paper")
        self.assertNotIn("ONLINE_MODE", paper["env"])


if __name__ == "__main__":
    unittest.main()
