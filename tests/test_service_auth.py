"""Regression tests: every remaining network-facing app requires a login or token by default.

Covers the bundled Python services' write APIs (air-quality hub incl. its TCP port, print-farm
watcher, CAN lab, vibration analyzer) and their callers (SDS011 bridge, watcher -> hub, usage
templates, pipelines), job-env tokens, the Docker `entrypoint` option, and the go2rtc / Syncthing
launchers plus the hardened third-party profiles.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import socket
import stat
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
                with socket.create_connection(("127.0.0.1", srv.bound_port), timeout=20.0) as conn:
                    conn.sendall(script)
                    conn.settimeout(20.0)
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
        return subprocess.run(["sh", "-c", command], env=env, capture_output=True, text=True, timeout=180)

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
            image_at = run.index(prof["adapters"]["tier3_docker"]["image"])
            self.assertEqual(run[image_at - 2 : image_at], ["--entrypoint", "/bin/entrypoint.sh"])
            self.assertEqual(run[image_at + 1 :], ["/bin/sh", "/var/syncthing/config/syncthing_start.sh", "/var/syncthing/config"])
            staged = Path(td) / "docker-data" / "syncthing" / "config" / "syncthing_start.sh"
            self.assertTrue(staged.is_file())


class TestDockerEnvFile(unittest.TestCase):
    """Generated passwords reach containers through a private --env-file, not `ps`-visible arguments."""

    def _start(self, td: Path, env: dict[str, str], persistent_dir: str = "redis-cache"):
        seen: dict[str, object] = {}

        def _fake_run(argv, **_kw):
            argv = [str(a) for a in argv]
            if "run" in argv:
                seen["argv"] = argv
                if "--env-file" in argv:
                    path = Path(argv[argv.index("--env-file") + 1])
                    seen["path"] = path
                    seen["mode"] = stat.S_IMODE(path.stat().st_mode)
                    seen["dir_mode"] = stat.S_IMODE(path.parent.stat().st_mode)
                    seen["content"] = path.read_text(encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, stdout="cid\n", stderr="")

        sup = ServiceSupervisor(
            type("_WS", (), {"node_id": "node1"})(),
            state_dir=td / "state",
            docker_data_root=td / "docker-data",
            cmd_runner=_fake_run,
            load_persisted=False,
        )
        prof = validate_profile(json.loads((APPS_DIR / "redis-cache.json").read_text(encoding="utf-8")))
        sup._services["redis-cache"] = ManagedService(
            name="redis-cache", adapter="tier3_docker", manifest=prof, ports=prof["ports"],
            persistent_dir=persistent_dir, env=env,
        )
        with mock.patch("phonecluster.supervisor.shutil.which", return_value="/usr/bin/docker"):
            ok, err = sup._start_docker_service("redis-cache")
        return ok, err, seen

    def test_secrets_go_through_a_private_env_file_that_is_removed_afterwards(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            secret = "c" * 32
            ok, err, seen = self._start(Path(raw), {"REDIS_PASSWORD": secret, "MULTI": "line1\nline2"})
            self.assertTrue(ok, err)
            argv = seen["argv"]
            self.assertFalse(any(secret in a for a in argv), argv)
            self.assertEqual(seen["mode"], 0o600)
            self.assertEqual(seen["dir_mode"], 0o700)
            self.assertIn(f"REDIS_PASSWORD={secret}\n", seen["content"])
            self.assertFalse(seen["path"].exists())
            self.assertLess(argv.index("--env-file"), next(i for i, a in enumerate(argv) if a.startswith("redis:")))
            # A value with a line break cannot live in an env file and stays an argument.
            self.assertIn("MULTI=line1\nline2", argv)
            self.assertNotIn("MULTI", seen["content"])

    def test_the_env_file_folder_cannot_be_used_as_an_app_volume(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            ok, err, seen = self._start(Path(raw), {"REDIS_PASSWORD": "d" * 32}, persistent_dir=".phonecluster-env")
            self.assertFalse(ok)
            self.assertIn("reserved", err)
            self.assertNotIn("argv", seen)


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
        prefixes = ("GO2RTC_", "SYNCTHING_", "NTFY_", "FORGEJO_", "UPTIME_KUMA_", "MEMOS_", "PHONECLUSTER_BOOTSTRAP",
                    "FILEBROWSER_", "ADGUARD_")
        drop = {"ALERTS_TOPIC", "SECRET_KEY", "DISABLE_REGISTRATION", "USER", "HTTP_PORT"}
        full = {k: v for k, v in os.environ.items() if not k.startswith(prefixes) and k not in drop}
        full["PATH"] = f"{self.bin}:{full['PATH']}"
        full.update(env)
        # Run each script with the shell its shebang names, as the profiles do (`bash install_paper.sh`):
        # `sh` is dash on Debian and Ubuntu, which rejects bash syntax that bash-as-sh (Fedora) accepts.
        path = EDGE_DIR / script
        with path.open(encoding="utf-8") as fh:
            shell = "bash" if "bash" in fh.readline() else "sh"
        return subprocess.run([shell, str(path), *args], env=full, capture_output=True, text=True, timeout=180)


class TestGo2rtcLauncher(_LauncherCase):
    def test_writes_api_and_rtsp_auth_after_the_user_config(self) -> None:
        self.fake("go2rtc", 'echo "ARGS $*"\n')
        conf = self.tmp / "conf"
        res = self.run_launcher("go2rtc_start.sh", [str(conf)], {"GO2RTC_PASSWORD": "a" * 32})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(f"ARGS -config {conf}/go2rtc.yaml -config {conf}/phonecluster-auth.yaml", res.stdout)
        auth = (conf / "phonecluster-auth.yaml").read_text(encoding="utf-8")
        self.assertIn('api:\n  username: "phonecluster"\n  password: "' + "a" * 32 + '"\n  local_auth: true\n', auth)
        self.assertIn('rtsp:\n  username: "phonecluster"', auth)
        self.assertIn("allow_paths: [ffmpeg]", auth)
        self.assertEqual((conf / "phonecluster-auth.yaml").stat().st_mode & 0o077, 0)
        self.assertEqual((conf / "go2rtc.yaml").read_text(encoding="utf-8"), "streams:\n")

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


class TestNtfyLauncher(_LauncherCase):
    TOKEN = "tk_" + "a1b2c3d4e5" * 2 + "f6g7h8i9j"
    TOPIC = "f" * 32

    def setUp(self) -> None:
        super().setUp()
        self.log = self.tmp / "ntfy.log"
        # `ntfy user hash` reads the password twice from stdin; `serve` reports what it was given.
        self.fake(
            "ntfy",
            f'if [ "$1 $2" = "user hash" ]; then read -r a; read -r b; [ "$a" = "$b" ] || exit 3;\n'
            f'  echo "HASH argv=[$*]" >> "{self.log}"; echo "\\$2a\\$10\\$fakehashfor${{#a}}chars"; exit 0; fi\n'
            f'echo "SERVE $* USERS=$NTFY_AUTH_USERS ACCESS=$NTFY_AUTH_ACCESS TOKENS=$NTFY_AUTH_TOKENS '
            f'FILE=$NTFY_AUTH_FILE DEFAULT=$NTFY_AUTH_DEFAULT_ACCESS ADMINPW=${{NTFY_ADMIN_PASSWORD:-unset}}" >> "{self.log}"\n',
        )

    def test_provisions_admin_and_publish_only_alerts_token(self) -> None:
        res = self.run_launcher(
            "ntfy_start.sh", ["--listen-http", ":80"],
            {"NTFY_ADMIN_PASSWORD": "p" * 32, "NTFY_ALERTS_TOKEN": self.TOKEN, "ALERTS_TOPIC": self.TOPIC},
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = self.log.read_text(encoding="utf-8").splitlines()
        self.assertEqual([ln for ln in lines if ln.startswith("HASH")], ["HASH argv=[user hash]"] * 2)
        serve = lines[-1]
        self.assertTrue(serve.startswith("SERVE serve --listen-http :80 "), serve)
        self.assertIn("USERS=phonecluster:$2a$10$fakehashfor32chars:admin,phonecluster-alerts:$2a$10$fakehashfor48chars:user", serve)
        self.assertIn(f"ACCESS=phonecluster-alerts:{self.TOPIC}:wo ", serve)
        self.assertIn(f"TOKENS=phonecluster-alerts:{self.TOKEN}:phonecluster-alerts ", serve)
        self.assertIn("FILE=/var/cache/ntfy/user.db DEFAULT=deny-all ADMINPW=unset", serve)
        self.assertNotIn("p" * 32, self.log.read_text(encoding="utf-8"))

    def test_refuses_to_start_without_accounts_or_with_a_bad_token(self) -> None:
        good = {"NTFY_ADMIN_PASSWORD": "p" * 32, "NTFY_ALERTS_TOKEN": self.TOKEN, "ALERTS_TOPIC": self.TOPIC}
        for change in (
            {"NTFY_ADMIN_PASSWORD": ""},
            {"NTFY_ADMIN_PASSWORD": "{{secret:ntfy-alerts-admin}}"},
            {"NTFY_ADMIN_USER": "bad user"},
            {"NTFY_ADMIN_USER": "phonecluster-alerts"},
            {"NTFY_ALERTS_TOKEN": "tk_short"},
            {"NTFY_ALERTS_TOKEN": "xx" + self.TOKEN[2:]},
            {"ALERTS_TOPIC": "{{secret:ntfy-alerts-topic}}"},
        ):
            res = self.run_launcher("ntfy_start.sh", [], {**good, **change})
            self.assertEqual(res.returncode, 1, change)
            self.assertFalse(self.log.exists() and "SERVE" in self.log.read_text(encoding="utf-8"), change)


class TestForgejoLauncher(_LauncherCase):
    def setUp(self) -> None:
        super().setUp()
        self.log = self.tmp / "forgejo.log"
        self.fake("wget", "exit 0\n")
        self.fake("su-exec", f'echo "SUEXEC $*" >> "{self.log}"\n')
        self.entry = self.fake("entrypoint", f'echo "ENTRY $* REG=$DISABLE_REGISTRATION" >> "{self.log}"; sleep 1\n')
        self.env = {
            "SECRET_KEY": "k" * 32, "FORGEJO_ADMIN_PASSWORD": "q" * 32,
            "USER": "git", "PHONECLUSTER_BOOTSTRAP_TRIES": "2",
        }

    def _wait_for(self, needle: str) -> str:
        for _ in range(3000):
            text = self.log.read_text(encoding="utf-8") if self.log.exists() else ""
            if needle in text:
                return text
            threading.Event().wait(0.02)
        self.fail(f"{needle!r} never appeared in {self.log}")

    def test_hands_over_to_the_image_and_creates_the_admin(self) -> None:
        res = self.run_launcher("forgejo_start.sh", [str(self.entry)], self.env)
        self.assertEqual(res.returncode, 0, res.stderr)
        text = self._wait_for("SUEXEC")
        self.assertIn("ENTRY  REG=true", text)
        self.assertIn(
            "SUEXEC git forgejo admin user create --admin --username phonecluster --password " + "q" * 32
            + " --email admin@phonecluster.lan --must-change-password=false",
            text,
        )

    def test_refuses_an_open_install_page_or_missing_admin(self) -> None:
        for change in (
            {"SECRET_KEY": ""},
            {"SECRET_KEY": "{{secret:devops-forgejo-secret-key}}"},
            {"FORGEJO_ADMIN_PASSWORD": ""},
            {"FORGEJO_ADMIN_USER": "-rf"},
            {"FORGEJO_ADMIN_EMAIL": "not-an-email"},
        ):
            res = self.run_launcher("forgejo_start.sh", [str(self.entry)], {**self.env, **change})
            self.assertEqual(res.returncode, 1, change)
        self.assertFalse(self.log.exists())


class TestUptimeKumaLauncher(_LauncherCase):
    def test_runs_the_setup_bootstrap_then_the_server(self) -> None:
        log = self.tmp / "node.log"
        script = self.tmp / "bootstrap.js"
        self.fake(
            "node",
            f'if [ "$1" = "-e" ]; then printf "%s" "$2" > "{script}"; echo "BOOT pw=${{#UPTIME_KUMA_ADMIN_PASSWORD}}" >> "{log}";\n'
            f'else sleep 0.5; echo "SERVER $*" >> "{log}"; fi\n',
        )
        res = self.run_launcher("uptime_kuma_start.sh", ["node", "server/server.js"], {"UPTIME_KUMA_ADMIN_PASSWORD": "u" * 32})
        self.assertEqual(res.returncode, 0, res.stderr)
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertIn("BOOT pw=32", calls)
        self.assertIn("SERVER server/server.js", calls)
        js = script.read_text(encoding="utf-8")
        launcher = (EDGE_DIR / "uptime_kuma_start.sh").read_text(encoding="utf-8")
        self.assertIn(js.strip(), launcher)  # an apostrophe in the JS would end the shell quote early
        node = shutil.which("node")
        if node:
            chk = subprocess.run([node, "--check", str(script)], capture_output=True, text=True, timeout=180)
            self.assertEqual(chk.returncode, 0, chk.stderr)
        self.assertIn('socket.emit("needSetup"', js)
        self.assertIn('socket.emit("setup", user, pass', js)
        # The deadline starts only once the real server answers, never while it starts or migrates.
        self.assertGreater(js.index("setTimeout("), js.index('socket.on("connect"'))
        self.assertNotIn("u" * 32, js)

    def test_a_rejected_setup_stops_the_server(self) -> None:
        log = self.tmp / "node.log"
        # The bootstrap's setup is rejected (exit 2); the "server" would run for 30 s unless stopped.
        self.fake("node", f'if [ "$1" = "-e" ]; then sleep 0.3; exit 2; fi\necho "SERVER up" >> "{log}"; exec sleep 30\n')
        res = self.run_launcher("uptime_kuma_start.sh", ["node", "server/server.js"], {"UPTIME_KUMA_ADMIN_PASSWORD": "u" * 32})
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(log.read_text(encoding="utf-8"), "SERVER up\n")

    def test_refuses_to_start_with_an_open_setup_page(self) -> None:
        self.fake("node", 'echo "RAN $*"\n')
        for pw in ("", "{{secret:uptime-kuma}}"):
            res = self.run_launcher("uptime_kuma_start.sh", ["node", "server/server.js"], {"UPTIME_KUMA_ADMIN_PASSWORD": pw})
            self.assertEqual(res.returncode, 1)
            self.assertNotIn("RAN", res.stdout)


class TestMemosLauncher(_LauncherCase):
    def test_declares_the_admin_without_writing_the_password(self) -> None:
        conf = self.tmp / "config"
        entry = self.fake("entrypoint", 'echo "ENTRY $* CONFIG_DIR=$MEMOS_CONFIG_DIR"\n')
        res = self.run_launcher("memos_start.sh", [str(conf), str(entry), "/usr/local/memos/memos"], {"MEMOS_ADMIN_PASSWORD": "m" * 32})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(f"ENTRY /usr/local/memos/memos CONFIG_DIR={conf}", res.stdout)
        declared = json.loads((conf / "phonecluster-admin.json").read_text(encoding="utf-8"))
        self.assertEqual(
            declared,
            {"users": [{"name": "users/phonecluster", "username": "phonecluster", "role": "ADMIN",
                        "password": "${env:MEMOS_ADMIN_PASSWORD}"}]},
        )

    def test_refuses_to_start_with_a_first_visitor_admin(self) -> None:
        entry = self.fake("entrypoint", 'echo "RAN"\n')
        for change in ({"MEMOS_ADMIN_PASSWORD": ""}, {"MEMOS_ADMIN_PASSWORD": "{{secret:memos-notes}}"},
                       {"MEMOS_ADMIN_USER": "Bad_Name"}):
            env = {"MEMOS_ADMIN_PASSWORD": "m" * 32, **change}
            res = self.run_launcher("memos_start.sh", [str(self.tmp / "c"), str(entry)], env)
            self.assertEqual(res.returncode, 1, change)
            self.assertNotIn("RAN", res.stdout)



class TestBeszelInstaller(_LauncherCase):
    """install_beszel.sh against a fake GitHub release served by a stand-in curl (no network)."""

    def _release(self, files: dict[str, bytes]) -> None:
        rel = self.tmp / "release"
        rel.mkdir(exist_ok=True)
        for name, data in files.items():
            (rel / name).write_bytes(data)
        self.fake(
            "curl",
            'out=""; url=""\n'
            'while [ "$#" -gt 0 ]; do case "$1" in -o) out="$2"; shift 2;; -*) shift;; *) url="$1"; shift;; esac; done\n'
            f'echo "$url" >> "{self.tmp}/urls.log"\n'
            f'f="{rel}/$(basename "$url")"; [ -f "$f" ] || exit 22; cp "$f" "$out"\n',
        )

    def _archive(self, *, symlink: bool = False) -> bytes:
        import io
        import tarfile

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo("beszel")
            if symlink:
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                tf.addfile(info)
            else:
                body = b"#!/bin/sh\necho beszel\n"
                info.size, info.mode = len(body), 0o755
                tf.addfile(info, io.BytesIO(body))
        return buf.getvalue()

    def _install(self, version: str | None = None) -> tuple[subprocess.CompletedProcess, Path]:
        app = self.tmp / "app"
        env = {"APP_DIR": str(app), "TMPDIR": str(self.tmp)}
        if version:
            env["BESZEL_VERSION"] = version
        return self.run_launcher("install_beszel.sh", [], env), app

    def test_default_pin_uses_new_release_file_names_and_verifies_the_checksum(self) -> None:
        import hashlib

        arc = self._archive()
        self._release({
            "beszel_linux_arm64.tar.gz": arc,
            "beszel_0.21.2_checksums.txt": f"{hashlib.sha256(arc).hexdigest()}  beszel_linux_arm64.tar.gz\n".encode(),
        })
        res, app = self._install()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((app / "beszel").is_file())
        self.assertIn("/v0.21.2/beszel_linux_arm64.tar.gz", (self.tmp / "urls.log").read_text())

    def test_old_release_file_names_still_work(self) -> None:
        import hashlib

        arc = self._archive()
        self._release({
            "beszel_Linux_arm64.tar.gz": arc,
            "checksums.txt": f"{hashlib.sha256(arc).hexdigest()}  beszel_Linux_arm64.tar.gz\n".encode(),
        })
        res, app = self._install("v0.13.0")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((app / "beszel").is_file())

    def test_refuses_hubs_without_first_user_settings_bad_checksums_and_symlinks(self) -> None:
        import hashlib

        res, app = self._install("v0.10.2")
        self.assertEqual(res.returncode, 1)
        self.assertIn("USER_EMAIL", res.stderr)
        self._release({
            "beszel_linux_arm64.tar.gz": self._archive(),
            "beszel_0.21.2_checksums.txt": f"{'0' * 64}  beszel_linux_arm64.tar.gz\n".encode(),
        })
        res, app = self._install()
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse((app / "beszel").exists())
        link_arc = self._archive(symlink=True)
        self._release({
            "beszel_linux_arm64.tar.gz": link_arc,
            "beszel_0.21.2_checksums.txt": f"{hashlib.sha256(link_arc).hexdigest()}  beszel_linux_arm64.tar.gz\n".encode(),
        })
        res, app = self._install()
        self.assertEqual(res.returncode, 1)
        self.assertIn("regular 'beszel' binary", res.stderr)
        self.assertFalse((app / "beszel").exists())


class TestPaperMcInstallers(_LauncherCase):
    """install_paper.sh / install_velocity.sh against PaperMC Fill v3 fixtures (no network)."""

    def _serve(self, routes: dict[str, bytes]) -> None:
        site = self.tmp / "site"
        site.mkdir(exist_ok=True)
        for url, body in routes.items():
            (site / url.replace("/", "_").replace(":", "_")).write_bytes(body)
        self.fake(
            "curl",
            'out=""; url=""\n'
            'while [ "$#" -gt 0 ]; do case "$1" in -o) out="$2"; shift 2;; -A) shift 2;; -*) shift;; *) url="$1"; shift;; esac; done\n'
            f'echo "$url" >> "{self.tmp}/urls.log"\n'
            f'f="{site}/$(printf "%s" "$url" | tr "/:" "__")"; [ -f "$f" ] || exit 22\n'
            'if [ -n "$out" ]; then cp "$f" "$out"; else cat "$f"; fi\n',
        )

    def _project(self, project: str, versions: dict, builds: dict[str, list], jars: dict[str, bytes]) -> None:
        api = f"https://fill.papermc.io/v3/projects/{project}"
        routes = {api: json.dumps({"project": {"id": project}, "versions": versions}).encode()}
        for ver, blist in builds.items():
            routes[f"{api}/versions/{ver}/builds"] = json.dumps(blist).encode()
        routes.update({url: body for url, body in jars.items()})
        self._serve(routes)

    @staticmethod
    def _build(build_id: int, channel: str, name: str, body: bytes, host: str = "https://fill-data.papermc.io") -> tuple[dict, str]:
        import hashlib

        sha = hashlib.sha256(body).hexdigest()
        url = f"{host}/v1/objects/{sha}/{name}"
        return {"id": build_id, "channel": channel, "downloads": {"server:default": {
            "name": name, "checksums": {"sha256": sha}, "size": len(body), "url": url}}}, url

    def _run(self, script: str, app: Path, **env: str) -> subprocess.CompletedProcess:
        if not shutil.which("jq"):
            self.skipTest("jq is required by the PaperMC installers")
        return self.run_launcher(script, [], {"APP_DIR": str(app), **env})

    def test_velocity_latest_picks_the_newest_stable_release_and_verifies_it(self) -> None:
        jar = b"velocity 4.3.1"
        stable, url = self._build(45, "STABLE", "velocity-4.3.1-45.jar", jar)
        self._project("velocity", {"4.0.0": ["4.3.2-SNAPSHOT", "4.3.1"]}, {"4.3.1": [stable]}, {url: jar})
        app = self.tmp / "velocity"
        res = self._run("install_velocity.sh", app)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual((app / "velocity.jar").read_bytes(), jar)
        self.assertNotIn("4.3.2-SNAPSHOT", (self.tmp / "urls.log").read_text())

    def test_paper_latest_skips_versions_without_a_stable_build_and_honours_a_pin(self) -> None:
        new_jar, old_jar = b"paper 26.3 alpha", b"paper 26.2"
        alpha, alpha_url = self._build(3, "ALPHA", "paper-26.3-3.jar", new_jar)
        stable, stable_url = self._build(80, "STABLE", "paper-26.2-80.jar", old_jar)
        self._project("paper", {"26.3": ["26.3", "26.3-rc-1"], "26.2": ["26.2"]},
                      {"26.3": [alpha], "26.2": [stable]}, {alpha_url: new_jar, stable_url: old_jar})
        app = self.tmp / "paper"
        res = self._run("install_paper.sh", app, EULA="TRUE")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual((app / "paper.jar").read_bytes(), old_jar)
        self.assertEqual((app / "eula.txt").read_text(), "eula=true\n")
        pinned = self.tmp / "paper-pinned"
        res = self._run("install_paper.sh", pinned, PAPER_VERSION="26.3")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual((pinned / "paper.jar").read_bytes(), new_jar)

    def test_tampered_jar_and_foreign_download_hosts_are_refused(self) -> None:
        jar = b"velocity 4.3.1"
        stable, url = self._build(45, "STABLE", "velocity-4.3.1-45.jar", jar)
        self._project("velocity", {"4.0.0": ["4.3.1"]}, {"4.3.1": [stable]}, {url: b"tampered"})
        app = self.tmp / "velocity"
        res = self._run("install_velocity.sh", app)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse((app / "velocity.jar").exists())
        foreign, furl = self._build(45, "STABLE", "velocity-4.3.1-45.jar", jar, host="https://evil.example")
        self._project("velocity", {"4.0.0": ["4.3.1"]}, {"4.3.1": [foreign]}, {furl: jar})
        res = self._run("install_velocity.sh", app)
        self.assertEqual(res.returncode, 1)
        self.assertIn("unexpected Velocity download location", res.stderr)
        self.assertFalse((app / "velocity.jar").exists())


class TestFileBrowserStart(_LauncherCase):
    """`install_filebrowser.sh start` creates the admin itself, so File Browser never makes admin/admin."""

    def setUp(self) -> None:
        super().setUp()
        self.log = self.tmp / "fb.log"
        self.fb = self.fake(
            "fb",
            f'echo "$*" >> "{self.log}"\n'
            'if [ "$1 $2" = "config init" ]; then echo tables > "$4"; exit 0; fi\n'
            'if [ "$1 $2" = "users add" ]; then exit 0; fi\n'
            'echo "SERVE $*"\n',
        )
        self.db = self.tmp / "db" / "filebrowser.db"

    def _start(self, **env: str) -> subprocess.CompletedProcess:
        return self.run_launcher("install_filebrowser.sh", ["start", str(self.fb), str(self.db), "--address", "0.0.0.0"],
                                 {"FILEBROWSER_ADMIN_PASSWORD": "f" * 32, **env})

    def test_first_start_creates_only_the_generated_admin_then_serves(self) -> None:
        res = self._start()
        self.assertEqual(res.returncode, 0, res.stderr)
        calls = self.log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(calls[0].startswith("config init --database "), calls)
        self.assertIn(f"users add phonecluster {'f' * 32} --perm.admin --database", calls[1])
        self.assertTrue(self.db.is_file())
        self.assertIn(f"SERVE --database {self.db} --address 0.0.0.0", res.stdout)
        self.log.unlink()
        res = self._start()  # an existing database is left alone
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.log.read_text(encoding="utf-8").splitlines(), [f"--database {self.db} --address 0.0.0.0"])

    def test_an_empty_database_from_a_power_cut_does_not_bring_back_the_default_login(self) -> None:
        self.db.parent.mkdir()
        self.db.touch()  # File Browser itself would make admin/admin for it
        res = self._start()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("users add phonecluster", self.log.read_text(encoding="utf-8"))
        self.assertEqual(self.db.read_text(encoding="utf-8"), "tables\n")

    def test_refuses_to_start_without_a_generated_password(self) -> None:
        for pw in ("", "{{secret:filebrowser}}", "-x"):
            res = self._start(FILEBROWSER_ADMIN_PASSWORD=pw)
            self.assertEqual(res.returncode, 1, pw)
        self.assertFalse(self.log.exists())


class TestAdGuardStart(_LauncherCase):
    """`install_adguard.sh start` completes AdGuard Home's setup wizard itself through its install API."""

    def _fakes(self, configure_ok: bool = True) -> tuple[Path, Path]:
        posted = self.tmp / "posted.json"
        server_log = self.tmp / "server.log"
        self.fake(
            "wget",
            'body=""; url=""\n'
            'while [ "$#" -gt 0 ]; do case "$1" in --post-file) body="$2"; shift 2;; --header|-O) shift 2;; -*) shift;; *) url="$1"; shift;; esac; done\n'
            'case "$url" in */get_addresses) exit 0;; esac\n'
            f'cp "$body" "{posted}"\n'
            f'exit {0 if configure_ok else 1}\n',
        )
        # A rejected setup must stop the server while it still runs. Otherwise it can end at once: the launcher's
        # background setup holds the output pipes, so `run_launcher` waits for it anyway.
        seconds = 0.2 if configure_ok else 3
        server = self.fake("AdGuardHome", f'echo "SERVER $*" >> "{server_log}"\nexec sleep {seconds}\n')
        return posted, server

    def _start(self, server: Path, **env: str) -> subprocess.CompletedProcess:
        return self.run_launcher(
            "install_adguard.sh",
            ["start", str(server), str(self.tmp / "work"), str(self.tmp / "conf" / "AdGuardHome.yaml"), "3000", "53"],
            {"ADGUARD_ADMIN_PASSWORD": "a" * 32, **env},
        )

    def test_first_start_posts_the_generated_admin_and_ports(self) -> None:
        posted, server = self._fakes()
        res = self._start(server)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(posted.read_text(encoding="utf-8")), {
            "web": {"ip": "0.0.0.0", "port": 3000}, "dns": {"ip": "0.0.0.0", "port": 53},
            "username": "phonecluster", "password": "a" * 32,
        })
        self.assertIn("--web-addr 0.0.0.0:3000", (self.tmp / "server.log").read_text(encoding="utf-8"))

    def test_a_rejected_setup_stops_the_server_and_bad_passwords_are_refused(self) -> None:
        _posted, server = self._fakes(configure_ok=False)
        res = self._start(server)
        self.assertNotEqual(res.returncode, 0)  # the fake server was stopped before its 3 s ran out
        self.assertIn("rejected the setup", res.stderr)
        for pw in ("", "{{secret:adguard-home}}", "short", 'quote"break'):
            self.assertEqual(self._start(server, ADGUARD_ADMIN_PASSWORD=pw).returncode, 1, pw)

    def test_an_existing_config_skips_the_setup(self) -> None:
        posted, server = self._fakes()
        (self.tmp / "conf").mkdir()
        (self.tmp / "conf" / "AdGuardHome.yaml").write_text("users: []\n", encoding="utf-8")
        res = self._start(server)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(posted.exists())

    def test_an_empty_config_from_a_power_cut_is_set_up_again(self) -> None:
        posted, server = self._fakes()
        config = self.tmp / "conf" / "AdGuardHome.yaml"
        config.parent.mkdir()
        config.touch()  # AdGuard would run with it, and ask nobody for a login
        res = self._start(server)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(posted.exists())
        self.assertFalse(config.exists())


class TestInterruptedFirstStart(_LauncherCase):
    """The power went away during the first start: the second one must not take what is left for finished."""

    def _steam(self, script: str, exe: str, **env: str) -> subprocess.CompletedProcess:
        packed = self.tmp / "steamcmd.tar.gz"
        if not packed.exists():
            tree = self.tmp / "tree" / "linux32"
            tree.mkdir(parents=True)
            (tree / "steamcmd").write_text("program", encoding="utf-8")
            launcher = tree.parent / "steamcmd.sh"
            launcher.write_text('#!/bin/sh\n[ -s "$(dirname "$0")/linux32/steamcmd" ]\n', encoding="utf-8")
            launcher.chmod(0o755)
            subprocess.run(["tar", "-czf", str(packed), "-C", str(tree.parent), "."], check=True)
            self.fake("curl", f'while [ "$1" != "-o" ]; do shift; done\ncp "{packed}" "$2"\n')
            for tool in ("wine", "xvfb-run", "sleep", "sync"):
                self.fake(tool, "exit 0\n")
            self.fake("uname", "echo x86_64\n")
        data = self.tmp / "data"
        (data / "server").mkdir(parents=True, exist_ok=True)
        server = data / "server" / exe
        server.write_text("#!/bin/sh\necho STARTED\n", encoding="utf-8")
        server.chmod(0o755)
        return self.run_launcher(script, [], {
            "STEAM_APP_ID": "1", "STEAM_SERVER_BIN": exe, "STEAM_DATA": str(data),
            "STEAMCMD_SHA256": hashlib.sha256(packed.read_bytes()).hexdigest(), **env,
        })

    def test_half_a_steamcmd_is_never_left_in_its_place(self) -> None:
        for script, exe in (("steamcmd_server.sh", "srv"), ("steamcmd_wine_server.sh", "srv.exe")):
            with self.subTest(script=script):
                real_tar = shutil.which("tar")
                self.fake("tar", f'"{real_tar}" "$@"; while [ "$1" != "-C" ]; do shift; done; rm "$2/linux32/steamcmd"; exit 1\n')
                self.assertNotEqual(self._steam(script, exe).returncode, 0)  # stopped while it unpacked
                (self.tmp / "bin" / "tar").unlink()
                res = self._steam(script, exe)
                self.assertEqual(res.returncode, 0, res.stderr)
                shutil.rmtree(self.tmp / "data")

    def test_an_empty_game_config_does_not_open_the_server_to_everyone(self) -> None:
        for game, file, name in (
            ("the-forest", "config/config.cfg", "FOREST_SERVER_PASSWORD"),
            ("sons-of-the-forest", "userdata/dedicatedserver.cfg", "SOTF_SERVER_PASSWORD"),
        ):
            with self.subTest(game=game):
                config = self.tmp / "data" / file
                config.parent.mkdir(parents=True)
                config.touch()
                res = self._steam("steamcmd_wine_server.sh", "srv.exe", STEAM_WINE_BOOTSTRAP=game, **{name: "f00d" * 8})
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("f00d" * 8, config.read_text(encoding="utf-8"))
                self.assertEqual(config.stat().st_mode & 0o777, 0o600)
                self.assertEqual([p.name for p in config.parent.iterdir()], [config.name])

    def test_zigbee2mqtt_with_half_its_modules_is_installed_again(self) -> None:
        tree = self.tmp / "src" / "zigbee2mqtt-2.0.0"
        tree.mkdir(parents=True)
        (tree / "index.js").write_text("", encoding="utf-8")
        packed = self.tmp / "z2m.tar.gz"
        subprocess.run(["tar", "-czf", str(packed), "-C", str(tree.parent), tree.name], check=True)
        self.fake("curl", f'while [ "$1" != "-o" ]; do shift; done\ncp "{packed}" "$2"\n')
        env = {
            "APP_DIR": str(self.tmp / "app"), "ZIGBEE2MQTT_VERSION": "2.0.0",
            "ZIGBEE2MQTT_SHA256": hashlib.sha256(packed.read_bytes()).hexdigest(),
        }
        for tool in ("npm", "pnpm"):
            self.fake(tool, "mkdir -p node_modules/half\nexit 1\n")
        self.assertNotEqual(self.run_launcher("install_zigbee2mqtt.sh", [], env).returncode, 0)
        for tool in ("npm", "pnpm"):
            self.fake(tool, "mkdir -p node_modules/all\n")
        res = self.run_launcher("install_zigbee2mqtt.sh", [], env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.tmp / "app" / "app" / "node_modules" / "all").is_dir())


class TestCaddyStart(_LauncherCase):
    def test_writes_a_starter_caddyfile_only_when_missing(self) -> None:
        self.fake("caddy", 'echo "CADDY $*"\n')
        cf = self.tmp / "etc" / "Caddyfile"
        res = self.run_launcher("caddy_start.sh", [str(cf), "caddy", "run", "--config", str(cf)], {})
        self.assertEqual(res.returncode, 0, res.stderr)
        text = cf.read_text(encoding="utf-8")
        self.assertIn("admin off", text)
        self.assertIn("on_demand", text)
        self.assertIn(f"CADDY run --config {cf}", res.stdout)
        cf.write_text("mine\n", encoding="utf-8")
        self.run_launcher("caddy_start.sh", [str(cf), "caddy", "run"], {})
        self.assertEqual(cf.read_text(encoding="utf-8"), "mine\n")


class TestForgejoRunnerStart(_LauncherCase):
    def setUp(self) -> None:
        super().setUp()
        self.log = self.tmp / "runner.log"
        self.fake("forgejo-runner", f'echo "$*" >> "{self.log}"\nif [ "$1" = register ]; then echo uuid > .runner; fi\n')
        self.data = self.tmp / "data"
        self.data.mkdir()

    def _start(self, **env: str) -> subprocess.CompletedProcess:
        return self.run_launcher("forgejo_runner_start.sh", [str(self.data)], env)

    def test_registers_once_with_the_token_then_runs_the_daemon(self) -> None:
        res = self._start(FORGEJO_INSTANCE_URL="http://192.168.1.50:3000", FORGEJO_RUNNER_TOKEN="t" * 40,
                          FORGEJO_RUNNER_LABELS="arm64-host:host")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.log.read_text(encoding="utf-8").splitlines(), [
            f"register --no-interactive --instance http://192.168.1.50:3000 --token {'t' * 40} --name phonecluster --labels arm64-host:host",
            "daemon",
        ])
        self.log.unlink()
        self.assertEqual(self._start().returncode, 0)  # registered: no token needed any more
        self.assertEqual(self.log.read_text(encoding="utf-8").splitlines(), ["daemon"])

    def test_explains_a_missing_registration_and_rejects_bad_values(self) -> None:
        res = self._start()
        self.assertEqual(res.returncode, 1)
        self.assertIn("not registered yet", res.stderr)
        for env in ({"FORGEJO_INSTANCE_URL": "ftp://x", "FORGEJO_RUNNER_TOKEN": "t"},
                    {"FORGEJO_INSTANCE_URL": "http://x", "FORGEJO_RUNNER_TOKEN": "t; rm -rf /"}):
            self.assertEqual(self._start(**env).returncode, 1, env)
        self.assertFalse(self.log.exists())


class TestRunAsWorkerUser(unittest.TestCase):
    def test_option_is_validated_and_runs_the_container_as_the_worker(self) -> None:
        base = {"image": "code.forgejo.org/forgejo/runner:5.0.4"}
        self.assertFalse(validate_docker_adapter(base)["run_as_worker_user"])
        with self.assertRaises(ValueError):
            validate_docker_adapter({**base, "run_as_worker_user": "yes"})
        with tempfile.TemporaryDirectory() as td:
            seen: list[list[str]] = []

            def _fake_run(argv, **_kw):
                seen.append([str(a) for a in argv])
                return subprocess.CompletedProcess(argv, 0, stdout="cid\\n", stderr="")

            sup = ServiceSupervisor(type("_WS", (), {"node_id": "n"})(), state_dir=Path(td) / "s",
                                    docker_data_root=Path(td) / "d", cmd_runner=_fake_run, load_persisted=False)
            prof = validate_profile(json.loads((APPS_DIR / "forgejo-runner.json").read_text(encoding="utf-8")))
            sup._services["forgejo-runner"] = ManagedService(name="forgejo-runner", adapter="tier3_docker", manifest=prof,
                                                            ports=[], persistent_dir="forgejo-runner", env={})
            with mock.patch("phonecluster.supervisor.shutil.which", return_value="/usr/bin/docker"):
                ok, err = sup._start_docker_service("forgejo-runner")
            self.assertTrue(ok, err)
            run = next(c for c in seen if "run" in c)
            at = run.index("--user")
            self.assertEqual(run[at + 1], f"{os.getuid()}:{os.getgid()}")
            self.assertLess(at, run.index(prof["adapters"]["tier3_docker"]["image"]))

class TestFormattedSecrets(unittest.TestCase):
    def test_ntfy_token_format_derives_a_valid_ntfy_token(self) -> None:
        from phonecluster.appsecrets import describe_app_credentials, is_unresolved_secret_ref, resolve_secret_refs

        env = {"NTFY_ALERTS_TOKEN": "{{secret:ntfy-alerts-token:ntfy-token}}", "TOPIC": "{{secret:ntfy-alerts-token}}"}
        resolved, keys = resolve_secret_refs("ntfy-alerts", env, lambda: KEY)
        self.assertEqual(keys, ["NTFY_ALERTS_TOKEN", "TOPIC"])
        raw = derive_app_secret(KEY, "ntfy-alerts-token")
        self.assertEqual(resolved["NTFY_ALERTS_TOKEN"], "tk_" + raw[:29])
        self.assertEqual(len(resolved["NTFY_ALERTS_TOKEN"]), 32)
        self.assertEqual(resolved["TOPIC"], raw)
        self.assertTrue(is_unresolved_secret_ref("{{secret:x:ntfy-token}}"))
        self.assertFalse(is_unresolved_secret_ref("{{secret:x:unknown-format}}"))
        prof = json.loads((APPS_DIR / "ntfy-alerts.json").read_text(encoding="utf-8"))
        creds = describe_app_credentials(prof, KEY)
        self.assertTrue(creds["NTFY_ALERTS_TOKEN"].startswith("tk_"))
        self.assertEqual(creds["NTFY_ADMIN_USER"], "phonecluster")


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
            "ntfy-alerts": ("NTFY_ADMIN_PASSWORD", "ntfy-alerts-admin"),
            "devops-forgejo": ("FORGEJO_ADMIN_PASSWORD", "devops-forgejo"),
            "uptime-kuma": ("UPTIME_KUMA_ADMIN_PASSWORD", "uptime-kuma"),
            "memos-notes": ("MEMOS_ADMIN_PASSWORD", "memos-notes"),
        }
        for name, (key, label) in expected.items():
            self.assertEqual(self._env(name)[key], f"{{{{secret:{label}}}}}", name)
        stirling = self._env("stirling-pdf")
        self.assertEqual((stirling["DOCKER_ENABLE_SECURITY"], stirling["SECURITY_ENABLELOGIN"]), ("true", "true"))
        go2rtc = validate_profile(json.loads((APPS_DIR / "go2rtc-camera-hub.json").read_text(encoding="utf-8")))
        self.assertEqual(go2rtc["adapters"]["tier3_docker"]["command"], ["sh", "/config/go2rtc_start.sh", "/config"])
        self.assertIn("go2rtc_start.sh", go2rtc["adapters"]["tier2_debian"]["start_cmd"])
        ntfy = self._env("ntfy-alerts")
        self.assertEqual(ntfy["NTFY_ALERTS_TOKEN"], "{{secret:ntfy-alerts-token:ntfy-token}}")
        self.assertEqual(ntfy["ALERTS_TOPIC"], "{{secret:ntfy-alerts-topic}}")
        self.assertEqual(ntfy["NTFY_AUTH_DEFAULT_ACCESS"], "deny-all")
        self.assertEqual(self._env("devops-forgejo")["SECRET_KEY"], "{{secret:devops-forgejo-secret-key}}")

    def test_launchers_are_staged_outside_folders_the_image_takes_over(self) -> None:
        # Each launcher lands in the first mount; images that chown their data folder get a separate one.
        launchers = {
            "ntfy-alerts": ("ntfy_start.sh", "/etc/ntfy", ["/etc/ntfy/ntfy_start.sh"]),
            "devops-forgejo": ("forgejo_start.sh", "/opt/phonecluster",
                               ["/opt/phonecluster/forgejo_start.sh", "/usr/bin/entrypoint"]),
            "uptime-kuma": ("uptime_kuma_start.sh", "/opt/phonecluster",
                            ["sh", "/opt/phonecluster/uptime_kuma_start.sh", "node", "server/server.js"]),
            "memos-notes": ("memos_start.sh", "/opt/phonecluster",
                            ["/opt/phonecluster/memos_start.sh", "/etc/memos/config",
                             "/usr/local/memos/entrypoint.sh", "/usr/local/memos/memos"]),
            "adguard-home": ("install_adguard.sh", "/opt/phonecluster",
                             ["/opt/phonecluster/install_adguard.sh", "start", "/opt/adguardhome/AdGuardHome",
                              "/opt/adguardhome/work", "/opt/adguardhome/conf/AdGuardHome.yaml", "3000", "53"]),
            "filebrowser": ("install_filebrowser.sh", "/opt/phonecluster",
                            ["/opt/phonecluster/install_filebrowser.sh", "start", "/filebrowser", "/database/filebrowser.db",
                             "--address", "0.0.0.0", "--port", "8080", "--root", "/srv"]),
            "caddy-local-https": ("caddy_start.sh", "/opt/phonecluster",
                                  ["sh", "/opt/phonecluster/caddy_start.sh", "/etc/caddy/Caddyfile", "caddy", "run",
                                   "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile", "--watch"]),
            "forgejo-runner": ("forgejo_runner_start.sh", "/opt/phonecluster",
                               ["sh", "/opt/phonecluster/forgejo_runner_start.sh", "/data"]),
        }
        for name, (script, first_mount, command) in launchers.items():
            ad = validate_profile(json.loads((APPS_DIR / f"{name}.json").read_text(encoding="utf-8")))["adapters"]["tier3_docker"]
            self.assertEqual(ad["install_script"], f"scripts/apps/{script}", name)
            self.assertEqual(ad["mounts"][0]["container"], first_mount, name)
            self.assertEqual(ad["command"], command, name)
            self.assertTrue((EDGE_DIR / script).is_file(), script)
        # Both images drop to their own uid 1000, which cannot write the worker's data folder (seen in a real
        # container: Syncthing stopped at "save cert: ... permission denied"), so they run as the worker instead.
        for name in ("forgejo-runner", "syncthing"):
            prof = validate_profile(json.loads((APPS_DIR / f"{name}.json").read_text(encoding="utf-8")))
            self.assertTrue(prof["adapters"]["tier3_docker"]["run_as_worker_user"], name)
        for name, secret_key in (("adguard-home", "ADGUARD_ADMIN_PASSWORD"), ("filebrowser", "FILEBROWSER_ADMIN_PASSWORD")):
            self.assertEqual(self._env(name)[secret_key], f"{{{{secret:{name}}}}}")
        memos = validate_profile(json.loads((APPS_DIR / "memos-notes.json").read_text(encoding="utf-8")))
        dropped = set(memos["adapters"]["tier3_docker"]["cap_drop"])
        self.assertFalse({"CHOWN", "SETUID", "SETGID", "ALL"} & dropped)
        self.assertIn("DAC_OVERRIDE", dropped)

    def test_root_apps_that_write_their_data_folder_keep_dac_override(self) -> None:
        # Seen with the real ntfy, Vaultwarden and Beszel images: with every capability dropped, the
        # container's root cannot create its database in a data folder owned by the worker's user
        # (rootful Docker, non-root worker), so the app never starts.
        for name in ("ntfy-alerts", "vaultwarden", "beszel-hub"):
            dropped = set(validate_profile(json.loads((APPS_DIR / f"{name}.json").read_text(encoding="utf-8")))
                          ["adapters"]["tier3_docker"]["cap_drop"])
            self.assertNotIn("ALL", dropped, name)
            self.assertNotIn("DAC_OVERRIDE", dropped, name)
            self.assertTrue({"SETUID", "SETGID", "CHOWN", "NET_RAW", "MKNOD"} <= dropped, name)

    def test_native_commands_listen_on_the_documented_port(self) -> None:
        # Docker maps `expose` -> `internal`; a native (Tier 2) process binds the host directly, so it must
        # listen on `expose` itself (else it misses the documented port or collides, e.g. with the dashboard on 8080).
        known_open: set[str] = set()
        for path in sorted(APPS_DIR.glob("*.json")):
            prof = json.loads(path.read_text(encoding="utf-8"))
            cmd = ((prof.get("adapters") or {}).get("tier2_debian") or {}).get("start_cmd") or ""
            if not cmd or prof["name"] in known_open:
                continue
            for port in prof.get("ports", []):
                if port.get("expose") and port["expose"] != port["internal"]:
                    self.assertIn(str(port["expose"]), cmd, f"{prof['name']}: native command misses port {port['expose']}")

    def test_navidrome_creates_its_admin_from_a_generated_password(self) -> None:
        env = self._env("navidrome")
        self.assertEqual(env["ND_DEVAUTOCREATEADMINPASSWORD"], "{{secret:navidrome}}")

    def test_hardware_notes_fit_the_catalog_limit(self) -> None:
        for path in sorted(APPS_DIR.glob("*.json")):
            notes = json.loads(path.read_text(encoding="utf-8")).get("hardware_notes", "")
            self.assertLessEqual(len(notes), 300, f"{path.name}: hardware_notes is cut off at 300 characters")

    def test_minecraft_backend_no_longer_runs_in_offline_mode(self) -> None:
        stack = json.loads((APPS_DIR / "minecraft-network-stack.json").read_text(encoding="utf-8"))
        paper = next(s for s in stack["services"] if s["app"] == "minecraft-paper")
        self.assertNotIn("ONLINE_MODE", paper["env"])


if __name__ == "__main__":
    unittest.main()
