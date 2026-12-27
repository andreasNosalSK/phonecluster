"""Regression tests for secure-by-default network services.

Covers generated per-cluster app credentials (no shared public defaults in the catalog), the
authenticated Mosquitto launcher and MQTT clients, the Tuya bridge control token, the llama.cpp
RPC guard (loopback-only rpc-server behind an allowlisting relay), and that broker credentials
never leak through the dashboard's unauthenticated /api/services payload.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from phonecluster.apps import AppCatalog, validate_profile
from phonecluster.appsecrets import (
    LEGACY_DEFAULT_PASSWORDS,
    collect_secret_refs,
    derive_app_secret,
    describe_app_credentials,
    is_unresolved_secret_ref,
    mqtt_client_env,
    resolve_secret_refs,
    validate_app_secret_key,
)
from phonecluster.config import ClusterConfig, NetworkHardeningConfig, NodeConfig
from phonecluster.dashboard import DASHBOARD_HTML, DashboardHTTPServer
from phonecluster.master import JobSpec, MasterController, NodeSnapshot
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from free_ports import free_port as _free_port  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
APPS_DIR = REPO_ROOT / "apps"
EDGE_DIR = REPO_ROOT / "scripts" / "apps"
HELPER = REPO_ROOT / "scripts" / "05_workload_helpers.sh"
HEX32 = re.compile(r"^[0-9a-f]{32}$")
KEY = "k" * 64
TOKEN = "security-defaults-master-token-0123456789"


def _load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _catalog_files() -> list[Path]:
    return sorted(APPS_DIR.glob("*.json"))


def _local_lan_ip() -> str:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))
        return probe.getsockname()[0]
    except OSError:
        return ""
    finally:
        probe.close()


class TestAppSecrets(unittest.TestCase):
    def test_derivation_is_deterministic_hex_and_label_scoped(self) -> None:
        mqtt = derive_app_secret(KEY, "mqtt")
        self.assertRegex(mqtt, HEX32)
        self.assertEqual(mqtt, derive_app_secret(KEY, "mqtt"))
        self.assertNotEqual(mqtt, derive_app_secret(KEY, "redis-cache"))
        self.assertNotEqual(mqtt, derive_app_secret("z" * 64, "mqtt"))
        with self.assertRaises(ValueError):
            derive_app_secret("", "mqtt")

    def test_placeholders_and_legacy_public_defaults_are_detected(self) -> None:
        refs = collect_secret_refs(
            "grafana",
            {
                "A": "{{secret:grafana}}",
                "B": "change-me-phonecluster",
                "C": "literal-value",
                "D": "{{secret:Bad Label}}",
                "E": "prefix {{secret:grafana}}",
            },
        )
        self.assertEqual(refs, {"A": "grafana", "B": "grafana.b"})
        self.assertTrue(is_unresolved_secret_ref("{{secret:mqtt}}"))
        self.assertTrue(is_unresolved_secret_ref("change-me-phonecluster"))
        self.assertFalse(is_unresolved_secret_ref("0123abcd"))

    def test_key_is_only_requested_when_a_placeholder_exists(self) -> None:
        provider = mock.Mock(return_value=KEY)
        env, generated = resolve_secret_refs("cyberchef-offline", {"TZ": "UTC"}, provider)
        self.assertEqual((env, generated), ({"TZ": "UTC"}, []))
        provider.assert_not_called()
        env, generated = resolve_secret_refs("code-server", {"PASSWORD": "{{secret:code-server}}", "TZ": "UTC"}, provider)
        provider.assert_called_once_with()
        self.assertEqual(generated, ["PASSWORD"])
        self.assertEqual(env["PASSWORD"], derive_app_secret(KEY, "code-server"))
        self.assertEqual(env["TZ"], "UTC")

    def test_app_secret_key_validation_and_config_round_trip(self) -> None:
        self.assertEqual(validate_app_secret_key(None), "")
        self.assertEqual(validate_app_secret_key("  "), "")
        for bad in ("short", "x" * 129, "k" * 40 + " " + "k" * 10, 123):
            with self.assertRaises(ValueError):
                validate_app_secret_key(bad)
        raw = {
            "cluster_name": "c",
            "auth_token": TOKEN,
            "nodes": [{"id": "node0", "host": "127.0.0.1", "role": "master"}],
            "app_secret_key": KEY,
        }
        cfg = ClusterConfig.from_dict(raw)
        self.assertEqual(cfg.app_secret_key, KEY)
        self.assertEqual(ClusterConfig.from_dict(cfg.to_dict()).app_secret_key, KEY)
        with self.assertRaises(ValueError):
            ClusterConfig.from_dict({**raw, "app_secret_key": "bad key"})

    def test_mqtt_client_env_requires_a_key(self) -> None:
        self.assertEqual(mqtt_client_env(""), {})
        self.assertEqual(
            mqtt_client_env(KEY),
            {"PHONECLUSTER_MQTT_USERNAME": "phonecluster", "PHONECLUSTER_MQTT_PASSWORD": derive_app_secret(KEY, "mqtt")},
        )


class TestCatalogSecureDefaults(unittest.TestCase):
    def test_no_profile_ships_a_shared_default_password(self) -> None:
        for path in _catalog_files():
            text = path.read_text(encoding="utf-8")
            for legacy in LEGACY_DEFAULT_PASSWORDS:
                self.assertNotIn(legacy, text, f"{path.name} ships the public default password {legacy!r}")

    def test_network_services_use_generated_credentials(self) -> None:
        expected = {
            "mosquitto": ("MQTT_PASSWORD", "mqtt"),
            "redis-cache": ("REDIS_PASSWORD", "redis-cache"),
            "webtop-desktop": ("PASSWORD", "webtop-desktop"),
            "code-server": ("PASSWORD", "code-server"),
            "engineering-jupyter-lab": ("JUPYTER_TOKEN", "engineering-jupyter-lab"),
            "grafana": ("GF_SECURITY_ADMIN_PASSWORD", "grafana"),
            "postgres-db": ("POSTGRES_PASSWORD", "postgres-db"),
            "tuya-local-bridge": ("TUYA_BRIDGE_TOKEN", "tuya-bridge"),
        }
        for name, (env_key, label) in expected.items():
            prof = validate_profile(json.loads((APPS_DIR / f"{name}.json").read_text(encoding="utf-8")))
            self.assertEqual(prof["env_defaults"].get(env_key), f"{{{{secret:{label}}}}}", name)
            creds = describe_app_credentials(prof, KEY)
            self.assertEqual(creds[env_key], derive_app_secret(KEY, label), name)

    def test_every_mqtt_client_profile_gets_the_broker_login(self) -> None:
        clients = []
        for path in _catalog_files():
            prof = json.loads(path.read_text(encoding="utf-8"))
            env = prof.get("env_defaults") or {}
            if "MQTT_HOST" in env:
                clients.append(prof["name"])
                self.assertEqual(env.get("MQTT_USERNAME"), "phonecluster", prof["name"])
                self.assertEqual(env.get("MQTT_PASSWORD"), "{{secret:mqtt}}", prof["name"])
        self.assertGreaterEqual(len(clients), 4)
        hub = json.loads((APPS_DIR / "air-quality-ai-guardian.json").read_text(encoding="utf-8"))
        bridge = json.loads((APPS_DIR / "tuya-local-bridge.json").read_text(encoding="utf-8"))
        self.assertEqual(hub["env_defaults"]["TUYA_BRIDGE_TOKEN"], bridge["env_defaults"]["TUYA_BRIDGE_TOKEN"])

    def test_mosquitto_adapters_use_the_authenticated_launcher(self) -> None:
        prof = validate_profile(json.loads((APPS_DIR / "mosquitto.json").read_text(encoding="utf-8")))
        for ad_name, ad in prof["adapters"].items():
            self.assertEqual(ad.get("install_script"), "scripts/apps/mosquitto_start.sh", ad_name)
        flat = json.dumps(prof["adapters"])
        self.assertNotIn("allow_anonymous true", flat)

    def test_redis_refuses_to_start_without_a_password_and_passes_it_through(self) -> None:
        prof = validate_profile(json.loads((APPS_DIR / "redis-cache.json").read_text(encoding="utf-8")))
        docker_cmd = prof["adapters"]["tier3_docker"]["command"]
        self.assertEqual(docker_cmd[:2], ["sh", "-c"])
        scripts = {"tier3_docker": docker_cmd[2], "tier2_debian": prof["adapters"]["tier2_debian"]["start_cmd"]}
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td)
            for name in ("redis-server", "docker-entrypoint.sh"):
                exe = fake_bin / name
                exe.write_text('#!/bin/sh\necho "ARGS: $*"\n', encoding="utf-8")
                exe.chmod(0o755)
            for ad_name, script in scripts.items():
                for bad in ("", "{{secret:redis-cache}}"):
                    env = {**os.environ, "PATH": f"{td}:{os.environ['PATH']}", "REDIS_PASSWORD": bad}
                    res = subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True, timeout=180)
                    self.assertEqual(res.returncode, 1, (ad_name, bad, res.stdout))
                    self.assertIn("refusing to expose Redis", res.stderr)
                env = {**os.environ, "PATH": f"{td}:{os.environ['PATH']}", "REDIS_PASSWORD": "a" * 32}
                res = subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True, timeout=180)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn(f"--requirepass {'a' * 32}", res.stdout, ad_name)


class _FakeWorkerMixin:
    def _make_ctrl(self, key: str = "") -> MasterController:
        master = NodeConfig(id="node0", host="127.0.0.1", role="master")
        worker = NodeConfig(id="node1", host="192.0.2.11", role="worker", tier=3, auth_token="w" * 40)
        ctrl = MasterController(ClusterConfig("sec", TOKEN, [master, worker], app_secret_key=key))
        self.snap = NodeSnapshot(
            node=worker,
            online=True,
            health={"tier": 3, "mem_available_mb": 8192, "tools": {"docker": True}, "overheated": False, "ready_for_jobs": True},
        )
        self.payloads: list[dict] = []
        return ctrl

    def _fake_worker_request(self, node, method, path, payload=None, timeout_sec=60.0):
        if isinstance(payload, dict):
            self.payloads.append(payload)
        return 200, {"deployed": True, "service": {"name": (payload or {}).get("name"), "status": "running"}}

    def _deploy(self, ctrl: MasterController, name: str, save_fn=None, **kwargs):
        with mock.patch.object(ctrl, "poll_health", return_value=[self.snap]), mock.patch.object(
            ctrl.apps, "_worker_request", side_effect=self._fake_worker_request
        ):
            return ctrl.apps.deploy(name, target_node="node1", expose=False, save_config_fn=save_fn, **kwargs)


class TestDeployResolvesGeneratedCredentials(_FakeWorkerMixin, unittest.TestCase):
    def test_first_deploy_generates_and_persists_the_key_once(self) -> None:
        ctrl = self._make_ctrl()
        save = mock.Mock()
        res = self._deploy(ctrl, "code-server", save)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["generated_secrets"], ["PASSWORD"])
        self.assertIn("pc apps credentials code-server", res["credentials_hint"])
        key = ctrl.config.app_secret_key
        self.assertTrue(key)
        save.assert_called_once_with()
        password = self.payloads[-1]["env"]["PASSWORD"]
        self.assertRegex(password, HEX32)
        self.assertEqual(password, derive_app_secret(key, "code-server"))
        # Redeploy: same login, no second key or save
        self._deploy(ctrl, "code-server", save)
        self.assertEqual(self.payloads[-1]["env"]["PASSWORD"], password)
        save.assert_called_once_with()
        self.assertEqual(ctrl.apps.get_credentials("code-server")["apps"][0]["credentials"]["PASSWORD"], password)

    def test_broker_and_clients_share_the_mqtt_login_and_bridge_token(self) -> None:
        ctrl = self._make_ctrl(KEY)
        envs = {}
        for name in ("mosquitto", "tuya-local-bridge", "air-quality-ai-guardian", "usb-pm-sds011-bridge"):
            self.assertTrue(self._deploy(ctrl, name)["ok"], name)
            envs[name] = self.payloads[-1]["env"]
        mqtt_pw = derive_app_secret(KEY, "mqtt")
        for name, env in envs.items():
            self.assertEqual(env["MQTT_PASSWORD"], mqtt_pw, name)
            self.assertEqual(env["MQTT_USERNAME"], "phonecluster", name)
            self.assertNotIn("{{secret:", json.dumps(env), name)
        self.assertEqual(envs["tuya-local-bridge"]["TUYA_BRIDGE_TOKEN"], envs["air-quality-ai-guardian"]["TUYA_BRIDGE_TOKEN"])
        stack = ctrl.apps.get_credentials("printfarm-ai-stack")
        by_app = {a["name"]: a["credentials"] for a in stack["apps"]}
        self.assertEqual(by_app["mosquitto"], {"MQTT_PASSWORD": mqtt_pw, "MQTT_USERNAME": "phonecluster"})

    def test_user_override_wins_and_profiles_without_secrets_never_create_a_key(self) -> None:
        ctrl = self._make_ctrl()
        res = self._deploy(ctrl, "cyberchef-offline", mock.Mock())
        self.assertTrue(res["ok"], res)
        self.assertNotIn("generated_secrets", res)
        self.assertEqual(ctrl.config.app_secret_key, "")
        res = self._deploy(ctrl, "code-server", mock.Mock(), env_overrides={"PASSWORD": "my-own-pass"})
        self.assertEqual(self.payloads[-1]["env"]["PASSWORD"], "my-own-pass")
        self.assertNotIn("generated_secrets", res)

    def test_failed_key_save_aborts_before_any_worker_gets_credentials(self) -> None:
        ctrl = self._make_ctrl()
        with self.assertRaises(ValueError):
            self._deploy(ctrl, "redis-cache", mock.Mock(side_effect=OSError("disk full")))
        self.assertEqual(ctrl.config.app_secret_key, "")
        self.assertEqual(self.payloads, [])

    def test_credentials_note_before_first_deploy(self) -> None:
        ctrl = self._make_ctrl()
        res = ctrl.apps.get_credentials("mosquitto")
        self.assertEqual(res["apps"], [])
        self.assertFalse(res["key_generated"])
        self.assertIn("deploy the app first", res["note"])


class TestBrokerLoginStaysOffPublicEndpoints(unittest.TestCase):
    def setUp(self) -> None:
        self.master = NodeConfig(id="node0", host="127.0.0.1", role="master")
        self.worker = NodeConfig(id="node1", host="192.0.2.21", role="worker", tier=2, auth_token="w" * 40)
        self.ctrl = MasterController(ClusterConfig("sec", TOKEN, [self.master, self.worker], app_secret_key=KEY))
        self.snaps = [
            NodeSnapshot(
                node=self.worker,
                online=True,
                health={
                    "ready_for_jobs": True,
                    "tier": 2,
                    "services": {"mosquitto_1883": True},
                    "listening_ports": [{"port": 1883, "exposed": True}],
                },
            )
        ]

    def test_jobs_receive_the_login_only_when_a_broker_is_discovered(self) -> None:
        spec = JobSpec(0, "j1", command="true")
        with_mqtt = self.ctrl._with_node_env(spec, self.worker, {"PHONECLUSTER_MQTT_HOST": "192.0.2.21"}, master_lan_host="")
        self.assertEqual(with_mqtt.env["PHONECLUSTER_MQTT_PASSWORD"], derive_app_secret(KEY, "mqtt"))
        self.assertEqual(with_mqtt.env["PHONECLUSTER_MQTT_USERNAME"], "phonecluster")
        without = self.ctrl._with_node_env(spec, self.worker, {}, master_lan_host="")
        self.assertNotIn("PHONECLUSTER_MQTT_PASSWORD", without.env)
        custom = JobSpec(0, "j2", command="true", env={"PHONECLUSTER_MQTT_PASSWORD": "job-override"})
        self.assertEqual(
            self.ctrl._with_node_env(custom, self.worker, {"PHONECLUSTER_MQTT_HOST": "x"}, master_lan_host="").env[
                "PHONECLUSTER_MQTT_PASSWORD"
            ],
            "job-override",
        )

    def test_services_info_never_contains_the_broker_password(self) -> None:
        with mock.patch.object(self.ctrl, "poll_health", return_value=self.snaps):
            info = self.ctrl.get_services_info()
        self.assertTrue(info["env"].get("PHONECLUSTER_MQTT_HOST"), info["env"])
        self.assertNotIn("PHONECLUSTER_MQTT_PASSWORD", info["env"])
        self.assertNotIn(derive_app_secret(KEY, "mqtt"), json.dumps(info))


class TestDashboardCredentialsEndpoint(unittest.TestCase):
    def setUp(self) -> None:
        master = NodeConfig(id="node0", host="127.0.0.1", role="master")
        self.ctrl = MasterController(ClusterConfig("sec", TOKEN, [master], app_secret_key=KEY))
        self.dash = DashboardHTTPServer(("127.0.0.1", 0), self.ctrl, enable_pairing_beacon=False, pairing_fail_delay_sec=0.0)
        self.port = self.dash.server_address[1]
        threading.Thread(target=self.dash.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(self.dash.server_close)
        self.addCleanup(self.dash.shutdown)

    def _request(self, path: str, body: dict | None = None, token: str | None = TOKEN) -> tuple[int, dict]:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(body).encode("utf-8") if body is not None else None,
            headers=headers,
            method="POST" if body is not None else "GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            exc.close()
            return exc.code, json.loads(raw)

    def test_credentials_require_the_dashboard_token(self) -> None:
        code, _ = self._request("/api/apps/credentials", {"name": "mosquitto"}, token=None)
        self.assertEqual(code, 401)
        code, data = self._request("/api/apps/credentials", {"name": "mosquitto"})
        self.assertEqual(code, 200, data)
        self.assertEqual(data["apps"][0]["credentials"]["MQTT_PASSWORD"], derive_app_secret(KEY, "mqtt"))
        code, _ = self._request("/api/apps/credentials", {"name": "no-such-app"})
        self.assertEqual(code, 404)
        self.assertIn("async function viewAppCredentials(name)", DASHBOARD_HTML)
        self.assertIn("onclick=\"viewAppCredentials(' + jsArg(s.name) + ')\">Login</button>", DASHBOARD_HTML)

    def test_public_services_endpoint_hides_the_broker_password(self) -> None:
        worker = NodeConfig(id="node1", host="192.0.2.31", role="worker", tier=2, auth_token="w" * 40)
        snaps = [
            NodeSnapshot(
                node=worker,
                online=True,
                health={"ready_for_jobs": True, "tier": 2, "services": {"mosquitto_1883": True},
                        "listening_ports": [{"port": 1883, "exposed": True}]},
            )
        ]
        with mock.patch.object(self.ctrl, "poll_health", return_value=snaps):
            code, data = self._request("/api/services", token=None)
        self.assertEqual(code, 200, data)
        self.assertNotIn(derive_app_secret(KEY, "mqtt"), json.dumps(data))


class TestLlamaRpcAllowlist(unittest.TestCase):
    def _ctrl(self) -> MasterController:
        nodes = [
            NodeConfig(id="node0", host="192.168.1.201", role="master"),
            NodeConfig(id="node1", host="192.168.1.202", role="worker", auth_token="a" * 40),
            NodeConfig(id="usb1", host="10.77.1.2", role="worker", tags=["usb-mode:rndis"], auth_token="b" * 40),
            NodeConfig(id="loop", host="127.0.0.1", role="worker", auth_token="c" * 40),
        ]
        network = NetworkHardeningConfig.from_dict(
            {"allowed_master_ips": ["192.168.1.9"], "llama_rpc_clients": ["192.168.1.50", "10.0.0.0/24", "192.168.1.50"]}
        )
        return MasterController(ClusterConfig("rpc", TOKEN, nodes, network=network))

    def test_allowlist_covers_cluster_members_and_configured_clients_only(self) -> None:
        ctrl = self._ctrl()
        self.assertEqual(ctrl.config.network.llama_rpc_clients, ["192.168.1.50", "10.0.0.0/24"])
        allow = ctrl.build_llama_rpc_allowlist(master_lan_host="192.168.1.201").split(",")
        for expected in ("192.168.1.201", "192.168.1.202", "10.77.1.2", "10.77.1.1", "192.168.1.9", "192.168.1.50", "10.0.0.0/24"):
            self.assertIn(expected, allow)
        self.assertNotIn("127.0.0.1", allow)
        self.assertEqual(len(allow), len(set(allow)))
        with self.assertRaises(ValueError):
            NetworkHardeningConfig.from_dict({"llama_rpc_clients": [42]})

    def test_rpc_start_job_carries_the_allowlist(self) -> None:
        ctrl = self._ctrl()
        node1 = ctrl.config.get_node("node1")
        snaps = [NodeSnapshot(node1, online=True, health={"ready_for_jobs": True})]
        spec = JobSpec(0, "rpc-start", script_content="fixture", interpreter="bash", args=["llama-rpc-start"])
        with mock.patch.object(ctrl, "poll_health", return_value=snaps), mock.patch.object(
            ctrl, "exec_on_node", return_value=("ok", {"returncode": 0, "job_id": spec.job_id})
        ) as dispatch:
            self.assertTrue(ctrl.start_llama_rpc(spec)[0].ok)
        sent = dispatch.call_args.args[1]
        self.assertEqual(sent.env["PHONECLUSTER_RPC_ALLOW"], ctrl.build_llama_rpc_allowlist())
        self.assertIn("192.168.1.201", sent.env["PHONECLUSTER_RPC_ALLOW"])

    def test_guard_never_cuts_an_idle_session(self) -> None:
        # llama.cpp keeps one RPC connection across prompts and aborts if it is cut (GGML_ABORT), so the
        # guard must not time out quiet sessions; TCP keepalive drops peers that vanished instead.
        src = HELPER.read_text(encoding="utf-8")
        guard = src.split("GUARD_SRC = r'''", 1)[1].split("'''", 1)[0]
        compile(guard, "rpc-guard", "exec")
        self.assertIn("sock.settimeout(None)", guard)
        self.assertIn("socket.SO_KEEPALIVE, 1", guard)
        self.assertNotRegex(guard, r"sock\.settimeout\((?!None)")


@unittest.skipUnless(shutil.which("cc") or shutil.which("gcc"), "needs a C compiler for a fake rpc-server binary")
class TestLlamaRpcGuardHelper(unittest.TestCase):
    """Drives scripts/05_workload_helpers.sh with a compiled stand-in for llama.cpp's rpc-server."""

    FAKE_RPC_C = r"""
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static void *serve(void *arg) {
  int fd = (int)(long)arg; char buf[4096]; ssize_t n;
  while ((n = recv(fd, buf, sizeof buf, 0)) > 0) { if (send(fd, buf, (size_t)n, 0) < 0) break; }
  close(fd); return NULL;
}
int main(int argc, char **argv) {
  const char *host = "127.0.0.1"; int port = 50052, one = 1;
  for (int i = 1; i + 1 < argc; i++) {
    if (!strcmp(argv[i], "-H")) host = argv[++i]; else if (!strcmp(argv[i], "-p")) port = atoi(argv[++i]);
  }
  int s = socket(AF_INET, SOCK_STREAM, 0);
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET; a.sin_port = htons((unsigned short)port); inet_pton(AF_INET, host, &a.sin_addr);
  if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 16)) return 1;
  for (;;) { int c = accept(s, NULL, NULL); if (c < 0) continue;
    pthread_t t; pthread_create(&t, NULL, serve, (void *)(long)c); pthread_detach(t); }
}
"""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="pc-rpc-guard-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        bin_dir = self.tmp / "llama" / "build" / "bin"
        bin_dir.mkdir(parents=True)
        src = self.tmp / "fake_rpc.c"
        src.write_text(self.FAKE_RPC_C, encoding="utf-8")
        cc = shutil.which("cc") or shutil.which("gcc")
        res = subprocess.run([cc, "-O1", "-pthread", "-o", str(bin_dir / "rpc-server"), str(src)], capture_output=True, text=True)
        if res.returncode != 0:
            self.skipTest(f"cannot compile fake rpc-server: {res.stderr[:200]}")
        home = self.tmp / "home"
        home.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PHONECLUSTER_")}
        self.env.update(HOME=str(home), TMPDIR=str(home))
        self.logs = home / "phonecluster" / "logs"
        self.port = _free_port()
        self.addCleanup(self._helper, "llama-rpc-stop")

    def _helper(self, *args: str, extra: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(HELPER), *args], env={**self.env, **(extra or {})}, capture_output=True, text=True, timeout=180
        )

    @staticmethod
    def _echo(host: str, port: int, payload: bytes) -> bytes:
        with socket.create_connection((host, port), timeout=20.0) as conn:
            conn.settimeout(20.0)
            got = b""
            try:
                conn.sendall(payload)
                while len(got) < len(payload):
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    got += chunk
            except OSError:
                pass
            return got

    @staticmethod
    def _alive(pid: int) -> bool:
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[0]
        except (OSError, IndexError):
            return False
        return state != "Z"

    def test_rpc_server_is_loopback_only_behind_an_allowlisting_guard(self) -> None:
        res = self._helper(
            "llama-rpc-start", str(self.tmp / "llama"), str(self.port),
            extra={"PHONECLUSTER_RPC_ALLOW": "192.0.2.10,198.51.100.0/24"},
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("behind the PhoneCluster RPC guard", res.stdout)
        fields = (self.logs / f"llama-rpc-{self.port}.pid").read_text().split()
        self.assertEqual(len(fields), 5, fields)
        rpc_pid, backend, guard_pid = int(fields[0]), int(fields[2]), int(fields[3])
        self.assertNotEqual(backend, self.port)
        # Loopback clients are relayed to rpc-server
        self.assertEqual(self._echo("127.0.0.1", self.port, b"tensor" * 2000), b"tensor" * 2000)
        lan_ip = _local_lan_ip()
        if lan_ip and not lan_ip.startswith("127."):
            # rpc-server itself is unreachable from the LAN, and the guard drops non-allowlisted peers
            with self.assertRaises(OSError):
                socket.create_connection((lan_ip, backend), timeout=2.0).close()
            self.assertEqual(self._echo(lan_ip, self.port, b"probe"), b"")
            log = (self.logs / f"llama-rpc-{self.port}.log").read_text()
            self.assertIn(f"rejected {lan_ip}", log)
        again = self._helper("llama-rpc-start", str(self.tmp / "llama"), str(self.port))
        self.assertIn("already running", again.stdout)
        stop = self._helper("llama-rpc-stop")
        self.assertEqual(stop.returncode, 0, stop.stderr)
        deadline = time.monotonic() + 20.0
        while (self._alive(rpc_pid) or self._alive(guard_pid)) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(self._alive(rpc_pid))
        self.assertFalse(self._alive(guard_pid))
        self.assertFalse((self.logs / f"llama-rpc-{self.port}.pid").exists())

    def test_guard_exits_with_rpc_server_and_loopback_mode_skips_it(self) -> None:
        self.assertEqual(self._helper("llama-rpc-start", str(self.tmp / "llama"), str(self.port)).returncode, 0)
        fields = (self.logs / f"llama-rpc-{self.port}.pid").read_text().split()
        guard_status = Path(f"/proc/{fields[3]}/status")

        def wakeups() -> str:
            return next(line for line in guard_status.read_text().splitlines() if line.startswith("voluntary_ctxt"))

        deadline, seen, now = time.monotonic() + 15.0, "", wakeups()
        while seen != now and time.monotonic() < deadline:  # just after the start it may still be busy
            time.sleep(2.2)
            seen, now = now, wakeups()
        self.assertEqual(seen, now, "an idle guard must sleep, not look around every second")
        os.kill(int(fields[0]), 9)
        deadline = time.monotonic() + 20.0
        while self._alive(int(fields[3])) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertFalse(self._alive(int(fields[3])), "guard must stop when rpc-server dies")
        self.assertEqual(self._helper("llama-rpc-stop").returncode, 0)
        res = self._helper("llama-rpc-start", str(self.tmp / "llama"), str(self.port), "127.0.0.1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("loopback only", res.stdout)
        self.assertEqual(len((self.logs / f"llama-rpc-{self.port}.pid").read_text().split()), 2)

    def test_over_broad_or_malformed_allow_entries_are_refused(self) -> None:
        for bad in ("0.0.0.0/0", "10.0.0.0/7", "-rf", "a b"):
            res = self._helper("llama-rpc-start", str(self.tmp / "llama"), str(self.port), "0.0.0.0", bad)
            self.assertEqual(res.returncode, 2, (bad, res.stdout, res.stderr))


class TestMosquittoLauncher(unittest.TestCase):
    LAUNCHER = EDGE_DIR / "mosquitto_start.sh"

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="pc-mosq-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        fake_bin = self.tmp / "bin"
        fake_bin.mkdir()
        # Like the real `mosquitto_passwd -U FILE`: hash the plain "user:password" lines in place.
        (fake_bin / "mosquitto_passwd").write_text(
            '#!/bin/sh\n[ "$1" = "-U" ] && [ "$#" -eq 2 ] || exit 9\n'
            'echo "$(id -u) $(stat -c %a "$2") $(cat "$2")" > "$2.seen"\n'
            'sed -i "s/:.*/:\\$7\\$fakehash/" "$2"\n',
            encoding="utf-8",
        )
        (fake_bin / "mosquitto").write_text('#!/bin/sh\necho "MOSQUITTO $*"\n', encoding="utf-8")
        for exe in fake_bin.iterdir():
            exe.chmod(0o755)
        self.base_env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"}
        self.conf_dir = self.tmp / "conf"

    def _run(self, password: str | None, *extra: str) -> subprocess.CompletedProcess:
        env = dict(self.base_env, MQTT_USERNAME="phonecluster")
        env.pop("MQTT_PASSWORD", None)
        if password is not None:
            env["MQTT_PASSWORD"] = password
        return subprocess.run(
            ["sh", str(self.LAUNCHER), str(self.conf_dir), *extra], env=env, capture_output=True, text=True, timeout=180
        )

    def _conf(self) -> str:
        return (self.conf_dir / "mosquitto.conf").read_text(encoding="utf-8")

    def test_password_enables_authenticated_lan_listener(self) -> None:
        res = self._run("f" * 32, str(self.tmp / "data"), "-v")
        self.assertEqual(res.returncode, 0, res.stderr)
        conf = self._conf()
        self.assertTrue(conf.startswith("# phonecluster-managed"))
        self.assertIn("listener 1883 0.0.0.0\nallow_anonymous false\n", conf)
        self.assertIn(f"password_file {self.conf_dir}/passwd", conf)
        self.assertIn(f"persistence_location {self.tmp / 'data'}/", conf)
        passwd = self.conf_dir / "passwd"
        self.assertEqual(passwd.read_text(), "phonecluster:$7$fakehash\n")
        self.assertEqual(stat.S_IMODE(passwd.stat().st_mode), 0o600)
        self.assertIn(f"MOSQUITTO -c {self.conf_dir}/mosquitto.conf -v", res.stdout)
        # The plain password reached mosquitto_passwd in a private file, never as an argument.
        seen = (self.conf_dir / "passwd.tmp.seen").read_text().split()
        self.assertEqual(seen[1:], ["600", "phonecluster:" + "f" * 32])

    def test_password_with_a_line_break_is_refused(self) -> None:
        res = self._run("abc\ndef")
        self.assertEqual(res.returncode, 2)
        self.assertIn("must not contain line breaks", res.stderr)
        self.assertFalse((self.conf_dir / "passwd").exists())

    def test_missing_or_unresolved_password_fails_closed_to_localhost(self) -> None:
        for pw in (None, "", "{{secret:mqtt}}", "change-me-phonecluster"):
            res = self._run(pw)
            self.assertEqual(res.returncode, 0, res.stderr)
            conf = self._conf()
            self.assertIn("listener 1883 127.0.0.1\nallow_anonymous true\n", conf, pw)
            self.assertNotIn("0.0.0.0", conf)
            self.assertIn("restricted to 127.0.0.1", res.stderr)

    def test_legacy_anonymous_defaults_are_upgraded_but_hand_edits_are_kept(self) -> None:
        self.conf_dir.mkdir()
        for legacy in (
            "listener 1883 0.0.0.0\nallow_anonymous true\n",
            "listener 1883 0.0.0.0\nallow_anonymous true\npersistence true\npersistence_location /mosquitto/data/\n",
        ):
            (self.conf_dir / "mosquitto.conf").write_text(legacy, encoding="utf-8")
            self.assertEqual(self._run("e" * 32).returncode, 0)
            self.assertIn("allow_anonymous false", self._conf())
        custom = "listener 1883 0.0.0.0\nallow_anonymous true\nlog_type all\n"
        (self.conf_dir / "mosquitto.conf").write_text(custom, encoding="utf-8")
        res = self._run("e" * 32)
        self.assertEqual(self._conf(), custom)
        self.assertIn("allows anonymous clients", res.stderr)


class TestTuyaBridgeControlAuth(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_script("tuya_bridge_auth_test", EDGE_DIR / "tuya_local_bridge.py")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.calls: list[tuple] = []

    def _serve(self, token: str) -> int:
        bridge = self.mod.TuyaLocalBridge(
            Path(self.tmp.name), api_token=token, driver_fn=lambda dev, action, dps: self.calls.append((action, dps)) or {"dps": dps or {"1": True}}
        )
        srv = ThreadingHTTPServer(("127.0.0.1", 0), self.mod.make_handler(bridge))
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    @staticmethod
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
            with urllib.request.urlopen(req, timeout=20.0) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            exc.close()
            return exc.code

    def test_control_endpoints_require_the_bridge_token(self) -> None:
        port = self._serve("bridge-token-123")
        device = {"id": "plug1", "ip": "192.168.1.77", "local_key": "k-secret"}
        self.assertEqual(self._call(port, "POST", "/devices", device), 401)
        self.assertEqual(self._call(port, "POST", "/devices", device, token="wrong"), 401)
        self.assertEqual(self._call(port, "POST", "/devices", device, token="bridge-token-123"), 200)
        self.assertEqual(self._call(port, "POST", "/device/plug1/dps", {"dps": {"1": False}}), 401)
        self.assertEqual(self._call(port, "POST", "/device/plug1/dps", {"dps": {"1": False}}, token="bridge-token-123"), 200)
        self.assertEqual(self.calls[-1], ("set_dps", {"1": False}))
        self.assertEqual(self._call(port, "GET", "/device/plug1/status"), 401)
        self.assertEqual(self._call(port, "DELETE", "/devices/plug1"), 401)
        self.assertEqual(self._call(port, "GET", "/devices"), 200)
        self.assertEqual(self._call(port, "DELETE", "/devices/plug1", token="bridge-token-123"), 200)

    def test_control_api_is_disabled_without_a_configured_token(self) -> None:
        port = self._serve("")
        self.assertEqual(self._call(port, "POST", "/devices", {"id": "p", "ip": "192.168.1.5", "local_key": "k"}, token="x"), 403)

    def test_mqtt_publish_logs_in_when_configured(self) -> None:
        bridge = self.mod.TuyaLocalBridge(
            Path(self.tmp.name), mqtt_host="192.168.1.10", mqtt_username="phonecluster", mqtt_password="p" * 32
        )
        with mock.patch.object(self.mod, "mqtt_publish_direct") as publish:
            bridge._publish_mqtt("plug1", {"on": True})
        self.assertEqual(publish.call_args.args[2:5], ("phonecluster", "p" * 32, "phonecluster/tuya/plug1/state"))


class TestAirQualityHubAuthWiring(unittest.TestCase):
    def test_hub_sends_bridge_token_and_mqtt_login(self) -> None:
        mod = _load_script("air_quality_hub_auth_test", EDGE_DIR / "air_quality_hub.py")
        now = [1700000000.0]
        http_events: list[tuple[str, str, dict, bytes]] = []

        def _http_cb(method: str, url: str, headers: dict, body: bytes) -> tuple[int, str]:
            http_events.append((method, url, headers, body))
            return 200, '{"ok":true}'

        with tempfile.TemporaryDirectory() as td:
            hub = mod.AirQualityHub(
                Path(td) / "air.db",
                mqtt_host="127.0.0.1",
                clock=lambda: now[0],
                mqtt_publish_fn=lambda topic, payload, retain: None,
                http_dispatch_fn=_http_cb,
                mqtt_username="phonecluster",
                mqtt_password="m" * 32,
                tuya_bridge_token="bridge-token-xyz",
            )
            try:
                with mock.patch.object(mod.MqttLink, "start"):  # its login on the wire: test_bundled_air_hub
                    hub.start_mqtt_listener()
                self.assertEqual(hub._mqtt_link._login, ("phonecluster", "m" * 32))
                hub.register_device(
                    {
                        "id": "tuya_purifier",
                        "type": "air_purifier",
                        "transport": "tuya_bridge",
                        "bridge_url": "http://192.168.1.60:8196",
                        "tuya_device_id": "purifier1",
                    }
                )
                hub.update_thresholds({"pm2_5": 35.0})
                hub.ingest({"ts": now[0], "pm2_5": 3.0})
                now[0] += 10
                hub.ingest({"ts": now[0], "pm2_5": 16.0})
            finally:
                hub.close()
        bridge_calls = [e for e in http_events if "/device/purifier1/dps" in e[1]]
        self.assertTrue(bridge_calls, http_events)
        self.assertEqual(bridge_calls[-1][2].get("Authorization"), "Bearer bridge-token-xyz")
        anon = mod.MqttLink("127.0.0.1", 1, "phonecluster", "", topics=(), will_topic="t", on_message=print, on_connect=print, on_lost=print)
        self.assertIsNone(anon._login)


class TestCatalogLoadsWithPlaceholders(unittest.TestCase):
    def test_every_catalog_profile_still_validates(self) -> None:
        names = [p["name"] for p in AppCatalog().list_profiles()]
        self.assertIn("mosquitto", names)
        self.assertEqual(len(names), len(_catalog_files()))


if __name__ == "__main__":
    unittest.main()
