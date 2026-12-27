"""Pinned TLS for the Master -> Worker control API: certificates, pinning, mismatch refusal, and fallbacks."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterator
from unittest import mock

from phonecluster import cli, workertls
from phonecluster.config import (
    AdbNodeConfig,
    ClusterConfig,
    NetworkHardeningConfig,
    NodeConfig,
    SafetyConfig,
    config_revision,
    create_default_config,
    load_config,
    save_config,
    validate_tls_fingerprint,
)
from phonecluster.dashboard import DASHBOARD_HTML, DashboardHTTPServer, _collect_live
from phonecluster.doctor import _live_tls_checks, run_doctor
from phonecluster.master import JobSpec, MasterController, NodeSnapshot
from phonecluster.netguard import audit_cluster_network
from phonecluster.pairing import PairingManager, StandalonePairingServer, join_cluster_via_pairing
from phonecluster.worker import WorkerHTTPServer, WorkerState
from phonecluster.workertls import (
    MODE_LEGACY_HTTP,
    MODE_LOCAL_HTTP,
    MODE_TLS,
    MODE_UNPINNED,
    TLSIdentityError,
    WorkerTLSIdentity,
    WorkerTLSPinMismatch,
    WorkerTLSPolicyError,
    WorkerTransportPolicy,
)

REPO = Path(__file__).resolve().parents[1]
HAVE_OPENSSL = workertls.find_openssl() is not None
FP_A = "ab" * 32
FP_B = "cd" * 32
TOKEN = "node-token-0123456789abcdef"
ADMIN = "admin-token-0123456789abcdef"


def _ok_health() -> dict[str, Any]:
    return {"temp_c": 31.0, "mem_total_mb": 4096, "mem_available_mb": 2048, "cpu_cores": 8, "load_1m": 0.1, "os_env": "linux"}


def _worker_state(node_id: str = "node1", **kwargs: Any) -> WorkerState:
    return WorkerState(
        node_id=node_id, role="worker", auth_token=TOKEN, safety=SafetyConfig(), health_provider=_ok_health, **kwargs
    )


@contextlib.contextmanager
def _serve(state: WorkerState, identity: WorkerTLSIdentity | None = None) -> Iterator[int]:
    ctx = workertls.build_server_context(identity.cert_path, identity.key_path) if identity else None
    if identity is not None:
        state.tls_fingerprint = identity.fingerprint
    srv = WorkerHTTPServer(("127.0.0.1", 0), state, tls_context=ctx)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=20.0)


def _controller(*nodes: NodeConfig) -> MasterController:
    master = NodeConfig(id="node0", host="127.0.0.1", role="master", worker_port=1)
    return MasterController(ClusterConfig(cluster_name="tls-test", auth_token=ADMIN, nodes=[master, *nodes]))


def _node(**kwargs: Any) -> NodeConfig:
    base: dict[str, Any] = {"id": "node1", "host": "127.0.0.1", "auth_token": TOKEN}
    base.update(kwargs)
    return NodeConfig(**base)


class _FakeResponse(io.BytesIO):
    status = 200

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class TestFingerprintsAndConfig(unittest.TestCase):
    def test_fingerprint_forms_normalize_and_bad_ones_are_rejected(self) -> None:
        colon = ":".join(["AB"] * 32)
        for raw in (FP_A, FP_A.upper(), colon, f"sha256:{colon}", f"SHA256 Fingerprint={colon}", f" {colon} "):
            self.assertEqual(validate_tls_fingerprint(raw), FP_A)
        self.assertEqual(validate_tls_fingerprint(None), "")
        self.assertEqual(validate_tls_fingerprint("  "), "")
        for bad in ("ab" * 31, "zz" * 32, FP_A + "00", 42):
            with self.assertRaises(ValueError):
                validate_tls_fingerprint(bad)
        self.assertEqual(workertls.format_fingerprint(FP_A), colon)
        self.assertEqual(workertls.short_fingerprint(FP_A), "ABAB:ABAB:ABAB:ABAB")

    def test_node_fields_round_trip_and_validate(self) -> None:
        node = NodeConfig.from_dict({"id": "n1", "host": "192.0.2.5", "tls_fingerprint": ":".join(["CD"] * 32)})
        self.assertEqual(node.tls_fingerprint, FP_B)
        self.assertFalse(node.legacy_http)
        self.assertTrue(node.base_url.startswith("https://"))
        self.assertTrue(NodeConfig("n2", "192.0.2.6").base_url.startswith("http://"))
        cfg = ClusterConfig(cluster_name="c", auth_token=ADMIN, nodes=[node, NodeConfig("n2", "192.0.2.6", legacy_http=True)])
        again = ClusterConfig.from_dict(json.loads(json.dumps(cfg.to_dict())))
        self.assertEqual(again.get_node("n1").tls_fingerprint, FP_B)
        self.assertTrue(again.get_node("n2").legacy_http)
        self.assertFalse(again.network.require_worker_tls)
        with self.assertRaisesRegex(ValueError, "tls_fingerprint for node 'n1'"):
            NodeConfig.from_dict({"id": "n1", "host": "192.0.2.5", "tls_fingerprint": "nope"})
        with self.assertRaisesRegex(ValueError, "legacy_http"):
            NodeConfig.from_dict({"id": "n1", "host": "192.0.2.5", "legacy_http": "yes"})


class TestTransportPolicy(unittest.TestCase):
    def test_policy_modes(self) -> None:
        adb = AdbNodeConfig("SERIAL1", 8765, 8022, 25000)
        cases = [
            (_node(host="192.0.2.10", tls_fingerprint=FP_A), MODE_TLS),
            (_node(host="192.0.2.10", tls_fingerprint=FP_A, legacy_http=True), MODE_TLS),  # a pin always wins
            (_node(host="192.0.2.10", legacy_http=True), MODE_LEGACY_HTTP),
            (_node(host="127.0.0.1"), MODE_LOCAL_HTTP),
            (_node(host="127.0.0.1", adb=adb, worker_port=18761), MODE_UNPINNED),  # ADB forwards cross USB
            (_node(host="127.0.0.1", tags=["usb-mode:adb"]), MODE_UNPINNED),
            (_node(host="192.0.2.10"), MODE_UNPINNED),
            (_node(host="phone.lan"), MODE_UNPINNED),  # hostnames are never assumed local
        ]
        for node, mode in cases:
            with self.subTest(node=node.host, tags=node.tags, adb=node.adb is not None):
                self.assertEqual(workertls.worker_transport_policy(node).mode, mode)

    def test_same_host_detection_uses_route_source(self) -> None:
        workertls._local_addr_cache.clear()
        self.addCleanup(workertls._local_addr_cache.clear)
        with mock.patch.object(workertls, "_route_source_is_self", return_value=True) as probe:
            self.assertTrue(workertls.is_same_host_endpoint("192.0.2.77"))
            self.assertTrue(workertls.is_same_host_endpoint("192.0.2.77"))  # cached
            self.assertEqual(probe.call_count, 1)
            self.assertEqual(workertls.worker_transport_policy(_node(host="192.0.2.77")).mode, MODE_LOCAL_HTTP)
        self.assertFalse(workertls.is_same_host_endpoint("224.0.0.1"))

    def test_opener_refuses_unpinned_and_unbuilt_requests_without_connecting(self) -> None:
        opener = workertls.build_worker_opener()
        unpinned = workertls.worker_request(_node(host="192.0.2.10"), "192.0.2.10", 8765, "/health")
        raw = urllib.request.Request("http://192.0.2.10:8765/health")
        messages: list[str] = []
        with mock.patch("socket.create_connection") as connect:
            for req in (unpinned, raw):
                with self.assertRaises(urllib.error.URLError) as ctx:
                    opener.open(req, timeout=20.0)
                self.assertIsInstance(ctx.exception.reason, WorkerTLSPolicyError)
                self.assertIsInstance(ctx.exception.reason, ConnectionRefusedError)
                messages.append(str(ctx.exception.reason))
            connect.assert_not_called()
        self.assertIn("pc sync", messages[0])
        self.assertIn("worker_request()", messages[1])

    def test_unpinned_job_is_reported_undelivered_with_a_fix(self) -> None:
        node = _node(host="192.0.2.10")
        ctrl = _controller(node)
        with mock.patch("socket.create_connection") as connect:
            kind, data = ctrl.exec_on_node(node, JobSpec(index=0, job_id="j1", command="true"))
            snap = ctrl.check_node_health(node)
        connect.assert_not_called()
        self.assertEqual(kind, "retryable")  # never "unknown": nothing was sent
        self.assertIn("no pinned TLS certificate", data["error"])
        self.assertIn("pc tls allow-http node1", data["error"])
        self.assertFalse(snap.online)
        self.assertIn("pc sync", snap.error)

    def test_every_master_call_site_sends_through_the_pinned_transport(self) -> None:
        pinned = _node(host="192.0.2.10", tls_fingerprint=FP_A)
        ctrl = _controller(pinned)
        seen: list[urllib.request.Request] = []

        def fake_open(req: urllib.request.Request, timeout: float | None = None) -> _FakeResponse:
            seen.append(req)
            path = req.selector.split("?", 1)[0]
            body: dict[str, Any] = {"node_id": "node1"}
            if path == "/exec":
                body.update(job_id=json.loads(req.data or b"{}")["job_id"], returncode=0)
            elif path == "/config":
                body.update(updated=True, persisted=True)
            elif path == "/workloads/llama-rpc-stop":
                body.update(ok=True)
            elif path == "/services":
                body.update(services=[])
            elif path == "/jobs":
                body.update(active=[], recent=[])
            return _FakeResponse(json.dumps(body).encode())

        with mock.patch("phonecluster.master._DIRECT_OPENER.open", side_effect=fake_open), mock.patch(
            "phonecluster.transport._DIRECT_OPENER.open", side_effect=fake_open
        ), mock.patch("phonecluster.apps._DIRECT_OPENER.open", side_effect=fake_open):
            self.assertTrue(ctrl.check_node_health(pinned).online)
            self.assertEqual(ctrl.exec_on_node(pinned, JobSpec(index=0, job_id="j2", command="true"))[0], "ok")
            self.assertTrue(ctrl.get_node_jobs(pinned)["online"])
            self.assertTrue(ctrl.push_config_to_node(pinned)["ok"])
            self.assertTrue(ctrl.push_thermal_to_node(pinned)["ok"])
            ctrl.cancel_node_job("node1", "j2")
            self.assertTrue(ctrl.stop_llama_rpc()[1]["ok"])
            self.assertEqual(ctrl.apps._worker_request(pinned, "GET", "/services")[0], 200)
            ok, _ms, err = ctrl.transport._default_probe_plane(pinned, "wifi", "192.0.2.10", 8765, 1.0)
            self.assertTrue(ok, err)
        worker_calls = [r for r in seen if "192.0.2.10" in r.host]
        self.assertGreaterEqual(len(worker_calls), 9)
        for req in worker_calls:
            policy = getattr(req, "pc_worker_policy", None)
            self.assertIsInstance(policy, WorkerTransportPolicy, req.full_url)
            self.assertEqual((policy.mode, policy.fingerprint), (MODE_TLS, FP_A), req.full_url)
            self.assertTrue(req.full_url.startswith("https://"), req.full_url)
            self.assertTrue(req.get_header("Authorization", "").startswith("PC-HMAC-SHA256 "))
        config_push = next(r for r in worker_calls if r.selector == "/config")
        self.assertIn("require_worker_tls", json.loads(config_push.data)["network"])
        self.assertTrue(ctrl.transport.control_base_url(pinned).startswith("https://"))


class TestWorkerTLSState(unittest.TestCase):
    def test_health_reports_tls_and_live_push_requires_a_certificate(self) -> None:
        plain = _worker_state()
        self.assertEqual(plain.get_health()["tls"], {"enabled": False, "fingerprint_sha256": "", "plain_http_allowed": True})
        with self.assertLogs("phonecluster.worker", level="WARNING"):
            status, receipt = plain.apply_live_config({"network": {"require_worker_tls": True}})
        self.assertEqual(status, 200)
        self.assertFalse(receipt["require_worker_tls"])
        self.assertIn("no TLS certificate", receipt["tls_warning"])

        served = _worker_state(tls_fingerprint=FP_A)
        status, receipt = served.apply_live_config({"network": {"require_worker_tls": True}})
        self.assertTrue(receipt["require_worker_tls"])
        self.assertNotIn("tls_warning", receipt)
        self.assertEqual(served.get_health()["tls"], {"enabled": True, "fingerprint_sha256": FP_A, "plain_http_allowed": False})
        served.apply_live_config({"network": {"require_signed_requests": True}})
        self.assertTrue(served.require_worker_tls, "unrelated pushes keep the TLS requirement")

    def test_setup_worker_tls_fails_closed_when_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(workertls, "find_openssl", return_value=None):
            with self.assertRaisesRegex(TLSIdentityError, "openssl"):
                workertls.setup_worker_tls("node1", require=True, tls_dir=tmp)
            with self.assertLogs("phonecluster.workertls", level="WARNING"):
                self.assertEqual(workertls.setup_worker_tls("node1", tls_dir=tmp), (None, None))
            self.assertFalse(any(Path(tmp).iterdir()))
            with self.assertRaises(TLSIdentityError):
                workertls.setup_worker_tls("node1", require=True, disabled=True, tls_dir=tmp)

            cfg_path = Path(tmp) / "cluster.json"
            cfg = create_default_config(master_host="127.0.0.1", worker_hosts=["192.0.2.30"])
            cfg.network.require_worker_tls = True
            save_config(cfg, cfg_path)
            err = io.StringIO()
            with contextlib.redirect_stderr(err), mock.patch.object(cli, "serve_worker") as serve:
                rc = cli.main(["--config", str(cfg_path), "worker", "--node-id", "node1", "--tls-dir", tmp])
            self.assertEqual(rc, 2)
            serve.assert_not_called()
            self.assertIn("require_worker_tls", err.getvalue())

    def test_ensure_without_openssl_reports_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(workertls, "find_openssl", return_value=None):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(workertls.main(["ensure", "--tls-dir", tmp]), 0)
            result = json.loads(out.getvalue())
            self.assertFalse(result["available"])
            self.assertIn("openssl", result["error"])


@unittest.skipUnless(HAVE_OPENSSL, "openssl command not installed")
class TestWorkerIdentity(unittest.TestCase):
    def test_created_once_private_and_matching_openssl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tls_dir = Path(tmp) / "tls"
            first = workertls.ensure_worker_identity(tls_dir, common_name="phonecluster-node1")
            self.assertIsNotNone(first)
            assert first is not None
            self.assertTrue(first.created)
            self.assertEqual(stat.S_IMODE(tls_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(first.key_path.stat().st_mode), 0o600)
            out = subprocess.run(
                ["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", str(first.cert_path)],
                capture_output=True, text=True, check=True,
            ).stdout
            self.assertEqual(validate_tls_fingerprint(out.strip()), first.fingerprint)
            again = workertls.ensure_worker_identity(tls_dir)
            assert again is not None
            self.assertEqual((again.fingerprint, again.created), (first.fingerprint, False))
            self.assertEqual(sorted(p.name for p in tls_dir.iterdir() if not p.name.startswith(".")),
                             [workertls.CERT_FILENAME, workertls.KEY_FILENAME])

    def test_broken_certificate_is_reported_never_replaced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            identity = workertls.ensure_worker_identity(tmp)
            assert identity is not None
            identity.cert_path.write_text("garbage", encoding="ascii")
            with self.assertRaisesRegex(TLSIdentityError, "pc sync"):
                workertls.ensure_worker_identity(tmp)
            self.assertEqual(identity.cert_path.read_text(encoding="ascii"), "garbage")
            identity.cert_path.unlink()  # Incomplete pair (key only) is regenerated.
            fresh = workertls.ensure_worker_identity(tmp)
            assert fresh is not None
            self.assertTrue(fresh.created)
            self.assertNotEqual(fresh.fingerprint, identity.fingerprint)

    def test_rsa_fallback_for_openssl_without_ec(self) -> None:
        real_run = subprocess.run

        def no_ec(cmd: list[str], *args: Any, **kwargs: Any) -> Any:
            if "-pkeyopt" in cmd:
                return subprocess.CompletedProcess(cmd, 1, "", "unknown curve name\n")
            return real_run(cmd, *args, **kwargs)

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(workertls.subprocess, "run", side_effect=no_ec):
            identity = workertls.ensure_worker_identity(tmp)
        assert identity is not None
        self.assertTrue(identity.created)


@unittest.skipUnless(HAVE_OPENSSL, "openssl command not installed")
class TestPinnedTLSEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        root = Path(cls._tmp.name)
        cls.id_a = workertls.ensure_worker_identity(root / "a", common_name="phonecluster-a")
        cls.id_b = workertls.ensure_worker_identity(root / "b", common_name="phonecluster-b")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_pinned_worker_runs_jobs_over_tls_only(self) -> None:
        state = _worker_state(require_worker_tls=True)  # Plain HTTP refused: success proves TLS was used.
        with _serve(state, self.id_a) as port:
            node = _node(worker_port=port, tls_fingerprint=self.id_a.fingerprint)
            ctrl = _controller(node)
            snap = ctrl.check_node_health(node)
            self.assertTrue(snap.online, snap.error)
            self.assertEqual(snap.health["tls"]["fingerprint_sha256"], self.id_a.fingerprint)
            kind, data = ctrl.exec_on_node(node, JobSpec(index=0, job_id="tls-1", command="echo pinned-ok", timeout_sec=20))
            self.assertEqual(kind, "ok", data)
            self.assertIn("pinned-ok", data["stdout"])
            self.assertEqual(ctrl.apps._worker_request(node, "GET", "/services")[0], 200)
            code, body = ctrl.apps._worker_request(node, "POST", "/services/logs", payload={"apps": [{"name": "gone", "tail": 5}]})
            self.assertEqual((code, body["later"]), (200, []))
            self.assertIn("not found", body["apps"]["gone"]["error"])
            self.assertEqual(workertls.probe_worker_certificate("127.0.0.1", port), self.id_a.fingerprint)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=20.0)
            try:
                self.assertEqual(ctx.exception.code, 426)
                self.assertIn("TLS required", json.loads(ctx.exception.read())["error"])
            finally:
                ctx.exception.close()

    def test_fingerprint_mismatch_is_refused_before_anything_is_sent(self) -> None:
        state = _worker_state()
        with _serve(state, self.id_a) as port:
            node = _node(worker_port=port, tls_fingerprint=self.id_b.fingerprint)
            ctrl = _controller(node)
            snap = ctrl.check_node_health(node)
            self.assertFalse(snap.online)
            self.assertIn("fingerprint mismatch", snap.error)
            kind, data = ctrl.exec_on_node(node, JobSpec(index=0, job_id="tls-2", command="echo leaked"))
            self.assertEqual(kind, "retryable")
            self.assertIn("fingerprint mismatch", data["error"])
            self.assertEqual(state.list_jobs()["recent"], [])  # The worker never saw the job.
            ok, _ms, err = ctrl.transport._default_probe_plane(node, "wifi", "127.0.0.1", port, 2.0)
            self.assertFalse(ok)
            self.assertIn("mismatch", err)
            opener = workertls.build_worker_opener()
            with self.assertRaises(urllib.error.URLError) as ctx:
                opener.open(workertls.worker_request(node, "127.0.0.1", port, "/health"), timeout=20.0)
            self.assertIsInstance(ctx.exception.reason, WorkerTLSPinMismatch)
            self.assertEqual(ctx.exception.reason.actual, self.id_a.fingerprint)
            self.assertEqual(_live_tls_checks([snap])[0].name, "TLS Certificate Pin Mismatch")

    def test_pinned_node_on_a_plain_http_worker_fails_the_handshake(self) -> None:
        with _serve(_worker_state()) as port:
            node = _node(worker_port=port, tls_fingerprint=self.id_a.fingerprint)
            snap = _controller(node).check_node_health(node)
        self.assertFalse(snap.online)
        self.assertIn("TLS handshake", snap.error)

    def test_explicit_legacy_fallback_and_adb_forward(self) -> None:
        adb = AdbNodeConfig("SERIAL1", 8765, 8022, 25000)
        state = _worker_state()
        with _serve(state, self.id_a) as port:
            refused = _node(worker_port=port, adb=adb)
            kind, _data = _controller(refused).exec_on_node(refused, JobSpec(index=0, job_id="adb-0", command="true"))
            self.assertEqual(kind, "retryable")
            self.assertEqual(state.list_jobs()["recent"], [])
            legacy = _node(worker_port=port, adb=adb, legacy_http=True)
            kind, data = _controller(legacy).exec_on_node(legacy, JobSpec(index=0, job_id="adb-1", command="echo legacy"))
            self.assertEqual(kind, "ok", data)
            pinned = _node(worker_port=port, adb=adb, tls_fingerprint=self.id_a.fingerprint)
            self.assertTrue(_controller(pinned).check_node_health(pinned).online)
            state.require_worker_tls = True
            kind, data = _controller(legacy).exec_on_node(legacy, JobSpec(index=0, job_id="adb-2", command="true"))
            self.assertEqual((kind, data.get("http_status")), ("error", 426))
            self.assertIn("TLS required", data["error"])

    def test_dual_plane_failover_keeps_the_pin_on_every_plane(self) -> None:
        usb_state, wifi_state = _worker_state("phone1"), _worker_state("phone1")
        # The USB endpoint presents another certificate (as an interceptor would); Wi-Fi is the real worker.
        with _serve(usb_state, self.id_b) as usb_port, _serve(wifi_state, self.id_a) as wifi_port:
            node = _node(
                id="phone1", worker_port=usb_port, usb_host="127.0.0.1", usb_worker_port=usb_port,
                wifi_host="127.0.0.1", wifi_worker_port=wifi_port, tls_fingerprint=self.id_a.fingerprint,
            )
            ctrl = _controller(node)
            ctrl.config.transport.failover_threshold = 1
            self.assertTrue(node.has_dual_plane())
            snap = ctrl.check_node_health(node)
            self.assertTrue(snap.online, snap.error)
            row = next(r for r in ctrl.transport.status()["nodes"] if r["node_id"] == "phone1")
            self.assertEqual((row["state"], row["control_plane"]), ("failover_wifi_only", "wifi"))
            self.assertIn("mismatch", row["usb"]["last_error"])
            kind, data = ctrl.exec_on_node(node, JobSpec(index=0, job_id="dp-1", command="echo over-wifi"))
            self.assertEqual(kind, "ok", data)
            self.assertEqual(usb_state.list_jobs()["recent"], [])

        with _serve(_worker_state("phone1"), self.id_a) as usb_port, _serve(_worker_state("phone1"), self.id_a) as wifi_port:
            node = _node(
                id="phone1", worker_port=usb_port, usb_host="127.0.0.1", usb_worker_port=usb_port,
                wifi_host="127.0.0.1", wifi_worker_port=wifi_port, tls_fingerprint=self.id_a.fingerprint,
            )
            row = next(r for r in _controller(node).transport.probe_all()["nodes"] if r["node_id"] == "phone1")
            self.assertEqual((row["state"], row["usb"]["status"], row["wifi"]["status"]), ("dual_plane", "up", "up"))


class TestPairingDeliversFingerprint(unittest.TestCase):
    def _pair(self, tmp: Path, identity: WorkerTLSIdentity | None, tamper: bool = False) -> tuple[dict[str, Any], Path]:
        master_path = tmp / "master.json"
        save_config(create_default_config(master_host="127.0.0.1", worker_hosts=[]), master_path)
        mgr = PairingManager(load_config(master_path), master_path, pair_port=0, fail_delay_sec=0.0, enable_beacon=False)
        srv = StandalonePairingServer(("127.0.0.1", 0), mgr)
        port = srv.server_address[1]
        pin = mgr.open_session(ttl_sec=60, max_devices=1, pair_port=port)["pin"]
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        from phonecluster import pairing

        real_http_json = pairing._http_json

        def interceptor(url: str, method: str = "GET", body: dict[str, Any] | None = None, timeout: float = 10.0) -> Any:
            if tamper and body and isinstance(body.get("metadata"), dict):
                body = {**body, "metadata": {**body["metadata"], "tls_fingerprint": FP_B}}
            return real_http_json(url, method=method, body=body, timeout=timeout)

        try:
            with mock.patch("phonecluster.pairing.ensure_worker_identity", return_value=identity), mock.patch(
                "phonecluster.pairing._http_json", side_effect=interceptor
            ):
                res = join_cluster_via_pairing("127.0.0.1", port, pin, tmp / "worker.json", worker_port=8765)
        finally:
            mgr.close_session()
            srv.shutdown()
            srv.server_close()
        return res, master_path

    def test_pairing_pins_the_attested_certificate(self) -> None:
        identity = WorkerTLSIdentity(Path("c.pem"), Path("k.pem"), FP_A, created=True)
        with tempfile.TemporaryDirectory() as tmp:
            res, master_path = self._pair(Path(tmp), identity)
            self.assertTrue(res["tls_pinned"])
            node = load_config(master_path).get_node(res["node_id"])
            self.assertEqual((node.tls_fingerprint, node.legacy_http), (FP_A, False))

    def test_tampered_fingerprint_breaks_the_pin_proof(self) -> None:
        identity = WorkerTLSIdentity(Path("c.pem"), Path("k.pem"), FP_A, created=True)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "PIN"):
                self._pair(Path(tmp), identity, tamper=True)
            self.assertEqual([n.id for n in load_config(Path(tmp) / "master.json").nodes], ["node0"])

    def test_phone_without_openssl_joins_unpinned_and_bad_fingerprints_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res, master_path = self._pair(Path(tmp), None)
            self.assertFalse(res["tls_pinned"])
            self.assertIn("openssl", res["tls_error"])
            node = load_config(master_path).get_node(res["node_id"])
            self.assertEqual(workertls.node_transport_summary(node), MODE_LOCAL_HTTP)  # loopback in this test
            self.assertEqual(node.tls_fingerprint, "")
        bogus = WorkerTLSIdentity(Path("c.pem"), Path("k.pem"), "not-a-fingerprint")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "tls_fingerprint"):
                self._pair(Path(tmp), bogus)


@unittest.skipUnless(HAVE_OPENSSL and shutil.which("tar") and shutil.which("bash"), "needs openssl, tar and bash")
class TestSyncPinsFingerprint(unittest.TestCase):
    def test_sync_creates_and_pins_the_worker_certificate_over_ssh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, remote, bindir = root / "home", root / "remote", root / "bin"
            for d in (home, bindir):
                d.mkdir()
            cfg_path = root / "cluster.json"
            save_config(create_default_config(master_host="127.0.0.1", worker_hosts=["127.0.0.1"]), cfg_path)
            ssh = bindir / "ssh"
            # Run every remote step locally under a throwaway HOME, except restarting the worker.
            ssh.write_text(
                f"#!{sys.executable}\n"
                "import subprocess, sys\n"
                "command = sys.argv[-1]\n"
                "data = sys.stdin.buffer.read()\n"
                "if command.startswith('bash -s --'):\n"
                "    raise SystemExit(0)\n"
                "raise SystemExit(subprocess.run(['sh', '-c', command], input=data).returncode)\n",
                encoding="utf-8",
            )
            ssh.chmod(0o700)
            env = {k: v for k, v in os.environ.items() if k != workertls.TLS_DIR_ENV}
            env.update(HOME=str(home), PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}")
            cmd = ["bash", str(REPO / "scripts" / "03_sync_cluster.sh"), "--config", str(cfg_path),
                   "--node-id", "node1", "--remote-dir", str(remote)]
            first = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=180)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertIn("TLS: pinned 'node1'", first.stdout)
            worker_identity = workertls.load_worker_identity(home / ".phonecluster" / "tls")
            assert worker_identity is not None
            self.assertEqual(load_config(cfg_path).get_node("node1").tls_fingerprint, worker_identity.fingerprint)
            scoped = json.loads((remote / "config" / "cluster.json").read_text(encoding="utf-8"))
            self.assertIs(scoped["network"]["require_worker_tls"], False)
            second = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=180)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertIn("certificate unchanged", second.stdout)


class TestDoctorAuditAndCli(unittest.TestCase):
    def _config(self, path: Path, *, unpinned: bool = True, legacy: bool = True) -> ClusterConfig:
        nodes = [NodeConfig("node0", "127.0.0.1", role="master"),
                 NodeConfig("node1", "192.0.2.21", tls_fingerprint=FP_A, auth_token="t1-0123456789abcdef")]
        if legacy:
            nodes.append(NodeConfig("node2", "192.0.2.22", legacy_http=True, auth_token="t2-0123456789abcdef"))
        if unpinned:
            nodes.append(NodeConfig("node3", "192.0.2.23", auth_token="t3-0123456789abcdef"))
        cfg = ClusterConfig(cluster_name="audit", auth_token=ADMIN, nodes=nodes)
        save_config(cfg, path, expected_revision=config_revision(path))
        return load_config(path)

    def _tls_check(self, path: Path) -> dict[str, Any]:
        rep = run_doctor(path, check_remote=False)
        return next(c for c in rep["checks"] if c["name"] == "Master->Worker Encryption (TLS)")

    def test_doctor_flags_unpinned_and_plain_http_nodes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cluster.json"
            self._config(path)
            check = self._tls_check(path)
            self.assertEqual(check["status"], "fail")
            self.assertIn("node3", check["detail"])
            self._config(path, unpinned=False)
            check = self._tls_check(path)
            self.assertEqual(check["status"], "warn")
            self.assertIn("node2", check["detail"])
            self.assertIn("readable on shared Wi-Fi", check["detail"])
            cfg = load_config(path)
            cfg.network.require_worker_tls = True
            save_config(cfg, path)
            self.assertEqual(self._tls_check(path)["status"], "fail")
            self._config(path, unpinned=False, legacy=False)
            check = self._tls_check(path)
            self.assertEqual(check["status"], "ok")
            self.assertIn("node0", check["detail"])  # same-host Master node needs no pin...
            cfg = load_config(path)
            cfg.network.require_worker_tls = True
            save_config(cfg, path)
            check = self._tls_check(path)  # ...unless workers refuse plain HTTP
            self.assertEqual(check["status"], "fail")
            self.assertIn("pc tls pin node0 --local", check["fix_hint"])

    def test_network_audit_scores_and_lists_transport(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._config(Path(tmp) / "cluster.json")
        ctrl = MasterController(cfg)
        audit = audit_cluster_network(ctrl, snapshots=[NodeSnapshot(node=n, online=False) for n in cfg.nodes])
        check = next(c for c in audit["checks"] if c["name"] == "Encrypted Master->Worker Transport (TLS)")
        self.assertEqual(check["status"], "warn")
        self.assertIn("node2", check["detail"])
        self.assertIn("node3", check["detail"])
        self.assertEqual({r["id"]: r["transport"] for r in audit["nodes"]},
                         {"node0": MODE_LOCAL_HTTP, "node1": MODE_TLS, "node2": MODE_LEGACY_HTTP, "node3": MODE_UNPINNED})
        self.assertIn("require_worker_tls", audit["hardening"])
        self.assertTrue(0 <= audit["score"] <= 100)

    def test_tls_cli_pin_fallback_and_require(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cluster.json"
            self._config(path)

            def run(*args: str) -> tuple[int, str]:
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main(["--config", str(path), "tls", *args])
                return rc, out.getvalue()

            self.assertEqual(run("require", "on")[0], 1)  # node2/node3 not pinned yet
            self.assertFalse(load_config(path).network.require_worker_tls)
            rc, text = run("allow-http", "--unpinned")
            self.assertEqual(rc, 0)
            self.assertIn("readable by anyone on the same Wi-Fi", text)
            self.assertTrue(load_config(path).get_node("node3").legacy_http)
            self.assertEqual(run("pin", "node3", ":".join(["CD"] * 32))[0], 0)
            node3 = load_config(path).get_node("node3")
            self.assertEqual((node3.tls_fingerprint, node3.legacy_http), (FP_B, False))
            self.assertEqual(run("deny-http", "--all")[0], 0)
            self.assertEqual(run("unpin", "node2")[0], 0)
            rc, text = run("status", "--json")
            modes = {n["node_id"]: n["mode"] for n in json.loads(text)["nodes"]}
            self.assertEqual(modes["node2"], MODE_UNPINNED)
            self.assertEqual(run("pin", "node2", FP_A)[0], 0)
            rc, text = run("require", "on")  # The Master's own same-host worker would refuse it too.
            self.assertEqual(rc, 1)
            self.assertIn("pc tls pin node0 --local", text)
            self.assertEqual(run("pin", "node0", FP_A)[0], 0)
            self.assertEqual(run("require", "on")[0], 0)
            self.assertTrue(load_config(path).network.require_worker_tls)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(workertls.main(["record", "--config", str(path), "--node-id", "node2", "--fingerprint", FP_B]), 0)
            self.assertEqual(json.loads(out.getvalue())["status"], "changed")
            self.assertEqual(load_config(path).get_node("node2").tls_fingerprint, FP_B)


class TestSharedTLSRules(unittest.TestCase):
    """The helpers `pc tls` and the Web Control Center share."""

    def test_pin_fallback_and_require_rules(self) -> None:
        node = _node(host="192.0.2.10", legacy_http=True)
        res = workertls.pin_node(node, ":".join(["AB"] * 32))
        self.assertEqual((res["status"], res["previous"], res["legacy_http_cleared"]), ("pinned", "", True))
        self.assertEqual((node.tls_fingerprint, node.legacy_http), (FP_A, False))
        self.assertEqual(workertls.pin_node(node, FP_A)["status"], "unchanged")
        self.assertEqual(workertls.pin_node(node, FP_B)["status"], "changed")
        with self.assertRaises(ValueError):
            workertls.pin_node(node, "")

        local = _node(id="node0", host="127.0.0.1")
        pinned = _node(id="node1", host="192.0.2.11", tls_fingerprint=FP_A)
        legacy = _node(id="node2", host="192.0.2.12", legacy_http=True)
        unpinned = _node(id="node3", host="192.0.2.13")
        nodes = [local, pinned, legacy, unpinned]
        self.assertEqual([n.id for n in workertls.http_fallback_targets(nodes, True)], ["node3"])
        self.assertEqual([n.id for n in workertls.http_fallback_targets(nodes, False)], ["node2"])
        self.assertEqual(workertls.set_http_fallback([pinned, unpinned], True), (["node3"], ["node1"]))
        self.assertFalse(pinned.legacy_http)
        self.assertEqual(workertls.set_http_fallback([legacy, unpinned], False), (["node2", "node3"], []))
        self.assertEqual(
            workertls.require_tls_blockers(nodes),
            {"node0": MODE_LOCAL_HTTP, "node2": MODE_UNPINNED, "node3": MODE_UNPINNED},
        )


class TestDashboardWorkerTLS(unittest.TestCase):
    """Web Control Center view and controls for the pinned-TLS Master -> worker transport."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "cluster.json"
        cfg = ClusterConfig(
            cluster_name="dash-tls",
            auth_token=ADMIN,
            nodes=[
                NodeConfig("node0", "127.0.0.1", role="master"),
                NodeConfig("node1", "192.0.2.21", tls_fingerprint=FP_A, auth_token="t1-0123456789abcdef"),
                NodeConfig("node2", "192.0.2.22", legacy_http=True, auth_token="t2-0123456789abcdef"),
                NodeConfig("node3", "192.0.2.23", auth_token="t3-0123456789abcdef"),
            ],
            network=NetworkHardeningConfig(llama_rpc_clients=["192.0.2.99"]),
        )
        save_config(cfg, self.path, expected_revision=config_revision(self.path))
        self.ctrl = MasterController(load_config(self.path))
        # Offline snapshots and a no-op push keep the tests off the network (192.0.2.0/24 is TEST-NET-1).
        for name, kwargs in (
            ("poll_health", {"side_effect": lambda tags=None: [
                NodeSnapshot(node=n, online=False, error="offline") for n in self.ctrl.config.nodes]}),
            ("get_node_jobs", {"side_effect": lambda n: {
                "node_id": n.id, "online": False, "error": "offline", "active": [], "recent": []}}),
            ("push_config_to_all", {"return_value": {"total": 0, "ok_count": 0, "persisted_count": 0, "results": []}}),
        ):
            patcher = mock.patch.object(self.ctrl, name, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.dash = DashboardHTTPServer(
            ("127.0.0.1", 0), self.ctrl, config_path=self.path, enable_pairing_beacon=False,
            pairing_fail_delay_sec=0.0, enable_usb_watchdog=False, enable_transport_prober=False, enable_ingress=False,
        )
        self.port = self.dash.server_address[1]
        thread = threading.Thread(target=self.dash.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2.0)
        self.addCleanup(self.dash.server_close)
        self.addCleanup(self.dash.shutdown)

    def _request(self, path: str, body: dict[str, Any] | None = None, token: str | None = ADMIN) -> tuple[int, dict[str, Any]]:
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

    def _disk_node(self, node_id: str) -> NodeConfig:
        return load_config(self.path).get_node(node_id)

    def test_status_and_live_show_each_nodes_transport(self) -> None:
        code, summary = self._request("/api/status", token=None)
        self.assertEqual(code, 200)
        tls = {n["id"]: n["worker_tls"] for n in summary["nodes"]}
        self.assertEqual({k: v["mode"] for k, v in tls.items()},
                         {"node0": MODE_LOCAL_HTTP, "node1": MODE_TLS, "node2": MODE_LEGACY_HTTP, "node3": MODE_UNPINNED})
        self.assertTrue(tls["node1"]["encrypted"])
        self.assertEqual(tls["node1"]["fingerprint_short"], "ABAB:ABAB:ABAB:ABAB")
        self.assertEqual(tls["node1"]["fingerprint_display"], ":".join(["AB"] * 32))
        self.assertTrue(tls["node0"]["same_host"])
        self.assertFalse(tls["node3"]["same_host"])
        # Not-pinned nodes carry the Master's own actionable refusal.
        self.assertEqual(tls["node3"]["error"], workertls.unpinned_error_message("node3", "192.0.2.23:8765"))
        self.assertIn("readable by anyone on the same Wi-Fi", tls["node2"]["warning"])
        self.assertNotIn("error", tls["node1"])
        self.assertNotIn("warning", tls["node0"])
        self.assertEqual(summary["worker_tls"]["not_pinned"], ["node3"])
        self.assertEqual(summary["worker_tls"]["legacy_http"], ["node2"])
        self.assertEqual(summary["worker_tls"]["require_blockers"], ["node0", "node2", "node3"])
        self.assertEqual(summary["worker_tls"]["counts"], {MODE_TLS: 1, MODE_LEGACY_HTTP: 1, MODE_LOCAL_HTTP: 1, MODE_UNPINNED: 1})
        self.assertFalse(summary["worker_tls"]["require_worker_tls"])
        live = _collect_live(self.ctrl)["summary"]
        self.assertEqual(live["nodes"][3]["worker_tls"]["mode"], MODE_UNPINNED)

    def test_pin_takes_only_a_typed_fingerprint_or_this_machines_certificate(self) -> None:
        colon_b = ":".join(["CD"] * 32)
        self.assertEqual(self._request("/api/tls/pin", {"node_id": "node3", "fingerprint": colon_b}, token=None)[0], 401)
        code, data = self._request("/api/tls/pin", {"node_id": "node3"})
        self.assertEqual(code, 400)
        self.assertIn("pc tls show", data["error"])
        self.assertEqual(self._request("/api/tls/pin", {"node_id": "node3", "fingerprint": "nope"})[0], 400)
        self.assertEqual(self._request("/api/tls/pin", {"node_id": "node9", "fingerprint": colon_b})[0], 404)
        self.assertEqual(self._request("/api/tls/pin", {"fingerprint": colon_b})[0], 400)
        self.assertEqual(self._disk_node("node3").tls_fingerprint, "")

        with mock.patch.object(workertls, "_handshake") as handshake:  # Pinning never asks the network.
            code, data = self._request("/api/tls/pin", {"node_id": "node3", "fingerprint": f"sha256:{colon_b}"})
        handshake.assert_not_called()
        self.assertEqual(code, 200, data)
        self.assertEqual((data["status"], data["fingerprint"], data["source"]), ("pinned", FP_B, "typed"))
        self.assertEqual(data["worker_tls"]["mode"], MODE_TLS)
        self.assertEqual(self._disk_node("node3").tls_fingerprint, FP_B)
        self.assertEqual(self.ctrl.config.get_node("node3").tls_fingerprint, FP_B)

        code, data = self._request("/api/tls/pin", {"node_id": "node2", "fingerprint": FP_A})
        self.assertEqual((code, data["status"], data["legacy_http_cleared"]), (200, "pinned", True))
        self.assertFalse(self._disk_node("node2").legacy_http)
        code, data = self._request("/api/tls/pin", {"node_id": "node1", "fingerprint": FP_B})
        self.assertEqual((code, data["status"], data["previous"]), (200, "changed", FP_A))

        identity = WorkerTLSIdentity(Path("worker-cert.pem"), Path("worker-key.pem"), FP_B)
        with mock.patch("phonecluster.dashboard.load_worker_identity", return_value=identity):
            code, data = self._request("/api/tls/pin", {"node_id": "node1", "local": True})
            self.assertEqual(code, 400)  # node1 is a remote phone: its certificate is not on this machine
            self.assertIn("not on this machine", data["error"])
            self.assertEqual(self._request("/api/tls/pin", {"node_id": "node0", "local": True, "fingerprint": FP_A})[0], 400)
            code, data = self._request("/api/tls/pin", {"node_id": "node0", "local": True})
        self.assertEqual((code, data["fingerprint"], data["source"]), (200, FP_B, "local"))
        self.assertEqual(self._disk_node("node0").tls_fingerprint, FP_B)
        with mock.patch("phonecluster.dashboard.load_worker_identity", return_value=None):
            self.assertEqual(self._request("/api/tls/pin", {"node_id": "node0", "local": True})[0], 409)

    def test_unpin_and_http_fallback_endpoints(self) -> None:
        code, data = self._request("/api/tls/unpin", {"node_id": "node1"})
        self.assertEqual((code, data["status"], data["previous"]), (200, "unpinned", FP_A))
        self.assertEqual(data["worker_tls"]["mode"], MODE_UNPINNED)
        self.assertNotIn("warning", data)
        self.assertEqual(self._disk_node("node1").tls_fingerprint, "")
        self.assertEqual(self._request("/api/tls/unpin", {"node_id": "node1"})[1]["status"], "unchanged")

        for bad in ({}, {"node_ids": ["node1"], "unpinned": True}, {"node_ids": "node1"}, {"unpinned": "yes"}):
            self.assertEqual(self._request("/api/tls/allow-http", bad)[0], 400, bad)
        code, data = self._request("/api/tls/allow-http", {"node_ids": ["node1", "node9"]})
        self.assertEqual(code, 404)
        self.assertFalse(self._disk_node("node1").legacy_http)  # nothing applied on a partial failure

        code, data = self._request("/api/tls/allow-http", {"unpinned": True})
        self.assertEqual((code, sorted(data["changed"])), (200, ["node1", "node3"]))
        self.assertIn("readable by anyone on the same Wi-Fi", data["warning"])
        self.assertTrue(self._disk_node("node3").legacy_http)
        self.assertEqual(data["nodes"]["node3"]["mode"], MODE_LEGACY_HTTP)
        self._request("/api/tls/pin", {"node_id": "node1", "fingerprint": FP_A})
        code, data = self._request("/api/tls/allow-http", {"node_ids": ["node1"]})
        self.assertEqual((data["changed"], data["skipped_pinned"]), ([], ["node1"]))
        self.assertNotIn("warning", data)

        code, data = self._request("/api/tls/deny-http", {"node_ids": ["node3"]})
        self.assertEqual((code, data["changed"], data["now_refused"]), (200, ["node3"], ["node3"]))
        code, data = self._request("/api/tls/deny-http", {"all": True})
        self.assertEqual(data["changed"], ["node2"])
        self.assertEqual([n.id for n in load_config(self.path).nodes if n.legacy_http], [])

    def test_edits_roll_back_when_cluster_json_changed_on_disk(self) -> None:
        other = load_config(self.path)
        other.cluster_name = "edited-by-cli"
        save_config(other, self.path)
        with self.assertLogs("phonecluster.dashboard", level="ERROR"):
            code, data = self._request("/api/tls/pin", {"node_id": "node3", "fingerprint": FP_B})
            self.assertEqual(code, 409, data)
            self.assertIn("Reload Config from Disk", data["error"])
            self.assertEqual(self.ctrl.config.get_node("node3").tls_fingerprint, "")
            code, _ = self._request("/api/tls/allow-http", {"node_ids": ["node3"]})
            self.assertEqual(code, 409)
            self.assertFalse(self.ctrl.config.get_node("node3").legacy_http)
            self.assertEqual(self._request("/api/tls/unpin", {"node_id": "node1"})[0], 409)
            self.assertEqual(self.ctrl.config.get_node("node1").tls_fingerprint, FP_A)
            self.assertEqual(self._request("/api/network/hardening", {"require_worker_tls": False, "lan_subnet": "192.0.2.0/24"})[0], 409)
            self.assertEqual(self.ctrl.config.network.llama_rpc_clients, ["192.0.2.99"])

    def test_hardening_require_worker_tls_needs_every_node_pinned(self) -> None:
        code, data = self._request("/api/network/hardening", {"require_worker_tls": True})
        self.assertEqual(code, 409, data)
        self.assertEqual(data["not_pinned"], ["node0", "node2", "node3"])
        self.assertIn("pc tls pin node0 --local", data["error"])
        self.assertFalse(load_config(self.path).network.require_worker_tls)
        self.assertEqual(self._request("/api/network/hardening", {"require_worker_tls": "on"})[0], 400)

        for nid in ("node0", "node2", "node3"):
            self.assertEqual(self._request("/api/tls/pin", {"node_id": nid, "fingerprint": FP_B})[0], 200)
        code, data = self._request("/api/network/hardening", {"require_worker_tls": True})
        self.assertEqual(code, 200, data)
        self.assertTrue(data["require_worker_tls"])
        disk = load_config(self.path).network
        self.assertTrue(disk.require_worker_tls)
        self.assertEqual(disk.llama_rpc_clients, ["192.0.2.99"])  # fields the form does not edit survive
        self.assertEqual(self._request("/api/status")[1]["worker_tls"]["require_worker_tls"], True)

        # Saving other hardening fields keeps it on, even after a node is unpinned again.
        code, data = self._request("/api/tls/unpin", {"node_id": "node0"})
        self.assertIn("refuses the Master", data["warning"])
        node0_tls = self._request("/api/status")[1]["nodes"][0]["worker_tls"]
        self.assertEqual(node0_tls["mode"], MODE_LOCAL_HTTP)
        self.assertIn("pc tls pin node0 --local", node0_tls["warning"])
        code, data = self._request("/api/network/hardening", {"enforce_worker_source_ip": True})
        self.assertEqual(code, 200, data)
        self.assertTrue(load_config(self.path).network.require_worker_tls)
        self.assertEqual(self._request("/api/network/hardening", {"require_worker_tls": True})[0], 200)  # already on
        code, data = self._request("/api/network/hardening", {"require_worker_tls": False})
        self.assertEqual(code, 200, data)
        self.assertFalse(load_config(self.path).network.require_worker_tls)

    def test_added_node_is_reported_unpinned_with_the_next_step(self) -> None:
        code, data = self._request("/api/nodes/add", {"host": "192.0.2.40"})
        self.assertEqual(code, 200, data)
        node_id = data["node"]["id"]
        self.assertEqual(data["worker_tls"]["mode"], MODE_UNPINNED)
        self.assertIn(f"pc sync --node-id {node_id}", data["next_step"])
        self.assertIn("Reload Config from Disk", data["next_step"])
        self.assertIn("pc tls show", data["next_step"])
        self.assertEqual(self._disk_node(node_id).tls_fingerprint, "")

    def test_dashboard_page_has_the_tls_controls(self) -> None:
        for needle in (
            'id="node-tls-editor"',
            "function openNodeTlsEditor(nodeId)",
            "authPost('/api/tls/pin', payload)",
            "'/api/tls/allow-http' : '/api/tls/deny-http'",
            "authPost('/api/tls/unpin', { node_id: nodeId })",
            'id="hard-require-tls"',
            "payload.require_worker_tls = reqTlsBox.checked",
            "TLS_LEGACY_WARNING",
            "readable by anyone on the same Wi-Fi",
            'id="add-node-next"',
            "showAddedNodeNextStep(data)",
            'data-action="tls"',
        ):
            self.assertIn(needle, DASHBOARD_HTML)


if __name__ == "__main__":
    unittest.main()
