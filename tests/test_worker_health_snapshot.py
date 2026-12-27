"""Tests proving GET /health serves a consistent in-memory snapshot with zero container inspections."""
from __future__ import annotations

import json
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from phonecluster.auth import build_signed_auth_headers
from phonecluster.config import SafetyConfig
from phonecluster.supervisor import ManagedService, ServiceSupervisor
from phonecluster.worker import WorkerState, create_worker_server


class _FakeEngine:
    name = "docker"

    @staticmethod
    def argv(args: list[str]) -> list[str]:
        return ["docker", *args]


def _inspect_reply(argv: list[str]) -> str:
    """What `docker inspect` prints for one container, or one named line each for several."""
    names = [a for a in argv if a.startswith("pc-app-")]
    return "".join((f"/{n}|" if len(names) > 1 else "") + "running|0|abcdef123456\n" for n in names)


def _make_docker_svc(
    name: str,
    *,
    status: str = "running",
    desired_state: str = "running",
    ram_mb: int = 128,
    secret_refs: list[str] | None = None,
    deployment_id: str = "dep-1",
) -> ManagedService:
    svc = ManagedService(
        name=name,
        adapter="tier3_docker",
        manifest={"_deployment_id": deployment_id, "adapters": {"tier3_docker": {"image": "alpine:3.20"}}},
        status=status,
        desired_state=desired_state,
        ram_mb_reserved=ram_mb,
        secret_refs=list(secret_refs or []),
    )
    if secret_refs:
        svc._runtime_secret_env = {"TOP_SECRET": "super-private-value-999"}
    return svc


class TestWorkerHealthSnapshot(unittest.TestCase):
    def _start_worker(self, home: Path, services: list[ManagedService], cmd_runner: Any) -> tuple[Any, Any, threading.Event, threading.Thread, str]:
        token = "local-health-snapshot-test-token-0123456789"
        state = WorkerState(
            "w0",
            "worker",
            token,
            SafetyConfig(),
            max_concurrency=2,
            workdir=home,
            supervisor_dir=home / "sup",
            health_provider=lambda: {
                "ready_for_jobs": True,
                "cpu_cores": 4,
                "mem_total_mb": 4000,
                "mem_available_mb": 2000,
                "temp_c": 31.0,
                "active_jobs": 0,
                "tier": 3,
                "pool": "docker",
                "max_concurrency": 2,
                "services": {},
                "tools": {"docker": True},
            },
        )
        sup = ServiceSupervisor(
            state,
            state_dir=home / "sup",
            cmd_runner=cmd_runner,
            status_refresh_sec=60.0,
            load_persisted=False,
        )
        sup._container_engine = lambda: _FakeEngine()  # type: ignore[method-assign]
        for svc in services:
            sup._services[svc.name] = svc
        state.supervisor = sup
        server, _guard, stop = create_worker_server("127.0.0.1", 0, state)
        t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        t.start()
        return server, state, stop, t, token

    @staticmethod
    def _http_get(port: int, path: str, token: str) -> dict[str, Any]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            headers=build_signed_auth_headers(token, method="GET", path=path),
            method="GET",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=20.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def test_zero_container_inspections_initiated_by_health_reads_across_0_1_6_20_services(self) -> None:
        for count in (0, 1, 6, 20):
            with self.subTest(services=count), tempfile.TemporaryDirectory() as td:
                inspections = {"n": 0}

                def fake_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                    if "inspect" in argv:
                        inspections["n"] += 1
                    return subprocess.CompletedProcess(argv, 0, stdout=_inspect_reply(argv), stderr="")

                svcs = [_make_docker_svc(f"app-{i:02d}", ram_mb=64) for i in range(count)]
                server, state, stop, thread, token = self._start_worker(Path(td), svcs, fake_runner)
                try:
                    for _ in range(3):
                        health = self._http_get(server.server_port, "/health", token)
                        self.assertEqual(health["managed_services_count"], count)
                        self.assertEqual(health["ram_reserved_mb"], count * 64)
                        self.assertEqual(len(health["managed_services"]), count)
                    # Strictly ZERO engine inspections triggered by /health reads
                    self.assertEqual(inspections["n"], 0)

                    # Explicit GET /services stays fresh: one engine process looks at all containers
                    listed = self._http_get(server.server_port, "/services", token)
                    self.assertEqual(len(listed["services"]), count)
                    self.assertEqual(inspections["n"], min(count, 1))
                    self.assertTrue(all(sup_ok for sup_ok in state.supervisor._last_inspect_ok.values()))
                finally:
                    stop.set()
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=20.0)

    def test_health_replies_immediately_while_engine_is_blocked_on_event(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            entered = threading.Event()
            release = threading.Event()
            inspections = {"n": 0}

            def blocking_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                if "inspect" in argv:
                    inspections["n"] += 1
                    entered.set()
                    release.wait(timeout=60.0)
                return subprocess.CompletedProcess(argv, 0, stdout=_inspect_reply(argv), stderr="")

            svcs = [_make_docker_svc(f"svc-{i}") for i in range(4)]
            server, state, stop, thread, token = self._start_worker(Path(td), svcs, blocking_runner)
            refresh_t = threading.Thread(target=state.supervisor.refresh_docker_statuses, kwargs={"force": True}, daemon=True)
            try:
                refresh_t.start()
                self.assertTrue(entered.wait(timeout=20.0))
                # While background refresh is blocked inside fake engine, GET /health must finish immediately
                t0 = time.monotonic()
                health = self._http_get(server.server_port, "/health", token)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 20)
                self.assertEqual(health["managed_services_count"], 4)
                self.assertEqual(inspections["n"], 1)
                # Coalesced second concurrent refresh joins the first instead of spawning duplicate calls
                t_coal = threading.Thread(
                    target=state.supervisor.refresh_docker_statuses, kwargs={"force": True}, daemon=True
                )
                t_coal.start()
                time.sleep(0.03)
                self.assertEqual(inspections["n"], 1)
                release.set()
                refresh_t.join(timeout=20.0)
                t_coal.join(timeout=20.0)
                self.assertEqual(inspections["n"], 1)
                health2 = self._http_get(server.server_port, "/health", token)
                self.assertIsNotNone(health2.get("service_snapshot_age_sec"))
                self.assertGreaterEqual(health2["service_snapshot_age_sec"], 0.0)
            finally:
                release.set()
                stop.set()
                server.shutdown()
                server.server_close()
                thread.join(timeout=20.0)

    def test_full_inventory_hydration_beyond_summary_cap_and_no_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            svcs = [_make_docker_svc(f"a-{i:02d}", status="running", ram_mb=10) for i in range(35)]
            # Service #36 sorts past the 32-item summary limit and needs secret hydration
            svcs.append(
                _make_docker_svc(
                    "z-secret-app",
                    status="stopped",
                    desired_state="running",
                    ram_mb=50,
                    secret_refs=["db_password"],
                )
            )
            server, _state, stop, thread, token = self._start_worker(
                Path(td),
                svcs,
                lambda argv, **kw: subprocess.CompletedProcess(argv, 0, stdout="", stderr=""),
            )
            try:
                health = self._http_get(server.server_port, "/health", token)
                self.assertEqual(health["managed_services_count"], 36)
                self.assertEqual(len(health["managed_services"]), 32)
                self.assertEqual(health["ram_reserved_mb"], 35 * 10)
                self.assertEqual(health["needs_secret_hydration"], ["z-secret-app"])
                self.assertNotIn("super-private-value-999", json.dumps(health))
            finally:
                stop.set()
                server.shutdown()
                server.server_close()
                thread.join(timeout=20.0)

    def test_failed_or_unavailable_engine_never_implies_stopped_or_forces_secret_hydration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            def failing_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                raise subprocess.TimeoutExpired(cmd=argv, timeout=5.0)

            running_sec = _make_docker_svc("sec-run", status="running", secret_refs=["api_key"])
            stopped_sec = _make_docker_svc("sec-boot", status="stopped", secret_refs=["api_key"])
            state = SimpleNamespace(node_id="w0", lock=threading.Lock(), safety=SafetyConfig())
            sup = ServiceSupervisor(state, state_dir=Path(td), cmd_runner=failing_runner, load_persisted=False)
            sup._container_engine = lambda: _FakeEngine()  # type: ignore[method-assign]
            sup._services["sec-run"] = running_sec
            sup._services["sec-boot"] = stopped_sec

            sup.refresh_docker_statuses(force=True)
            # Failed inspect must NOT degrade running -> stopped/failed, and must NOT force secret redeploy
            self.assertEqual(sup._services["sec-run"].status, "running")
            snap = sup.health_snapshot()
            self.assertEqual(snap["needs_secret_hydration"], [])

            # Unavailable engine (None) likewise never forces secret redeploy
            sup._container_engine = lambda: None  # type: ignore[method-assign]
            sup.refresh_docker_statuses(force=True)
            self.assertEqual(sup._services["sec-run"].status, "running")
            self.assertEqual(sup.health_snapshot()["needs_secret_hydration"], [])

            # Once engine recovers and genuinely reports sec-boot exited, hydration is requested accurately
            sup._container_engine = lambda: _FakeEngine()  # type: ignore[method-assign]
            sup._cmd_runner = lambda argv, **kw: subprocess.CompletedProcess(
                argv, 0, stdout=("running|0|111111111111\n" if argv[-1].endswith("sec-run") else "exited|1|222222222222\n"), stderr=""
            )
            sup.refresh_docker_statuses(force=True)
            self.assertEqual(sup._services["sec-run"].status, "running")
            self.assertEqual(sup._services["sec-boot"].status, "failed")
            self.assertEqual(sup.health_snapshot()["needs_secret_hydration"], ["sec-boot"])

    def test_deployment_generation_discards_stale_inspect_after_replace_or_remove_and_clean_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            entered = threading.Event()
            release = threading.Event()

            def slow_inspect(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                entered.set()
                release.wait(timeout=60.0)
                return subprocess.CompletedProcess(argv, 0, stdout="exited|9|oldcontainer1\n", stderr="")

            state = SimpleNamespace(node_id="w0", lock=threading.Lock(), safety=SafetyConfig())
            sup = ServiceSupervisor(
                state,
                state_dir=Path(td),
                cmd_runner=slow_inspect,
                thermal_poll_sec=0.5,
                status_refresh_sec=0.5,
                load_persisted=False,
            )
            sup._container_engine = lambda: _FakeEngine()  # type: ignore[method-assign]
            sup._services["svc"] = _make_docker_svc("svc", status="running", deployment_id="dep-v1")

            t = threading.Thread(target=sup._refresh_docker_status, args=("svc",), daemon=True)
            t.start()
            self.assertTrue(entered.wait(timeout=20.0))
            # Replace service concurrently while inspect is in flight
            with sup._lock:
                sup._services["svc"] = _make_docker_svc("svc", status="running", deployment_id="dep-v2")
                sup._mark_service_mutated_locked("svc")
            release.set()
            t.join(timeout=20.0)
            # Stale exited|9|oldcontainer1 must NOT clobber dep-v2
            self.assertEqual(sup._services["svc"].status, "running")
            self.assertEqual(sup._services["svc"].restarts, 0)
            self.assertNotEqual(sup._services["svc"].pid_or_id, "oldcontainer")

            # Verify start() and stop() cleanly spin up and tear down background refresh thread
            sup._cmd_runner = lambda argv, **kw: subprocess.CompletedProcess(argv, 0, stdout="running|0|newcid123456\n", stderr="")
            sup.start()
            time.sleep(0.05)
            sup.stop()
            if sup._refresh_thread is not None:
                self.assertFalse(sup._refresh_thread.is_alive())
