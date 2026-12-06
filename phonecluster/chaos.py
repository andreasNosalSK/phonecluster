"""Local Chaos & Failure-Injection Harness (`pc chaos`).

100% offline/local repeatable resilience tests — NEVER contacts real hardware or
RFC1918 networks (uses loopback addresses, in-memory fakes, and ephemeral temp dirs):

1. `drop_usb` (`--drop-usb`): Dual-Plane USB failure -> automatic Wi-Fi failover +
   hysteresis-guarded recovery back to Dual-Plane.
2. `kill_mid_move` (`--kill-mid-move`): interruption between `--prepare` and
   `--finish` -> verifies source keeps routes & data, `--cancel` cleans up staged
   copy cleanly, and subsequent `--finish` completes atomically (`98ffb14` invariant).
3. `spike_temp` (`--spike-temp 48`): thermal spike -> `ThermalGate` blocks new jobs
   and `ServiceSupervisor` auto-pauses `thermal_pausable` services while keeping
   critical non-pausable services running, then resumes cleanly below `resume_temp_c`.
4. `corrupt_vault` (`--corrupt-vault`): byte-flips and truncation on `PCENC1`
   encrypted standby/vault envelopes -> verifies constant-time HMAC rejection BEFORE
   decryption and guarantees the last known-good snapshot is never overwritten.
5. `allow_from` (`--allow-from`): verifies `SourceAllowlist` IPv4/CIDR matching,
   IPv4-mapped IPv6 (`::ffff:192.168.1.5`) canonicalization, unauthorized peer
   rejection, and fail-closed validation of `/0`, hostnames, and host-bits-set CIDRs.

Zero external dependencies (Python 3.9+ stdlib only). Non-root safe (unprivileged).
"""

from __future__ import annotations

import math
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from .allowfrom import SourceAllowlist, validate_allow_from
from .apps import validate_profile
from .config import (
    ClusterConfig,
    IngressRouteConfig,
    NodeConfig,
    SafetyConfig,
    TransportConfig,
    load_config,
    save_config,
)
from .ingress import IngressManager
from .master import MasterController, NodeSnapshot
from .master_standby import (
    STANDBY_BUNDLE_FILENAME,
    build_standby_bundle,
    init_standby_key,
    load_standby_key,
    receive_standby_bundle,
)
from .state_vault import decrypt_vault_bytes, sha256_file
from .supervisor import ManagedService, ServiceSupervisor
from .telemetry import ThermalGate
from .transport import TransportManager


def _make_check(name: str, ok: bool, detail: str = "") -> dict[str, Any]:
    return {"check": name, "ok": bool(ok), "detail": str(detail)}


def _finish_scenario(
    scenario: str,
    checks: list[dict[str, Any]],
    t0: float,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    passed = all(c["ok"] for c in checks) and bool(checks)
    return {
        "scenario": scenario,
        "passed": passed,
        "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "checks": checks,
        "details": dict(details or {}),
    }


# ---------------------------------------------------------------------------
# Scenario 1: Dual-Plane USB Drop -> Wi-Fi Failover + Recovery Hysteresis
# ---------------------------------------------------------------------------

def run_chaos_drop_usb() -> dict[str, Any]:
    """Simulate Dual-Plane USB failure and verify Wi-Fi failover + recovery hysteresis."""
    t0 = time.monotonic()
    checks: list[dict[str, Any]] = []

    cfg = ClusterConfig(
        cluster_name="chaos-usb",
        auth_token="chaos-local-token-0123456789abcdef",
        nodes=[
            NodeConfig(
                id="node1",
                host="127.0.0.1",
                role="worker",
                usb_host="127.0.0.1",
                usb_worker_port=18765,
                wifi_host="127.0.0.2",
                wifi_worker_port=28765,
            )
        ],
        transport=TransportConfig(
            mode="dual_plane",
            failover_threshold=2,
            recovery_threshold=2,
            auto_failover=True,
            auto_recover=True,
        ),
    )

    class _DummyCtrl:
        def __init__(self, c: ClusterConfig) -> None:
            self.config = c
            self.config_lock = threading.RLock()

    plane_up = {"usb": True, "wifi": True}

    def _probe(_node: NodeConfig, plane: str, _host: str, _port: int, _timeout: float) -> tuple[bool, float, str]:
        if plane_up.get(plane, False):
            return True, 1.5, ""
        return False, 200.0, f"{plane} simulated link drop"

    tm = TransportManager(_DummyCtrl(cfg), probe_fn=_probe)

    s0 = tm.probe_node("node1")
    checks.append(
        _make_check(
            "initial_dual_plane",
            s0["state"] == "dual_plane" and s0["control_plane"] == "usb" and s0["data_plane"] == "wifi",
            f"state={s0['state']}, ctl={s0['control_plane']}, data={s0['data_plane']}",
        )
    )

    # Drop USB: 1 failure must NOT flap (failover_threshold=2)
    plane_up["usb"] = False
    s1 = tm.probe_node("node1")
    checks.append(
        _make_check(
            "failover_hysteresis_holds_after_1_failure",
            s1["state"] == "dual_plane" and s1["control_plane"] == "usb",
            f"state={s1['state']}, usb_failures={s1['usb']['consecutive_failures']}",
        )
    )

    # 2nd consecutive USB failure triggers failover to Wi-Fi
    s2 = tm.probe_node("node1")
    checks.append(
        _make_check(
            "failover_to_wifi_after_threshold",
            s2["state"] == "failover_wifi_only"
            and s2["control_plane"] == "wifi"
            and s2["data_plane"] == "wifi"
            and bool(s2["failover_active"]),
            f"state={s2['state']}, ctl={s2['control_plane']}, failover_count={s2['failover_count']}",
        )
    )

    # Restore USB: 1 healthy probe must NOT flap back yet (recovery_threshold=2)
    plane_up["usb"] = True
    s3 = tm.probe_node("node1")
    checks.append(
        _make_check(
            "recovery_hysteresis_holds_after_1_success",
            s3["state"] == "failover_wifi_only" and s3["control_plane"] == "wifi",
            f"state={s3['state']}, usb_successes={s3['usb']['consecutive_successes']}",
        )
    )

    # 2nd consecutive healthy probe recovers Dual-Plane cleanly
    s4 = tm.probe_node("node1")
    checks.append(
        _make_check(
            "recover_dual_plane_after_threshold",
            s4["state"] == "dual_plane"
            and s4["control_plane"] == "usb"
            and s4["data_plane"] == "wifi"
            and not bool(s4["failover_active"])
            and int(s4["recovery_count"]) >= 1,
            f"state={s4['state']}, ctl={s4['control_plane']}, recovery_count={s4['recovery_count']}",
        )
    )

    return _finish_scenario(
        "drop_usb",
        checks,
        t0,
        details={
            "final_state": s4["state"],
            "failover_count": s4["failover_count"],
            "recovery_count": s4["recovery_count"],
        },
    )


# ---------------------------------------------------------------------------
# Scenario 2: Kill Mid-Move (Two-Step Move Invariant `98ffb14`)
# ---------------------------------------------------------------------------

def run_chaos_kill_mid_move() -> dict[str, Any]:
    """Simulate interruption between --prepare and --finish and verify --cancel / --finish recovery."""
    t0 = time.monotonic()
    checks: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="pc-chaos-move-") as td:
        cfg_path = Path(td) / "cluster.json"
        cfg = ClusterConfig(
            cluster_name="chaos-move",
            auth_token="chaos-local-token-0123456789abcdef",
            nodes=[
                NodeConfig(id="old", host="127.0.0.1", role="worker", tier=2),
                NodeConfig(id="new", host="127.0.0.2", role="worker", tier=3),
            ],
        )
        route = IngressRouteConfig(
            listen_port=29801,
            target_node="old",
            target_port=8123,
            bind_host="127.0.0.1",
            app_name="example",
            enabled=True,
        )
        cfg.ingress_routes = [route]
        save_config(cfg, cfg_path)

        ctrl = MasterController(cfg)
        apps = ctrl.apps
        manager = IngressManager(ctrl)

        class _FakeRunningProxy:
            def __init__(self, r: IngressRouteConfig) -> None:
                self.route = r
                self.is_running = True

        fake_proxy = _FakeRunningProxy(route)
        manager._proxies[("tcp", 29801)] = fake_proxy  # type: ignore[assignment]

        profile = validate_profile(
            {
                "name": "example",
                "adapters": {
                    "tier2_debian": {"start_cmd": "true"},
                    "tier3_docker": {"image": "example:1"},
                },
                "ports": [{"proto": "tcp", "internal": 8123, "expose": 8123}],
                "healthcheck": {"tcp": 8123},
            }
        )
        ports = [{"proto": "tcp", "internal": 8123, "expose": 8123}]
        workers: dict[str, dict[str, Any] | None] = {
            "old": {
                "name": "example",
                "deployment_id": "orig-deploy-1",
                "status": "running",
                "adapter": "tier2_debian",
                "ports": ports,
            },
            "new": None,
        }
        probe_state = {"reachable": False}

        def _fake_worker(node: NodeConfig, method: str, path: str, payload: Any = None, **_kw: Any) -> tuple[int, dict[str, Any]]:
            if method == "GET" and path == "/services":
                svc = workers[node.id]
                return 200, {"services": [svc] if svc else []}
            if path == "/services/deploy-new":
                if workers[node.id] is not None:
                    return 409, {"error": "already registered"}
                workers[node.id] = {
                    "name": payload["name"],
                    "adapter": payload["adapter"],
                    "deployment_id": payload["move_id"],
                    "ports": payload["ports"],
                    "status": "stopped",
                    "bootstrap_pending": True,
                }
                return 200, {"deployed": True, "service": dict(workers[node.id] or {})}
            if path in {"/services/example/action-if-current", "/services/example/action"}:
                svc = workers[node.id]
                if svc is None:
                    return 404, {"error": "missing"}
                if path.endswith("if-current") and payload.get("if_deployment_id") != svc["deployment_id"]:
                    return 409, {"error": "deployment changed"}
                action = payload.get("action")
                if action == "start":
                    svc.update(status="running", bootstrap_pending=False)
                    return 200, {"ok": True, "service": dict(svc)}
                if action == "remove":
                    workers[node.id] = None
                    return 200, {"ok": True}
            return 500, {"error": f"unexpected {method} {path}"}

        snaps = [NodeSnapshot(node=n, online=True, health={"mem_available_mb": 4096}) for n in cfg.nodes]
        apps._record_app_state(
            "example",
            node_id="old",
            adapter="tier2_debian",
            tier=2,
            env_overrides={"TZ": "UTC"},
            expose=True,
            ports=ports,
            config_path=cfg_path,
        )

        with (
            mock.patch.object(apps.catalog, "get_profile", return_value=profile),
            mock.patch.object(ctrl, "poll_health", return_value=snaps),
            mock.patch.object(ctrl, "probe_tcp_endpoint", side_effect=lambda *_a, **_k: {"reachable": probe_state["reachable"]}),
            mock.patch.object(apps, "_worker_request", side_effect=_fake_worker),
            mock.patch("phonecluster.apps._MOVE_READY_TIMEOUT", 0.0),
        ):
            # Step 1: Prepare move to `new`
            prep = apps.move_app(
                "example",
                target_node="new",
                prepare=True,
                config_path=cfg_path,
                ingress_manager=manager,
            )
            rec_prep = apps.load_apps_state(config_path=cfg_path)["example"]
            checks.append(
                _make_check(
                    "prepare_keeps_source_and_routes",
                    bool(prep.get("ok"))
                    and prep.get("phase") == "prepared"
                    and rec_prep.get("node_id") == "old"
                    and bool(rec_prep.get("pending_move"))
                    and workers["old"] is not None
                    and workers["new"] is not None
                    and load_config(cfg_path).ingress_routes[0].target_node == "old",
                    f"phase={prep.get('phase')}, owner={rec_prep.get('node_id')}",
                )
            )

            # Step 2: Simulated interruption/crash during --finish (destination unreachable)
            failed_fin = apps.move_app(
                "example",
                finish=True,
                config_path=cfg_path,
                ingress_manager=manager,
            )
            rec_mid = apps.load_apps_state(config_path=cfg_path)["example"]
            checks.append(
                _make_check(
                    "mid_move_failure_preserves_source_and_routes",
                    (not failed_fin.get("ok"))
                    and rec_mid.get("node_id") == "old"
                    and workers["old"] is not None
                    and load_config(cfg_path).ingress_routes[0].target_node == "old"
                    and fake_proxy.route.target_node == "old",
                    f"phase={failed_fin.get('phase')}, owner={rec_mid.get('node_id')}",
                )
            )

            # Step 3a: --cancel cleans up staged destination while keeping source intact
            cancelled = apps.move_app(
                "example",
                cancel=True,
                config_path=cfg_path,
                ingress_manager=manager,
            )
            rec_cancel = apps.load_apps_state(config_path=cfg_path)["example"]
            checks.append(
                _make_check(
                    "cancel_cleans_staged_and_preserves_source",
                    bool(cancelled.get("ok"))
                    and cancelled.get("phase") == "cancelled"
                    and workers["new"] is None
                    and workers["old"] is not None
                    and rec_cancel.get("node_id") == "old"
                    and "pending_move" not in rec_cancel,
                    f"phase={cancelled.get('phase')}, dest_removed={workers['new'] is None}",
                )
            )

            # Step 3b: Re-prepare + recover readiness + --finish completes atomically
            prep2 = apps.move_app(
                "example",
                target_node="new",
                prepare=True,
                config_path=cfg_path,
                ingress_manager=manager,
            )
            probe_state["reachable"] = True
            fin = apps.move_app(
                "example",
                finish=True,
                config_path=cfg_path,
                ingress_manager=manager,
            )
            rec_done = apps.load_apps_state(config_path=cfg_path)["example"]
            checks.append(
                _make_check(
                    "finish_recovers_and_switches_routes_atomically",
                    bool(prep2.get("ok"))
                    and bool(fin.get("ok"))
                    and fin.get("phase") == "complete"
                    and rec_done.get("node_id") == "new"
                    and workers["new"] is not None
                    and workers["old"] is None
                    and load_config(cfg_path).ingress_routes[0].target_node == "new"
                    and fake_proxy.route.target_node == "new",
                    f"phase={fin.get('phase')}, owner={rec_done.get('node_id')}",
                )
            )

    return _finish_scenario("kill_mid_move", checks, t0)


# ---------------------------------------------------------------------------
# Scenario 3: Thermal Spike -> ThermalGate Blocks Jobs & Pauses Pausable Apps
# ---------------------------------------------------------------------------

def run_chaos_spike_temp(spike_c: float = 48.0) -> dict[str, Any]:
    """Simulate thermal spike and verify ThermalGate + ServiceSupervisor hysteresis."""
    t0 = time.monotonic()
    if isinstance(spike_c, bool) or not isinstance(spike_c, (int, float)) or not math.isfinite(float(spike_c)):
        raise ValueError(f"spike_c must be a finite number (got {spike_c!r})")
    spike_val = float(spike_c)
    checks: list[dict[str, Any]] = []

    gate = ThermalGate(max_temp_c=40.0, resume_temp_c=37.0)
    checks.append(
        _make_check(
            "gate_allows_normal_temp",
            not gate.evaluate(33.0),
            "33.0C -> allowed",
        )
    )

    class _FakeWorkerState:
        def __init__(self) -> None:
            self.node_id = "chaos-thermal-node"
            self.lock = threading.Lock()
            self.safety = SafetyConfig(max_temp_c=40.0, resume_temp_c=37.0, pause_running_at_c=45.0)
            self.temp_c = 33.0

        def get_health(self) -> dict[str, Any]:
            return {"temp_c": self.temp_c}

    docker_calls: list[list[str]] = []

    def _fake_cmd(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        docker_calls.append(list(cmd))
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="mock-container-id\n", stderr="")

    with tempfile.TemporaryDirectory(prefix="pc-chaos-temp-") as td:
        root = Path(td)
        wstate = _FakeWorkerState()
        sup = ServiceSupervisor(
            wstate,
            state_dir=root / "state",
            docker_data_root=root / "docker-data",
            cmd_runner=_fake_cmd,
            load_persisted=False,
        )
        try:
            heavy = ManagedService(
                name="heavy-ai",
                adapter="tier3_docker",
                manifest={
                    "name": "heavy-ai",
                    "adapters": {"tier3_docker": {"image": "local/heavy:1"}},
                },
                status="running",
                desired_state="running",
                thermal_pausable=True,
                ram_mb_reserved=512,
                persistent_dir="heavy-ai",
            )
            core = ManagedService(
                name="dns-core",
                adapter="tier3_docker",
                manifest={
                    "name": "dns-core",
                    "adapters": {"tier3_docker": {"image": "local/dns:1"}},
                },
                status="running",
                desired_state="running",
                thermal_pausable=False,
                ram_mb_reserved=128,
                persistent_dir="dns-core",
            )
            sup._services["heavy-ai"] = heavy
            sup._services["dns-core"] = core

            with mock.patch("phonecluster.supervisor.find_executable", return_value="/usr/bin/docker"):
                # Spike temperature
                overheated = gate.evaluate(spike_val)
                res_spike = sup.check_thermal_once(temp_override_c=spike_val)
                checks.append(
                    _make_check(
                        "gate_blocks_jobs_on_spike",
                        overheated is True and gate.is_overheated is True,
                        f"temp={spike_val:.1f}C -> overheated={overheated}",
                    )
                )
                checks.append(
                    _make_check(
                        "pauses_thermal_pausable_only",
                        "heavy-ai" in res_spike["paused"]
                        and sup._services["heavy-ai"].status == "thermal_paused"
                        and sup._services["dns-core"].status == "running",
                        f"paused={res_spike['paused']}, heavy={sup._services['heavy-ai'].status}, core={sup._services['dns-core'].status}",
                    )
                )

                # Intermediate temp (39.0C) stays blocked/paused due to hysteresis (> resume_temp_c=37.0)
                still_hot = gate.evaluate(39.0)
                res_mid = sup.check_thermal_once(temp_override_c=39.0)
                checks.append(
                    _make_check(
                        "hysteresis_holds_above_resume_temp",
                        still_hot is True
                        and not res_mid["resumed"]
                        and sup._services["heavy-ai"].status == "thermal_paused",
                        f"39.0C -> overheated={still_hot}, resumed={res_mid['resumed']}",
                    )
                )

                # Cool below resume_temp_c (36.0C <= 37.0C) -> unblocks jobs & resumes heavy-ai
                cooled = gate.evaluate(36.0)
                res_cool = sup.check_thermal_once(temp_override_c=36.0)
                checks.append(
                    _make_check(
                        "resumes_below_resume_temp",
                        cooled is False
                        and gate.is_overheated is False
                        and "heavy-ai" in res_cool["resumed"]
                        and sup._services["heavy-ai"].status == "running",
                        f"36.0C -> overheated={cooled}, resumed={res_cool['resumed']}",
                    )
                )
        finally:
            sup.stop()

    return _finish_scenario(
        "spike_temp",
        checks,
        t0,
        details={"spike_c": spike_val, "docker_actions": len(docker_calls)},
    )


# ---------------------------------------------------------------------------
# Scenario 4: Corrupt PCENC1 Vault / Standby Snapshot -> HMAC Reject Before Write
# ---------------------------------------------------------------------------

def run_chaos_corrupt_vault() -> dict[str, Any]:
    """Tamper with PCENC1 ciphertext/tag/truncation and verify HMAC blocks overwrite."""
    t0 = time.monotonic()
    checks: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="pc-chaos-vault-") as td:
        root = Path(td)
        cfg_dir = root / "config"
        standby_dir = root / "standby"
        key_path = root / "standby.key"
        cfg_dir.mkdir(parents=True, exist_ok=True)

        cfg = ClusterConfig(
            cluster_name="chaos-vault",
            auth_token="chaos-local-token-0123456789abcdef",
            nodes=[NodeConfig(id="node1", host="127.0.0.1", role="worker")],
        )
        save_config(cfg, cfg_dir / "cluster.json")

        init_standby_key(key_path, repo_root=root / "fake-repo")
        key_bytes = load_standby_key(key_path, repo_root=root / "fake-repo")

        bundle = build_standby_bundle(cfg_dir, key_bytes=key_bytes)
        good_bytes: bytes = bundle["bundle_bytes"]
        rec_ok = receive_standby_bundle(good_bytes, standby_dir, key_bytes=key_bytes)
        good_file = standby_dir / STANDBY_BUNDLE_FILENAME
        good_sha = sha256_file(good_file)

        checks.append(
            _make_check(
                "initial_valid_snapshot_received",
                bool(rec_ok.get("ok")) and good_file.is_file() and good_sha == bundle["bundle_sha256"],
                f"sha256={good_sha[:12]}",
            )
        )

        # 1. Flip a byte in ciphertext
        tampered_ct = bytearray(good_bytes)
        tampered_ct[-5] ^= 0xFF
        ct_rejected = False
        try:
            decrypt_vault_bytes(bytes(tampered_ct), key_bytes)
        except ValueError as exc:
            ct_rejected = "hmac" in str(exc).lower()
        checks.append(
            _make_check(
                "hmac_catches_ciphertext_bitflip",
                ct_rejected,
                "ciphertext bitflip rejected before decryption",
            )
        )

        # 2. Attempt receive_standby_bundle with corrupted payload -> MUST NOT overwrite good snapshot
        overwrite_blocked = False
        try:
            receive_standby_bundle(bytes(tampered_ct), standby_dir, key_bytes=key_bytes)
        except ValueError:
            overwrite_blocked = True
        after_ct_sha = sha256_file(good_file)
        checks.append(
            _make_check(
                "corrupt_transfer_preserves_last_good_snapshot",
                overwrite_blocked and after_ct_sha == good_sha,
                f"preserved_sha256={after_ct_sha[:12]}",
            )
        )

        # 3. Truncated mid-transfer drop -> rejected and good snapshot untouched
        truncated = good_bytes[: len(good_bytes) // 2]
        trunc_blocked = False
        try:
            receive_standby_bundle(truncated, standby_dir, key_bytes=key_bytes)
        except ValueError:
            trunc_blocked = True
        after_trunc_sha = sha256_file(good_file)
        checks.append(
            _make_check(
                "truncated_transfer_preserves_last_good_snapshot",
                trunc_blocked and after_trunc_sha == good_sha,
                f"preserved_sha256={after_trunc_sha[:12]}",
            )
        )

    return _finish_scenario("corrupt_vault", checks, t0)


# ---------------------------------------------------------------------------
# Scenario 5: SourceAllowlist (`allow_from`) & IPv4-Mapped IPv6 Enforcement
# ---------------------------------------------------------------------------

def run_chaos_allow_from() -> dict[str, Any]:
    """Verify SourceAllowlist enforcement, ::ffff: canonicalization, and fail-closed validation."""
    t0 = time.monotonic()
    checks: list[dict[str, Any]] = []

    allow = SourceAllowlist(["192.168.1.5", "10.77.1.0/30"])

    checks.append(
        _make_check(
            "allows_exact_and_cidr_ipv4",
            allow.allows("192.168.1.5") and allow.allows("10.77.1.2"),
            "192.168.1.5 & 10.77.1.2 allowed",
        )
    )
    checks.append(
        _make_check(
            "canonicalizes_ipv4_mapped_ipv6",
            allow.allows("::ffff:192.168.1.5")
            and allow.allows("[::ffff:192.168.1.5]")
            and allow.allows(("::ffff:10.77.1.2", 54321)),
            "::ffff:192.168.1.5 & tuple canonicalized cleanly",
        )
    )
    checks.append(
        _make_check(
            "rejects_unauthorized_ips_and_mapped_ipv6",
            (not allow.allows("192.168.1.6"))
            and (not allow.allows("::ffff:192.168.1.99"))
            and (not allow.allows("2001:db8::1"))
            and (not allow.allows("not-an-ip")),
            "unauthorized peers denied",
        )
    )

    fail_closed_cases = ["0.0.0.0/0", "::/0", "evil.example", "192.168.1.5/24", "fe80::1%eth0"]
    rejected_invalid = 0
    for bad in fail_closed_cases:
        try:
            validate_allow_from([bad])
        except ValueError:
            rejected_invalid += 1
    checks.append(
        _make_check(
            "validation_fails_closed_on_wildcards_hostnames_hostbits",
            rejected_invalid == len(fail_closed_cases),
            f"rejected {rejected_invalid}/{len(fail_closed_cases)} invalid specs",
        )
    )

    return _finish_scenario("allow_from", checks, t0)


# ---------------------------------------------------------------------------
# Suite Runner (`pc chaos`)
# ---------------------------------------------------------------------------

CHAOS_SCENARIO_NAMES: tuple[str, ...] = (
    "drop_usb",
    "kill_mid_move",
    "spike_temp",
    "corrupt_vault",
    "allow_from",
)


def _normalize_scenario_name(raw: str) -> str:
    return str(raw or "").strip().lower().lstrip("-").replace("-", "_")


def run_chaos_suite(
    scenarios: list[str] | None = None,
    *,
    spike_temp_c: float = 48.0,
) -> dict[str, Any]:
    """Run one, several, or all local chaos scenarios and return a structured report."""
    t0 = time.monotonic()
    runners: dict[str, Callable[[], dict[str, Any]]] = {
        "drop_usb": run_chaos_drop_usb,
        "kill_mid_move": run_chaos_kill_mid_move,
        "spike_temp": lambda: run_chaos_spike_temp(spike_c=spike_temp_c),
        "corrupt_vault": run_chaos_corrupt_vault,
        "allow_from": run_chaos_allow_from,
    }

    if not scenarios:
        selected = list(CHAOS_SCENARIO_NAMES)
    else:
        norm = [_normalize_scenario_name(s) for s in scenarios if str(s or "").strip()]
        if not norm or "all" in norm:
            selected = list(CHAOS_SCENARIO_NAMES)
        else:
            unknown = [s for s in norm if s not in runners]
            if unknown:
                raise ValueError(
                    f"Unknown chaos scenario(s): {', '.join(unknown)} "
                    f"(valid: {', '.join(CHAOS_SCENARIO_NAMES)}, all)"
                )
            selected = []
            for s in norm:
                if s not in selected:
                    selected.append(s)

    results: list[dict[str, Any]] = []
    for name in selected:
        results.append(runners[name]())

    passed_count = sum(1 for r in results if r.get("passed"))
    failed_count = len(results) - passed_count
    return {
        "ok": failed_count == 0 and bool(results),
        "passed_count": passed_count,
        "failed_count": failed_count,
        "total_count": len(results),
        "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "scenarios": results,
    }


__all__ = [
    "CHAOS_SCENARIO_NAMES",
    "run_chaos_allow_from",
    "run_chaos_corrupt_vault",
    "run_chaos_drop_usb",
    "run_chaos_kill_mid_move",
    "run_chaos_spike_temp",
    "run_chaos_suite",
]
