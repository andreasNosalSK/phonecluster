"""`pc selftest`: check a real cluster end to end and report PASS/FAIL per step with a fix.

Steps, in order:

1. **Nodes**: every selected node answers ``/health`` over pinned TLS with its own token and runs
   the same PhoneCluster version as the Master.
2. **Test app**: a throwaway HTTP echo service (``pc-selftest``) is deployed to each worker (or the
   ``--node`` ones) and must answer a random path through a temporary Master ingress relay.
3. **Jobs**: one small command runs on every node and its output must come back.
4. **Restart** (``--reboot-test`` only): one worker's daemon is restarted (``pc sync --node``); the
   worker must come back as a new process and the test app on it must answer again.
5. **Cleanup**: the test app is removed from every node it was deployed to, always, also after a
   failure or Ctrl-C.
6. **Backups**: the Master's backup folder accepts a file (written and deleted again), and each
   worker reports a writable backup folder with free space.

Safe on a live cluster: nothing is changed except the ``pc-selftest`` service, its data folder
(removed with it) and a short-lived ingress relay that only listens on 127.0.0.1 inside this
process. ``cluster.json``, the app records and the configured ingress routes are never written.
``--dry-run`` runs only the read-only checks (1 and 6 without the write) and prints the rest.

The runner talks to the cluster only through an ops object (``ClusterOps`` in production), so the
unit tests drive it with fake workers.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from . import __version__

TEST_APP_NAME = "pc-selftest"
DEFAULT_APP_PORT = 18799
MAX_BODY_BYTES = 64 * 1024

PASS = "PASS"
FAIL = "FAIL"
SKIP = "SKIP"

STEP_NODES = "Node answers (pinned TLS, version)"
STEP_APP = "Test app via ingress"
STEP_JOB = "Job round trip"
STEP_RESTART = "Worker restart"
STEP_CLEANUP = "Test app removed"
STEP_BACKUP = "Backups writable"

# Transport labels from phonecluster.workertls (kept literal so importing this module stays light).
MODE_TLS = "tls"
MODE_LOCAL_HTTP = "local-http"
MODE_LEGACY_HTTP = "legacy-http"
MODE_UNPINNED = "unpinned"


@dataclass
class StepResult:
    step: str
    status: str
    node: str = ""
    detail: str = ""
    fix: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Health:
    online: bool
    health: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    latency_ms: float = 0.0


@dataclass
class DeployResult:
    ok: bool
    worker_port: int = 0
    adapter: str = ""
    error: str = ""


def _short(text: Any, limit: int = 240) -> str:
    out = " ".join(str(text or "").split())
    return out if len(out) <= limit else out[: limit - 3] + "..."


def health_fix(node_id: str, error: str) -> str:
    low = error.lower()
    if "401" in low or "unauthorized" in low or "403" in low:
        return (f"{node_id} rejected the Master's token. Re-pair it (`pc adb setup` or `pc pair` + `pc join`) "
                f"or push the config again: pc sync --node {node_id}")
    if "certificate" in low or "ssl" in low or "fingerprint" in low or "tls" in low:
        return (f"The certificate {node_id} presents does not match its pin. On the phone run `pc tls show`, "
                f"compare with `pc tls status --probe`, then `pc tls pin {node_id} --from-probe` if it was re-installed.")
    return (f"Is the phone on, on the network and is its worker running? Restart it with `pc sync --node {node_id}`, "
            f"or plug it in and run `pc adb setup`. `pc doctor` shows more.")


def not_ready_fix(node_id: str, reasons: Iterable[str]) -> str:
    """A fix for a node that refuses work, from its own `not_ready_reasons`."""
    shown = ", ".join(str(r) for r in reasons)
    text = shown.lower()
    if "cordoned" in text:
        return (f"{node_id} is cordoned, so it gets no new work: {_short(shown, 160)}. Once that is sorted out, run "
                f"`pc node uncordon {node_id}`.")
    if any(w in text for w in ("overheat", "cooling", "temp", "thermal")):
        return (f"{node_id} is too hot to take work. Let it cool (out of its case, not charging hard), or check the "
                "limits with `pc thermal` (cluster.json safety.max_temp_c).")
    if "ram" in text or "memory" in text:
        return f"{node_id} has too little free RAM. Stop apps on it (`pc apps ps`) or lower safety.min_free_ram_mb."
    if "battery" in text:
        return f"{node_id}'s battery is too low. Charge it; see `pc status` for the battery guard."
    return f"{node_id} is not ready for work ({_short(shown, 80) or 'busy'}). See `pc status`."


def docker_fix(node_id: str) -> str:
    return (f"Docker on {node_id} is installed but not usable by the worker (permission denied, or the daemon is "
            "stopped). Start Docker and add the worker's user to the docker group, or set that node's \"tier\" to 1 "
            "or 2 in cluster.json so apps run without Docker.")


_NOT_READY_WORDS = ("overheat", "cooling", "not_ready", "not ready", "no eligible node", "cordon", "ram", "battery")


class SelfTest:
    """Run the self-test against ``ops`` (see :class:`ClusterOps` for the interface)."""

    def __init__(
        self,
        ops: Any,
        *,
        node_ids: Iterable[str] = (),
        reboot_test: bool = False,
        reboot_node: str = "",
        dry_run: bool = False,
        app_port: int = DEFAULT_APP_PORT,
        app_timeout: float = 90.0,
        restart_timeout: float = 180.0,
        job_timeout: float = 60.0,
        emit: Callable[[StepResult], None] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        poll_interval: float = 2.0,
    ) -> None:
        self.ops = ops
        self.node_ids = [n for n in node_ids if n]
        self.reboot_test = reboot_test
        self.reboot_node = reboot_node
        self.dry_run = dry_run
        self.app_port = int(app_port)
        self.app_timeout = float(app_timeout)
        self.restart_timeout = float(restart_timeout)
        self.job_timeout = float(job_timeout)
        self.emit = emit or (lambda _r: None)
        self.sleep = sleep
        self.clock = clock
        self.poll_interval = poll_interval
        self.results: list[StepResult] = []
        self.nonce = secrets.token_hex(8)
        self.not_ready: dict[str, list[str]] = {}

    # --- helpers ---------------------------------------------------------------------------
    def _add(self, step: str, status: str, node: str = "", detail: str = "", fix: str = "") -> StepResult:
        res = StepResult(step, status, node, _short(detail, 400), fix)
        self.results.append(res)
        self.emit(res)
        return res

    def _select_nodes(self) -> list[Any]:
        nodes = list(self.ops.nodes())
        if not nodes:
            raise ValueError("The cluster config has no nodes. Add phones with `pc adb setup` or `pc pair`.")
        if not self.node_ids:
            return nodes
        known = {n.id: n for n in nodes}
        unknown = [nid for nid in self.node_ids if nid not in known]
        if unknown:
            raise ValueError(f"Unknown node(s): {', '.join(unknown)}. Known: {', '.join(known)}")
        return [known[nid] for nid in dict.fromkeys(self.node_ids)]

    def _app_path(self, node_id: str) -> str:
        return f"/pc-selftest/{self.nonce}/{node_id}"

    def _wait_for_app(self, node: Any, worker_port: int, timeout: float) -> tuple[bool, str]:
        deadline = self.clock() + timeout
        path = self._app_path(node.id)
        last = "no answer yet"
        while True:
            ok, body, err = self.ops.fetch_via_ingress(node, worker_port, path, timeout=min(10.0, max(1.0, timeout)))
            if ok and path in body:
                return True, ""
            last = err or (f"unexpected answer: {_short(body, 120)}" if ok else "no answer")
            if self.clock() >= deadline:
                return False, last
            self.sleep(self.poll_interval)

    # --- steps -----------------------------------------------------------------------------
    def check_nodes(self, nodes: list[Any]) -> dict[str, Health]:
        expected = self.ops.local_version()
        online: dict[str, Health] = {}

        def probe(node: Any) -> tuple[Any, str, Health | None]:
            mode = self.ops.transport_mode(node)
            if mode not in (MODE_TLS, MODE_LOCAL_HTTP):
                return node, mode, None
            return node, mode, self.ops.health(node)

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, max(1, len(nodes)))) as pool:
            probed = list(pool.map(probe, nodes))
        for node, mode, health in probed:
            if mode == MODE_UNPINNED:
                self._add(STEP_NODES, FAIL, node.id, "No pinned TLS certificate, so the Master refuses to talk to it.",
                          f"Pin it: `pc tls pin {node.id} --from-probe` (compare with `pc tls show` on the phone), "
                          f"or re-add the phone with `pc adb setup`.")
                continue
            if mode == MODE_LEGACY_HTTP:
                self._add(STEP_NODES, FAIL, node.id, "Uses the plain-HTTP legacy fallback instead of pinned TLS.",
                          f"Run `pc sync --node {node.id}` to pin its certificate, then `pc tls deny-http {node.id}`.")
                continue
            if mode != MODE_TLS and mode != MODE_LOCAL_HTTP:
                self._add(STEP_NODES, FAIL, node.id, f"Unknown transport mode {mode!r}.", "Run `pc tls status`.")
                continue
            assert health is not None
            if not health.online:
                self._add(STEP_NODES, FAIL, node.id, f"No answer: {health.error or 'unreachable'}",
                          health_fix(node.id, health.error))
                continue
            got = str(health.health.get("phonecluster_version") or "")
            how = "pinned TLS" if mode == MODE_TLS else "same-device loopback"
            if not got:
                self._add(STEP_NODES, FAIL, node.id,
                          f"Answers over {how}, but runs an older PhoneCluster that does not report its version.",
                          f"Update it to the Master's version {expected}: pc sync --node {node.id}")
                online[node.id] = health
                continue
            if got != expected:
                self._add(STEP_NODES, FAIL, node.id, f"Answers over {how}, but runs {got} while the Master runs {expected}.",
                          f"Update it to the Master's version: pc sync --node {node.id}")
                online[node.id] = health
                continue
            online[node.id] = health
            reasons = [str(r) for r in health.health.get("not_ready_reasons") or [] if not str(r).startswith("busy")]
            note = ""
            if health.health.get("ready_for_jobs") is False and reasons:
                self.not_ready[node.id] = reasons
                note = f"; refuses new work right now: {_short(', '.join(reasons), 120)}"
            self._add(STEP_NODES, PASS, node.id, f"{how}, version {got}, {health.latency_ms:.0f} ms{note}")
        return online

    def _work_fix(self, node_id: str, error: str, default: str) -> str:
        if "docker" in error.lower():
            return docker_fix(node_id)
        # A cordon stays after the phone has cooled down, so it matters more than what the phone reports now.
        reasons = [] if "cordoned" in error.lower() else self.not_ready.get(node_id) or []
        if reasons or any(w in error.lower() for w in _NOT_READY_WORDS):
            return not_ready_fix(node_id, reasons or [error])
        return default

    def app_targets(self, nodes: list[Any]) -> list[Any]:
        if self.node_ids:
            return nodes
        workers = [n for n in nodes if getattr(n, "role", "worker") != "master"]
        return workers or nodes

    def deploy_and_probe(self, node: Any, deployed: dict[str, DeployResult]) -> None:
        if self.ops.test_app_present(node):
            self._add(STEP_APP, FAIL, node.id,
                      f"A '{TEST_APP_NAME}' service is already on {node.id} (left by an interrupted self-test?). "
                      "It was not touched.",
                      f"Remove it with `pc selftest --cleanup --node {node.id}`, then run the self-test again.")
            return
        # Recorded before deploying so a failure half-way (or Ctrl-C) still triggers the cleanup.
        deployed[node.id] = DeployResult(False)
        res = self.ops.deploy_test_app(node, self.app_port)
        deployed[node.id] = res
        if not res.ok:
            self._add(STEP_APP, FAIL, node.id, f"Deploy failed: {res.error}", self._work_fix(
                node.id, res.error,
                f"Check `pc doctor` and `pc apps logs {TEST_APP_NAME} --node {node.id}`; port {self.app_port} "
                "must be free on the phone (choose another with --app-port)."))
            return
        ok, err = self._wait_for_app(node, res.worker_port, self.app_timeout)
        if ok:
            self._add(STEP_APP, PASS, node.id,
                      f"{res.adapter or 'app'} on port {res.worker_port} answered through a Master ingress relay")
        else:
            self._add(STEP_APP, FAIL, node.id, f"Deployed, but no answer through the Master relay: {err}",
                      f"Check the phone's firewall / Network Guard for port {res.worker_port} and "
                      f"`pc apps logs {TEST_APP_NAME} --node {node.id}`.")

    def run_jobs(self, nodes: list[Any]) -> None:
        def one(node: Any) -> tuple[Any, bool, str, str]:
            token = f"pc-selftest-{self.nonce}-{node.id}"
            ok, out, err = self.ops.run_job(node, f"echo {token}", self.job_timeout)
            return node, ok, out, err if ok and token in out else (err or f"output was {_short(out, 80)!r}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, max(1, len(nodes)))) as pool:
            for node, ok, out, err in pool.map(one, nodes):
                token = f"pc-selftest-{self.nonce}-{node.id}"
                if ok and token in out:
                    self._add(STEP_JOB, PASS, node.id, "echo job ran and its output came back")
                else:
                    self._add(STEP_JOB, FAIL, node.id, f"Job failed: {err}", self._work_fix(
                        node.id, err,
                        f"Try `pc run --target {node.id} -- echo hi` and look at the worker log on the phone."))

    def restart_test(self, node: Any, deployed: dict[str, DeployResult]) -> None:
        before = self.ops.health(node)
        old_instance = str(before.health.get("worker_instance") or "") if before.online else ""
        old_services = {
            str(s.get("name")) for s in (before.health.get("managed_services") or [])
            if isinstance(s, dict) and s.get("name") and str(s.get("status", "running")).lower() == "running"
        } if before.online else set()
        ok, detail = self.ops.restart_worker(node, self.restart_timeout)
        if not ok:
            self._add(STEP_RESTART, FAIL, node.id, f"Could not restart the worker daemon: {detail}",
                      f"Check SSH to the phone (`pc ssh {node.id}`) and run `pc sync --node {node.id}` by hand.")
            return
        deadline = self.clock() + self.restart_timeout
        after = Health(False, error="not checked")
        while True:
            after = self.ops.health(node)
            instance = str(after.health.get("worker_instance") or "") if after.online else ""
            back = after.online and (not old_instance or bool(instance and instance != old_instance))
            # A phone answers before its apps are up, and says which ones still wait for their turn.
            starting = sorted(str(s.get("name")) for s in (after.health.get("managed_services") or [])
                              if isinstance(s, dict) and s.get("starting")) if back else []
            if back and not starting:
                break
            if self.clock() >= deadline:
                if back:
                    self._add(STEP_RESTART, FAIL, node.id,
                              f"Back online, but still starting after {self.restart_timeout:.0f}s: {', '.join(starting)}",
                              f"Wait a few minutes, then check `pc apps ps` and `pc apps logs <app> --node {node.id}`.")
                    return
                why = after.error if not after.online else "it still reports the old daemon instance"
                self._add(STEP_RESTART, FAIL, node.id, f"The worker did not come back within {self.restart_timeout:.0f}s: {why}",
                          f"Look at the phone (Termux open? `pc doctor`), then `pc sync --node {node.id}`.")
                return
            self.sleep(self.poll_interval)
        now_names = {
            str(s.get("name")) for s in (after.health.get("managed_services") or [])
            if isinstance(s, dict) and s.get("name")
        }
        missing = sorted(old_services - now_names)
        if missing:
            self._add(STEP_RESTART, FAIL, node.id, f"Back online, but these services did not resume: {', '.join(missing)}",
                      f"Check `pc apps ps` and `pc apps logs <app> --node {node.id}`.")
            return
        dep = deployed.get(node.id)
        if dep is not None and dep.ok:
            ok, err = self._wait_for_app(node, dep.worker_port, self.app_timeout)
            if not ok:
                self._add(STEP_RESTART, FAIL, node.id, f"Back online, but the test app did not answer again: {err}",
                          f"Check `pc apps logs {TEST_APP_NAME} --node {node.id}`; services should autostart with the worker.")
                return
        resumed = f"{len(old_services)} service(s) resumed" + (", test app answers again" if dep is not None and dep.ok else "")
        self._add(STEP_RESTART, PASS, node.id, f"Daemon restarted and came back; {resumed}")

    def cleanup(self, nodes_by_id: dict[str, Any], deployed: dict[str, DeployResult]) -> None:
        for node_id in list(deployed):
            node = nodes_by_id[node_id]
            try:
                ok, detail = self.ops.remove_test_app(node)
            except Exception as exc:  # cleanup must report every node, whatever one of them does
                ok, detail = False, str(exc)
            if ok:
                self._add(STEP_CLEANUP, PASS, node_id, detail or "removed")
            else:
                again = f"run `pc selftest --cleanup --node {node_id}`"
                fix = (f"{docker_fix(node_id)} Then {again}." if "docker" in str(detail).lower()
                       else f"When {node_id} is reachable again, {again}.")
                self._add(STEP_CLEANUP, FAIL, node_id, f"Could not remove the test app: {detail}", fix)

    def check_backups(self, nodes: list[Any], online: dict[str, Health]) -> None:
        res = self.ops.probe_master_backup(write_test=not self.dry_run)
        if res.get("ok"):
            how = "a test file was written and deleted" if res.get("write_tested") else "folder is writable"
            self._add(STEP_BACKUP, PASS, "master", f"{res.get('path')}: {how}, {res.get('free_mb', '?')} MB free")
        else:
            self._add(STEP_BACKUP, FAIL, "master", f"{res.get('path') or 'backup folder'}: {res.get('error') or 'not writable'}",
                      "Pick a writable folder with free space: pc auto-update config --master-backup-dir <path>")
        for node in nodes:
            if getattr(node, "role", "worker") == "master" or node.id not in online:
                continue
            res = self.ops.probe_worker_backup(node)
            if res.get("ok"):
                self._add(STEP_BACKUP, PASS, node.id, f"{res.get('path')}: writable, {res.get('free_mb', '?')} MB free")
            else:
                self._add(STEP_BACKUP, FAIL, node.id, f"{res.get('path') or 'backup folder'}: {res.get('error') or 'not writable'}",
                          "Free some space on the phone or set another folder: "
                          "pc auto-update config --worker-backup-dir <path>")

    # --- driver ----------------------------------------------------------------------------
    def run(self) -> dict[str, Any]:
        started = self.clock()
        nodes = self._select_nodes()
        nodes_by_id = {n.id: n for n in nodes}
        online = self.check_nodes(nodes)

        targets = self.app_targets(nodes)
        reboot_target = None
        if self.reboot_test:
            if self.reboot_node:
                if self.reboot_node not in nodes_by_id:
                    raise ValueError(f"--reboot-node {self.reboot_node} is not among the selected nodes.")
                reboot_target = nodes_by_id[self.reboot_node]
            else:
                reboot_target = next((n for n in targets if n.id in online and getattr(n, "role", "") != "master"), None)

        deployed: dict[str, DeployResult] = {}
        try:
            for node in targets:
                if node.id not in online:
                    self._add(STEP_APP, SKIP, node.id, "Skipped: the node did not answer (see above).")
                elif self.dry_run:
                    self._add(STEP_APP, SKIP, node.id,
                              f"Dry run: would deploy '{TEST_APP_NAME}' on port {self.app_port}, fetch "
                              f"{self._app_path(node.id)} through a temporary Master relay, then remove it.")
                else:
                    self.deploy_and_probe(node, deployed)

            job_nodes = [n for n in nodes if n.id in online]
            if self.dry_run:
                for node in job_nodes:
                    self._add(STEP_JOB, SKIP, node.id, "Dry run: would run `echo <random token>` and check the output.")
            elif job_nodes:
                self.run_jobs(job_nodes)

            if self.reboot_test:
                if reboot_target is None or reboot_target.id not in online:
                    self._add(STEP_RESTART, FAIL, reboot_target.id if reboot_target else "",
                              "No online worker to restart.", "Bring a worker online, or pick one with --reboot-node.")
                elif self.dry_run:
                    self._add(STEP_RESTART, SKIP, reboot_target.id,
                              f"Dry run: would restart the worker daemon on {reboot_target.id} (pc sync --node) "
                              "and wait for it and its services to come back.")
                else:
                    self.restart_test(reboot_target, deployed)
        finally:
            self.cleanup(nodes_by_id, deployed)

        self.check_backups(nodes, online)
        counts = {s: sum(1 for r in self.results if r.status == s) for s in (PASS, FAIL, SKIP)}
        return {
            "ok": counts[FAIL] == 0,
            "dry_run": self.dry_run,
            "counts": counts,
            "duration_sec": round(self.clock() - started, 1),
            "results": [r.to_dict() for r in self.results],
        }

    def cleanup_only(self) -> dict[str, Any]:
        """`pc selftest --cleanup`: remove a leftover test app from the selected nodes."""
        nodes = self._select_nodes()
        for node in nodes:
            try:
                present = self.ops.test_app_present(node)
            except Exception as exc:
                self._add(STEP_CLEANUP, FAIL, node.id, f"Could not list services: {exc}", health_fix(node.id, str(exc)))
                continue
            if not present:
                self._add(STEP_CLEANUP, PASS, node.id, f"No '{TEST_APP_NAME}' service here.")
            elif self.dry_run:
                self._add(STEP_CLEANUP, SKIP, node.id, f"Dry run: would remove '{TEST_APP_NAME}'.")
            else:
                self.cleanup({node.id: node}, {node.id: DeployResult(True)})
        counts = {s: sum(1 for r in self.results if r.status == s) for s in (PASS, FAIL, SKIP)}
        return {"ok": counts[FAIL] == 0, "dry_run": self.dry_run, "counts": counts,
                "results": [r.to_dict() for r in self.results]}


# --- Output --------------------------------------------------------------------------------

def format_result(res: StepResult) -> str:
    where = f" [{res.node}]" if res.node else ""
    line = f"{res.status:<4}  {res.step}{where}: {res.detail}"
    if res.fix and res.status == FAIL:
        line += f"\n      fix: {res.fix}"
    return line


def format_summary(report: dict[str, Any]) -> str:
    c = report["counts"]
    verdict = "PASSED" if report["ok"] else "FAILED"
    extra = " (dry run: nothing was deployed, run or restarted)" if report.get("dry_run") else ""
    lines = [f"Self-test {verdict}: {c[PASS]} passed, {c[FAIL]} failed, {c[SKIP]} skipped"
             + (f" in {report['duration_sec']}s" if "duration_sec" in report else "") + extra]
    fails = [r for r in report["results"] if r["status"] == FAIL]
    if fails:
        lines.append("To fix:")
        for r in fails:
            where = f"{r['node']}: " if r["node"] else ""
            lines.append(f"  - {r['step']} ({where.rstrip(': ') or 'cluster'}): {r['fix'] or r['detail']}")
    return "\n".join(lines)


# --- Production ops: the real cluster ---------------------------------------------------------

def build_test_profile(port: int) -> dict[str, Any]:
    """The throwaway echo app: stdlib Python on Tier 1/2, the tiny pinned whoami image on Tier 3."""
    from .apps import validate_profile

    return validate_profile({
        "name": TEST_APP_NAME,
        "type": "app",
        "mode": "service",
        "category": "dev",
        "tags": ["selftest"],
        "description": "Temporary echo service deployed and removed by pc selftest",
        "arch": "any",
        "min_ram_mb": 8,
        "max_ram_mb": 64,
        "max_cpus": 0.25,
        "thermal_pausable": False,
        "preferred_tiers": [1, 2, 3],
        "persistent_dir": TEST_APP_NAME,
        "ports": [{"proto": "tcp", "internal": int(port), "expose": int(port)}],
        "healthcheck": {"tcp": int(port), "interval_sec": 30},
        "env_defaults": {"PORT": str(int(port))},
        "adapters": {
            "tier1_termux": {
                "install_script": "scripts/apps/selftest_echo.py",
                "start_cmd": "python3 selftest_echo.py",
            },
            "tier2_debian": {
                "apt": ["python3"],
                "install_script": "scripts/apps/selftest_echo.py",
                "workdir": f"/srv/phonecluster/{TEST_APP_NAME}",
                "start_cmd": f"python3 /srv/phonecluster/{TEST_APP_NAME}/selftest_echo.py",
            },
            "tier3_docker": {
                "image": "traefik/whoami:v1.12.0",
                "network_mode": "bridge",
                "mounts": [],
                "env": {},
                "no_new_privileges": True,
                "pids_limit": 64,
                "cap_drop": ["ALL"],
                "run_as_worker_user": True,
                "command": ["--port", str(int(port))],
            },
        },
    })


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fetch_through_relay(resolve: Callable[[], tuple[str, int]], node_id: str, worker_port: int, path: str,
                        timeout: float) -> tuple[bool, str, str]:
    """GET ``path`` through a TcpIngressProxy (the Master's ingress relay code) on 127.0.0.1."""
    from .config import IngressRouteConfig
    from .ingress import TcpIngressProxy

    route = IngressRouteConfig(
        listen_port=_free_loopback_port(), target_node=node_id, target_port=int(worker_port),
        proto="tcp", bind_host="127.0.0.1", app_name=TEST_APP_NAME, max_connections=4, idle_timeout_sec=15.0,
    )
    proxy = TcpIngressProxy(route, resolve, label=f"pc selftest relay to {node_id}")
    try:
        proxy.start()
    except OSError as exc:
        return False, "", f"could not open the local relay: {exc}"
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{proxy.bound_port}{path}", method="GET")
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_BODY_BYTES).decode("utf-8", "replace")
            return resp.status == 200, body, "" if resp.status == 200 else f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        return False, "", f"HTTP {exc.code}"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        err = proxy.last_error or str(reason)
        return False, "", err
    finally:
        proxy.stop()


class ClusterOps:
    """Talks to the real cluster through the Master's own code paths (pinned TLS, per-node tokens)."""

    def __init__(self, controller: Any, config_path: Path, repo_root: Path) -> None:
        self.ctrl = controller
        self.config_path = Path(config_path)
        self.repo_root = Path(repo_root)
        self._profile_cache: dict[int, dict[str, Any]] = {}
        self._vault: Any | None = None

    def nodes(self) -> list[Any]:
        with self.ctrl.config_lock:
            return list(self.ctrl.config.nodes)

    def local_version(self) -> str:
        return __version__

    def transport_mode(self, node: Any) -> str:
        from .workertls import node_transport_summary

        return node_transport_summary(node)

    def health(self, node: Any) -> Health:
        snap = self.ctrl.check_node_health(node)
        return Health(bool(snap.online), dict(snap.health or {}), str(snap.error or ""), float(snap.latency_ms or 0.0))

    def _profile(self, port: int) -> dict[str, Any]:
        if port not in self._profile_cache:
            self._profile_cache[port] = build_test_profile(port)
        return self._profile_cache[port]

    def test_app_present(self, node: Any) -> bool:
        code, resp = self.ctrl.apps._worker_request(node, "GET", "/services", timeout_sec=15.0)
        if code != 200:
            raise RuntimeError(resp.get("error") or f"HTTP {code}")
        return any(isinstance(s, dict) and s.get("name") == TEST_APP_NAME for s in resp.get("services") or [])

    def deploy_test_app(self, node: Any, port: int) -> DeployResult:
        from .apps import AppManager

        profile = self._profile(port)
        try:
            # No config_path, save function or ingress manager: nothing is recorded in cluster.json or
            # the app records, so the only trace on the cluster is the service itself.
            res = self.ctrl.apps._deploy_one(
                profile, {}, target_node=node.id, target_tier=None, exclude_nodes=None, expose=False,
                ingress_manager=None, save_config_fn=None, start_ingress_listener=False, config_path=None,
                stack_services=None, create_only=False, move_id=None,
            )
        except (ValueError, KeyError, RuntimeError, OSError) as exc:
            return DeployResult(False, error=str(exc))
        if not res.get("ok"):
            return DeployResult(False, adapter=str(res.get("adapter") or ""), error=str(res.get("error") or "deploy failed"))
        adapter = str(res.get("adapter") or "")
        worker_port = AppManager._worker_port_for_adapter(profile, adapter, profile["ports"][0])
        return DeployResult(True, worker_port, adapter)

    def fetch_via_ingress(self, node: Any, worker_port: int, path: str, timeout: float) -> tuple[bool, str, str]:
        from .ingress import resolve_registered_target

        def resolve() -> tuple[str, int]:
            _, host = resolve_registered_target(self.ctrl, node.id)
            return host, int(worker_port)

        try:
            resolve()
        except (ValueError, KeyError) as exc:
            return False, "", f"the Master cannot relay to {node.id}: {exc}"
        return fetch_through_relay(resolve, node.id, worker_port, path, timeout)

    def remove_test_app(self, node: Any) -> tuple[bool, str]:
        code, resp = self.ctrl.apps._worker_request(
            node, "POST", f"/services/{TEST_APP_NAME}/action",
            payload={"action": "remove", "purge_data": True}, timeout_sec=90.0,
        )
        if code == 200 and resp.get("ok", True):
            return True, "removed" + (" with its data folder" if resp.get("data_purged") else "")
        if code == 404:
            return True, "was not deployed"
        return False, str(resp.get("error") or f"HTTP {code}")

    def run_job(self, node: Any, command: str, timeout: float) -> tuple[bool, str, str]:
        from .master import JobSpec

        spec = JobSpec(index=0, job_id=f"pc-selftest-{secrets.token_hex(6)}", command=command, timeout_sec=timeout)
        try:
            outcomes = self.ctrl.run_single(spec, target=node.id)
        except (ValueError, RuntimeError, OSError) as exc:
            return False, "", str(exc)
        if not outcomes:
            return False, "", "no result"
        out = outcomes[0]
        err = out.error or (out.stderr or "").strip() or (f"exit code {out.returncode}" if out.returncode else "")
        return bool(out.ok), str(out.stdout or ""), _short(err)

    def restart_worker(self, node: Any, timeout: float) -> tuple[bool, str]:
        from .bundled import bundled_script

        script = bundled_script("03_sync_cluster.sh")
        if script is None:
            return False, "the sync script is missing; reinstall PhoneCluster"
        cmd = ["bash", str(script), "--config", str(self.config_path), "--node-id", node.id]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=max(60.0, timeout),
                env={**os.environ, "PHONECLUSTER_MODULE_ROOT": str(self.repo_root)},
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, str(exc)
        tail = _short("\n".join((proc.stdout + proc.stderr).strip().splitlines()[-3:]), 300)
        return proc.returncode == 0, tail

    def _get_vault(self) -> Any:
        if self._vault is None:
            from .state_vault import StateVault

            self._vault = StateVault(self.ctrl, config_path=self.config_path, repo_root=self.repo_root)
        return self._vault

    def probe_master_backup(self, *, write_test: bool) -> dict[str, Any]:
        vault = self._get_vault()
        try:
            resolved = vault.resolve_master_backup_dir()
        except ValueError as exc:
            return {"ok": False, "path": "", "error": str(exc)}
        res = vault.probe_location(str(resolved), role="master")
        out = {"ok": bool(res.get("valid") and res.get("writable") and not res.get("error")),
               "path": str(resolved), "free_mb": res.get("free_mb"),
               "error": res.get("error") or "; ".join(filter(None, [res.get("warning")])) or ""}
        if out["ok"] and write_test and resolved.is_dir():
            try:
                with tempfile.NamedTemporaryFile(dir=str(resolved), prefix=".pc-selftest-", delete=True) as fh:
                    fh.write(b"pc selftest\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                out["write_tested"] = True
            except OSError as exc:
                out.update(ok=False, error=f"writing a test file failed: {exc}")
        return out

    def probe_worker_backup(self, node: Any) -> dict[str, Any]:
        vault = self._get_vault()
        raw = vault.resolve_worker_backup_dir_str(node)
        try:
            res = vault.probe_location(raw, role="worker", node_id=node.id)
        except (ValueError, KeyError, RuntimeError, OSError) as exc:
            return {"ok": False, "path": raw, "error": str(exc)}
        return {"ok": bool(res.get("valid") and res.get("writable") and not res.get("error")),
                "path": res.get("resolved_path") or raw, "free_mb": res.get("free_mb"),
                "error": res.get("error") or res.get("warning") or ""}


def report_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2)
