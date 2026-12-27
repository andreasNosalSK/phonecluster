"""PhoneCluster Worker HTTP daemon with thermal gating and 24/7 battery guard."""

from __future__ import annotations

import base64
import collections
import contextlib
import functools
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import math
import os
import re
import selectors
import shlex
import signal
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator

from . import __version__ as PHONECLUSTER_VERSION, leftovers
from .auth import (
    HMAC_AUTH_SCHEME,
    MASTER_TERM_HEADER,
    MAX_EXEC_RESPONSE_BYTES,
    AuthRateLimiter,
    ReplayCache,
    build_webhook_opener,
    extract_auth_scheme,
    is_allowed_http_host,
    is_webhook_target_unsafe,
    parse_hmac_auth_header,
    parse_strict_content_length,
    safe_json_dumps,
    verify_hmac_request,
    verify_token,
)
from .bundled import bundled_script
from .config import (
    NetworkHardeningConfig,
    SafetyConfig,
    format_host_port,
    load_config,
    normalize_host,
    save_config,
    validate_app_name,
    validate_tls_fingerprint,
)
from .discovery import DISCOVERY_PORT, DiscoveryResponder
from .state_vault import (
    DEFAULT_WORKER_BACKUP_DIR,
    MAX_REMOTE_ARCHIVE_BYTES,
    _ARCHIVE_FILENAME_RE,
    create_worker_state_snapshot,
    probe_backup_location,
    read_and_verify_snapshot_bytes,
    restore_worker_state_snapshot,
    sha256_bytes,
    store_received_backup_archive,
    validate_backup_path,
    verify_and_apply_update_manifest,
)
from .supervisor import (
    SERVICE_FEATURES,
    ServiceSupervisor,
    bootstrap_script_requires,
    build_chroot_argv,
    parse_script_requires,
    resolve_chroot_path,
)
from .telemetry import (
    SNAP_BIN_DIR,
    SNAP_DOCKER_VAR_DIR,
    CpuSampler,
    ExecutableCache,
    NetSampler,
    ThermalGate,
    collect_node_health,
    detect_os_environment,
    find_executable,
    is_battery_health_hazardous,
    is_ubuntu_touch_os,
)
from .workertls import (
    CERT_FILENAME,
    INSTALL_OPENSSL_HINT,
    KEY_FILENAME,
    MTLS_CLIENT_CERT_FILENAME,
    TLSIdentityError,
    TLSSniffingServerMixin,
    _PEM_CERT_RE,
    _private_dir,
    build_server_context,
    default_tls_dir,
    find_openssl,
    fingerprint_pem,
    format_fingerprint,
    generate_worker_identity,
)

try:
    import ssl as _ssl_mod
except ImportError:  # pragma: no cover
    _ssl_mod = None  # type: ignore[assignment]

LOG = logging.getLogger("phonecluster.worker")
_CTRL_LOG_RE = re.compile(r"[\x00-\x1f\x7f]")

MAX_OUTPUT_BYTES = 512 * 1024  # 512 KiB per stream to protect 4 GB phones from OOM
MAX_REQUEST_BYTES = 2 * 1024 * 1024  # 2 MiB max JSON payload (allows inline scripts)
MAX_BIG_BODIES_PER_IP = 4  # requests above MAX_REQUEST_BYTES in memory at once whose signature is not checked yet
MAX_UPDATE_REQUEST_BYTES = 24 * 1024 * 1024  # 24 MiB ceiling ONLY for /update/apply & /backup/* transfers
_MAX_HEALTH_PART_BYTES = 256 * 1024
_MAX_JOBS_PART_BYTES = 512 * 1024
WORKER_CAPABILITIES: tuple[str, ...] = ("combined_health_jobs", "app_restore", "storage_volumes", "master_claim")
WEBHOOK_RETRY_SEC = 30
VOLUME_SCAN_ENTRIES = 50_000  # what one request counts of the apps' files, and for how long at most
VOLUME_SCAN_SEC = 3.0
# Such a result is used again for VOLUME_SCAN_REST times as long as it took, but not longer
# than VOLUME_SCAN_MAX_AGE_SEC. One that took less than VOLUME_SCAN_CHEAP_SEC is never used again.
VOLUME_SCAN_CHEAP_SEC = 0.25
VOLUME_SCAN_REST = 20.0
VOLUME_SCAN_MAX_AGE_SEC = 600.0
VOLUME_SCAN_LARGE_ENTRIES = 500_000  # in the background; bounds the memory for a folder full of hard links
VOLUME_SCAN_LARGE_SEC = 900.0
HEALTH_SAMPLE_INTERVAL_SEC = 3.0
HEALTH_SAMPLE_BATTERY_INTERVAL_SEC = 10.0  # a phone in a power cut should spend its battery on its apps
HEALTH_SAMPLE_QUIET_INTERVAL_SEC = 10.0  # ... and so should one that nobody is watching
HEALTH_WATCHED_GAP_SEC = 10.0  # health requests closer together than this mean somebody is watching
HEALTH_SAMPLE_MAX_AGE_SEC = 20.0
# The process table costs more than the rest of a sample together, and only people look at it.
# Its numbers are averages over the life of each process, and a new viewer gets a fresh one within seconds.
PROCESS_TABLE_QUIET_INTERVAL_SEC = 120.0
HOST_FACTS_MAX_AGE_SEC = 60.0


@dataclass
class ActiveJob:
    """Tracks a currently running subprocess on this worker."""

    job_id: str
    command_preview: str
    started_at: float
    process: subprocess.Popen[bytes] | None = None
    cancelled: bool = False
    reaped: bool = False
    last_output: str = ""
    proc_lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass
class WorkerState:
    """Shared state across HTTP worker threads and background safety monitor."""

    node_id: str
    role: str
    auth_token: str
    safety: SafetyConfig
    max_concurrency: int = 2
    workdir: Path = field(default_factory=lambda: Path.cwd())
    health_provider: Callable[[], dict[str, Any]] | None = None
    allowed_client_ips: set[str] = field(default_factory=set)
    require_signed_requests: bool = False
    config_path: Path | None = None
    allowed_hosts: set[str] = field(default_factory=set)
    supervisor_dir: Path | None = None
    chroot_path: str = ""
    load_persisted_supervisor: bool = False
    tls_fingerprint: str = ""  # SHA-256 of the certificate this worker serves ("" = plain HTTP only)
    require_worker_tls: bool = False  # Refuse plain-HTTP connections (only effective while TLS is served)
    tls_dir: Path | None = None
    require_mtls: bool = False  # Opt-in mutual TLS: require Master client certificate
    master_tls_fingerprint: str = ""  # Optional pinned SHA-256 of Master client certificate
    mtls_client_cert_path: Path | None = None
    repo_root: Path | None = None
    home_dir: Path | None = None
    extra_backup_roots: list[str] = field(default_factory=list)
    reload_handler: Callable[[], dict[str, Any] | None] | None = None
    usb_reconcile_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    ups_guard: dict[str, Any] | None = None
    no_battery: bool = False  # battery removed; powered directly (NodeConfig.no_battery)
    volume_roots: list[Path] | None = None  # optional override for GET /storage/volumes scan roots

    def __post_init__(self) -> None:
        self.workdir = Path(self.workdir).resolve()
        self._repo_root = (
            Path(self.repo_root).resolve()
            if self.repo_root is not None
            else Path(__file__).resolve().parent.parent
        )
        self._home_dir = (
            Path(self.home_dir).resolve()
            if self.home_dir is not None
            else Path.home().resolve()
        )
        self.thermal_gate = ThermalGate(
            max_temp_c=self.safety.max_temp_c,
            resume_temp_c=self.safety.resume_temp_c,
        )
        self.cpu_sampler = CpuSampler()
        self.net_sampler = NetSampler()
        from .sysinfo import DiskIoSampler, NetIfaceSampler

        self.disk_io_sampler = DiskIoSampler()
        self.iface_sampler = NetIfaceSampler()
        self.exec_cache = ExecutableCache()
        self.on_battery = False
        self.rate_limiter = AuthRateLimiter(max_failures=10, window_sec=60.0, block_sec=60.0)
        self.replay_cache = ReplayCache(ttl_sec=150.0, max_entries=4096)
        self._update_replay_cache = ReplayCache(ttl_sec=600.0, max_entries=1024)
        self.lock = threading.Lock()
        self._config_update_lock = threading.Lock()
        self._update_lock = threading.Lock()
        self._rpc_stop_lock = threading.Lock()
        self._tls_rotate_lock = threading.Lock()
        self._shutting_down = False
        self.active_jobs: dict[str, ActiveJob] = {}
        self.recent_jobs: collections.deque[dict[str, Any]] = collections.deque(maxlen=50)
        self._sample_health_in_background = False
        self._health_sample: tuple[float, dict[str, Any]] | None = None
        self._health_wakeup = threading.Event()
        self._health_asked_mono = float("-inf")
        self._health_watched_until = float("-inf")
        self._process_table: tuple[float, list[dict[str, Any]]] | None = None
        self._host_facts: tuple[float, dict[str, Any]] | None = None
        self.recent_alerts: collections.deque[dict[str, Any]] = collections.deque(maxlen=25)
        self._last_alert_ts: dict[str, float] = {}
        self._next_webhook_ts: dict[str, float] = {}
        self._allowed_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._allowed_exact_ips: set[str] = set()
        self._has_hostname_allowlist = self._entries_contain_hostnames(self.allowed_client_ips)
        self._last_dns_refresh = time.monotonic()
        exact, nets = self._build_allowed_clients(self.allowed_client_ips)
        self._allowed_exact_ips = exact
        self._allowed_networks = nets
        self.supervisor = ServiceSupervisor(
            self,
            state_dir=self.supervisor_dir,
            chroot_path=self.chroot_path,
            load_persisted=bool(self.load_persisted_supervisor or self.supervisor_dir is not None),
        )
        from .platform_detect import detect_platform_info
        from .ups_guard import UpsGuardConfig, WorkerAutonomousPowerGuard

        ups_cfg = UpsGuardConfig.from_dict(self.ups_guard) if isinstance(self.ups_guard, dict) else UpsGuardConfig()
        self._power_config_file = self.supervisor.state_dir / "power.json"
        if (self.load_persisted_supervisor or self.supervisor_dir is not None) and self._power_config_file.is_file():
            try:  # the Master's latest settings win over the ones this worker was started with
                ups_cfg = UpsGuardConfig.from_dict(json.loads(self._power_config_file.read_text(encoding="utf-8")))
            except (OSError, ValueError, TypeError) as exc:
                LOG.warning("Ignoring unreadable %s: %s", self._power_config_file, exc)
        self.autonomous_power_guard = WorkerAutonomousPowerGuard(ups_cfg)
        self._power_resume_thread: threading.Thread | None = None
        self._powered = True  # as of the last battery check
        self._volume_lock = threading.Lock()  # held while a request counts, so others wait for its result
        self._volume_scan: dict[str, Any] | None = None  # the last result, with "scanned_at" and "good_until" added
        self._volume_thread: threading.Thread | None = None
        self._platform_info = detect_platform_info()
        self._claim_lock = threading.Lock()
        self.master_term, self._recovery_hash, self._term_seal = self._load_master_claim()
        self._code_version = ""
        self._code_sha = ""
        # Changes on every daemon start, so `pc selftest --reboot-test` can tell that a worker restarted.
        self._instance_id = uuid.uuid4().hex[:16]
        self._process_started_at = time.time()
        ver_file = self.supervisor.state_dir / "worker_code_version.json"
        if ver_file.is_file() and not ver_file.is_symlink():
            try:
                vmeta = json.loads(ver_file.read_text(encoding="utf-8"))
                if isinstance(vmeta, dict):
                    self._code_version = str(vmeta.get("version") or "")
                    self._code_sha = str(vmeta.get("commit_sha") or "")
            except (OSError, ValueError):
                pass

    @staticmethod
    def _entries_contain_hostnames(raw_entries: set[str] | list[str]) -> bool:
        for raw in raw_entries:
            entry = normalize_host(raw)
            if not entry or "/" in entry:
                continue
            try:
                ipaddress.ip_address(entry)
            except ValueError:
                return True
        return False

    @staticmethod
    def _build_allowed_clients(
        raw_entries: set[str] | list[str],
    ) -> tuple[set[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
        """Compile exact IPs, CIDRs, and best-effort hostnames WITHOUT holding `self.lock`."""
        exact_ips: set[str] = set()
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in raw_entries:
            entry = normalize_host(raw)
            if not entry:
                continue
            if "/" in entry:
                try:
                    networks.append(ipaddress.ip_network(entry, strict=False))
                    continue
                except ValueError:
                    pass
            try:
                addr = ipaddress.ip_address(entry)
                if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                    exact_ips.add(str(addr.ipv4_mapped))
                exact_ips.add(str(addr))
                continue
            except ValueError:
                pass
            # Best-effort hostname resolution (e.g. `raspberrypi.local`, Tailscale MagicDNS)
            exact_ips.add(entry)
            try:
                for _fam, _st, _pr, _cn, sa in socket.getaddrinfo(entry, None, type=socket.SOCK_STREAM):
                    exact_ips.add(normalize_host(str(sa[0])))
            except OSError:
                pass
        return exact_ips, networks

    def _compile_allowed_clients(self) -> None:
        """Expand configured `allowed_client_ips` (exact IPs, CIDRs, or hostnames) cleanly."""
        with self.lock:
            raw_copy = set(self.allowed_client_ips)
        exact, nets = self._build_allowed_clients(raw_copy)
        with self.lock:
            self._allowed_exact_ips = exact
            self._allowed_networks = nets
            self._has_hostname_allowlist = self._entries_contain_hostnames(raw_copy)
            self._last_dns_refresh = time.monotonic()

    @staticmethod
    def _match_allowed_client(
        client_ip: str,
        exact_ips: set[str],
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
    ) -> bool:
        norm = normalize_host(client_ip)
        if norm in exact_ips or client_ip in exact_ips:
            return True
        try:
            addr = ipaddress.ip_address(norm)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            if str(addr) in exact_ips:
                return True
            for net in networks:
                if addr.version == net.version and addr in net:
                    return True
        except ValueError:
            pass
        return False

    def is_known_client(self, client_ip: str) -> bool:
        """Like `is_client_ip_allowed`, but never waits for DNS: for the thread that accepts every connection."""
        with self.lock:
            if not self.allowed_client_ips:
                return True
            exact_ips, networks = self._allowed_exact_ips, self._allowed_networks
        return self._match_allowed_client(client_ip, exact_ips, networks)

    def is_client_ip_allowed(self, client_ip: str) -> bool:
        """Return True if `client_ip` satisfies the optional Master source-IP allowlist."""
        with self.lock:
            if not self.allowed_client_ips:
                return True
            exact_ips = self._allowed_exact_ips
            networks = self._allowed_networks
            has_hostnames = self._has_hostname_allowlist
            last_refresh = self._last_dns_refresh
        if self._match_allowed_client(client_ip, exact_ips, networks):
            return True
        # Re-resolve dynamic hostnames (mDNS/DHCP/Tailscale) periodically on miss outside lock
        if has_hostnames and (time.monotonic() - last_refresh) >= 30.0:
            self._compile_allowed_clients()
            with self.lock:
                exact_ips = self._allowed_exact_ips
                networks = self._allowed_networks
            return self._match_allowed_client(client_ip, exact_ips, networks)
        return False

    # -- which Master this phone belongs to -----------------------------------
    # A Master that was restored from a copy on new hardware counts one term higher than the one it replaces. The phone
    # remembers the highest term, and refuses every older Master, so that two never control it at the same time.

    def _master_claim_path(self) -> Path:
        return self.supervisor.state_dir / "master_claim.json"

    def _credential_id(self) -> str:
        return hashlib.sha256(b"phonecluster-claim" + self.auth_token.encode("utf-8")).hexdigest()[:16]

    def _load_master_claim(self) -> tuple[int, str, str]:
        path = self._master_claim_path()
        try:
            if path.is_symlink():
                raise ValueError("it is a symlink")
            raw = json.loads(path.read_text(encoding="utf-8"))
            term, known, seal = raw.get("term"), raw.get("recovery_hash"), raw.get("seal")
            if type(term) is not int or term < 0 or not isinstance(known, str) or not isinstance(seal, str):
                raise ValueError("unknown contents")
            if raw.get("credential") != self._credential_id():  # the phone has joined another cluster since
                return 0, "", ""
            return term, known, seal
        except FileNotFoundError:
            return 0, "", ""
        except (OSError, ValueError, AttributeError) as exc:
            LOG.warning("[%s] Cannot read %s (%s). The Master will set it again.", self.node_id, path, exc)
            return 0, "", ""

    def proves_recovery(self, payload: dict[str, Any]) -> bool:
        """Whether the sender holds the settings of this cluster's Master, which no phone and no request contains."""
        proof = payload.get("proof")
        return bool(self._recovery_hash) and isinstance(proof, str) and hmac.compare_digest(
            hashlib.sha256(proof.encode("utf-8", "replace")).hexdigest(), self._recovery_hash)

    def claim_master(self, payload: dict[str, Any], requester_ip: str) -> tuple[int, dict[str, Any]]:
        """`POST /master/claim`: remember the Master's term, let its address in, and accept its SSH key."""
        if payload.get("node_id") != self.node_id:
            return HTTPStatus.CONFLICT, {"error": f"this phone is '{self.node_id}'"}
        term, known, seal = payload.get("term"), payload.get("recovery_hash"), payload.get("seal")
        if type(term) is not int or not 0 <= term < 2**53 or any(
                not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{32,64}", v) for v in (known, seal)):
            return HTTPStatus.BAD_REQUEST, {"error": "invalid term, recovery_hash or seal"}
        with self._claim_lock:
            if term < self.master_term:
                return HTTPStatus.CONFLICT, self.superseded_reply()
            if (term, known, seal) != (self.master_term, self._recovery_hash, self._term_seal):
                try:
                    self.supervisor._atomic_write_json(self._master_claim_path(), {
                        "term": term, "recovery_hash": known, "seal": seal, "credential": self._credential_id()})
                except OSError as exc:  # after a restart the old Master would be let in again
                    return HTTPStatus.INSUFFICIENT_STORAGE, {"error": f"cannot save which Master is in charge: {exc}"}
                if term > self.master_term:
                    LOG.warning("[%s] The Master at %s is in charge from now on", self.node_id, requester_ip)
                self.master_term, self._recovery_hash, self._term_seal = term, known, seal
        out: dict[str, Any] = {"ok": True, "node_id": self.node_id, "term": term, "ssh_key": False}
        if not self.is_client_ip_allowed(requester_ip):
            with self.lock:
                listed = sorted(self.allowed_client_ips - {"127.0.0.1", "::1"})
            status, body = self.apply_live_config(  # adds the sender itself
                {"network": {"enforce_worker_source_ip": True, "allowed_master_ips": listed}}, requester_ip=requester_ip)
            if status != HTTPStatus.OK:
                return status, body
        if payload.get("ssh_pubkey"):
            from .pairing import _install_ssh_pubkey

            try:
                out["ssh_key"] = _install_ssh_pubkey(str(payload["ssh_pubkey"]))
            except (OSError, ValueError) as exc:
                LOG.warning("[%s] Could not store the Master's SSH key: %s", self.node_id, exc)
        return HTTPStatus.OK, out

    def superseded_reply(self) -> dict[str, Any]:
        return {"error": "another Master has taken over this phone. Turn the old one off, or run on it: pc master takeover",
                "superseded_by_term": self.master_term, "seal": self._term_seal}

    def sweep_leftovers(self) -> int:
        """Remove files that an earlier run of this worker had not finished writing, its job scripts, and the
        logs of apps that were removed long ago."""
        freed = leftovers.sweep(self.supervisor.state_dir) + self.supervisor.drop_logs_of_removed_apps()
        for folder in filter(None, (Path(self.workdir), _private_script_stage_dir(Path(self.workdir)))):
            freed += leftovers.sweep(folder, leftovers.JOB_SCRIPT, min_age_sec=leftovers.JOB_SCRIPT_MIN_AGE_SEC)
        leftovers.sweep_temp_folders()
        return freed

    def start_health_sampler(self, stop_event: threading.Event) -> None:
        """Sample slow platform telemetry independently of HTTP requests."""
        if self.health_provider is not None:
            return
        with self.lock:
            if self._sample_health_in_background:
                return
            self._sample_health_in_background = True

        def sample_loop() -> None:
            while not stop_event.is_set():
                self._health_wakeup.clear()
                started_at = time.monotonic()
                try:
                    health = self._collect_health()
                    self.on_battery = bool(health.get("has_battery")) and health.get("battery_status") == "DISCHARGING"
                    with self.lock:
                        self._health_sample = started_at, health
                except Exception:
                    LOG.exception("Worker health sampling failed")
                # Sleep until the interval elapses, a wakeup is triggered, or the daemon stops. One
                # timed wait per sample (not 0.25 s slices) keeps an idle phone's CPU asleep;
                # `stop_health_sampler` sets the wakeup event so shutdown is still immediate.
                if not stop_event.is_set():
                    self._health_wakeup.wait(self.health_sample_interval())

        threading.Thread(target=sample_loop, name="worker-health", daemon=True).start()

    def health_sample_interval(self) -> float:
        """Seconds between two samples: short while somebody watches, a job runs or the phone is hot."""
        if self.on_battery:
            return HEALTH_SAMPLE_BATTERY_INTERVAL_SEC
        with self.lock:
            busy = bool(self.active_jobs) or bool(self.thermal_gate.is_overheated)
            watched = time.monotonic() <= self._health_watched_until
        return HEALTH_SAMPLE_INTERVAL_SEC if busy or watched else HEALTH_SAMPLE_QUIET_INTERVAL_SEC

    def note_health_request(self) -> None:
        """The Master polls every 4 s while a dashboard is open and every 15 s otherwise. Follow its pace."""
        now = time.monotonic()
        with self.lock:
            close = now - self._health_asked_mono <= HEALTH_WATCHED_GAP_SEC
            was_watched = now <= self._health_watched_until
            self._health_asked_mono = now
            if close:
                self._health_watched_until = now + HEALTH_WATCHED_GAP_SEC
        if close and not was_watched and not self.on_battery:
            self._health_wakeup.set()

    def stop_health_sampler(self) -> None:
        """Wake the background sampler so it sees its (already set) stop event without waiting out the interval."""
        self._health_wakeup.set()

    def _merge_safety_telemetry(self, safety_health: dict[str, Any]) -> None:
        """Merge live safety_only readings into the cached health snapshot so /health stays consistent with /exec."""
        if not isinstance(safety_health, dict):
            return
        safety_keys = (
            "has_battery",
            "runtime_env",
            "chroot_installed",
            "timestamp",
            "mem_total_mb",
            "mem_available_mb",
            "temp_c",
            "battery_pct",
            "battery_status",
            "battery_health",
            "battery_plugged",
            "battery_source",
            "overheated",
            "battery_hazard",
            "low_ram",
            "ready_for_jobs",
            "not_ready_reasons",
        )
        changed = False
        with self.lock:
            if self._health_sample is not None:
                sampled_at, existing = self._health_sample
                merged = dict(existing)
                prev_ready = merged.get("ready_for_jobs")
                prev_hot = merged.get("overheated")
                for k in safety_keys:
                    if k in safety_health:
                        merged[k] = safety_health[k]
                self._health_sample = sampled_at, merged
                changed = (merged.get("ready_for_jobs") != prev_ready) or (merged.get("overheated") != prev_hot)
        if changed:
            self._health_wakeup.set()

    def _collect_health(self) -> dict[str, Any]:
        now = time.monotonic()
        with self.lock:
            table = self._process_table
            keep_table = (
                self._sample_health_in_background
                and table is not None
                and now > self._health_watched_until
                and now - table[0] < PROCESS_TABLE_QUIET_INTERVAL_SEC
            )
        health = collect_node_health(
            node_id=self.node_id,
            role=self.role,
            safety=self.safety,
            thermal_gate=self.thermal_gate,
            workdir=self.workdir,
            cpu_sampler=self.cpu_sampler,
            net_sampler=self.net_sampler,
            chroot_path=self.chroot_path,
            disk_io_sampler=self.disk_io_sampler,
            iface_sampler=self.iface_sampler,
            exec_cache=self.exec_cache,
            include_processes=not keep_table,
        )
        if keep_table and table is not None:
            health["top_processes"] = table[1]
        else:
            with self.lock:
                self._process_table = now, health.get("top_processes") or []
        return health

    def host_facts(self) -> dict[str, Any]:
        """Facts for `pc doctor` that hardly ever change, so not every health request reads them again."""
        from .host_tuning import read_host_facts
        from .ssh_host_keys import ssh_key_facts

        now = time.monotonic()
        cached = self._host_facts
        if cached is None or now - cached[0] >= HOST_FACTS_MAX_AGE_SEC:
            facts = read_host_facts(self.supervisor.docker_data_root)
            facts.update(ssh_key_facts())
            cached = self._host_facts = now, facts
        return dict(cached[1])

    def app_volume_roots(self) -> list[Path]:
        """Return this worker's Tier 3 / Tier 2 / Tier 1 persistent app volume root directories."""
        if self.volume_roots is not None:
            return [Path(p) for p in self.volume_roots]
        roots: list[Path] = [
            self.supervisor.docker_data_root,
            self.supervisor.state_dir / "services",
        ]
        chroot_candidates: list[str] = []
        default_chroot = getattr(self.supervisor, "_default_chroot_path", "") or self.chroot_path
        if default_chroot:
            chroot_candidates.append(default_chroot)
        else:
            from .supervisor import DEFAULT_CHROOT_CANDIDATES

            chroot_candidates.extend(DEFAULT_CHROOT_CANDIDATES)
        for cpath in chroot_candidates:
            c_dir = Path(cpath)
            srv_dir = c_dir / "srv"
            if (
                not c_dir.is_symlink()
                and c_dir.is_dir()
                and not srv_dir.is_symlink()
                and srv_dir.is_dir()
            ):
                roots.append(srv_dir / "phonecluster")
        srv_host = Path("/srv")
        if not srv_host.is_symlink() and srv_host.is_dir():
            roots.append(srv_host / "phonecluster")
        return roots

    def scan_storage_volumes(
        self,
        *,
        max_entries: int = VOLUME_SCAN_ENTRIES,
        max_sec: float = VOLUME_SCAN_SEC,
    ) -> dict[str, Any]:
        """Scan this worker's app persistent volumes without shell calls or following symlinks.

        This asks the storage about every single file. So a result is used again for a while when it took long, and
        folders too large for one request (a photo library) are counted to the end in the background.
        """
        with self._volume_lock:
            last, counting = self._volume_scan, self._volume_thread
            if last is not None and (time.monotonic() < last["good_until"] or (counting and counting.is_alive())):
                return last
            if last is not None and last["large"] and self._count_large_volumes(wait_sec=max_sec):
                return self._volume_scan or last
            scan = self._scan_volumes(max_entries, max_sec)
            if scan["truncated"]:
                self._count_large_volumes()
            return scan

    def _scan_volumes(self, max_entries: int, max_sec: float) -> dict[str, Any]:
        from .storage_guard import scan_app_volumes

        started = time.monotonic()
        scan = scan_app_volumes(self.app_volume_roots(), max_entries=max_entries, max_sec=max_sec)
        now = time.monotonic()
        took = now - started
        reuse = min(VOLUME_SCAN_MAX_AGE_SEC, took * VOLUME_SCAN_REST) if took >= VOLUME_SCAN_CHEAP_SEC else 0.0
        large = scan["truncated"] or scan["entries_scanned"] >= VOLUME_SCAN_ENTRIES or took >= VOLUME_SCAN_SEC
        self._volume_scan = scan = {**scan, "scanned_at": now, "good_until": now + reuse, "large": large}
        return scan

    def _count_large_volumes(self, wait_sec: float = 0.0) -> bool:
        """Count in the background, behind everything else the phone does. False when no thread could be started."""

        def run() -> None:
            if sys.platform in ("linux", "android"):  # there, this is for the calling thread only
                with contextlib.suppress(OSError):
                    os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 10)
            self._scan_volumes(VOLUME_SCAN_LARGE_ENTRIES, VOLUME_SCAN_LARGE_SEC)

        thread = threading.Thread(target=run, name="volume-scan", daemon=True)
        try:
            thread.start()
        except RuntimeError:  # the phone is short of processes
            return False
        self._volume_thread = thread
        thread.join(wait_sec)
        return True

    def apply_power_config(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Take over the Master's power-cut settings and keep them for the time it cannot be reached."""
        from .ups_guard import UpsGuardConfig, worker_config_digest

        try:
            cfg = UpsGuardConfig.from_dict(payload)
        except (TypeError, ValueError) as exc:
            return 400, {"error": str(exc)}
        self.autonomous_power_guard.apply_config(cfg)
        try:
            self.supervisor._atomic_write_json(self._power_config_file, cfg.to_dict())
        except OSError as exc:
            return 500, {"error": f"Could not save the power settings: {exc}"}
        return 200, {"ok": True, "config": worker_config_digest(cfg)}

    def resume_after_power_cut(self, health: dict[str, Any], *, has_battery: bool) -> None:
        """Start the apps a power cut paused when the Master is not there to do it."""
        self._powered = not has_battery or str(health.get("battery_status") or "").upper() != "DISCHARGING"
        held = self.supervisor.power_held()
        guard = self.autonomous_power_guard
        if not guard.resume_due(health, held=bool(held), has_battery=has_battery):
            return
        if self.supervisor.starting():
            return  # first the apps that ran before; the next check comes back to these
        if self._power_resume_thread is not None and self._power_resume_thread.is_alive():
            return

        def run() -> None:
            for i, name in enumerate(held):
                if i:
                    time.sleep(guard.config.resume_stagger_sec)
                if not self._powered:
                    return  # gone again: what is still off stays off until the next time
                code, body = self.supervisor.service_action(name, {"action": "power_resume"})
                if code == 200:
                    LOG.info("Power is back: started '%s' again", name)
                else:
                    LOG.warning("Power is back but '%s' did not start: %s", name, body.get("error"))

        self._power_resume_thread = threading.Thread(target=run, name="power-resume", daemon=True)
        self._power_resume_thread.start()

    def get_health(self) -> dict[str, Any]:
        """Return telemetry with current job slots and sample age."""
        with self.lock:
            now = time.time()
            active_list = [
                {
                    "job_id": j.job_id,
                    "command": j.command_preview,
                    "running_sec": round(now - j.started_at, 1),
                    **({"last_output": j.last_output} if j.last_output else {}),
                }
                for j in self.active_jobs.values()
            ]
            sample_enabled = self._sample_health_in_background
            sample = self._health_sample
            max_concurrency = self.max_concurrency
            enforce_source_ip = bool(self.allowed_client_ips)
            require_signed_requests = bool(self.require_signed_requests)
            tls_fp = self.tls_fingerprint
            tls_required = bool(self.require_worker_tls and tls_fp)
            mtls_required = bool(self.require_mtls and tls_fp)
            master_fp = self.master_tls_fingerprint
            shutting_down = bool(self._shutting_down)
            gate_overheated = bool(self.thermal_gate.is_overheated)
        active_count = len(active_list)
        if self.health_provider is not None:
            health = dict(self.health_provider())
        elif sample_enabled and sample is None:
            health = {"telemetry_age_sec": None, "telemetry_stale": True}
        elif sample_enabled and sample is not None:
            sampled_at, readings = sample
            age = time.monotonic() - sampled_at
            health = {**readings, "telemetry_age_sec": round(age, 1)}
            health["telemetry_stale"] = age > HEALTH_SAMPLE_MAX_AGE_SEC
        else:
            health = self._collect_health()
        if self.no_battery:
            # A regulator or dummy battery still shows up as a battery; report what is really there.
            health["has_battery"] = False
            health["no_battery"] = True
        health.setdefault("node_id", self.node_id)
        health.setdefault("role", self.role)
        health.setdefault("timestamp", int(now))
        tls_health: dict[str, Any] = {
            "enabled": bool(tls_fp),
            "fingerprint_sha256": tls_fp,
            "plain_http_allowed": not (tls_required or mtls_required),
        }
        if mtls_required:
            tls_health["require_mtls"] = True
            if master_fp:
                tls_health["master_tls_fingerprint"] = master_fp
        health.update(
            active_jobs=active_count,
            active_job_list=active_list,
            max_concurrency=max_concurrency,
            source_ip_allowlist_active=enforce_source_ip,
            require_signed_requests=require_signed_requests,
            # Informational: the Master trusts only its pinned fingerprint, never this field.
            tls=tls_health,
        )
        raw_reasons = health.get("not_ready_reasons")
        reasons = [r for r in raw_reasons if not str(r).startswith("busy")] if isinstance(raw_reasons, list) else []
        if shutting_down:
            if "shutting_down" not in reasons:
                reasons.append("shutting_down")
            health["ready_for_jobs"] = False
        if gate_overheated and self.health_provider is None:
            health["overheated"] = True
            if not any("overheated" in str(r) or "cooling down" in str(r) for r in reasons):
                reasons.append("overheated")
            health["ready_for_jobs"] = False
        if health.get("telemetry_stale"):
            reasons.append("telemetry unavailable" if sample is None else "telemetry stale")
            health["ready_for_jobs"] = False
        if active_count >= max_concurrency:
            reasons.append(f"busy ({active_count}/{max_concurrency})")
            health["ready_for_jobs"] = False
        health["not_ready_reasons"] = reasons
        return health

    def try_reserve_slot(
        self, job_id: str, preview: str, force: bool = False
    ) -> tuple[bool, dict[str, Any]]:
        """Atomically check capacity & thermal safety, then reserve a job slot."""
        with self.lock:
            if self._shutting_down:
                return (
                    False,
                    {
                        "error": "node_shutting_down",
                        "reasons": [f"worker '{self.node_id}' is shutting down"],
                    },
                )
            if job_id in self.active_jobs:
                return (
                    False,
                    {
                        "error": "duplicate_job_id",
                        "reasons": [f"job '{job_id}' is already running on '{self.node_id}'"],
                    },
                )
            active_count = len(self.active_jobs)
            if active_count >= self.max_concurrency:
                return (
                    False,
                    {
                        "error": "node_busy",
                        "reasons": [f"busy ({active_count}/{self.max_concurrency})"],
                    },
                )
            # Reserve immediately so concurrent requests cannot overshoot max_concurrency
            self.active_jobs[job_id] = ActiveJob(
                job_id=job_id,
                command_preview=preview,
                started_at=time.time(),
            )

        if not force:
            try:
                # Evaluate thermal/RAM safety outside the lock (excluding our own newly-reserved slot!)
                if self.health_provider is not None:
                    health = dict(self.health_provider())
                else:
                    with self.lock:
                        other_active = max(0, len(self.active_jobs) - 1)
                    health = collect_node_health(
                        node_id=self.node_id,
                        role=self.role,
                        safety=self.safety,
                        thermal_gate=self.thermal_gate,
                        active_jobs=other_active,
                        max_concurrency=self.max_concurrency,
                        workdir=self.workdir,
                        safety_only=True,
                        chroot_path=self.chroot_path,
                    )
                    self._merge_safety_telemetry(health)
                raw_reasons = health.get("not_ready_reasons")
                reasons_list = [str(r) for r in raw_reasons if r is not None] if isinstance(raw_reasons, list) else []
                non_busy_reasons = [r for r in reasons_list if not r.startswith("busy")]
                if not non_busy_reasons:
                    if health.get("overheated"):
                        non_busy_reasons.append("overheated")
                    if health.get("battery_hazard"):
                        non_busy_reasons.append("battery_hazard")
                    if not non_busy_reasons and health.get("ready_for_jobs") is False:
                        non_busy_reasons.append("node not ready")
            except Exception:
                with self.lock:
                    self.active_jobs.pop(job_id, None)
                raise
            if non_busy_reasons:
                with self.lock:
                    self.active_jobs.pop(job_id, None)
                return (
                    False,
                    {
                        "error": "node_not_ready",
                        "reasons": non_busy_reasons,
                        "health": health,
                    },
                )
        return True, {}

    def get_active_job(self, job_id: str) -> ActiveJob | None:
        with self.lock:
            return self.active_jobs.get(job_id)

    def attach_process(self, job_id: str, proc: subprocess.Popen[bytes]) -> ActiveJob | None:
        already_cancelled = False
        with self.lock:
            job = self.active_jobs.get(job_id)
            if job is not None:
                job.process = proc
                already_cancelled = job.cancelled or self._shutting_down
                if self._shutting_down:
                    job.cancelled = True
        if already_cancelled and job is not None:
            _terminate_process_group(proc, job=job)
        return job

    def finish_job(self, job_id: str, record: dict[str, Any]) -> None:
        with self.lock:
            self.active_jobs.pop(job_id, None)
            self.recent_jobs.appendleft(record)

    def cancel_job(self, job_id: str) -> bool:
        with self.lock:
            job = self.active_jobs.get(job_id)
            if job is None:
                return False
            job.cancelled = True
            proc = job.process
        if proc is not None:
            _terminate_process_group(proc, job=job)
        return True

    def cancel_all_jobs(self) -> int:
        """Terminate all running child process groups cleanly (called on worker shutdown)."""
        targets: list[tuple[ActiveJob, subprocess.Popen[bytes]]] = []
        with self.lock:
            self._shutting_down = True
            for job in self.active_jobs.values():
                job.cancelled = True
                if job.process is not None and not job.reaped and job.process.poll() is None:
                    targets.append((job, job.process))
        if not targets:
            return 0
        # Send SIGTERM to every active process group first, then escalate concurrently with one shared deadline
        for job, proc in targets:
            with job.proc_lock:
                if not job.reaped and proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except OSError:
                        try:
                            proc.terminate()
                        except OSError:
                            pass
        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline:
            alive = False
            for job, proc in targets:
                with job.proc_lock:
                    if not job.reaped and proc.poll() is None:
                        alive = True
            if not alive:
                break
            time.sleep(0.05)
        for job, proc in targets:
            with job.proc_lock:
                if not job.reaped:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        try:
                            proc.kill()
                        except OSError:
                            pass
        return len(targets)

    def apply_live_config(
        self, payload: dict[str, Any], requester_ip: str = ""
    ) -> tuple[int, dict[str, Any]]:
        """Apply live policy updates pushed by Master (safety, max_concurrency, source-IP lock).

        Never modifies `auth_token` or `node_id`. When enabling `enforce_worker_source_ip`,
        always includes the authenticated Master's current source IP + loopback so Master
        cannot lock itself out. Persists atomically to `self.config_path` when available.
        """
        with self._config_update_lock:
            return self._apply_live_config_serialized(payload, requester_ip=requester_ip)

    def _apply_live_config_serialized(
        self, payload: dict[str, Any], requester_ip: str = ""
    ) -> tuple[int, dict[str, Any]]:
        target_id = str(payload.get("target_node_id") or "").strip()
        if target_id and target_id != self.node_id:
            return HTTPStatus.CONFLICT, {
                "error": f"node_id mismatch (expected '{self.node_id}', got '{target_id}') — check for DHCP IP swap"
            }

        new_safety: SafetyConfig | None = None
        if "safety" in payload:
            raw_s = payload.get("safety")
            if not isinstance(raw_s, dict):
                return HTTPStatus.BAD_REQUEST, {"error": "'safety' must be a JSON object"}
            try:
                with self.lock:
                    cur_s = self.safety
                def _sv(k: str, fallback: Any) -> Any:
                    v = raw_s.get(k)
                    return fallback if v is None else v
                merged_s = {
                    "max_temp_c": _sv("max_temp_c", cur_s.max_temp_c),
                    "resume_temp_c": _sv("resume_temp_c", cur_s.resume_temp_c),
                    "min_free_ram_mb": _sv("min_free_ram_mb", cur_s.min_free_ram_mb),
                    "battery_low_pct": _sv("battery_low_pct", cur_s.battery_low_pct),
                    "battery_high_pct": _sv("battery_high_pct", cur_s.battery_high_pct),
                    "battery_poll_sec": _sv("battery_poll_sec", cur_s.battery_poll_sec),
                    "webhook_cooldown_sec": _sv("webhook_cooldown_sec", cur_s.webhook_cooldown_sec),
                    "battery_webhook_url": _sv("battery_webhook_url", cur_s.battery_webhook_url),
                    "pause_running_at_c": _sv(
                        "pause_running_at_c",
                        max(float(cur_s.pause_running_at_c), float(_sv("max_temp_c", cur_s.max_temp_c))),
                    ),
                }
                new_safety = SafetyConfig.from_dict(merged_s)
            except (ValueError, TypeError, OverflowError) as exc:
                return HTTPStatus.BAD_REQUEST, {"error": f"invalid safety config: {exc}"}

        new_no_battery: bool | None = None
        if "no_battery" in payload:
            if not isinstance(payload["no_battery"], bool):
                return HTTPStatus.BAD_REQUEST, {"error": "invalid no_battery: must be true or false"}
            new_no_battery = payload["no_battery"]

        new_max_conc: int | None = None
        if "max_concurrency" in payload:
            raw_mc = payload["max_concurrency"]
            try:
                if isinstance(raw_mc, bool):
                    raise ValueError("must be an integer, not boolean")
                if isinstance(raw_mc, float) and (not math.isfinite(raw_mc) or not raw_mc.is_integer()):
                    raise ValueError("must be a finite integer")
                mc = int(raw_mc)
                if not (1 <= mc <= 32):
                    raise ValueError("must be between 1 and 32")
                new_max_conc = mc
            except (ValueError, TypeError, OverflowError) as exc:
                return HTTPStatus.BAD_REQUEST, {"error": f"invalid max_concurrency: {exc}"}

        new_net_cfg: NetworkHardeningConfig | None = None
        new_allowed_ips: set[str] | None = None
        explicit_allowed_ips = False
        if "network" in payload:
            raw_n = payload.get("network")
            if not isinstance(raw_n, dict):
                return HTTPStatus.BAD_REQUEST, {"error": "'network' must be a JSON object"}
            explicit_allowed_ips = "allowed_master_ips" in raw_n and raw_n.get("allowed_master_ips") is not None
            with self.lock:
                cur_enforce = bool(self.allowed_client_ips)
                cur_signed = bool(self.require_signed_requests)
                cur_req_tls = bool(self.require_worker_tls)
                cur_allowed = sorted(self.allowed_client_ips - {"127.0.0.1", "::1"})
            merged_n = {
                "enforce_worker_source_ip": (
                    cur_enforce
                    if raw_n.get("enforce_worker_source_ip") is None
                    else raw_n.get("enforce_worker_source_ip")
                ),
                "require_signed_requests": (
                    cur_signed
                    if raw_n.get("require_signed_requests") is None
                    else raw_n.get("require_signed_requests")
                ),
                "require_worker_tls": (
                    cur_req_tls
                    if raw_n.get("require_worker_tls") is None
                    else raw_n.get("require_worker_tls")
                ),
                "allowed_master_ips": (
                    cur_allowed
                    if raw_n.get("allowed_master_ips") is None
                    else raw_n.get("allowed_master_ips")
                ),
                "adguard_url": raw_n.get("adguard_url", ""),
                "lan_subnet": raw_n.get("lan_subnet", ""),
            }
            try:
                new_net_cfg = NetworkHardeningConfig.from_dict(merged_n)
            except (ValueError, TypeError, OverflowError) as exc:
                return HTTPStatus.BAD_REQUEST, {"error": f"invalid network config: {exc}"}
            if new_net_cfg.enforce_worker_source_ip:
                allowed = {"127.0.0.1", "::1"} | {
                    normalize_host(ip) for ip in new_net_cfg.allowed_master_ips if normalize_host(ip)
                }
                norm_req = normalize_host(requester_ip)
                if norm_req:
                    allowed.add(norm_req)
                new_allowed_ips = allowed
                new_net_cfg.allowed_master_ips = sorted(allowed - {"127.0.0.1", "::1"})
            else:
                new_allowed_ips = set()

        compiled_clients: tuple[set[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]] | None = None
        if new_allowed_ips is not None:
            # Resolve hostnames OUTSIDE `self.lock` so slow mDNS never stalls worker /health or /exec
            compiled_clients = self._build_allowed_clients(new_allowed_ips)

        with self.lock:
            if new_safety is not None:
                self.safety = new_safety
                self.thermal_gate.update_limits(new_safety.max_temp_c, new_safety.resume_temp_c)
                self._health_sample = None
            if new_max_conc is not None:
                self.max_concurrency = new_max_conc
            if new_no_battery is not None:
                self.no_battery = new_no_battery
            if new_allowed_ips is not None and compiled_clients is not None:
                self.allowed_client_ips = new_allowed_ips
                self._allowed_exact_ips, self._allowed_networks = compiled_clients
                self._has_hostname_allowlist = self._entries_contain_hostnames(new_allowed_ips)
                self._last_dns_refresh = time.monotonic()
            if new_net_cfg is not None:
                self.require_signed_requests = bool(new_net_cfg.require_signed_requests)
                self.require_worker_tls = bool(new_net_cfg.require_worker_tls)
            cfg_path = self.config_path
            cur_mc = self.max_concurrency
            cur_temp = self.safety.max_temp_c
            cur_ip_lock = bool(self.allowed_client_ips)
            cur_signed_only = bool(self.require_signed_requests)
            tls_served = bool(self.tls_fingerprint)
            cur_tls_only = bool(self.require_worker_tls and tls_served)
        tls_warning = ""
        if new_net_cfg is not None and new_net_cfg.require_worker_tls and not tls_served:
            tls_warning = (
                "require_worker_tls requested, but this worker serves no TLS certificate (openssl missing?), so it "
                "keeps answering plain HTTP for now. Once the setting is on disk, it refuses to start without TLS."
            )
            LOG.warning("[%s] %s", self.node_id, tls_warning)
        if new_safety is not None:
            self._health_wakeup.set()
            try:
                self.supervisor._atomic_write_json(
                    self.supervisor.thermal_file,
                    {
                        "block_temp_c": new_safety.max_temp_c,
                        "resume_temp_c": new_safety.resume_temp_c,
                        "pause_running_at_c": new_safety.pause_running_at_c,
                    },
                )
            except OSError:
                pass
            try:
                self.supervisor.check_thermal_once()
            except Exception:
                pass

        # Persist OUTSIDE `self.lock` (serialized by `_config_update_lock`) so eMMC fsync never stalls /health or /exec
        persisted = False
        if cfg_path is not None and cfg_path.expanduser().exists():
            try:
                disk_cfg = load_config(cfg_path)
                before_dict = disk_cfg.to_dict()
                disk_node = disk_cfg.get_node(self.node_id)
                if disk_node.role != self.role or not hmac.compare_digest(
                    disk_cfg.token_for_node(disk_node), self.auth_token
                ):
                    raise ValueError("Worker identity or credential on disk changed. Restart the worker.")
                if new_safety is not None:
                    disk_cfg.safety = new_safety
                if new_max_conc is not None:
                    disk_node.max_concurrency = new_max_conc
                if new_no_battery is not None:
                    disk_node.no_battery = new_no_battery
                if new_net_cfg is not None:
                    disk_cfg.network.enforce_worker_source_ip = new_net_cfg.enforce_worker_source_ip
                    disk_cfg.network.require_signed_requests = new_net_cfg.require_signed_requests
                    disk_cfg.network.require_worker_tls = new_net_cfg.require_worker_tls
                    # Avoid rewriting Master's shared cluster.json when only synthesized/reordered
                    # allowed_master_ips differ from what Master Dashboard just saved.
                    if explicit_allowed_ips or new_net_cfg.enforce_worker_source_ip or new_net_cfg.allowed_master_ips:
                        if self.role == "master" and not new_net_cfg.enforce_worker_source_ip:
                            pass
                        elif self.role == "master" and set(disk_cfg.network.allowed_master_ips) == set(
                            new_net_cfg.allowed_master_ips
                        ):
                            pass
                        else:
                            disk_cfg.network.allowed_master_ips = list(new_net_cfg.allowed_master_ips)
                if disk_cfg.to_dict() != before_dict:
                    save_config(disk_cfg, cfg_path)
                persisted = True
            except Exception as exc:
                LOG.warning("Live config applied in memory but disk save failed: %s", exc)

        LOG.info(
            "[%s] Applied live Master config push (max_conc=%d, max_temp=%.1fC, ip_lock=%s, signed_only=%s, "
            "tls_only=%s, persisted=%s)",
            self.node_id,
            cur_mc,
            cur_temp,
            cur_ip_lock,
            cur_signed_only,
            cur_tls_only,
            persisted,
        )
        receipt: dict[str, Any] = {
            "updated": True,
            "node_id": self.node_id,
            "max_concurrency": self.max_concurrency,
            "no_battery": bool(self.no_battery),
            "max_temp_c": self.safety.max_temp_c,
            "resume_temp_c": self.safety.resume_temp_c,
            "source_ip_allowlist_active": bool(self.allowed_client_ips),
            "require_signed_requests": bool(self.require_signed_requests),
            "require_worker_tls": cur_tls_only,
            "persisted": persisted,
        }
        if tls_warning:
            receipt["tls_warning"] = tls_warning
        return HTTPStatus.OK, receipt

    def is_cancelled(self, job_id: str) -> bool:
        with self.lock:
            job = self.active_jobs.get(job_id)
            return bool(job and job.cancelled)

    def list_jobs(self) -> dict[str, Any]:
        with self.lock:
            active = [
                {
                    "job_id": j.job_id,
                    "command": j.command_preview,
                    "running_sec": round(time.time() - j.started_at, 2),
                    **({"last_output": j.last_output} if j.last_output else {}),
                }
                for j in self.active_jobs.values()
            ]
            recent = list(self.recent_jobs)
        return {"active": active, "recent": recent}

    def record_safety_event(self, event: str, message: str, health: dict[str, Any]) -> bool:
        """Record alerts and retry delivery while the guard still observes the condition."""
        now_mono = time.monotonic()
        with self.lock:
            # A changed power decision must take effect even inside the previous cooldown.
            if event in {"charge_on", "charge_off"}:
                opposite = "charge_off" if event == "charge_on" else "charge_on"
                self._last_alert_ts.pop(opposite, None)
                self._next_webhook_ts.pop(opposite, None)
            last = self._last_alert_ts.get(event)
            cooldown = self.safety.webhook_cooldown_sec
            record_alert = last is None or now_mono - last >= cooldown
            webhook_url = self.safety.battery_webhook_url
            send_webhook = webhook_url and now_mono >= self._next_webhook_ts.get(event, 0.0)
            if not record_alert and not send_webhook:
                return False
            payload = {
                "event": event,
                "node_id": self.node_id,
                "message": message,
                "battery_pct": health.get("battery_pct"),
                "battery_status": health.get("battery_status"),
                "battery_health": health.get("battery_health"),
                "temp_c": health.get("temp_c"),
                "timestamp": int(time.time()),
            }
            if record_alert:
                self._last_alert_ts[event] = now_mono
                self.recent_alerts.appendleft(payload)
            if send_webhook:
                self._next_webhook_ts[event] = now_mono + WEBHOOK_RETRY_SEC

        if record_alert:
            LOG.warning("[%s] %s: %s", self.node_id, event, message)
        if send_webhook and _post_webhook(webhook_url, payload):
            with self.lock:
                self._next_webhook_ts[event] = time.monotonic() + cooldown
        return record_alert


def _terminate_process_group(
    proc: subprocess.Popen[bytes], job: ActiveJob | None = None
) -> None:
    """Safely terminate a subprocess and ALL of its children without racing against PID reap/reuse."""
    lock = job.proc_lock if job is not None else threading.Lock()
    pgid: int | None = None
    with lock:
        if (job is not None and job.reaped) or proc.poll() is not None:
            if job is not None and proc.returncode is not None:
                job.reaped = True
            return
        # `start_new_session=True` guarantees pgid == proc.pid while alive
        pgid = proc.pid
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except OSError:
                return

    deadline_term = time.monotonic() + 3.0
    exited = False
    while time.monotonic() < deadline_term:
        with lock:
            if (job is not None and job.reaped) or proc.poll() is not None:
                if job is not None and proc.returncode is not None:
                    job.reaped = True
                exited = True
                break
        time.sleep(0.05)

    if not exited:
        with lock:
            if not (job is not None and job.reaped) and proc.poll() is None:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    proc.kill()
                except OSError:
                    pass
        deadline_kill = time.monotonic() + 1.0
        while time.monotonic() < deadline_kill:
            with lock:
                if (job is not None and job.reaped) or proc.poll() is not None:
                    if job is not None and proc.returncode is not None:
                        job.reaped = True
                    break
            time.sleep(0.05)
        return

    # Even if the session leader exited promptly on SIGTERM, stubborn grandchildren
    # in `pgid` may ignore SIGTERM and keep stdout/stderr pipes open. Wait briefly,
    # then escalate to SIGKILL on the process group if any members remain alive.
    if pgid is not None:
        deadline = time.monotonic() + 0.35
        still_alive = False
        while True:
            try:
                os.killpg(pgid, 0)
            except OSError:
                still_alive = False
                break
            still_alive = True
            if time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        if still_alive:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass


_WEBHOOK_OPENER = build_webhook_opener()


def _post_webhook(url: str, payload: dict[str, Any], timeout: float = 5.0) -> bool:
    """Send a best-effort JSON webhook (e.g., Home Assistant, ntfy, smart plug bridge)."""
    clean_url = str(url or "").strip()
    try:
        parsed_wb = urllib.parse.urlsplit(clean_url)
        _ = parsed_wb.port
    except ValueError:
        LOG.warning("Skipped invalid safety webhook URL (malformed URL)")
        return False
    if (
        not clean_url
        or any(c.isspace() or ord(c) < 32 for c in clean_url)
        or parsed_wb.scheme.lower() not in {"http", "https"}
        or not parsed_wb.hostname
    ):
        LOG.warning("Skipped invalid safety webhook URL (must be http:// or https:// with hostname)")
        return False
    if is_webhook_target_unsafe(clean_url):
        LOG.warning("Blocked safety webhook URL %s by SSRF guard (link-local/metadata/unspecified)", clean_url)
        return False
    try:
        body = safe_json_dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            clean_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with _WEBHOOK_OPENER.open(req, timeout=timeout) as response:
            return 200 <= response.status < 300
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
        LOG.warning("Safety webhook POST to %s failed: %s", clean_url, exc)
        return False


def _decode_capped(data: bytes | None, limit: int = MAX_OUTPUT_BYTES, overflow_bytes: int = 0) -> str:
    if not data and overflow_bytes <= 0:
        return ""
    raw = data or b""
    extra = overflow_bytes
    if len(raw) > limit:
        extra += len(raw) - limit
        raw = raw[:limit]
    text = raw.decode("utf-8", errors="replace")
    if extra > 0:
        return f"{text}\n...[truncated {extra} bytes]"
    return text


def _clip_encoded_output(text: str, limit: int) -> str:
    marker = "\n...[truncated to fit job response]"
    remaining = limit - len(safe_json_dumps(marker))
    end = 0
    while end < len(text):
        chunk = text[end:end + 4096]
        # The response encoder emits ASCII JSON. Subtract the two string quotes.
        remaining -= len(safe_json_dumps(chunk)) - 2
        if remaining < 0:
            break
        end += len(chunk)
    return text[:end] + marker


def _bound_exec_outputs(stdout: str, stderr: str) -> tuple[str, str]:
    # Reserve space for the fixed result fields and the validated job and node IDs.
    stream_budget = MAX_EXEC_RESPONSE_BYTES - 4096
    if 12 * (len(stdout) + len(stderr)) + 4 <= stream_budget:
        return stdout, stderr
    out_size = len(safe_json_dumps(stdout))
    err_size = len(safe_json_dumps(stderr))
    if out_size + err_size <= stream_budget:
        return stdout, stderr
    half = stream_budget // 2
    out_limit = stream_budget - min(err_size, half)
    err_limit = stream_budget - min(out_size, half)
    if out_size > out_limit:
        stdout = _clip_encoded_output(stdout, out_limit)
    if err_size > err_limit:
        stderr = _clip_encoded_output(stderr, err_limit)
    return stdout, stderr


def _run_process_bounded(
    proc: subprocess.Popen[bytes],
    timeout_sec: float,
    max_bytes: int = MAX_OUTPUT_BYTES,
    job: ActiveJob | None = None,
) -> tuple[int, str, str, bool]:
    """Wait for `proc` while draining stdout/stderr via `selectors` with hard RAM cap and zero thread/FD leaks."""
    out_buf = bytearray()
    err_buf = bytearray()
    overflow = [0, 0]
    sel = selectors.DefaultSelector()
    streams: list[tuple[Any, bytearray, int]] = []
    for idx, (stream, target) in enumerate(((proc.stdout, out_buf), (proc.stderr, err_buf))):
        if stream is not None:
            try:
                os.set_blocking(stream.fileno(), False)
                sel.register(stream, selectors.EVENT_READ, (target, idx))
                streams.append((stream, target, idx))
            except (OSError, ValueError):
                try:
                    stream.close()
                except OSError:
                    pass

    def _drain_ready(wait_sec: float) -> None:
        if not sel.get_map():
            return
        try:
            events = sel.select(timeout=max(0.0, wait_sec))
        except (OSError, ValueError):
            return
        for key, _mask in events:
            stream = key.fileobj
            target, idx = key.data
            try:
                fd = stream.fileno()
                chunk = os.read(fd, 32768)
            except BlockingIOError:
                continue
            except OSError:
                chunk = b""
            if not chunk:
                try:
                    sel.unregister(stream)
                except (KeyError, ValueError):
                    pass
                try:
                    stream.close()
                except OSError:
                    pass
                continue
            rem = max_bytes - len(target)
            if rem > 0:
                target.extend(chunk[:rem])
                if len(chunk) > rem:
                    overflow[idx] += len(chunk) - rem
            else:
                overflow[idx] += len(chunk)
            if job is not None and chunk:
                tail_text = chunk[-512:].decode("utf-8", errors="replace").strip()
                if tail_text:
                    lines = [ln.strip() for ln in tail_text.splitlines() if ln.strip()]
                    if lines:
                        job.last_output = " | ".join(lines[-2:])[-320:]

    started = time.monotonic()
    deadline = started + max(0.05, float(timeout_sec))
    timed_out = False
    returncode = -1
    lock = job.proc_lock if job is not None else threading.Lock()
    eof_delay = 0.001
    try:
        while True:
            with lock:
                rc = proc.poll()
                if rc is not None and job is not None:
                    job.reaped = True
            if rc is not None:
                returncode = int(rc)
                break
            now = time.monotonic()
            if now >= deadline:
                timed_out = True
                _terminate_process_group(proc, job=job)
                returncode = -9
                break
            step = min(0.1, deadline - now)
            if sel.get_map():
                # Output and a normal exit (which closes the pipes) end this wait at once. The time limit only
                # matters when a leftover child still holds a pipe, so a long quiet job wakes the phone less.
                _drain_ready(min(max(0.1, (now - started) / 20.0), 1.0, deadline - now))
            else:
                # EOF can precede exit by a few milliseconds. Check promptly at
                # first, then back off for processes that stay alive without pipes.
                time.sleep(min(eof_delay, step))
                eof_delay = min(0.1, eof_delay * 2)

        # Brief post-exit drain so trailing buffered output is captured without stalling on leaked grandchild FDs
        drain_end = time.monotonic() + 0.15
        while sel.get_map() and time.monotonic() < drain_end:
            _drain_ready(min(0.03, max(0.0, drain_end - time.monotonic())))
    finally:
        for key in list(sel.get_map().values()):
            try:
                sel.unregister(key.fileobj)
            except (KeyError, ValueError):
                pass
        sel.close()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    stdout_text = _decode_capped(bytes(out_buf), limit=max_bytes, overflow_bytes=overflow[0])
    stderr_text = _decode_capped(bytes(err_buf), limit=max_bytes, overflow_bytes=overflow[1])
    if timed_out:
        stderr_text = stderr_text + f"\n[Job timed out after {timeout_sec}s]"
    return returncode, stdout_text, stderr_text, timed_out


def _augment_job_env(env: dict[str, str], node_id: str, job_id: str) -> dict[str, str]:
    """Ensure `/snap/bin` and `~/.local/bin` are in PATH and expose Snap Docker data root."""
    path_parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
    extra_bins: list[str] = []
    try:
        local_bin = str(Path.home() / ".local" / "bin")
        if Path(local_bin).is_dir():
            extra_bins.append(local_bin)
    except RuntimeError:
        pass
    if SNAP_BIN_DIR.is_dir():
        extra_bins.append(str(SNAP_BIN_DIR))
    for bdir in extra_bins:
        if bdir not in path_parts:
            path_parts.append(bdir)
    if path_parts:
        env["PATH"] = os.pathsep.join(path_parts)

    if SNAP_DOCKER_VAR_DIR.exists() or (SNAP_BIN_DIR / "docker").exists():
        env.setdefault("PHONECLUSTER_DOCKER_SNAP", "1")
        try:
            env.setdefault("PHONECLUSTER_DOCKER_DATA_DIR", str(Path.home() / "phonecluster" / "docker-data"))
        except RuntimeError:
            pass
    env["PHONECLUSTER_NODE_ID"] = node_id
    env["PHONECLUSTER_JOB_ID"] = job_id
    return env


def _use_termux_exec() -> None:
    """Let jobs and apps start scripts that name /bin/sh or /usr/bin/env, which Android does not have.

    Termux's login shell loads a library for this, but Termux:Boot starts the worker without that shell. So after a
    reboot, scripts that ran before failed with "not found".
    """
    prefix = os.environ.get("PREFIX", "")
    if "com.termux" not in prefix or os.environ.get("LD_PRELOAD"):
        return
    for name in ("libtermux-exec-ld-preload.so", "libtermux-exec.so"):  # the second one: older Termux
        lib = os.path.join(prefix, "lib", name)
        if not os.path.isfile(lib):
            continue
        try:  # some phones cannot load it, and then nothing would start any more (Termux's login makes the same test)
            works = subprocess.run(["sh", "-c", "env true"], env={**os.environ, "LD_PRELOAD": lib}, timeout=20,
                                   stdin=subprocess.DEVNULL, capture_output=True).returncode == 0
        except (OSError, subprocess.SubprocessError):
            works = False
        if works:
            os.environ["LD_PRELOAD"] = lib
        return


def _start_ubuntu_touch_wakelock() -> subprocess.Popen[bytes] | None:
    """Acquire a `repowerd-cli active` / `powerd-cli active` wakelock on Ubuntu Touch so Wi-Fi stays online."""
    if os.environ.get("PHONECLUSTER_NO_WAKELOCK", "").strip().lower() in {"1", "true", "yes"}:
        return None
    if not is_ubuntu_touch_os(detect_os_environment()):
        return None
    cli = find_executable("repowerd-cli") or find_executable("powerd-cli")
    if not cli:
        return None
    try:
        proc = subprocess.Popen(
            [cli, "active"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        LOG.info("Acquired Ubuntu Touch wake-lock via %s active (PID %d)", Path(cli).name, proc.pid)
        return proc
    except OSError as exc:
        LOG.warning("Could not start Ubuntu Touch wake-lock (%s): %s", cli, exc)
        return None


def _stop_ubuntu_touch_wakelock(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)
    except OSError:
        pass


_VALID_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_GATEWAY_SCRUB_PREFIXES = (
    "npm_config_",
    "yarn_",
    "git_config_",
)
_GATEWAY_SCRUB_EXACT = frozenset({
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "ftp_proxy",
    "no_proxy",
    "pip_proxy",
    "curl_home",
})


def _is_proxy_override_env_key(key: str) -> bool:
    kl = key.lower()
    if kl in _GATEWAY_SCRUB_EXACT or kl.endswith("_proxy"):
        return True
    if kl.startswith("git_config_"):
        return True
    return any(kl.startswith(p) and "proxy" in kl for p in _GATEWAY_SCRUB_PREFIXES)


def _private_script_stage_dir(cwd: Path) -> Path | None:
    """Return a private 0700 staging directory if `cwd` is world-writable (e.g. /tmp or /sdcard)."""
    try:
        st = cwd.stat()
        is_world_writable = os.name != "nt" and bool(st.st_mode & 0o002)
    except OSError:
        is_world_writable = True
    if not is_world_writable:
        return None
    prefix_dir = os.environ.get("PREFIX")
    if prefix_dir:
        base_parent = Path(prefix_dir)
    else:
        try:
            base_parent = Path.home() / ".cache"
        except RuntimeError:
            return None
    base = base_parent / "phonecluster-jobs"
    try:
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        if base.is_symlink():
            return None
        bst = base.lstat()
        if not stat.S_ISDIR(bst.st_mode):
            return None
        if hasattr(os, "getuid") and bst.st_uid != os.getuid():
            return None
        try:
            os.chmod(base, 0o700)
        except OSError:
            pass
        return base
    except OSError:
        return None


def _execute_job_payload(state: WorkerState, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Run a shell command or staged inline script with timeout and cancellation."""
    raw_job_id = payload.get("job_id")
    if raw_job_id is not None:
        if not isinstance(raw_job_id, str) or any(c in raw_job_id for c in "\x00\r\n") or len(raw_job_id) > 128:
            return HTTPStatus.BAD_REQUEST, {"error": "'job_id' must be a single-line string (<= 128 chars, no NUL bytes)"}
        job_id = raw_job_id.strip() or uuid.uuid4().hex[:12]
    else:
        job_id = uuid.uuid4().hex[:12]
    command = payload.get("command")
    script_content = payload.get("script_content")
    if command is not None and not isinstance(command, str):
        return HTTPStatus.BAD_REQUEST, {"error": "'command' must be a string"}
    if script_content is not None and not isinstance(script_content, str):
        return HTTPStatus.BAD_REQUEST, {"error": "'script_content' must be a string"}
    if not command and not script_content:
        return HTTPStatus.BAD_REQUEST, {
            "error": "Provide either 'command' or 'script_content'."
        }
    if command and "\x00" in command:
        return HTTPStatus.BAD_REQUEST, {"error": "'command' must not contain NUL bytes"}
    raw_interp = payload.get("interpreter")
    if raw_interp is not None and (not isinstance(raw_interp, str) or "\x00" in raw_interp):
        return HTTPStatus.BAD_REQUEST, {"error": "'interpreter' must be a string without NUL bytes"}
    raw_sname = payload.get("script_name")
    if raw_sname is not None and not isinstance(raw_sname, str):
        return HTTPStatus.BAD_REQUEST, {"error": "'script_name' must be a string"}
    raw_args_chk = payload.get("args")
    if raw_args_chk is not None:
        if isinstance(raw_args_chk, str):
            if "\x00" in raw_args_chk:
                return HTTPStatus.BAD_REQUEST, {"error": "'args' must not contain NUL bytes"}
        elif isinstance(raw_args_chk, list):
            if any("\x00" in str(a) for a in raw_args_chk):
                return HTTPStatus.BAD_REQUEST, {"error": "'args' entries must not contain NUL bytes"}
        else:
            return HTTPStatus.BAD_REQUEST, {"error": "'args' must be a list or string"}

    parsed_interp_parts: list[str] = []
    parsed_script_args: list[str] = []
    if script_content:
        interp_str = (raw_interp or "").strip()
        try:
            parsed_interp_parts = shlex.split(interp_str) if interp_str else []
        except ValueError as exc:
            return HTTPStatus.BAD_REQUEST, {"error": f"invalid 'interpreter' quoting: {exc}"}
        if isinstance(raw_args_chk, str):
            try:
                parsed_script_args = shlex.split(raw_args_chk)
            except ValueError as exc:
                return HTTPStatus.BAD_REQUEST, {"error": f"invalid 'args' quoting: {exc}"}
        elif isinstance(raw_args_chk, list):
            parsed_script_args = [str(a) for a in raw_args_chk]

    raw_timeout = payload.get("timeout_sec", 600)
    if isinstance(raw_timeout, bool):
        return HTTPStatus.BAD_REQUEST, {"error": "timeout_sec must be a finite number > 0"}
    try:
        timeout_sec = float(raw_timeout)
    except (TypeError, ValueError, OverflowError):
        return HTTPStatus.BAD_REQUEST, {"error": "timeout_sec must be a finite number > 0"}
    if not math.isfinite(timeout_sec) or timeout_sec <= 0 or timeout_sec > 86400.0:
        return HTTPStatus.BAD_REQUEST, {"error": "timeout_sec must be a finite number between 0 and 86400"}

    force = bool(payload.get("force", False))
    extra_env = payload.get("env") or {}
    if not isinstance(extra_env, dict):
        return HTTPStatus.BAD_REQUEST, {"error": "'env' must be a JSON object"}

    use_chroot = bool(payload.get("chroot", False))
    raw_chroot_path = payload.get("chroot_path")
    if raw_chroot_path is not None and not isinstance(raw_chroot_path, str):
        return HTTPStatus.BAD_REQUEST, {"error": "'chroot_path' must be a string"}
    validated_chroot_path = ""
    if use_chroot:
        try:
            validated_chroot_path = resolve_chroot_path(str(raw_chroot_path or state.chroot_path or ""))
        except ValueError as exc:
            return HTTPStatus.BAD_REQUEST, {"error": str(exc)}

    req_workdir = payload.get("workdir")
    if req_workdir is not None and req_workdir != "":
        if not isinstance(req_workdir, str) or "\x00" in req_workdir:
            return HTTPStatus.BAD_REQUEST, {"error": "invalid workdir path"}
        if use_chroot:
            if not req_workdir.startswith("/") or ".." in req_workdir.split("/") or "\n" in req_workdir or "\r" in req_workdir:
                return HTTPStatus.BAD_REQUEST, {"error": f"invalid chroot workdir path: {req_workdir}"}
            cwd = state.workdir
            exists_dir = True
        else:
            try:
                raw_p = Path(req_workdir).expanduser()
                cwd = (raw_p if raw_p.is_absolute() else (state.workdir / raw_p)).resolve()
                exists_dir = cwd.exists() and cwd.is_dir()
            except (OSError, ValueError, RuntimeError) as exc:
                return HTTPStatus.BAD_REQUEST, {"error": f"invalid workdir path: {exc}"}
    else:
        cwd = state.workdir
        exists_dir = True if use_chroot else (cwd.exists() and cwd.is_dir())
    if not exists_dir:
        return HTTPStatus.BAD_REQUEST, {"error": f"workdir does not exist: {cwd}"}

    preview = (
        f"script:{str(payload.get('script_name') or 'inline')[:100]}"
        if script_content
        else str(command).strip()[:120]
    )

    reserved, reject_info = state.try_reserve_slot(job_id, preview, force=force)
    if not reserved:
        code = (
            HTTPStatus.CONFLICT
            if reject_info.get("error") == "duplicate_job_id"
            else HTTPStatus.SERVICE_UNAVAILABLE
        )
        return code, reject_info

    started = time.monotonic()
    temp_script_path: Path | None = None
    proc: subprocess.Popen[bytes] | None = None
    active_job: ActiveJob | None = state.get_active_job(job_id)
    timed_out = False
    returncode = -1
    stdout_text = ""
    stderr_text = ""

    try:
        env = os.environ.copy()
        gateway_enforced = str(extra_env.get("PHONECLUSTER_GATEWAY_ENABLED") or "").strip() == "1"
        if gateway_enforced:
            for existing_k in list(env.keys()):
                if _is_proxy_override_env_key(existing_k):
                    env.pop(existing_k, None)
        for k, v in extra_env.items():
            if not isinstance(k, str) or not _VALID_ENV_KEY_RE.fullmatch(k):
                continue
            env[k] = str(v).replace("\x00", "")
        _augment_job_env(env, state.node_id, job_id)

        if state.is_cancelled(job_id) or state._shutting_down:
            returncode = -15
        elif script_content:
            script_name = Path(str(payload.get("script_name") or "job.py").replace("\x00", "")).name
            raw_suffix = Path(script_name).suffix
            suffix = raw_suffix if re.fullmatch(r"\.[A-Za-z0-9]{1,10}", raw_suffix) else ".py"
            interp_parts = list(parsed_interp_parts) if parsed_interp_parts else ["python3" if suffix == ".py" else "sh"]
            args = list(parsed_script_args)

            # Optional `# pc-requires:` auto-dependency bootstrapper (strictly validated package tokens)
            default_req_kind = "pip" if (suffix == ".py" or (interp_parts and "python" in interp_parts[0])) else "apt"
            try:
                reqs = parse_script_requires(str(script_content), default_kind=default_req_kind)
            except ValueError as exc:
                stderr_text = f"Invalid # pc-requires directive: {exc}"
                returncode = 2
                reqs = {"pip": [], "apt": [], "pkg": []}
            if returncode != 2 and any(reqs.values()):
                try:
                    venv_py, _b_logs = bootstrap_script_requires(
                        reqs, env=env, state_dir=state.supervisor.state_dir
                    )
                    if venv_py and interp_parts and os.path.basename(interp_parts[0]) in {"python", "python3"}:
                        interp_parts = [venv_py, *interp_parts[1:]]
                except Exception as exc:
                    stderr_text = f"Dependency bootstrap failed (# pc-requires): {exc}"
                    returncode = 127

            if returncode not in {2, 127}:
                safe_job_prefix = re.sub(r"[^A-Za-z0-9._-]+", "_", job_id).strip("._")[:40] or "job"
                if use_chroot:
                    # Stage script inside chroot `/tmp` and execute via build_chroot_argv
                    import base64 as _b64
                    chroot_script = f"/tmp/pc_{safe_job_prefix}_{os.getpid()}{suffix}"
                    b64_script = _b64.b64encode(str(script_content).encode("utf-8")).decode("ascii")
                    cmd_tokens = " ".join(shlex.quote(tok) for tok in (interp_parts + [chroot_script] + args))
                    inner_script_cmd = (
                        f"trap 'rm -f {shlex.quote(chroot_script)}' EXIT; "
                        f"python3 -c 'import base64,sys; open(sys.argv[1],\"wb\").write(base64.b64decode(sys.argv[2]))' "
                        f"{shlex.quote(chroot_script)} {shlex.quote(b64_script)} && "
                        f"chmod 700 {shlex.quote(chroot_script)} && {cmd_tokens}"
                    )
                    sanitized_chroot_env = {
                        k: str(v).replace("\x00", "")
                        for k, v in extra_env.items()
                        if isinstance(k, str) and _VALID_ENV_KEY_RE.fullmatch(k)
                    }
                    _augment_job_env(sanitized_chroot_env, state.node_id, job_id)
                    chroot_argv = build_chroot_argv(
                        validated_chroot_path,
                        inner_script_cmd,
                        env=sanitized_chroot_env,
                        workdir=str(req_workdir) if (isinstance(req_workdir, str) and req_workdir.startswith("/")) else None,
                    )
                    proc = subprocess.Popen(
                        chroot_argv,
                        env=env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        start_new_session=True,
                    )
                else:
                    stage_dir = _private_script_stage_dir(cwd) or cwd
                    try:
                        fd, tmp_name = tempfile.mkstemp(
                            prefix=f"pc_{safe_job_prefix}_", suffix=leftovers.JOB_SCRIPT_MARK + suffix, dir=str(stage_dir)
                        )
                    except OSError:
                        # Fall back to system temp dir when `cwd` is read-only (e.g. `/` or `/etc`)
                        fd, tmp_name = tempfile.mkstemp(
                            prefix=f"pc_{safe_job_prefix}_", suffix=leftovers.JOB_SCRIPT_MARK + suffix
                        )
                    temp_script_path = Path(tmp_name)
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        if hasattr(os, "fchmod"):
                            try:
                                os.fchmod(fh.fileno(), 0o700)
                            except OSError:
                                pass  # Android /sdcard FUSE/exFAT rejects chmod even though interpreter doesn't need +x
                        fh.write(str(script_content))
                    temp_script_path = temp_script_path.resolve()

                    cmd_list = interp_parts + [str(temp_script_path)] + args
                    proc = subprocess.Popen(
                        cmd_list,
                        cwd=str(cwd),
                        env=env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        start_new_session=True,
                    )
                active_job = state.attach_process(job_id, proc)
                returncode, stdout_text, stderr_text, timed_out = _run_process_bounded(
                    proc, timeout_sec=timeout_sec, max_bytes=MAX_OUTPUT_BYTES, job=active_job
                )
        elif use_chroot:
            cpath = validated_chroot_path
            sanitized_chroot_env = {
                k: str(v).replace("\x00", "")
                for k, v in extra_env.items()
                if isinstance(k, str) and _VALID_ENV_KEY_RE.fullmatch(k)
            }
            _augment_job_env(sanitized_chroot_env, state.node_id, job_id)
            chroot_argv = build_chroot_argv(
                cpath,
                str(command),
                env=sanitized_chroot_env,
                workdir=str(req_workdir) if (isinstance(req_workdir, str) and req_workdir.startswith("/")) else None,
            )
            proc = subprocess.Popen(
                chroot_argv,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            active_job = state.attach_process(job_id, proc)
            returncode, stdout_text, stderr_text, timed_out = _run_process_bounded(
                proc, timeout_sec=timeout_sec, max_bytes=MAX_OUTPUT_BYTES, job=active_job
            )
        else:
            proc = subprocess.Popen(
                str(command),
                shell=True,
                cwd=str(cwd),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            active_job = state.attach_process(job_id, proc)
            returncode, stdout_text, stderr_text, timed_out = _run_process_bounded(
                proc, timeout_sec=timeout_sec, max_bytes=MAX_OUTPUT_BYTES, job=active_job
            )
    except (OSError, ValueError) as exc:
        stderr_text = f"Execution error: {exc}"
        returncode = 127
    finally:
        if proc is not None:
            if proc.poll() is None:
                _terminate_process_group(proc, job=active_job)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        if temp_script_path is not None:
            try:
                temp_script_path.unlink(missing_ok=True)
            except OSError:
                pass
        cancelled = state.is_cancelled(job_id)
        if returncode == -9 and not timed_out and not cancelled:
            hint = "[Process killed by SIGKILL (-9) — likely OOM killer or Android 12+ Phantom Process Killer]"
            stderr_text = f"{stderr_text}\n{hint}" if stderr_text else hint
        duration = round(time.monotonic() - started, 3)
        summary = {
            "job_id": job_id,
            "node_id": state.node_id,
            "command": preview,
            "returncode": returncode,
            "timed_out": timed_out,
            "cancelled": cancelled,
            "duration_sec": duration,
            "finished_at": int(time.time()),
        }
        state.finish_job(job_id, summary)

    stdout_text, stderr_text = _bound_exec_outputs(stdout_text, stderr_text)
    result = {
        "job_id": job_id,
        "node_id": state.node_id,
        "returncode": returncode,
        "timed_out": timed_out,
        "cancelled": cancelled,
        "duration_sec": duration,
        "stdout": stdout_text,
        "stderr": stderr_text,
    }
    return HTTPStatus.OK, result


class BatteryGuardLoop(threading.Thread):
    """Periodically checks battery level and temperature for 24/7 unrooted safety."""

    def __init__(self, state: WorkerState, stop_event: threading.Event) -> None:
        super().__init__(name="battery-guard", daemon=True)
        self.state = state
        self.stop_event = stop_event
        self._battery_hazard_pending = False
        self._sweeps = leftovers.DailySweep()

    def check_once(self) -> None:
        if self.state.health_provider is not None:
            health = self.state.get_health()
        else:
            health = collect_node_health(
                node_id=self.state.node_id,
                role=self.state.role,
                safety=self.state.safety,
                thermal_gate=self.state.thermal_gate,
                workdir=self.state.workdir,
                safety_only=True,
                chroot_path=self.state.chroot_path,
            )
            self.state._merge_safety_telemetry(health)
        safety = self.state.safety
        has_battery = health.get("has_battery", True) is not False and not self.state.no_battery
        pct = health.get("battery_pct")
        status = str(health.get("battery_status", "UNKNOWN")).strip().upper().replace(" ", "_")
        bat_health = str(health.get("battery_health", "UNKNOWN")).strip().upper().replace(" ", "_")
        temp_c = health.get("temp_c")
        overheated = health.get("overheated", False)

        # Battery-less SBCs / servers (Raspberry Pi, Orange Pi, desktops) have no Li-Po cell:
        # suppress charge_off, charge_on, and battery_hazard while keeping thermal_throttle intact.
        if not has_battery:
            self._battery_hazard_pending = False
            if overheated:
                self.state.record_safety_event(
                    "thermal_throttle",
                    f"Thermal gate blocks new jobs at {temp_c}C until the node cools to {safety.resume_temp_c}C.",
                    health,
                )
            self.state.resume_after_power_cut(health, has_battery=False)
            return

        hazardous = is_battery_health_hazardous(bat_health)
        healthy_reading = bat_health == "GOOD" and not health.get("telemetry_stale")
        if hazardous:
            self._battery_hazard_pending = True
        elif healthy_reading:
            self._battery_hazard_pending = False
        if self._battery_hazard_pending or overheated:
            self.state.record_safety_event(
                "charge_off",
                f"Cut charger power while a thermal or battery hazard is unresolved (health={bat_health}, temp={temp_c}C).",
                health,
            )
        if hazardous:
            self.state.record_safety_event(
                "battery_hazard",
                f"Battery health '{bat_health}' (temp={temp_c}C, pct={pct}%) blocks new jobs.",
                health,
            )

        if overheated:
            self.state.record_safety_event(
                "thermal_throttle",
                f"Thermal gate blocks new jobs at {temp_c}C until the phone cools to {safety.resume_temp_c}C.",
                health,
            )

        if not (self._battery_hazard_pending or overheated) and pct is not None:
            if pct >= safety.battery_high_pct and status in {"CHARGING", "FULL"}:
                self.state.record_safety_event(
                    "charge_off",
                    (
                        f"Battery at {pct}% ({status}) >= {safety.battery_high_pct}%. "
                        "Cut charger power (smart plug / unplug) to prevent Li-Po swelling."
                    ),
                    health,
                )
            elif (
                pct <= safety.battery_low_pct
                and status in {"DISCHARGING", "NOT_CHARGING"}
                and healthy_reading
                and type(temp_c) in (int, float)
                and math.isfinite(temp_c)
                and temp_c < safety.max_temp_c
            ):
                self.state.record_safety_event(
                    "charge_on",
                    (
                        f"Battery at {pct}% ({status}) <= {safety.battery_low_pct}%. "
                        "Restore charger power."
                    ),
                    health,
                )

        # Opt-in autonomous worker power-loss fallback (default disabled)
        auto_guard = getattr(self.state, "autonomous_power_guard", None)
        if auto_guard is not None and auto_guard.config.autonomous_shutdown_enabled:
            def _stop_managed_services() -> list[dict[str, Any]]:
                stopped: list[dict[str, Any]] = []
                self.state._powered = False
                with self.state.supervisor.starts_paused(wait_sec=0):  # or the next app would start meanwhile
                    # An app that is being deployed comes last: the others must not wait for it on an empty battery.
                    for svc in sorted(self.state.supervisor.list_services(),
                                      key=lambda s: self.state.supervisor.is_busy(str(s.get("name") or ""))):
                        sname = str(svc.get("name") or "")
                        if sname and svc.get("status") not in {"stopped", "removed"}:
                            code, body = self.state.supervisor.service_action(sname, {"action": "stop", "reason": "power"})
                            stopped.append({"name": sname, "code": int(code), "ok": 200 <= int(code) < 300, "detail": body})
                if hasattr(os, "sync"):
                    os.sync()  # the battery is about to run out: get everything onto the disk
                return stopped

            auto_guard.evaluate(health, stop_services_fn=_stop_managed_services)
        self.state.resume_after_power_cut(health, has_battery=True)

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.check_once()
            except Exception as exc:  # pragma: no cover - guard loop resilience
                LOG.exception("Battery guard check failed: %s", exc)
            try:
                if self._sweeps.due():
                    self.state.sweep_leftovers()
            except Exception as exc:  # cleaning up must never end the battery guard
                LOG.warning("Could not look for leftover files: %s", exc)
            interval = max(5, int(self.state.safety.battery_poll_sec))
            self.stop_event.wait(interval)


def _atomic_write_tls_file(dest: Path, data: bytes, mode: int) -> None:
    """Atomically write a TLS artifact with strict symlink refusal and explicit permissions."""
    parent = dest.parent
    if parent.is_symlink() or dest.is_symlink():
        raise TLSIdentityError(f"Refusing to write through symlinked TLS path: {dest}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(fh.fileno(), mode)
                except OSError:
                    pass
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        try:
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        if dest.is_symlink():
            raise TLSIdentityError(f"Refusing to replace symlinked TLS path: {dest}")
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _replace_tls_pair(cert_path: Path, key_path: Path, cert: bytes, key: bytes, build_context: Callable[[], Any]) -> Any:
    """Write key and certificate and load them. When that fails, the old two return: one new and one old file
    are useless together, and the Master could not reach the worker after its next start."""
    old = [(p, p.read_bytes(), mode) for p, mode in ((key_path, 0o600), (cert_path, 0o644)) if p.is_file()]
    try:
        _atomic_write_tls_file(key_path, key, 0o600)
        _atomic_write_tls_file(cert_path, cert, 0o644)
        return build_context()
    except Exception:
        for path, data, mode in old:
            try:
                _atomic_write_tls_file(path, data, mode)
            except (OSError, TLSIdentityError) as exc:
                LOG.error("Could not put back %s: %s", path, exc)
        raise


def _read_regular_tls_bytes(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise TLSIdentityError(f"TLS artifact is missing or not a regular file: {path}")
    return path.read_bytes()


class WorkerHTTPServer(TLSSniffingServerMixin, ThreadingHTTPServer):
    """ThreadingHTTPServer carrying a WorkerState reference with bounded concurrency.

    With a `tls_context` the port serves TLS (pinned by the Master) and, unless
    `state.require_worker_tls`, legacy plain HTTP for nodes still migrating.
    Supports lock-protected live TLS SSLContext hot-swapping for zero-downtime cert rotation.
    """

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        state: WorkerState,
        tls_context: Any = None,
        tls_dir: str | Path | None = None,
    ) -> None:
        self.state = state
        self._tls_context_lock = threading.Lock()
        self.tls_context = tls_context
        if tls_dir is not None:
            self.tls_dir: Path | None = Path(tls_dir).expanduser()
        elif state.tls_dir is not None:
            self.tls_dir = Path(state.tls_dir).expanduser()
        else:
            self.tls_dir = None
        self._conn_sem = threading.BoundedSemaphore(max(64, int(state.max_concurrency) * 2 + 16))
        self._ip_conns_lock = threading.Lock()
        self._ip_conns: dict[str, int] = {}
        self._big_bodies: dict[str, int] = {}
        self._big_bodies_changed = threading.Condition()
        self._conn_keys: dict[Any, str] = {}  # which place each open connection holds
        self._max_conns_per_ip = max(16, int(state.max_concurrency) + 16)
        self._max_conns_loopback = max(48, int(state.max_concurrency) * 2 + 16)
        clean_host = normalize_host(str(server_address[0])) or "0.0.0.0"
        if ":" in clean_host:
            self.address_family = socket.AF_INET6
        super().__init__((clean_host, server_address[1]), WorkerRequestHandler)

    def server_bind(self) -> None:
        # HTTPServer would look up this computer's name in DNS here, for a value nothing uses. After a power
        # cut the router is often still starting, and the worker would hang until that lookup times out.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = str(self.server_address[0]), self.server_address[1]

    def shutdown(self) -> None:
        # Wakes `serve_forever` right away, so an idle worker need not wake up twice a second to look for this.
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        super().shutdown()

    def plain_http_allowed(self) -> bool:
        # With mutual TLS required, plain HTTP would skip the Master client-certificate check entirely.
        return not (bool(self.state.require_worker_tls) or bool(self.state.require_mtls))

    def expected_client_tls_fingerprint(self) -> str:
        with self.state.lock:
            if self.state.require_mtls and self.state.master_tls_fingerprint:
                return self.state.master_tls_fingerprint
            return ""

    def resolve_tls_dir(self) -> Path:
        if self.tls_dir is not None:
            return self.tls_dir
        if self.state.tls_dir is not None:
            return Path(self.state.tls_dir).expanduser()
        return default_tls_dir()

    def _effective_mtls_ca_path(self, tls_dir: Path) -> Path | None:
        with self.state.lock:
            explicit = self.state.mtls_client_cert_path
        if explicit is not None:
            p = Path(explicit).expanduser()
            if p.is_file() and not p.is_symlink():
                return p
        cand = tls_dir / MTLS_CLIENT_CERT_FILENAME
        if cand.is_file() and not cand.is_symlink():
            return cand
        return None

    def _install_mtls_cert_pem(self, tls_dir: Path, raw_pem: Any) -> tuple[Path, str]:
        if not isinstance(raw_pem, str) or not raw_pem.strip() or len(raw_pem) > 65536:
            raise ValueError("mtls_cert_pem must be a non-empty PEM certificate string (<= 64 KiB)")
        match = _PEM_CERT_RE.search(raw_pem)
        if match is None:
            raise ValueError("mtls_cert_pem does not contain a valid PEM certificate")
        clean_pem = match.group(0).strip() + "\n"
        fp = fingerprint_pem(clean_pem)
        _private_dir(tls_dir)
        dest = tls_dir / MTLS_CLIENT_CERT_FILENAME
        _atomic_write_tls_file(dest, clean_pem.encode("ascii"), 0o644)
        with self.state.lock:
            self.state.mtls_client_cert_path = dest
        return dest, fp

    def _build_live_context(self, tls_dir: Path, cert_path: Path, key_path: Path) -> Any:
        with self.state.lock:
            req_mtls = bool(self.state.require_mtls)
        ca_path = self._effective_mtls_ca_path(tls_dir) if req_mtls else None
        return build_server_context(
            cert_path,
            key_path,
            require_mtls=req_mtls,
            client_ca_or_cert_path=ca_path,
        )

    def handle_tls_rotate(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Handle authenticated POST /tls/rotate actions: stage, activate, rollback, and optional mTLS cert install."""
        if not isinstance(payload, dict):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error": "JSON body must be an object"}
        raw_action = payload.get("action")
        if raw_action is not None and not isinstance(raw_action, str):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "error": "'action' must be a string"}
        action = (raw_action or "stage").strip().lower()
        if action not in {"stage", "activate", "rollback", "mtls", "install_mtls", "check_mtls"}:
            return HTTPStatus.BAD_REQUEST, {
                "ok": False,
                "error": f"Unknown TLS rotate action '{action}' (expected stage, activate, rollback, mtls, or check_mtls)",
            }

        with self.state._tls_rotate_lock:
            tls_dir = self.resolve_tls_dir()
            if tls_dir.is_symlink():
                return HTTPStatus.BAD_REQUEST, {
                    "ok": False,
                    "error": f"Refusing to operate on symlinked TLS directory: {tls_dir}",
                }

            mtls_installed_fp = ""
            if "mtls_cert_pem" in payload and payload.get("mtls_cert_pem") is not None:
                try:
                    _dest, mtls_installed_fp = self._install_mtls_cert_pem(tls_dir, payload.get("mtls_cert_pem"))
                except (ValueError, OSError, TLSIdentityError) as exc:
                    return HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Invalid mtls_cert_pem: {exc}"}

            if action == "check_mtls":
                ca_path = self._effective_mtls_ca_path(tls_dir)
                ca_fp = ""
                if ca_path is not None:
                    try:
                        ca_fp = fingerprint_pem(ca_path.read_text(encoding="ascii"))
                    except (OSError, ValueError, UnicodeDecodeError):
                        ca_fp = ""
                with self.state.lock:
                    req_mtls = bool(self.state.require_mtls)
                    master_fp = self.state.master_tls_fingerprint
                return HTTPStatus.OK, {
                    "ok": True,
                    "node_id": self.state.node_id,
                    "mtls_cert_installed": bool(ca_path is not None and ca_fp),
                    "mtls_cert_fingerprint": ca_fp,
                    "require_mtls": req_mtls,
                    "master_tls_fingerprint": master_fp,
                }

            if action in {"mtls", "install_mtls"}:
                raw_req_mtls = payload.get("require_mtls")
                if raw_req_mtls is not None and not isinstance(raw_req_mtls, bool):
                    return HTTPStatus.BAD_REQUEST, {"ok": False, "error": "'require_mtls' must be a boolean"}
                raw_mfp = payload.get("master_tls_fingerprint")
                parsed_mfp: str | None = None
                if raw_mfp is not None:
                    try:
                        parsed_mfp = validate_tls_fingerprint(raw_mfp)
                    except ValueError as exc:
                        return HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Invalid master_tls_fingerprint: {exc}"}
                ca_path = self._effective_mtls_ca_path(tls_dir)
                active_cert, active_key = tls_dir / CERT_FILENAME, tls_dir / KEY_FILENAME
                with self.state.lock:
                    new_req_mtls = self.state.require_mtls if raw_req_mtls is None else raw_req_mtls
                    new_mfp = self.state.master_tls_fingerprint if parsed_mfp is None else parsed_mfp
                if new_req_mtls and ca_path is None:
                    return HTTPStatus.CONFLICT, {
                        "ok": False,
                        "error": "Cannot enable require_mtls without an installed mtls_cert_pem.",
                    }
                if active_cert.is_file() and active_key.is_file() and not active_cert.is_symlink() and not active_key.is_symlink():
                    try:
                        reloaded_ctx = build_server_context(
                            active_cert,
                            active_key,
                            require_mtls=new_req_mtls,
                            client_ca_or_cert_path=ca_path if new_req_mtls else None,
                        )
                    except (OSError, ValueError, TLSIdentityError) as exc:
                        return HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Failed reloading mTLS context: {exc}"}
                    except Exception as exc:
                        if _ssl_mod is not None and isinstance(exc, _ssl_mod.SSLError):
                            return HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Failed reloading mTLS context: {exc}"}
                        raise
                    with self.state.lock:
                        self.state.require_mtls = new_req_mtls
                        self.state.master_tls_fingerprint = new_mfp
                    self.set_tls_context(reloaded_ctx)
                else:
                    with self.state.lock:
                        self.state.require_mtls = new_req_mtls
                        self.state.master_tls_fingerprint = new_mfp
                ca_fp = mtls_installed_fp
                if not ca_fp and ca_path is not None:
                    try:
                        ca_fp = fingerprint_pem(ca_path.read_text(encoding="ascii"))
                    except (OSError, ValueError, UnicodeDecodeError):
                        ca_fp = ""
                return HTTPStatus.OK, {
                    "ok": True,
                    "node_id": self.state.node_id,
                    "mtls_installed": bool(mtls_installed_fp),
                    "mtls_cert_fingerprint": ca_fp,
                    "require_mtls": new_req_mtls,
                    "master_tls_fingerprint": new_mfp,
                }

            if action == "stage":
                if not find_openssl():
                    return HTTPStatus.SERVICE_UNAVAILABLE, {
                        "ok": False,
                        "staged": False,
                        "error": f"openssl not found. {INSTALL_OPENSSL_HINT}",
                    }
                try:
                    _private_dir(tls_dir)
                    staging_dir = _private_dir(tls_dir / "staging")
                    candidate = generate_worker_identity(
                        staging_dir,
                        common_name=f"phonecluster-{self.state.node_id}",
                    )
                    staging_cert_pem = candidate.cert_path.read_text(encoding="ascii")
                except (OSError, ValueError, TLSIdentityError) as exc:
                    return HTTPStatus.INTERNAL_SERVER_ERROR, {
                        "ok": False,
                        "staged": False,
                        "error": f"Failed staging candidate TLS certificate: {exc}",
                    }
                with self.state.lock:
                    cur_fp = self.state.tls_fingerprint
                resp: dict[str, Any] = {
                    "ok": True,
                    "node_id": self.state.node_id,
                    "staged": True,
                    "new_fingerprint": candidate.fingerprint,
                    "current_fingerprint": cur_fp,
                    "staging_cert_pem": staging_cert_pem,
                }
                if mtls_installed_fp:
                    resp["mtls_cert_fingerprint"] = mtls_installed_fp
                return HTTPStatus.OK, resp

            if action == "activate":
                staging_dir = tls_dir / "staging"
                if staging_dir.is_symlink() or not staging_dir.is_dir():
                    return HTTPStatus.CONFLICT, {
                        "ok": False,
                        "activated": False,
                        "error": "No staged TLS certificate found; call action='stage' first.",
                    }
                stg_cert = staging_dir / CERT_FILENAME
                stg_key = staging_dir / KEY_FILENAME
                try:
                    stg_cert_bytes = _read_regular_tls_bytes(stg_cert)
                    stg_key_bytes = _read_regular_tls_bytes(stg_key)
                    new_fp = fingerprint_pem(stg_cert_bytes.decode("ascii"))
                    # Validate staged pair before touching active files
                    self._build_live_context(tls_dir, stg_cert, stg_key)
                except Exception as exc:
                    return HTTPStatus.CONFLICT, {
                        "ok": False,
                        "activated": False,
                        "error": f"Staged TLS certificate is missing or invalid: {exc}",
                    }

                raw_expected = payload.get("expected_fingerprint")
                if raw_expected is not None:
                    try:
                        exp_fp = validate_tls_fingerprint(raw_expected)
                    except ValueError as exc:
                        return HTTPStatus.BAD_REQUEST, {"ok": False, "activated": False, "error": str(exc)}
                    if exp_fp and not hmac.compare_digest(exp_fp, new_fp):
                        return HTTPStatus.CONFLICT, {
                            "ok": False,
                            "activated": False,
                            "error": "Staged certificate fingerprint does not match expected_fingerprint.",
                        }

                active_cert = tls_dir / CERT_FILENAME
                active_key = tls_dir / KEY_FILENAME
                with self.state.lock:
                    old_fp = self.state.tls_fingerprint
                try:
                    _private_dir(tls_dir)
                    prev_dir = _private_dir(tls_dir / "prev")
                    if active_cert.exists() or active_key.exists():
                        old_cert_bytes = _read_regular_tls_bytes(active_cert)
                        old_key_bytes = _read_regular_tls_bytes(active_key)
                        _atomic_write_tls_file(prev_dir / KEY_FILENAME, old_key_bytes, 0o600)
                        _atomic_write_tls_file(prev_dir / CERT_FILENAME, old_cert_bytes, 0o644)
                    # Swap active key & cert atomically, then build & hot-swap live SSLContext
                    new_ctx = _replace_tls_pair(active_cert, active_key, stg_cert_bytes, stg_key_bytes,
                                                lambda: self._build_live_context(tls_dir, active_cert, active_key))
                except Exception as exc:
                    return HTTPStatus.INTERNAL_SERVER_ERROR, {
                        "ok": False,
                        "activated": False,
                        "error": f"Failed activating staged TLS certificate: {exc}",
                    }

                self.set_tls_context(new_ctx)
                with self.state.lock:
                    self.state.tls_fingerprint = new_fp
                for leftover in (stg_key, stg_cert):
                    try:
                        leftover.unlink(missing_ok=True)
                    except OSError:
                        pass
                LOG.info(
                    "[%s] Hot-swapped live worker TLS certificate (SHA-256 %s)",
                    self.state.node_id,
                    format_fingerprint(new_fp),
                )
                resp = {
                    "ok": True,
                    "node_id": self.state.node_id,
                    "activated": True,
                    "fingerprint": new_fp,
                    "previous_fingerprint": old_fp,
                }
                if mtls_installed_fp:
                    resp["mtls_cert_fingerprint"] = mtls_installed_fp
                return HTTPStatus.OK, resp

            # action == "rollback"
            prev_dir = tls_dir / "prev"
            if prev_dir.is_symlink() or not prev_dir.is_dir():
                return HTTPStatus.CONFLICT, {
                    "ok": False,
                    "rolled_back": False,
                    "error": "No previous TLS certificate backup found in prev/.",
                }
            prev_cert = prev_dir / CERT_FILENAME
            prev_key = prev_dir / KEY_FILENAME
            try:
                prev_cert_bytes = _read_regular_tls_bytes(prev_cert)
                prev_key_bytes = _read_regular_tls_bytes(prev_key)
                prev_fp = fingerprint_pem(prev_cert_bytes.decode("ascii"))
                self._build_live_context(tls_dir, prev_cert, prev_key)
            except Exception as exc:
                return HTTPStatus.CONFLICT, {
                    "ok": False,
                    "rolled_back": False,
                    "error": f"Previous TLS certificate backup is missing or invalid: {exc}",
                }

            active_cert = tls_dir / CERT_FILENAME
            active_key = tls_dir / KEY_FILENAME
            try:
                _private_dir(tls_dir)
                restored_ctx = _replace_tls_pair(active_cert, active_key, prev_cert_bytes, prev_key_bytes,
                                                 lambda: self._build_live_context(tls_dir, active_cert, active_key))
            except Exception as exc:
                return HTTPStatus.INTERNAL_SERVER_ERROR, {
                    "ok": False,
                    "rolled_back": False,
                    "error": f"Failed restoring previous TLS certificate: {exc}",
                }

            self.set_tls_context(restored_ctx)
            with self.state.lock:
                self.state.tls_fingerprint = prev_fp
            LOG.warning(
                "[%s] Rolled back live worker TLS certificate to previous SHA-256 %s",
                self.state.node_id,
                format_fingerprint(prev_fp),
            )
            return HTTPStatus.OK, {
                "ok": True,
                "node_id": self.state.node_id,
                "rolled_back": True,
                "fingerprint": prev_fp,
            }

    def _acquire_ip_slot(self, client_ip: str) -> str | None:
        key = AuthRateLimiter._norm_ip(client_ip)
        is_lb = key in {"127.0.0.1", "::1"} or key.startswith("127.")
        if not is_lb and not self.state.is_known_client(client_ip):
            key = "strangers"  # they only get a refusal, and share the places of one address for that
        dyn_cap = max(self._max_conns_per_ip, int(self.state.max_concurrency) + 16)
        cap = max(self._max_conns_loopback, dyn_cap) if is_lb else dyn_cap
        with self._ip_conns_lock:
            cur = self._ip_conns.get(key, 0)
            if cur >= cap:
                return None
            self._ip_conns[key] = cur + 1
            return key

    @contextlib.contextmanager
    def big_body_place(self, client_ip: str, wait_sec: float) -> Iterator[bool]:
        """Wait for one of the few places for a large body of this address; yields False when none got free."""
        with self._big_bodies_changed:
            ok = self._big_bodies_changed.wait_for(
                lambda: self._big_bodies.get(client_ip, 0) < MAX_BIG_BODIES_PER_IP, timeout=wait_sec)
            if ok:
                self._big_bodies[client_ip] = self._big_bodies.get(client_ip, 0) + 1
        try:
            yield ok
        finally:
            if ok:
                with self._big_bodies_changed:
                    self._big_bodies[client_ip] -= 1
                    if not self._big_bodies[client_ip]:
                        del self._big_bodies[client_ip]
                    self._big_bodies_changed.notify_all()

    def _release_ip_slot(self, key: str) -> None:
        with self._ip_conns_lock:
            cur = self._ip_conns.get(key, 0)
            if cur <= 1:
                self._ip_conns.pop(key, None)
            else:
                self._ip_conns[key] = cur - 1

    def process_request(self, request: Any, client_address: Any) -> None:
        ip_key = self._acquire_ip_slot(str(client_address[0]))
        if ip_key is None:
            self.shutdown_request(request)
            return
        if not self._conn_sem.acquire(blocking=False):
            self._release_ip_slot(ip_key)
            self.shutdown_request(request)
            return
        with self._ip_conns_lock:
            self._conn_keys[client_address] = ip_key
        try:
            super().process_request(request, client_address)
        except Exception:
            with self._ip_conns_lock:
                self._conn_keys.pop(client_address, None)
            self._conn_sem.release()
            self._release_ip_slot(ip_key)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        with self._ip_conns_lock:
            ip_key = self._conn_keys.pop(client_address, "")
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()
            self._release_ip_slot(ip_key)


@functools.lru_cache(maxsize=None)
def _return_big_blocks() -> None:
    """Make glibc hand blocks of 1 MiB and more back at once; it may keep tens of MiB after a backup otherwise."""
    try:
        import ctypes  # only here: a worker that never moves a backup does not need it

        ctypes.CDLL(None).mallopt(-3, 1024 * 1024)  # M_MMAP_THRESHOLD
    except (ImportError, OSError, AttributeError, TypeError):
        pass  # other allocators do this by themselves


class WorkerRequestHandler(BaseHTTPRequestHandler):
    """HTTP JSON API for PhoneCluster workers."""

    server: WorkerHTTPServer
    timeout = 15.0

    def version_string(self) -> str:
        return "PhoneCluster"

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        # The Master asks for these every few seconds, for as long as the phone lives or an app list is open: thousands
        # of equal lines a day that would only wear out its flash. Anything but a plain 200 is still logged.
        if (code == HTTPStatus.OK and self.command == "GET" and not LOG.isEnabledFor(logging.DEBUG)
                and self.path in ("/health", "/health-jobs", "/services", "/storage/volumes")):
            return
        super().log_request(code, size)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        msg = _CTRL_LOG_RE.sub("?", format % args)
        LOG.info("%s - %s", self.address_string(), msg)

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = safe_json_dumps(body).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(raw)
        except OSError:
            pass

    def _read_raw_body(self, deadline_sec: float = 10.0, max_bytes: int = MAX_REQUEST_BYTES) -> bytes | None:
        length, err_status, err_msg = parse_strict_content_length(self.headers, max_bytes)
        if length is None:
            self._send_json(err_status, {"error": err_msg})
            return None
        if length == 0:
            return b""
        deadline = time.monotonic() + max(1.0, float(deadline_sec))
        buf = bytearray()
        try:
            while len(buf) < length:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("request body read timed out")
                try:
                    self.connection.settimeout(min(self.timeout, max(0.05, rem)))
                except OSError:
                    pass
                need = min(16384, length - len(buf))
                chunk = self.rfile.read1(need) if hasattr(self.rfile, "read1") else self.rfile.read(need)
                if not chunk:
                    break
                buf.extend(chunk)
        except OSError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"failed reading request body: {exc}"})
            return None
        finally:
            try:
                self.connection.settimeout(self.timeout)
            except OSError:
                pass
        if len(buf) != length:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "truncated request body"})
            return None
        return bytes(buf)

    def _authenticate(self, method: str, path: str, read_body: bool, **limits: Any) -> tuple[bool, bytes]:
        ok, raw_body = self._authenticate_sender(method, path, read_body, **limits)
        if not ok or path == "/master/claim":
            return ok, raw_body
        term = self.server.state.master_term
        if term:
            sent = (self.headers.get(MASTER_TERM_HEADER) or "0").strip()
            if int(sent if sent.isascii() and sent.isdigit() and len(sent) < 17 else 0) < term:
                self._send_json(HTTPStatus.CONFLICT, self.server.state.superseded_reply())
                return False, b""
        return ok, raw_body

    def _authenticate_sender(
        self,
        method: str,
        path: str,
        read_body: bool,
        *,
        max_body_bytes: int = MAX_REQUEST_BYTES,
        body_deadline_sec: float = 10.0,
    ) -> tuple[bool, bytes]:
        # Workers are strictly machine-to-machine (Master -> Worker); reject browser CSRF & DNS-rebinding calls.
        if not is_allowed_http_host(self.headers, extra_allowed_hosts=self.server.state.allowed_hosts):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "forbidden: invalid or untrusted Host header (DNS rebinding guard)"},
            )
            return False, b""
        origin_hdr = self.headers.get("Origin", "").strip()
        sec_fetch_site = self.headers.get("Sec-Fetch-Site", "").strip().lower()
        if origin_hdr or sec_fetch_site == "cross-site":
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "forbidden: browser cross-origin request rejected on worker API"},
            )
            return False, b""
        client_ip = str(self.client_address[0])
        norm_ip = normalize_host(client_ip)
        # A replacement Master may have a new address. `/master/claim` checks its proof instead.
        if path != "/master/claim" and not self.server.state.is_client_ip_allowed(client_ip):
            LOG.warning("Rejected worker HTTP request from non-Master IP %s", client_ip)
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "forbidden: source IP not in Master allowlist"},
            )
            return False, b""
        blocked, retry_after = self.server.state.rate_limiter.is_blocked(norm_ip)
        if blocked:
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": "too many failed auth attempts", "retry_after_sec": retry_after},
            )
            return False, b""

        scheme = extract_auth_scheme(self.headers)
        if scheme == "bearer":
            if self.server.state.require_signed_requests:
                self.server.state.rate_limiter.record_failure(norm_ip)
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "unauthorized: HMAC-signed request required (legacy Bearer disabled)"},
                )
                return False, b""
            if not verify_token(self.headers, self.server.state.auth_token):
                self.server.state.rate_limiter.record_failure(norm_ip)
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return False, b""
            self.server.state.rate_limiter.record_success(norm_ip)
            if not read_body:
                return True, b""
            raw_body = self._read_raw_body(deadline_sec=body_deadline_sec, max_bytes=max_body_bytes)
            return (raw_body is not None), (raw_body or b"")

        if scheme == HMAC_AUTH_SCHEME.lower():
            parsed_hdr = parse_hmac_auth_header(self.headers)
            if parsed_hdr is None:
                self.server.state.rate_limiter.record_failure(norm_ip)
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized: invalid or expired HMAC header"})
                return False, b""
            skew_sec = parsed_hdr[0] - time.time()
            if abs(skew_sec) > 60.0:
                # Reject oversized skewed bodies immediately before reading (DoS guard),
                # but verify GET / small requests so genuine Master clock skew gets a clear diagnosis
                # without falsely banning Master's IP in AuthRateLimiter.
                cl_raw = (self.headers.get("Content-Length") or "0").strip()
                small_body = (not read_body) or (cl_raw.isascii() and cl_raw.isdigit() and int(cl_raw) <= 65536)
                if not small_body:
                    self.server.state.rate_limiter.record_failure(norm_ip)
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized: invalid or expired HMAC header"})
                    return False, b""
                raw_body = self._read_raw_body(deadline_sec=body_deadline_sec, max_bytes=max_body_bytes) if read_body else b""
                if raw_body is None:
                    self.server.state.rate_limiter.record_failure(norm_ip)
                    return False, b""
                _ok, reason = verify_hmac_request(
                    self.headers,
                    method,
                    path,
                    raw_body,
                    self.server.state.auth_token,
                    replay_cache=self.server.state.replay_cache,
                )
                if "clock skew" in reason:
                    # Cryptographically valid HMAC from genuine Master — report exact drift without IP ban
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"error": f"unauthorized: {reason}", "clock_skew_sec": int(skew_sec)},
                    )
                    return False, b""
                self.server.state.rate_limiter.record_failure(norm_ip)
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": f"unauthorized: {reason}"})
                return False, b""
            size, _status, _msg = parse_strict_content_length(self.headers, max_body_bytes)
            big = read_body and (size or 0) > MAX_REQUEST_BYTES
            # Anybody can send 24 MiB with a made-up signature, and the whole body is needed to check it.
            with self.server.big_body_place(norm_ip, body_deadline_sec) if big else contextlib.nullcontext(True) as place:
                if not place:
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "too many large transfers at once"})
                    return False, b""
                raw_body = self._read_raw_body(deadline_sec=body_deadline_sec, max_bytes=max_body_bytes) if read_body else b""
                if raw_body is None:
                    self.server.state.rate_limiter.record_failure(norm_ip)
                    return False, b""
                ok, reason = verify_hmac_request(
                    self.headers,
                    method,
                    path,
                    raw_body,
                    self.server.state.auth_token,
                    replay_cache=self.server.state.replay_cache,
                )
                if not ok:
                    raw_body = b""
            if not ok:
                if "clock skew" not in reason:
                    self.server.state.rate_limiter.record_failure(norm_ip)
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": f"unauthorized: {reason}"})
                return False, b""
            self.server.state.rate_limiter.record_success(norm_ip)
            return True, raw_body

        self.server.state.rate_limiter.record_failure(norm_ip)
        self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
        return False, b""

    def _parse_json_body(self, raw: bytes) -> dict[str, Any] | None:
        try:
            parsed = json.loads((raw or b"{}").decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid JSON: {exc}"})
            return None
        if not isinstance(parsed, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON body must be an object"})
            return None
        return parsed

    def do_GET(self) -> None:  # noqa: N802
        try:
            self._handle_get()
        except Exception:
            LOG.exception("Unhandled worker GET error on %s", self.path)
            try:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal worker error"})
            except OSError:
                pass

    def _build_health_payload(self) -> dict[str, Any]:
        auto_guard = getattr(self.server.state, "autonomous_power_guard", None)
        if auto_guard is not None:
            auto_guard.record_master_contact()
        health = self.server.state.get_health()
        with self.server.state.lock:
            health["recent_alerts"] = list(self.server.state.recent_alerts)[:5]
            health["thermal_limits"] = {
                "block_temp_c": self.server.state.safety.max_temp_c,
                "resume_temp_c": self.server.state.safety.resume_temp_c,
                "pause_running_at_c": self.server.state.safety.pause_running_at_c,
            }
        svc_snap = self.server.state.supervisor.health_snapshot()
        health["ram_reserved_mb"] = svc_snap["ram_reserved_mb"]
        health["managed_services_count"] = svc_snap["managed_services_count"]
        health["managed_services"] = svc_snap["managed_services"]
        # The Master places deploys that need a capability (e.g. allow_from) only on workers listing it.
        health["service_features"] = list(SERVICE_FEATURES)
        if auto_guard is not None:
            from .ups_guard import worker_config_digest

            health["power_guard"] = {
                "config": worker_config_digest(auto_guard.config),
                "enabled": auto_guard.config.enabled,
                "held": len(self.server.state.supervisor.power_held()),
            }
        health["host_facts"] = self.server.state.host_facts()
        health["worker_capabilities"] = list(WORKER_CAPABILITIES)
        health["master_claim"] = [self.server.state.master_term, self.server.state._recovery_hash[:16]]
        health["code_version"] = self.server.state._code_version
        health["code_sha"] = self.server.state._code_sha
        health["phonecluster_version"] = PHONECLUSTER_VERSION
        health["worker_instance"] = getattr(self.server.state, "_instance_id", "")
        health["worker_started_at"] = round(float(getattr(self.server.state, "_process_started_at", 0.0)), 1)
        plat = getattr(self.server.state, "_platform_info", None)
        if isinstance(plat, dict):
            health["platform"] = dict(plat)
            health["arch_normalized"] = str(plat.get("arch") or "unknown")
        health["needs_secret_hydration"] = svc_snap["needs_secret_hydration"]
        if svc_snap["service_snapshot_age_sec"] is not None:
            health["service_snapshot_age_sec"] = svc_snap["service_snapshot_age_sec"]
        return health

    def _handle_get(self) -> None:
        path = self.path.split("?", 1)[0]
        ok, _ = self._authenticate("GET", path, read_body=False)
        if not ok:
            return
        if path in ("/health", "/health-jobs"):
            self.server.state.note_health_request()
        if path == "/health":
            self._send_json(HTTPStatus.OK, self._build_health_payload())
        elif path == "/health-jobs":
            health = self._build_health_payload()
            jobs_ok = True
            jobs_error = ""
            jobs_data: dict[str, Any] | None = None
            try:
                candidate_jobs = self.server.state.list_jobs()
                if not isinstance(candidate_jobs, dict):
                    raise ValueError("invalid jobs snapshot")
                # Enforce the 512 KiB jobs budget independently so large recent history never breaks health
                encoded_jobs = safe_json_dumps(candidate_jobs).encode("utf-8")
                if len(encoded_jobs) > _MAX_JOBS_PART_BYTES:
                    trimmed = dict(candidate_jobs)
                    recent_list = list(trimmed.get("recent") or [])
                    while recent_list and len(safe_json_dumps({**trimmed, "recent": recent_list}).encode("utf-8")) > _MAX_JOBS_PART_BYTES:
                        recent_list = recent_list[: len(recent_list) // 2]
                    trimmed["recent"] = recent_list
                    if len(safe_json_dumps(trimmed).encode("utf-8")) > _MAX_JOBS_PART_BYTES:
                        jobs_ok = False
                        jobs_error = "jobs payload exceeded 512 KiB limit"
                    else:
                        jobs_data = trimmed
                else:
                    jobs_data = candidate_jobs
            except Exception as exc:
                jobs_ok = False
                jobs_error = str(exc)[:200]
            body_out: dict[str, Any] = {"health": health, "jobs_ok": jobs_ok, "jobs": jobs_data}
            if not jobs_ok:
                body_out["jobs_error"] = jobs_error or "jobs unavailable"
            self._send_json(HTTPStatus.OK, body_out)
        elif path == "/jobs":
            self._send_json(HTTPStatus.OK, self.server.state.list_jobs())
        elif path == "/services":
            self._send_json(
                HTTPStatus.OK,
                {
                    "node_id": self.server.state.node_id,
                    "services": self.server.state.supervisor.list_services(),
                },
            )
        elif path == "/services/audit":
            self._send_json(HTTPStatus.OK, self.server.state.supervisor.audit_containers())
        elif path == "/storage/volumes":
            scan = self.server.state.scan_storage_volumes()
            age = max(0, int(time.monotonic() - scan["scanned_at"]))
            self._send_json(
                HTTPStatus.OK,
                {
                    "node_id": self.server.state.node_id,
                    "timestamp": int(time.time()) - age,
                    "age_sec": age,
                    "volumes": scan["volumes"],
                    "roots_scanned": scan["roots_scanned"],
                    "total_bytes": scan["total_bytes"],
                    "total_mb": scan["total_mb"],
                    "truncated": scan["truncated"],
                },
            )
        elif path.startswith("/services/") and path.endswith("/logs"):
            svc_name = path[len("/services/") : -len("/logs")]
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            raw_tail = (qs.get("tail") or ["200"])[0]
            try:
                tail_n = int(raw_tail)
            except (TypeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid tail query parameter"})
                return
            status, body = self.server.state.supervisor.get_service_logs(svc_name, tail=tail_n)
            self._send_json(status, body)
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            self._handle_post()
        except Exception:
            LOG.exception("Unhandled worker POST error on %s", self.path)
            try:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal worker error"})
            except OSError:
                pass

    def _handle_post(self) -> None:
        path = self.path.split("?", 1)[0]
        is_large_transfer = path in {"/update/apply", "/backup/receive", "/backup/restore",
                                     "/backup/restore-app", "/backup/restore-app-new"}
        if is_large_transfer or path.startswith("/backup/"):
            _return_big_blocks()
        ok, raw_body = self._authenticate(
            "POST",
            path,
            read_body=True,
            max_body_bytes=MAX_UPDATE_REQUEST_BYTES if is_large_transfer else MAX_REQUEST_BYTES,
            body_deadline_sec=60.0 if is_large_transfer else 10.0,
        )
        if not ok:
            return
        payload = self._parse_json_body(raw_body)
        del raw_body  # up to 24 MiB, and a restore needs that memory itself
        if payload is None:
            return
        if path == "/exec":
            status, body = _execute_job_payload(self.server.state, payload)
            self._send_json(status, body)
        elif path == "/cancel":
            job_id = str(payload.get("job_id") or "").strip()
            if not job_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing job_id"})
                return
            cancelled = self.server.state.cancel_job(job_id)
            if cancelled:
                self._send_json(HTTPStatus.OK, {"job_id": job_id, "cancelled": True})
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"job '{job_id}' not active"})
        elif path in ("/services/deploy", "/services/deploy-new", "/services/deploy-if-absent"):
            if self.server.state._shutting_down:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "node_shutting_down"})
                return
            status, body = self.server.state.supervisor.deploy_service(
                payload, create_only=path.endswith("/deploy-new"), require_absent=path.endswith("/deploy-if-absent"))
            self._send_json(status, body)
        elif path == "/services/prefetch":
            status, body = self.server.state.supervisor.prefetch_images(payload)
            self._send_json(status, body)
        elif path == "/services/logs":
            status, body = self.server.state.supervisor.get_many_service_logs(payload)
            self._send_json(status, body)
        elif path.startswith("/services/") and path.endswith(("/action", "/action-if-current")):
            svc_name, _, action_route = path[len("/services/"):].rpartition("/")
            if action_route == "action-if-current" and not isinstance(payload.get("if_deployment_id"), str):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "A deployment ID is required"})
                return
            status, body = self.server.state.supervisor.service_action(svc_name, payload)
            self._send_json(status, body)
        elif path.startswith("/services/") and path.endswith("/hydrate-secrets"):
            svc_name = path[len("/services/"): -len("/hydrate-secrets")]
            raw_env = payload.get("env") if isinstance(payload, dict) else None
            if not isinstance(raw_env, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing 'env' dict for secret hydration"})
                return
            status, body = self.server.state.supervisor.hydrate_service_secrets(
                svc_name,
                raw_env,
                recreate=bool(payload.get("recreate", True)),
            )
            self._send_json(status, body)
        elif path == "/config/thermal":
            status, body = self.server.state.supervisor.apply_thermal_config(payload)
            self._send_json(status, body)
        elif path == "/config/power":
            status, body = self.server.state.apply_power_config(payload)
            self._send_json(status, body)
        elif path == "/workloads/llama-rpc-stop":
            if payload:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "RPC stop takes no arguments"})
                return
            if self.server.state._shutting_down:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "node_shutting_down"})
                return
            outcome = {"node_id": self.server.state.node_id, "ok": False}
            script = bundled_script("05_workload_helpers.sh")
            if script is None:
                outcome["error"] = "Workload helper missing. Reinstall PhoneCluster."
            else:
                with self.server.state._rpc_stop_lock:
                    try:
                        process = subprocess.run(
                            ["bash", str(script), "llama-rpc-stop"],
                            stdin=subprocess.DEVNULL,
                            capture_output=True,
                            text=True,
                            errors="replace",
                            timeout=12.0,
                            start_new_session=True,
                        )
                        if process.returncode == 0:
                            outcome.update(ok=True, detail=process.stdout.strip()[:400])
                        else:
                            outcome["error"] = (process.stderr.strip() or "RPC stop failed.")[:400]
                    except subprocess.TimeoutExpired:
                        outcome.update(error="RPC stop unconfirmed. Worker stop timed out.", outcome_unknown=True)
                    except OSError as exc:
                        outcome["error"] = f"Cannot run RPC stop: {exc}"
            self._send_json(HTTPStatus.OK, outcome)
        elif path == "/master/claim":
            sender = str(self.client_address[0])
            if not self.server.state.is_client_ip_allowed(sender) and not self.server.state.proves_recovery(payload):
                LOG.warning("Rejected a Master at %s: not in the allowlist, and no proof", sender)
                self.server.state.rate_limiter.record_failure(normalize_host(sender))
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden: source IP not in Master allowlist"})
                return
            status, body = self.server.state.claim_master(payload, sender)
            self._send_json(status, body)
        elif path == "/config":
            status, body = self.server.state.apply_live_config(
                payload, requester_ip=str(self.client_address[0])
            )
            self._send_json(status, body)
        elif path == "/update/apply":
            if self.server.state._shutting_down:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "node_shutting_down"})
                return
            with self.server.state._update_lock:
                try:
                    res = verify_and_apply_update_manifest(
                        payload,
                        node_token=self.server.state.auth_token,
                        repo_root=self.server.state._repo_root,
                        state_dir=self.server.state.supervisor.state_dir,
                        replay_cache=self.server.state._update_replay_cache,
                    )
                    self.server.state._code_version = str(res.get("version") or "")
                    self.server.state._code_sha = str(res.get("commit_sha") or "")
                    res["node_id"] = self.server.state.node_id
                    self._send_json(HTTPStatus.OK, res)
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc)})
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                except OSError as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
        elif path == "/update/reload":
            if self.server.state._shutting_down:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "node_shutting_down"})
                return
            with self.server.state._update_lock:
                rec = self.server.state.supervisor.reconcile_from_disk()
                handler_info: dict[str, Any] = {}
                if self.server.state.reload_handler is not None:
                    try:
                        extra = self.server.state.reload_handler()
                        if isinstance(extra, dict):
                            handler_info = extra
                    except Exception as exc:
                        self._send_json(
                            HTTPStatus.INTERNAL_SERVER_ERROR,
                            {"ok": False, "reloaded": False, "error": f"Worker reload hook failed: {exc}"},
                        )
                        return
                out = {
                    "ok": True,
                    "reloaded": True,
                    "node_id": self.server.state.node_id,
                    "code_version": self.server.state._code_version,
                    "code_sha": self.server.state._code_sha,
                    "services": rec.get("services", []),
                }
                out.update(handler_info)
                self._send_json(HTTPStatus.OK, out)
        elif path == "/backup/probe":
            raw_p = str(payload.get("path") or DEFAULT_WORKER_BACKUP_DIR)
            min_mb = int(payload.get("min_free_mb") or 256)
            tier_val = int(payload.get("tier") or 0)
            if tier_val == 0 and is_ubuntu_touch_os(detect_os_environment()):
                tier_val = 3
            res = probe_backup_location(
                raw_p,
                role="worker",
                tier=tier_val,
                min_free_mb=min_mb,
                repo_root=self.server.state._repo_root,
                home_dir=self.server.state._home_dir,
                extra_allowed_roots=self.server.state.extra_backup_roots,
            )
            res["node_id"] = self.server.state.node_id
            self._send_json(HTTPStatus.OK, res)
        elif path == "/backup/snapshot":
            try:
                snap_id = str(payload.get("snapshot_id") or "")
                store_local = bool(payload.get("store_local", True))
                tier_val = int(payload.get("tier") or 0)
                if tier_val == 0 and is_ubuntu_touch_os(detect_os_environment()):
                    tier_val = 3
                bdir: Path | None = None
                if store_local:
                    bdir = validate_backup_path(
                        str(payload.get("backup_dir") or DEFAULT_WORKER_BACKUP_DIR),
                        role="worker",
                        tier=tier_val,
                        repo_root=self.server.state._repo_root,
                        home_dir=self.server.state._home_dir,
                        extra_allowed_roots=self.server.state.extra_backup_roots,
                    )
                res = create_worker_state_snapshot(
                    snapshot_id=snap_id,
                    node_id=self.server.state.node_id,
                    supervisor=self.server.state.supervisor,
                    backup_dir=bdir,
                    from_ref=str(payload.get("from_ref") or ""),
                    to_ref=str(payload.get("to_ref") or ""),
                    backup_app_data=bool(payload.get("backup_app_data", True)),
                    max_app_backup_mb=int(payload.get("max_app_backup_mb") or 256),
                    min_free_disk_mb=int(payload.get("min_free_disk_mb") or 256),
                    keep_backups=int(payload.get("keep_backups") or 7),
                    store_local=store_local,
                    return_archive_b64=bool(payload.get("return_archive_b64", False)),
                    app_filter=str(payload.get("app_filter") or ""),
                    known_fingerprint=str(payload.get("known_fingerprint") or ""),
                )
                res["ok"] = True
                res["node_id"] = self.server.state.node_id
                self._send_json(HTTPStatus.OK, res)
            except (ValueError, TypeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            except OSError as exc:
                self._send_json(HTTPStatus.INSUFFICIENT_STORAGE, {"ok": False, "error": str(exc)})
        elif path == "/backup/receive":
            try:
                tier_val = int(payload.get("tier") or 0)
                if tier_val == 0 and is_ubuntu_touch_os(detect_os_environment()):
                    tier_val = 3
                bdir = validate_backup_path(
                    str(payload.get("backup_dir") or DEFAULT_WORKER_BACKUP_DIR),
                    role="worker",
                    tier=tier_val,
                    repo_root=self.server.state._repo_root,
                    home_dir=self.server.state._home_dir,
                    extra_allowed_roots=self.server.state.extra_backup_roots,
                )
                res = store_received_backup_archive(
                    filename=str(payload.get("filename") or ""),
                    archive_b64=str(payload.get("archive_b64") or ""),
                    backup_dir=bdir,
                    min_free_disk_mb=int(payload.get("min_free_disk_mb") or 256),
                    keep_backups=int(payload.get("keep_backups") or 7),
                    protected_snapshot_ids=payload.get("protected_snapshot_ids"),
                )
                res["node_id"] = self.server.state.node_id
                self._send_json(HTTPStatus.OK, res)
            except (ValueError, TypeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"stored": False, "error": str(exc)})
            except OSError as exc:
                self._send_json(HTTPStatus.INSUFFICIENT_STORAGE, {"stored": False, "error": str(exc)})
        elif path == "/backup/fetch":
            try:
                arc_path_str = str(payload.get("archive_path") or "").strip()
                if not arc_path_str or any(c in arc_path_str for c in ("\x00", "\n", "\r")):
                    raise ValueError("Invalid archive_path for backup fetch")
                cand = Path(arc_path_str).expanduser()
                if cand.is_symlink() or not cand.is_file() or not _ARCHIVE_FILENAME_RE.fullmatch(cand.name):
                    raise ValueError(f"Invalid or missing backup archive: {arc_path_str!r}")
                tier_val = int(payload.get("tier") or 0)
                if tier_val == 0 and is_ubuntu_touch_os(detect_os_environment()):
                    tier_val = 3
                validate_backup_path(
                    str(cand.parent),
                    role="worker",
                    tier=tier_val,
                    repo_root=self.server.state._repo_root,
                    home_dir=self.server.state._home_dir,
                    extra_allowed_roots=self.server.state.extra_backup_roots,
                )
                resolved = cand.resolve()
                st = resolved.stat()
                if st.st_size > MAX_REMOTE_ARCHIVE_BYTES:
                    raise ValueError(f"Backup archive exceeds maximum transfer size ({MAX_REMOTE_ARCHIVE_BYTES} bytes)")
                raw = resolved.read_bytes()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "node_id": self.server.state.node_id,
                        "filename": resolved.name,
                        "size_bytes": len(raw),
                        "archive_sha256": sha256_bytes(raw),
                        "archive_b64": base64.b64encode(raw).decode("ascii"),
                    },
                )
            except (ValueError, TypeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            except OSError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
        elif path == "/backup/restore":
            try:
                restore_app_data = bool(payload.get("restore_app_data", True))
                arc_b64 = payload.pop("archive_b64", None)
                arc_path_str = str(payload.get("archive_path") or "").strip()
                if isinstance(arc_b64, str) and arc_b64:
                    raw = base64.b64decode(arc_b64, validate=True)
                    arc_b64 = None
                    if len(raw) > MAX_REMOTE_ARCHIVE_BYTES:
                        raise ValueError("Restore archive exceeds maximum transfer size")
                    with tempfile.TemporaryDirectory(prefix="pc-wrest-") as td:
                        tmp_arc = Path(td) / "restore.tar.gz"
                        tmp_arc.write_bytes(raw)
                        with self.server.state.supervisor.starts_paused():
                            res = restore_worker_state_snapshot(
                                tmp_arc,
                                supervisor=self.server.state.supervisor,
                                restore_app_data=restore_app_data,
                            )
                elif arc_path_str:
                    cand = Path(arc_path_str).expanduser()
                    if cand.is_symlink() or not cand.is_file() or not cand.name.endswith(".tar.gz"):
                        raise ValueError(f"Invalid worker snapshot archive path: {arc_path_str!r}")
                    tier_val = int(payload.get("tier") or 0)
                    if tier_val == 0 and is_ubuntu_touch_os(detect_os_environment()):
                        tier_val = 3
                    validate_backup_path(
                        str(cand.parent),
                        role="worker",
                        tier=tier_val,
                        repo_root=self.server.state._repo_root,
                        home_dir=self.server.state._home_dir,
                        extra_allowed_roots=self.server.state.extra_backup_roots,
                    )
                    with self.server.state.supervisor.starts_paused():
                        res = restore_worker_state_snapshot(
                            cand.resolve(),
                            supervisor=self.server.state.supervisor,
                            restore_app_data=restore_app_data,
                        )
                else:
                    raise ValueError("Provide either 'archive_b64' or 'archive_path' for backup restore")
                res["node_id"] = self.server.state.node_id
                self._send_json(HTTPStatus.OK, res)
            except (ValueError, TypeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"restored": False, "error": str(exc)})
            except OSError as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"restored": False, "error": str(exc)})
        elif path in ("/backup/restore-app", "/backup/restore-app-new"):
            # Failover restore: write ONE app's data from a verified archive onto this phone before
            # the app is deployed here. Never touches services.json or other apps' data.
            try:
                app = validate_app_name(str(payload.get("app") or ""))
                raw = base64.b64decode(str(payload.pop("archive_b64", None) or ""), validate=True)
                if not raw or len(raw) > MAX_REMOTE_ARCHIVE_BYTES:
                    raise ValueError("Restore archive is empty or exceeds the maximum transfer size")
                want_sha = str(payload.get("archive_sha256") or "").strip().lower()
                if not want_sha or not hmac.compare_digest(sha256_bytes(raw), want_sha):
                    raise ValueError("Restore archive checksum mismatch (damaged in transit)")
                from .app_backups import _read_complete_archive

                manifest, entries = _read_complete_archive(raw, app)
                if not manifest.get("snapshot_id"):
                    raise ValueError("Missing restore snapshot ID")
                restored = self.server.state.supervisor.restore_new_app(app, entries)
                self._send_json(HTTPStatus.OK, {
                    "restored": True,
                    "app": app,
                    "files_restored": restored,
                    "snapshot_id": manifest["snapshot_id"],
                    "archive_sha256": want_sha,
                    "node_id": self.server.state.node_id,
                })
            except (ValueError, TypeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"restored": False, "error": str(exc)})
            except FileExistsError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"restored": False, "error": str(exc)})
            except OSError as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"restored": False, "error": str(exc)})
        elif path == "/usb/reconcile-ip":
            if self.server.state._shutting_down:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "node_shutting_down"})
                return
            raw_idx = payload.get("index")
            if isinstance(raw_idx, bool) or not isinstance(raw_idx, int) or not (1 <= raw_idx <= 62):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "index must be integer 1..62"})
                return
            from .usbhub import DEFAULT_USB_SUBNET_PREFIX, validate_iface_name, validate_subnet_prefix

            try:
                prefix = validate_subnet_prefix(str(payload.get("prefix") or DEFAULT_USB_SUBNET_PREFIX))
                iface = str(payload.get("iface") or "auto").strip()
                if iface != "auto":
                    iface = validate_iface_name(iface)
                dual_plane = bool(payload.get("dual_plane", False))
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return

            clean_req = {"index": int(raw_idx), "prefix": prefix, "iface": iface, "dual_plane": dual_plane}
            if self.server.state.usb_reconcile_handler is not None:
                try:
                    res = self.server.state.usb_reconcile_handler(clean_req)
                    self._send_json(HTTPStatus.OK, {"ok": True, "node_id": self.server.state.node_id, **(res if isinstance(res, dict) else {})})
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
                return

            script = self.server.state._repo_root / "scripts" / "07_usb_hub_router.sh"
            if not script.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "07_usb_hub_router.sh missing on worker"})
                return
            argv = ["bash", str(script), "phone-setup", str(raw_idx), "--prefix", prefix, "--iface", iface]
            if dual_plane:
                argv.append("--dual-plane")
            try:
                proc = subprocess.run(
                    argv,
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=15.0,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
                return
            if proc.returncode != 0:
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"ok": False, "error": (proc.stderr or proc.stdout or "phone-setup failed").strip()[:300]},
                )
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "node_id": self.server.state.node_id,
                    "phone_ip": f"{prefix}.{raw_idx}.2",
                    "host_ip": f"{prefix}.{raw_idx}.1",
                    "detail": (proc.stdout or "Reconciled phone USB /30 IP").strip()[:300],
                },
            )
        elif path == "/ssh/host-keys":
            if self.server.state._shutting_down:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "node_shutting_down"})
                return
            from .ssh_host_keys import handle

            status, body = handle(payload.get("action"), payload.get("port"))
            self.server.state._host_facts = None  # they name the keys
            self._send_json(status, body)
        elif path == "/tls/rotate":
            if self.server.state._shutting_down:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "node_shutting_down"})
                return
            status, body = self.server.handle_tls_rotate(payload)
            self._send_json(status, body)
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})


def create_worker_server(
    bind_host: str,
    port: int,
    state: WorkerState,
    tls_context: Any = None,
    tls_dir: str | Path | None = None,
) -> tuple[WorkerHTTPServer, BatteryGuardLoop, threading.Event]:
    """Instantiate the worker server and its background battery/thermal guard."""
    server = WorkerHTTPServer((bind_host, port), state, tls_context=tls_context, tls_dir=tls_dir)
    stop_event = threading.Event()
    guard = BatteryGuardLoop(state, stop_event)
    return server, guard, stop_event


def serve_worker(
    bind_host: str,
    port: int,
    state: WorkerState,
    ssh_port: int = 8022,
    ssh_user: str = "",
    enable_discovery: bool = False,
    discovery_port: int = DISCOVERY_PORT,
    tls_context: Any = None,
    tls_dir: str | Path | None = None,
) -> None:
    """Run the worker daemon (pinned TLS when `tls_context` is set; stealth on UDP by default)."""
    from .log_cap import cap_own_log

    cap_own_log()
    _use_termux_exec()
    server, guard, stop_event = create_worker_server(
        bind_host, port, state, tls_context=tls_context, tls_dir=tls_dir
    )
    state.start_health_sampler(stop_event)
    wakelock_proc = _start_ubuntu_touch_wakelock()

    responder: DiscoveryResponder | None = None
    if enable_discovery:
        responder = DiscoveryResponder(
            node_id=state.node_id,
            role=state.role,
            worker_port=server.server_address[1],
            ssh_port=ssh_port,
            ssh_user=ssh_user,
            listen_host=bind_host,
            discovery_port=discovery_port,
        )
        if responder.bind():
            responder.start()
        else:
            responder = None

    sigterm_event = threading.Event()
    shutdown_watcher_stop = threading.Event()

    def _sigterm_watcher() -> None:
        # Block until SIGTERM (or normal shutdown, which also sets the event) instead of polling.
        sigterm_event.wait()
        if shutdown_watcher_stop.is_set():
            return
        LOG.info("Received SIGTERM; shutting down worker '%s'...", state.node_id)
        stop_event.set()
        state.stop_health_sampler()
        if responder is not None:
            responder.stop()
        server.shutdown()

    watcher_t = threading.Thread(target=_sigterm_watcher, name="worker-sigterm", daemon=True)
    watcher_t.start()

    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        sigterm_event.set()

    try:
        signal.signal(signal.SIGTERM, _handle_sigterm)
    except ValueError:
        pass  # Not on main thread

    if tls_context is not None and state.tls_fingerprint:
        transport_desc = (
            f"https (TLS certificate SHA-256 {format_fingerprint(state.tls_fingerprint)}; "
            + ("plain HTTP refused)" if state.require_worker_tls else "legacy plain HTTP still accepted)")
        )
    else:
        transport_desc = "http only (no TLS certificate; see docs/SECURITY.md)"
    LOG.info(
        "PhoneCluster worker '%s' (%s) listening on %s via %s (max_concurrency=%d, max_temp=%.1fC)",
        state.node_id,
        state.role,
        format_host_port(normalize_host(bind_host) or "0.0.0.0", server.server_address[1]),
        transport_desc,
        state.max_concurrency,
        state.safety.max_temp_c,
    )
    try:
        # In the background: after a reboot this takes minutes, and the Master would call the phone offline.
        state.supervisor.start(wait=False)
        guard.start()
        server.serve_forever(poll_interval=5.0)  # `shutdown` does not wait for this
    except KeyboardInterrupt:
        pass
    finally:
        shutdown_watcher_stop.set()
        sigterm_event.set()
        stop_event.set()
        state.stop_health_sampler()
        if responder is not None:
            responder.stop()
        state.supervisor.stop()
        state.cancel_all_jobs()
        _stop_ubuntu_touch_wakelock(wakelock_proc)
        server.server_close()
