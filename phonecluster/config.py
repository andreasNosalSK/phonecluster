"""Cluster configuration loading, validation, and generation."""

from __future__ import annotations

import contextlib
import functools
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import tempfile
import threading
import time
import urllib.parse
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator

from .allowfrom import validate_allow_from
from .appsecrets import validate_app_secret_key

DEFAULT_WORKER_PORT = 8765
DEFAULT_SSH_PORT = 8022
DEFAULT_GATEWAY_PORT = 8888
DEFAULT_CONFIG_PATH = Path("config/cluster.json")
SBC_DEFAULT_THERMAL_OVERRIDE: dict[str, float] = {
    "block_temp_c": 65.0,
    "resume_temp_c": 60.0,
    "pause_running_at_c": 70.0,
}
VALID_TRANSPORT_MODES: tuple[str, ...] = ("auto", "dual_plane", "usb_only", "wifi_only")
APP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_CHROOT_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]+(?:/[A-Za-z0-9._/@+-]+)*$")
_TLS_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
_TLS_FINGERPRINT_PREFIXES = ("sha256 fingerprint=", "sha256:", "sha256=")


def validate_tls_fingerprint(raw: Any) -> str:
    """Return a worker certificate's SHA-256 fingerprint as 64 lowercase hex digits ('' when unset).

    Accepts the `AB:CD:...` form printed by `pc tls show` and `openssl x509 -fingerprint -sha256`,
    with or without colons and an optional `sha256:` / `SHA256 Fingerprint=` prefix.
    """
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError("TLS fingerprint must be a string")
    text = raw.strip().lower()
    if not text:
        return ""
    for prefix in _TLS_FINGERPRINT_PREFIXES:
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    clean = text.replace(":", "").replace(" ", "")
    if not _TLS_FINGERPRINT_RE.fullmatch(clean):
        raise ValueError("TLS fingerprint must be a SHA-256 digest: 64 hex characters, colons optional")
    return clean


def validate_app_name(name: str) -> str:
    """Validate an app, service, or profile identifier (`^[a-z0-9][a-z0-9_-]{0,47}$`)."""
    clean = str(name or "").strip()
    if not APP_NAME_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid app/service name '{clean}' (must match ^[a-z0-9][a-z0-9_-]{{0,47}}$)"
        )
    return clean


def validate_chroot_path(path: str) -> str:
    """Validate an optional absolute Tier 2 Debian chroot path (no `..`, root `/`, or shell chars)."""
    clean = str(path or "").strip()
    if not clean:
        return ""
    if (
        clean == "/"
        or ".." in clean.split("/")
        or not _SAFE_CHROOT_PATH_RE.fullmatch(clean)
    ):
        raise ValueError(f"Invalid chroot_path '{clean}' (must be a safe non-root absolute path)")
    return clean.rstrip("/")


def default_ssh_for_os(os_env: str, detected_user: str = "") -> tuple[str, int]:
    """Return OS-aware `(ssh_user, ssh_port)` defaults for Ubuntu Touch, Android/Termux, or Linux."""
    norm = str(os_env or "").strip().lower()
    user_clean = str(detected_user or "").strip()
    if norm == "ubuntu-touch" or norm.startswith("ubuntu-touch-") or norm == "ubports":
        return ("phablet", 22)
    if norm in {"termux", "android"} or norm.startswith(("android-", "android_", "termux-", "termux_")):
        return (user_clean, DEFAULT_SSH_PORT)
    return (user_clean or os.environ.get("USER", "").strip(), 22)


def validate_thermal_policy(
    block_temp_c: Any,
    resume_temp_c: Any,
    pause_running_at_c: Any,
    *,
    has_battery: bool = True,
) -> tuple[dict[str, float], str]:
    """Validate thermal thresholds with enforced hysteresis and return `(policy, lipo_warning)`."""
    blk = _parse_float_field(block_temp_c, 40.0, "block_temp_c")
    res = _parse_float_field(resume_temp_c, 37.0, "resume_temp_c")
    pau = _parse_float_field(pause_running_at_c, max(45.0, blk), "pause_running_at_c")
    if not (25.0 <= blk <= 85.0):
        raise ValueError("block_temp_c must be between 25.0 and 85.0 C")
    if not (15.0 <= res <= blk - 1.0):
        raise ValueError(
            f"resume_temp_c ({res}C) must be at least 1.0C below block_temp_c ({blk}C) and >= 15.0C (hysteresis required)"
        )
    if not (blk <= pau <= 95.0):
        raise ValueError(
            f"pause_running_at_c ({pau}C) must be between block_temp_c ({blk}C) and 95.0C"
        )
    warn = ""
    if has_battery and (blk > 45.0 or pau > 50.0):
        warn = (
            f"Li-Po battery safety warning: block_temp_c={blk:.1f}C / pause_running_at_c={pau:.1f}C "
            "exceeds recommended 45C phone battery thermal ceiling; prolonged heat accelerates battery swelling."
        )
    return (
        {
            "block_temp_c": round(blk, 1),
            "resume_temp_c": round(res, 1),
            "pause_running_at_c": round(pau, 1),
        },
        warn,
    )


def normalize_host(host: str) -> str:
    """Normalize a host/IP string (strip whitespace/brackets and canonicalize IPv4/IPv6/IPv4-mapped literals)."""
    h = str(host or "").strip()
    # The same few addresses come back thousands of times. Longer text is no host name and is not kept.
    return _normalize_host_text(h) if len(h) <= 255 else _normalize_host_text.__wrapped__(h)


@functools.lru_cache(maxsize=1024)
def _normalize_host_text(h: str) -> str:
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1].strip()
    if not h:
        return ""
    if "%" not in h:
        try:
            addr = ipaddress.ip_address(h)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                return str(addr.ipv4_mapped)
            return str(addr)
        except ValueError:
            pass
    return h


def is_loopback_or_unspecified_host(host: str) -> bool:
    """Return True if `host` refers to localhost, loopback, or an unspecified bind address."""
    h = normalize_host(host).lower()
    if not h or h.rstrip(".") == "localhost" or h in {"0.0.0.0", "::"}:
        return True
    try:
        addr = ipaddress.ip_address(h)
        return bool(addr.is_loopback or addr.is_unspecified)
    except ValueError:
        return False


def format_host_for_url(host: str) -> str:
    """Format a hostname, IPv4, or IPv6 literal safely for URLs (brackets IPv6)."""
    h = normalize_host(host)
    if ":" in h:
        return f"[{h}]"
    return h


_NODE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")
_SSH_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
_POOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


def _parse_int_field(val: Any, default: int, field_name: str) -> int:
    """Strictly parse an integer config field (rejects booleans, non-finite floats, and non-integers)."""
    if val is None:
        return default
    if isinstance(val, bool):
        raise ValueError(f"{field_name} must be an integer, not a boolean")
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError(f"{field_name} must be a finite integer")
        return int(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return default
        try:
            return int(s)
        except ValueError as exc:
            raise ValueError(f"{field_name} must be an integer (got '{val}')") from exc
    raise ValueError(f"{field_name} must be an integer")


def _parse_float_field(val: Any, default: float, field_name: str) -> float:
    """Strictly parse a finite float config field (rejects booleans and NaN/Infinity)."""
    if val is None:
        return default
    if isinstance(val, bool):
        raise ValueError(f"{field_name} must be a number, not a boolean")
    if isinstance(val, str) and not val.strip():
        return default
    try:
        num = float(val)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{field_name} must be a finite number") from exc
    if not math.isfinite(num):
        raise ValueError(f"{field_name} must be a finite number")
    return num


def validate_domain_pattern(pattern: str) -> str:
    """Validate a Network Guard domain rule (`example.com`, `*.example.com`, or IP literal)."""
    raw = str(pattern or "").strip().lower()
    if not raw or len(raw) > 253 or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError(f"Invalid domain pattern '{pattern}'")
    if raw.startswith("*."):
        base = raw[2:].rstrip(".")
        if not base or "*" in base or not _DOMAIN_LABEL_RE.fullmatch(base):
            raise ValueError(f"Invalid wildcard domain pattern '{pattern}' (use e.g. '*.github.com')")
        return f"*.{base}"
    if "*" in raw or any(c in raw for c in "@/\\?#;'\"%"):
        raise ValueError(f"Invalid domain pattern '{pattern}'")
    clean = raw.rstrip(".")
    if not clean:
        raise ValueError(f"Invalid domain pattern '{pattern}'")
    try:
        addr = ipaddress.ip_address(clean.strip("[]"))
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        pass
    if not _DOMAIN_LABEL_RE.fullmatch(clean):
        raise ValueError(f"Invalid domain pattern '{pattern}'")
    return clean


def validate_node_id(node_id: str) -> str:
    """Validate and return a safe cluster node_id (blocks `:`, `/`, whitespace, and leading `-`)."""
    clean = str(node_id or "").strip()
    if not _NODE_ID_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid node id '{clean}' (must start with alphanumeric and contain only A-Za-z0-9._-, max 40 chars)"
        )
    return clean


def validate_host(host: str) -> str:
    """Validate and return a safe IPv4, IPv6, or RFC hostname (blocks URL/SSH/hosts/zone-ID injection)."""
    raw = str(host or "").strip()
    clean = normalize_host(raw)
    if not clean or len(clean) > 253 or clean.startswith("-"):
        raise ValueError(f"Invalid host '{raw}'")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c in "@/\\?#;'\"%" for c in clean):
        raise ValueError(f"Invalid characters in host '{raw}'")
    try:
        ipaddress.ip_address(clean)
        return clean
    except ValueError:
        pass
    host_no_dot = clean[:-1] if clean.endswith(".") else clean
    if not host_no_dot or not _DOMAIN_LABEL_RE.fullmatch(host_no_dot.lower()):
        raise ValueError(f"Invalid host/IP '{raw}'")
    return clean


def validate_ssh_user(ssh_user: str) -> str:
    """Validate optional SSH username (strictly blocks leading `-` SSH option injection)."""
    clean = str(ssh_user or "").strip()
    if not clean:
        return ""
    if not _SSH_USER_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid ssh_user '{clean}' (must start with alphanumeric/underscore, max 64 chars)"
        )
    return clean


def validate_pool_name(pool: str) -> str:
    """Validate workload pool slug (e.g. 'auto', 'compute', 'services', 'docker')."""
    clean = str(pool or "auto").strip().lower() or "auto"
    if not _POOL_NAME_RE.fullmatch(clean):
        raise ValueError(f"Invalid pool name '{pool}' (use lowercase letters, digits, '_' or '-', max 32 chars)")
    return clean


def format_host_port(host: str, port: int) -> str:
    """Format `host:port` safely for both IPv4/hostnames and IPv6 (`[addr]:port`)."""
    return f"{format_host_for_url(host)}:{int(port)}"

DEFAULT_GATEWAY_ALLOWED_DOMAINS: list[str] = [
    "github.com",
    "*.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "packages-cf.termux.dev",
    "deb.debian.org",
    "security.debian.org",
    "pypi.org",
    "files.pythonhosted.org",
]


def _validate_auth_token(raw: str, field_name: str, allow_empty: bool = False) -> str:
    """Validate an auth token contains only printable ASCII without whitespace/CRLF."""
    tok = raw.strip()
    if not tok:
        if allow_empty:
            return ""
        raise ValueError(
            "Configuration must define a non-empty 'auth_token'. "
            "Run `phonecluster init-config` to generate one."
        )
    if any(c.isspace() or ord(c) < 32 or ord(c) >= 127 for c in tok):
        raise ValueError(f"{field_name} must contain only printable ASCII characters without whitespace")
    return tok


def validate_allowed_master_entry(raw: str) -> str:
    """Validate an entry in `network.allowed_master_ips` (IP, CIDR, or safe hostname)."""
    entry = str(raw or "").strip()
    if not entry or any(c.isspace() or ord(c) < 32 or ord(c) >= 127 for c in entry):
        raise ValueError(f"Invalid allowed_master_ips entry {raw!r}")
    if "/" in entry:
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid allowed_master_ips CIDR {raw!r}") from exc
        if net.prefixlen == 0:
            raise ValueError(f"Wildcard /0 CIDR is not allowed in allowed_master_ips: {raw!r}")
        return str(net)
    return validate_host(entry)


@dataclass(frozen=True)
class AdbNodeConfig:
    """The stable USB identity and the ports on the device side of its tunnels."""

    serial: str
    remote_worker_port: int
    remote_ssh_port: int
    mesh_base_port: int
    peer_mesh: bool = True

    @classmethod
    def from_dict(cls, data: Any) -> "AdbNodeConfig":
        if not isinstance(data, dict):
            raise ValueError("Node adb metadata must be an object")
        serial = data.get("serial")
        if not isinstance(serial, str) or serial.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._:@-]{1,128}", serial):
            raise ValueError("Node adb metadata requires a valid device serial")
        ports = [
            _parse_int_field(data.get(name), 0, f"adb.{name}")
            for name in ("remote_worker_port", "remote_ssh_port", "mesh_base_port")
        ]
        if not all(1 <= port <= 65535 for port in ports):
            raise ValueError("Node adb metadata ports must be between 1 and 65535")
        peer_mesh = data.get("peer_mesh", True)
        if not isinstance(peer_mesh, bool):
            raise ValueError("Node adb peer_mesh must be a boolean")
        return cls(serial, *ports, peer_mesh=peer_mesh)


@dataclass
class NodeConfig:
    """Configuration for a single phone or Linux node in the cluster."""

    id: str
    host: str
    role: str = "worker"  # "master" or "worker"
    worker_port: int = DEFAULT_WORKER_PORT
    ssh_port: int = DEFAULT_SSH_PORT
    ssh_user: str = ""
    max_concurrency: int = 2
    weight: float = 1.0
    tier: int = 0  # 0 = auto-detect, 1 = Termux compute, 2 = Debian 13 services, 3 = Docker/Droidspaces
    pool: str = "auto"  # "auto", "compute", "services", "docker", or any custom pool name
    tags: list[str] = field(default_factory=list)
    notes: str = ""
    auth_token: str = ""  # Optional per-node least-privilege token (recommended for workers)
    adb: AdbNodeConfig | None = None
    usb_host: str = ""  # Optional USB control-plane IP/host (e.g. 10.77.1.2 or 127.0.0.1)
    wifi_host: str = ""  # Optional Wi-Fi/LAN data-plane IP/host (e.g. 192.168.1.201)
    usb_worker_port: int = 0  # Optional USB worker port override (0 = inherit worker_port)
    wifi_worker_port: int = 0  # Optional Wi-Fi worker port override (0 = inherit worker_port / adb remote)
    usb_ssh_port: int = 0  # Optional USB SSH port override (0 = inherit ssh_port)
    chroot_path: str = ""  # Optional Tier 2 Debian 13 chroot directory (e.g. /data/local/linux/debian13)
    thermal_override: dict[str, float] = field(default_factory=dict)  # Optional per-node thermal thresholds
    # Pinned SHA-256 of the worker's self-signed TLS certificate. Delivered by pairing or `pc sync`.
    tls_fingerprint: str = ""
    # Explicit migration fallback: plain HTTP to this node while no certificate is pinned.
    legacy_http: bool = False
    # Optional per-node worker backup directory override (validated by state_vault.validate_backup_path).
    backup_dir: str = ""
    # Optional USB hardening metadata (serial, 4-hex idVendor, pinned interface e.g. pcusb1).
    usb_serial: str = ""
    usb_vendor_id: str = ""
    usb_iface: str = ""
    # Maintenance / battery-guard scheduling cordon (skips new jobs & app placements while keeping existing workloads alive).
    cordoned: bool = False
    cordon_reason: str = ""
    # The phone runs without a battery (removed; powered by a regulator or dummy battery). Battery checks,
    # swell-risk alerts and charge limiting skip it: nothing can swell, and cutting its power switches it off.
    no_battery: bool = False

    def effective_thermal_policy(self, safety: "SafetyConfig") -> dict[str, float]:
        """Return effective `{block_temp_c, resume_temp_c, pause_running_at_c}` merging per-node override."""
        ov = self.thermal_override if isinstance(self.thermal_override, dict) else {}
        blk = float(ov.get("block_temp_c", safety.max_temp_c))
        res = float(ov.get("resume_temp_c", safety.resume_temp_c))
        pau = float(ov.get("pause_running_at_c", max(safety.pause_running_at_c, blk)))
        return {
            "block_temp_c": round(blk, 1),
            "resume_temp_c": round(res, 1),
            "pause_running_at_c": round(pau, 1),
        }

    @property
    def base_url(self) -> str:
        return self.base_url_for(self.host)

    def base_url_for(self, host: str, port: int | None = None) -> str:
        """Build a worker base URL for a plane host and port (`https` once a certificate is pinned)."""
        eff_port = self.worker_port if port is None else int(port)
        scheme = "https" if self.tls_fingerprint else "http"
        return f"{scheme}://{format_host_port(host, eff_port)}"

    def is_usb_primary(self) -> bool:
        """Return True if this node's primary `host` represents a USB transport endpoint."""
        if self.adb is not None:
            return True
        tags = self.tags or []
        return any(t in {"usb-hub", "usb-mode:rndis", "usb-mode:adb"} for t in tags)

    def effective_usb_host(self) -> str:
        """Return the configured USB control-plane host, or empty string if none."""
        if self.usb_host:
            return self.usb_host
        return self.host if self.is_usb_primary() else ""

    def effective_wifi_host(self) -> str:
        """Return the configured Wi-Fi/LAN data-plane host, or empty string if none."""
        if self.wifi_host:
            return self.wifi_host
        return self.host if not self.is_usb_primary() else ""

    def effective_usb_worker_port(self) -> int:
        """Return the worker HTTP port used over the USB control plane."""
        return self.usb_worker_port if self.usb_worker_port > 0 else self.worker_port

    def effective_wifi_worker_port(self) -> int:
        """Return the worker HTTP port used over the Wi-Fi/LAN data plane."""
        if self.wifi_worker_port > 0:
            return self.wifi_worker_port
        if self.adb is not None and is_loopback_or_unspecified_host(self.host):
            return self.adb.remote_worker_port
        return self.worker_port

    def effective_usb_ssh_port(self) -> int:
        """Return the SSH port used over the USB control plane."""
        return self.usb_ssh_port if self.usb_ssh_port > 0 else self.ssh_port

    def effective_wifi_ssh_port(self) -> int:
        """Return the SSH port used over the Wi-Fi/LAN plane."""
        if self.adb is not None and is_loopback_or_unspecified_host(self.host):
            return self.adb.remote_ssh_port
        return self.ssh_port

    def plane_endpoint(self, plane: str) -> tuple[str, int]:
        """Return `(host, worker_port)` for `'usb'` or `'wifi'`, or `('', 0)` if unconfigured."""
        if plane == "usb":
            h = self.effective_usb_host()
            return (h, self.effective_usb_worker_port()) if h else ("", 0)
        if plane == "wifi":
            h = self.effective_wifi_host()
            return (h, self.effective_wifi_worker_port()) if h else ("", 0)
        raise ValueError(f"Unknown transport plane: {plane!r}")

    def has_dual_plane(self) -> bool:
        """Return True iff distinct USB and Wi-Fi endpoints are both configured for this node."""
        uh, up = self.plane_endpoint("usb")
        wh, wp = self.plane_endpoint("wifi")
        if not uh or not wh:
            return False
        return (normalize_host(uh), int(up)) != (normalize_host(wh), int(wp))

    def all_hosts(self) -> list[str]:
        """Return deduplicated normalized hosts across primary, USB, and Wi-Fi endpoints."""
        out: list[str] = []
        for raw in (self.host, self.usb_host, self.wifi_host):
            norm = normalize_host(raw)
            if norm and norm not in out:
                out.append(norm)
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "NodeConfig":
        if "id" not in data or "host" not in data:
            raise ValueError(f"Node entry must define 'id' and 'host': {data}")
        if not isinstance(data["id"], str):
            raise ValueError(f"Node 'id' must be a non-empty string: {data}")
        if not isinstance(data["host"], str):
            raise ValueError(f"Node 'host' must be a non-empty string: {data}")
        node_id = validate_node_id(data["id"])
        host = validate_host(data["host"])
        raw_role = data.get("role", "worker")
        if raw_role is not None and not isinstance(raw_role, str):
            raise ValueError(f"Invalid role '{raw_role}' for node '{node_id}'")
        role = (raw_role or "worker").strip().lower()
        if role not in {"master", "worker"}:
            raise ValueError(f"Invalid role '{role}' for node '{node_id}'")
        worker_port = _parse_int_field(data.get("worker_port"), DEFAULT_WORKER_PORT, f"worker_port for '{node_id}'")
        ssh_port = _parse_int_field(data.get("ssh_port"), DEFAULT_SSH_PORT, f"ssh_port for '{node_id}'")
        if not (0 <= worker_port <= 65535):
            raise ValueError(f"worker_port must be 0..65535 for node '{node_id}'")
        if not (1 <= ssh_port <= 65535):
            raise ValueError(f"ssh_port must be 1..65535 for node '{node_id}'")
        max_conc = _parse_int_field(data.get("max_concurrency"), 2, f"max_concurrency for '{node_id}'")
        if not (1 <= max_conc <= 32):
            raise ValueError(f"max_concurrency must be between 1 and 32 for node '{node_id}'")
        weight = _parse_float_field(data.get("weight"), 1.0, f"weight for '{node_id}'")
        if weight <= 0:
            raise ValueError(f"weight must be a finite number > 0 for node '{node_id}'")
        tier = _parse_int_field(data.get("tier"), 0, f"tier for '{node_id}'")
        if tier not in {0, 1, 2, 3}:
            raise ValueError(f"tier must be 0 (auto), 1, 2, or 3 for node '{node_id}'")
        raw_pool = data.get("pool")
        if raw_pool is not None and not isinstance(raw_pool, str):
            raise ValueError(f"Invalid pool '{raw_pool}' for node '{node_id}'")
        pool = validate_pool_name(raw_pool or "auto")
        raw_ssh_user = data.get("ssh_user")
        if raw_ssh_user is not None and not isinstance(raw_ssh_user, str):
            raise ValueError(f"Invalid ssh_user for node '{node_id}'")
        ssh_user = validate_ssh_user(raw_ssh_user or "")
        raw_tags = data.get("tags")
        tags = [str(t) for t in raw_tags if t is not None] if isinstance(raw_tags, list) else []
        raw_tok = data.get("auth_token")
        if raw_tok is not None and not isinstance(raw_tok, str):
            raise ValueError(f"auth_token for node '{node_id}' must be a string")
        node_tok = _validate_auth_token(raw_tok or "", f"auth_token for node '{node_id}'", allow_empty=True)
        # Optional Dual-Plane addresses (also accept friendly control_host / data_host aliases)
        raw_usb = data.get("usb_host") if "usb_host" in data else data.get("control_host")
        if raw_usb is not None and not isinstance(raw_usb, str):
            raise ValueError(f"usb_host for node '{node_id}' must be a string")
        usb_host = validate_host(raw_usb) if (raw_usb and raw_usb.strip()) else ""
        raw_wifi = data.get("wifi_host") if "wifi_host" in data else data.get("data_host")
        if raw_wifi is not None and not isinstance(raw_wifi, str):
            raise ValueError(f"wifi_host for node '{node_id}' must be a string")
        wifi_host = validate_host(raw_wifi) if (raw_wifi and raw_wifi.strip()) else ""
        usb_w_port = _parse_int_field(data.get("usb_worker_port"), 0, f"usb_worker_port for '{node_id}'")
        wifi_w_port = _parse_int_field(data.get("wifi_worker_port"), 0, f"wifi_worker_port for '{node_id}'")
        usb_s_port = _parse_int_field(data.get("usb_ssh_port"), 0, f"usb_ssh_port for '{node_id}'")
        if not (0 <= usb_w_port <= 65535):
            raise ValueError(f"usb_worker_port must be 0..65535 for node '{node_id}'")
        if not (0 <= wifi_w_port <= 65535):
            raise ValueError(f"wifi_worker_port must be 0..65535 for node '{node_id}'")
        if not (0 <= usb_s_port <= 65535):
            raise ValueError(f"usb_ssh_port must be 0..65535 for node '{node_id}'")
        raw_chroot = data.get("chroot_path")
        if raw_chroot is not None and not isinstance(raw_chroot, str):
            raise ValueError(f"chroot_path for node '{node_id}' must be a string")
        chroot_path = validate_chroot_path(raw_chroot or "")
        raw_th = data.get("thermal_override")
        thermal_override: dict[str, float] = {}
        if raw_th is not None:
            if not isinstance(raw_th, dict):
                raise ValueError(f"thermal_override for node '{node_id}' must be a JSON object")
            if raw_th:
                pol, _ = validate_thermal_policy(
                    raw_th.get("block_temp_c", raw_th.get("max_temp_c", 40.0)),
                    raw_th.get("resume_temp_c", 37.0),
                    raw_th.get("pause_running_at_c", max(45.0, _parse_float_field(raw_th.get("block_temp_c", raw_th.get("max_temp_c")), 40.0, "block_temp_c"))),
                )
                thermal_override = pol
        try:
            tls_fingerprint = validate_tls_fingerprint(data.get("tls_fingerprint"))
        except ValueError as exc:
            raise ValueError(f"tls_fingerprint for node '{node_id}': {exc}") from exc
        legacy_http = data.get("legacy_http", False)
        if not isinstance(legacy_http, bool):
            raise ValueError(f"legacy_http for node '{node_id}' must be true or false")
        raw_bdir = data.get("backup_dir")
        if raw_bdir is not None and not isinstance(raw_bdir, str):
            raise ValueError(f"backup_dir for node '{node_id}' must be a string")
        backup_dir = (raw_bdir or "").strip()
        if "\x00" in backup_dir or "\n" in backup_dir or "\r" in backup_dir:
            raise ValueError(f"backup_dir for node '{node_id}' contains invalid control characters")
        raw_userial = data.get("usb_serial")
        if raw_userial is not None and not isinstance(raw_userial, str):
            raise ValueError(f"usb_serial for node '{node_id}' must be a string")
        usb_serial = (raw_userial or "").strip()
        if usb_serial and not re.fullmatch(r"[A-Za-z0-9._:@-]{4,64}", usb_serial):
            raise ValueError(f"Invalid usb_serial for node '{node_id}': {usb_serial!r}")
        raw_uvid = data.get("usb_vendor_id")
        if raw_uvid is not None and not isinstance(raw_uvid, str):
            raise ValueError(f"usb_vendor_id for node '{node_id}' must be a string")
        usb_vendor_id = (raw_uvid or "").strip().lower()
        if usb_vendor_id and not re.fullmatch(r"[0-9a-f]{4}", usb_vendor_id):
            raise ValueError(f"Invalid usb_vendor_id for node '{node_id}' (expected 4 hex chars): {usb_vendor_id!r}")
        raw_uif = data.get("usb_iface")
        if raw_uif is not None and not isinstance(raw_uif, str):
            raise ValueError(f"usb_iface for node '{node_id}' must be a string")
        usb_iface = (raw_uif or "").strip()
        if usb_iface and (usb_iface.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,32}", usb_iface)):
            raise ValueError(f"Invalid usb_iface for node '{node_id}': {usb_iface!r}")
        cordoned = data.get("cordoned", False)
        if not isinstance(cordoned, bool):
            raise ValueError(f"cordoned for node '{node_id}' must be true or false")
        raw_cr = data.get("cordon_reason", "")
        if raw_cr is not None and not isinstance(raw_cr, str):
            raise ValueError(f"cordon_reason for node '{node_id}' must be a string")
        cordon_reason = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", str(raw_cr or "")).strip()[:200]
        no_battery = data.get("no_battery", False)
        if not isinstance(no_battery, bool):
            raise ValueError(f"no_battery for node '{node_id}' must be true or false")
        return cls(
            id=node_id,
            host=host,
            role=role,
            worker_port=worker_port,
            ssh_port=ssh_port,
            ssh_user=ssh_user,
            max_concurrency=max_conc,
            weight=weight,
            tier=tier,
            pool=pool,
            tags=tags,
            notes=str(data.get("notes") or ""),
            auth_token=node_tok,
            adb=AdbNodeConfig.from_dict(data["adb"]) if data.get("adb") is not None else None,
            usb_host=usb_host,
            wifi_host=wifi_host,
            usb_worker_port=usb_w_port,
            wifi_worker_port=wifi_w_port,
            usb_ssh_port=usb_s_port,
            chroot_path=chroot_path,
            thermal_override=thermal_override,
            tls_fingerprint=tls_fingerprint,
            legacy_http=legacy_http,
            backup_dir=backup_dir,
            usb_serial=usb_serial,
            usb_vendor_id=usb_vendor_id,
            usb_iface=usb_iface,
            cordoned=cordoned,
            cordon_reason=cordon_reason,
            no_battery=no_battery,
        )


@dataclass
class SafetyConfig:
    """Thermal throttling and 24/7 unrooted battery safety thresholds."""

    max_temp_c: float = 40.0
    resume_temp_c: float = 37.0
    min_free_ram_mb: int = 256
    battery_low_pct: int = 45
    battery_high_pct: int = 60
    battery_poll_sec: int = 60
    webhook_cooldown_sec: int = 900
    battery_webhook_url: str = ""
    pause_running_at_c: float = 45.0
    auto_cordon_on_battery_critical: bool = True
    auto_drain_on_critical: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SafetyConfig":
        raw_wb = data.get("battery_webhook_url")
        if raw_wb is not None and not isinstance(raw_wb, str):
            raise ValueError("safety.battery_webhook_url must be a string")
        raw_ac = data.get("auto_cordon_on_battery_critical", True)
        if not isinstance(raw_ac, bool):
            raise ValueError("safety.auto_cordon_on_battery_critical must be true or false")
        raw_ad = data.get("auto_drain_on_critical", False)
        if not isinstance(raw_ad, bool):
            raise ValueError("safety.auto_drain_on_critical must be true or false")
        max_t = _parse_float_field(data.get("max_temp_c"), 40.0, "safety.max_temp_c")
        res_t = _parse_float_field(data.get("resume_temp_c"), 37.0, "safety.resume_temp_c")
        default_pause = max(45.0, max_t)
        pause_t = _parse_float_field(data.get("pause_running_at_c"), default_pause, "safety.pause_running_at_c")
        cfg = cls(
            max_temp_c=max_t,
            resume_temp_c=res_t,
            min_free_ram_mb=_parse_int_field(data.get("min_free_ram_mb"), 256, "safety.min_free_ram_mb"),
            battery_low_pct=_parse_int_field(data.get("battery_low_pct"), 45, "safety.battery_low_pct"),
            battery_high_pct=_parse_int_field(data.get("battery_high_pct"), 60, "safety.battery_high_pct"),
            battery_poll_sec=_parse_int_field(data.get("battery_poll_sec"), 60, "safety.battery_poll_sec"),
            webhook_cooldown_sec=_parse_int_field(data.get("webhook_cooldown_sec"), 900, "safety.webhook_cooldown_sec"),
            battery_webhook_url=(raw_wb or ""),
            pause_running_at_c=pause_t,
            auto_cordon_on_battery_critical=raw_ac,
            auto_drain_on_critical=raw_ad,
        )
        if not (10.0 <= cfg.resume_temp_c <= cfg.max_temp_c <= 100.0):
            raise ValueError(
                "safety temperature thresholds must satisfy 10.0 <= resume_temp_c <= max_temp_c <= 100.0"
            )
        if not (cfg.max_temp_c <= cfg.pause_running_at_c <= 100.0):
            raise ValueError(
                "safety.pause_running_at_c must satisfy max_temp_c <= pause_running_at_c <= 100.0"
            )
        if cfg.min_free_ram_mb < 0 or cfg.battery_poll_sec < 1 or cfg.webhook_cooldown_sec < 0:
            raise ValueError("safety min_free_ram_mb/webhook_cooldown_sec must be >= 0 and battery_poll_sec >= 1")
        if not (0 <= cfg.battery_low_pct < cfg.battery_high_pct <= 100):
            raise ValueError(
                "safety battery thresholds must satisfy 0 <= low < high <= 100"
            )
        wb = cfg.battery_webhook_url.strip()
        if wb:
            try:
                p_wb = urllib.parse.urlsplit(wb)
                wb_port = p_wb.port
            except ValueError as exc:
                raise ValueError(
                    "safety.battery_webhook_url must be empty or a valid http:// / https:// URL"
                ) from exc
            if (
                any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in wb)
                or p_wb.scheme.lower() not in {"http", "https"}
                or not p_wb.hostname
                or (wb_port is not None and not (1 <= wb_port <= 65535))
            ):
                raise ValueError("safety.battery_webhook_url must be empty or a valid http:// / https:// URL")
            try:
                validate_host(p_wb.hostname)
            except ValueError as exc:
                raise ValueError("safety.battery_webhook_url must be empty or a valid http:// / https:// URL") from exc
        cfg.battery_webhook_url = wb
        return cfg


@dataclass
class GatewayConfig:
    """Optional Master Network Guard (authenticated allowlist HTTP/HTTPS proxy).

    Disabled by default (`enabled=False`). When enabled on an updated Master phone
    or Raspberry Pi Zero 2 W, you can block direct internet (WAN) access for older
    unrooted worker phones on your router while letting approved package/API traffic
    pass through Master with domain allowlisting, SSRF blocking, and live audit logs.
    """

    enabled: bool = False
    bind_host: str = "0.0.0.0"
    port: int = DEFAULT_GATEWAY_PORT
    mode: str = "allowlist"  # "allowlist" (default-deny), "monitor" (log-all), "block_all" (strict airgap)
    allowed_domains: list[str] = field(default_factory=lambda: list(DEFAULT_GATEWAY_ALLOWED_DOMAINS))
    blocked_domains: list[str] = field(default_factory=list)
    allowed_ports: list[int] = field(default_factory=lambda: [80, 443])
    block_private_ips: bool = True
    inject_proxy_env: bool = True
    max_connections: int = 32
    idle_timeout_sec: float = 30.0
    quarantined_nodes: list[str] = field(default_factory=list)
    max_requests_per_min_per_node: int = 120

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "GatewayConfig":
        if not isinstance(data, dict):
            return cls()
        raw_mode = data.get("mode")
        if raw_mode is not None and not isinstance(raw_mode, str):
            raise ValueError("gateway.mode must be 'allowlist', 'monitor', or 'block_all'")
        mode = (raw_mode or "allowlist").strip().lower()
        if mode not in {"allowlist", "monitor", "block_all"}:
            raise ValueError("gateway.mode must be 'allowlist', 'monitor', or 'block_all'")
        port = _parse_int_field(data.get("port"), DEFAULT_GATEWAY_PORT, "gateway.port")
        if not (0 <= port <= 65535):
            raise ValueError("gateway.port must be between 0 and 65535")
        raw_allowed = data.get("allowed_domains")
        allowed = (
            [validate_domain_pattern(str(d)) for d in raw_allowed if d is not None and str(d).strip()]
            if isinstance(raw_allowed, list)
            else list(DEFAULT_GATEWAY_ALLOWED_DOMAINS)
        )
        raw_blocked = data.get("blocked_domains")
        blocked = (
            [validate_domain_pattern(str(d)) for d in raw_blocked if d is not None and str(d).strip()]
            if isinstance(raw_blocked, list)
            else []
        )
        raw_ports = data.get("allowed_ports")
        if isinstance(raw_ports, list) and raw_ports:
            parsed_ports: set[int] = set()
            for p in raw_ports:
                if p is None:
                    continue
                pv = _parse_int_field(p, 0, "gateway.allowed_ports")
                if 1 <= pv <= 65535:
                    parsed_ports.add(pv)
            ports = sorted(parsed_ports) if parsed_ports else [80, 443]
        else:
            ports = [80, 443]
        raw_q = data.get("quarantined_nodes")
        quarantined = (
            sorted({str(n).strip() for n in raw_q if n is not None and str(n).strip()})
            if isinstance(raw_q, list)
            else []
        )
        max_conn = max(4, min(256, _parse_int_field(data.get("max_connections"), 32, "gateway.max_connections")))
        raw_idle = _parse_float_field(data.get("idle_timeout_sec"), 30.0, "gateway.idle_timeout_sec")
        if raw_idle <= 0:
            raise ValueError("gateway.idle_timeout_sec must be a finite number > 0")
        idle_to = max(5.0, min(3600.0, raw_idle))
        rpm = max(
            0,
            min(
                10000,
                _parse_int_field(
                    data.get("max_requests_per_min_per_node"),
                    120,
                    "gateway.max_requests_per_min_per_node",
                ),
            ),
        )
        raw_bind = data.get("bind_host")
        if raw_bind is not None and not isinstance(raw_bind, str):
            raise ValueError("gateway.bind_host must be a valid host or IP address")
        bind_host = validate_host(raw_bind) if (raw_bind and raw_bind.strip()) else "0.0.0.0"
        return cls(
            enabled=bool(data.get("enabled", False)),
            bind_host=bind_host,
            port=port,
            mode=mode,
            allowed_domains=allowed,
            blocked_domains=blocked,
            allowed_ports=ports,
            block_private_ips=True if data.get("block_private_ips") is None else bool(data["block_private_ips"]),
            inject_proxy_env=True if data.get("inject_proxy_env") is None else bool(data["inject_proxy_env"]),
            max_connections=max_conn,
            idle_timeout_sec=idle_to,
            quarantined_nodes=quarantined,
            max_requests_per_min_per_node=rpm,
        )


@dataclass
class NetworkHardeningConfig:
    """Optional Master & Worker network hardening controls (OFF by default)."""

    enforce_worker_source_ip: bool = False  # Workers only accept HTTP :8765 from allowed_master_ips
    require_signed_requests: bool = False   # Workers reject legacy Bearer and accept ONLY HMAC-SHA256 signed requests
    require_worker_tls: bool = False        # Workers refuse plain HTTP on :8765 (turn on once every node is pinned)
    require_mtls: bool = False              # Opt-in mutual TLS: workers also verify Master's client certificate
    master_tls_fingerprint: str = ""        # Optional pinned SHA-256 of Master's client cert for worker mTLS
    allowed_master_ips: list[str] = field(default_factory=list)
    adguard_url: str = ""  # Optional custom AdGuard Home URL (e.g. http://192.168.1.200:3000)
    lan_subnet: str = ""   # Optional LAN CIDR for firewall generation (e.g. 192.168.1.0/24)
    # Extra non-cluster hosts (IP, CIDR, or hostname) allowed to reach llama.cpp RPC workers,
    # e.g. a desktop PC running llama-server with the phones as `--rpc` backends.
    llama_rpc_clients: list[str] = field(default_factory=list)

    @staticmethod
    def _parse_host_entries(raw_list: Any, field_name: str) -> list[str]:
        out: list[str] = []
        if not isinstance(raw_list, list):
            return out
        seen: set[str] = set()
        for ip in raw_list:
            if ip is None:
                continue
            if not isinstance(ip, str):
                raise ValueError(f"network.{field_name} entries must be strings")
            cleaned = ip.strip()
            if not cleaned:
                continue
            validated = validate_allowed_master_entry(cleaned)
            if validated not in seen:
                seen.add(validated)
                out.append(validated)
            if len(out) >= 32:
                break
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "NetworkHardeningConfig":
        if not isinstance(data, dict):
            return cls()
        ips = cls._parse_host_entries(data.get("allowed_master_ips"), "allowed_master_ips")
        rpc_clients = cls._parse_host_entries(data.get("llama_rpc_clients"), "llama_rpc_clients")
        raw_ag = data.get("adguard_url")
        if raw_ag is not None and not isinstance(raw_ag, str):
            raise ValueError("network.adguard_url must be a string")
        ag_url = (raw_ag or "").strip()
        if ag_url:
            try:
                p_ag = urllib.parse.urlsplit(ag_url)
                ag_port = p_ag.port
            except ValueError as exc:
                raise ValueError("network.adguard_url must be empty or a valid http:// / https:// URL") from exc
            if (
                any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in ag_url)
                or p_ag.scheme.lower() not in {"http", "https"}
                or not p_ag.hostname
                or (ag_port is not None and not (1 <= ag_port <= 65535))
            ):
                raise ValueError("network.adguard_url must be empty or a valid http:// / https:// URL")
            try:
                validate_host(p_ag.hostname)
            except ValueError as exc:
                raise ValueError("network.adguard_url must be empty or a valid http:// / https:// URL") from exc
        raw_sub = data.get("lan_subnet")
        if raw_sub is not None and not isinstance(raw_sub, str):
            raise ValueError("network.lan_subnet must be a string CIDR")
        lan_sub = (raw_sub or "").strip()
        if lan_sub:
            try:
                lan_sub = str(ipaddress.ip_network(lan_sub, strict=False))
            except ValueError as exc:
                raise ValueError(f"Invalid network.lan_subnet CIDR '{lan_sub}'") from exc
        raw_m_fp = data.get("master_tls_fingerprint")
        if raw_m_fp is not None and not isinstance(raw_m_fp, str):
            raise ValueError("network.master_tls_fingerprint must be a string")
        m_fp = validate_tls_fingerprint(raw_m_fp) if (raw_m_fp and raw_m_fp.strip()) else ""
        return cls(
            enforce_worker_source_ip=bool(data.get("enforce_worker_source_ip", False)),
            require_signed_requests=bool(data.get("require_signed_requests", False)),
            require_worker_tls=bool(data.get("require_worker_tls", False)),
            require_mtls=bool(data.get("require_mtls", False)),
            master_tls_fingerprint=m_fp,
            allowed_master_ips=ips,
            adguard_url=ag_url,
            lan_subnet=lan_sub,
            llama_rpc_clients=rpc_clients,
        )


@dataclass
class TransportConfig:
    """Cluster-wide Dual-Plane communication (USB control + Wi-Fi data), failover, and auto-recovery config."""

    mode: str = "auto"  # "auto" | "dual_plane" | "usb_only" | "wifi_only"
    probe_interval_sec: int = 10
    failover_threshold: int = 2
    recovery_threshold: int = 2
    probe_timeout_sec: float = 2.0
    auto_failover: bool = True
    auto_recover: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "TransportConfig":
        if not isinstance(data, dict):
            return cls()
        raw_mode = data.get("mode")
        if raw_mode is not None and not isinstance(raw_mode, str):
            raise ValueError(f"transport.mode must be one of {', '.join(VALID_TRANSPORT_MODES)}")
        mode = (raw_mode or "auto").strip().lower()
        if mode not in VALID_TRANSPORT_MODES:
            raise ValueError(f"transport.mode must be one of {', '.join(VALID_TRANSPORT_MODES)} (got '{mode}')")
        probe_interval = _parse_int_field(data.get("probe_interval_sec"), 10, "transport.probe_interval_sec")
        if not (1 <= probe_interval <= 300):
            raise ValueError("transport.probe_interval_sec must be between 1 and 300")
        fail_th = _parse_int_field(data.get("failover_threshold"), 2, "transport.failover_threshold")
        if not (1 <= fail_th <= 20):
            raise ValueError("transport.failover_threshold must be between 1 and 20")
        rec_th = _parse_int_field(data.get("recovery_threshold"), 2, "transport.recovery_threshold")
        if not (1 <= rec_th <= 20):
            raise ValueError("transport.recovery_threshold must be between 1 and 20")
        probe_to = _parse_float_field(data.get("probe_timeout_sec"), 2.0, "transport.probe_timeout_sec")
        if not (0.2 <= probe_to <= 15.0):
            raise ValueError("transport.probe_timeout_sec must be a finite number between 0.2 and 15.0")
        raw_af = data.get("auto_failover")
        if raw_af is not None and not isinstance(raw_af, bool):
            raise ValueError("transport.auto_failover must be a boolean")
        raw_ar = data.get("auto_recover")
        if raw_ar is not None and not isinstance(raw_ar, bool):
            raise ValueError("transport.auto_recover must be a boolean")
        return cls(
            mode=mode,
            probe_interval_sec=probe_interval,
            failover_threshold=fail_th,
            recovery_threshold=rec_th,
            probe_timeout_sec=probe_to,
            auto_failover=True if raw_af is None else raw_af,
            auto_recover=True if raw_ar is None else raw_ar,
        )


@dataclass
class IngressRouteConfig:
    """Persisted Master dynamic TCP/UDP ingress port-forwarding rule."""

    listen_port: int
    target_node: str
    target_port: int
    proto: str = "tcp"  # "tcp" | "udp"
    bind_host: str = "0.0.0.0"
    app_name: str = ""
    max_connections: int = 128
    max_sessions: int = 256
    idle_timeout_sec: float = 60.0
    enabled: bool = True
    tls: bool = False  # Optional stdlib TLS termination on Master for TCP routes using Local Cluster CA
    # Optional source allowlist (IPs / CIDRs) checked on accept()/recvfrom(); empty = every host may connect.
    allow_from: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if isinstance(self.listen_port, bool) or not isinstance(self.listen_port, int) or not (1 <= self.listen_port <= 65535):
            raise ValueError(f"ingress.listen_port must be 1..65535 (got {self.listen_port!r})")
        if isinstance(self.target_port, bool) or not isinstance(self.target_port, int) or not (1 <= self.target_port <= 65535):
            raise ValueError(f"ingress.target_port must be 1..65535 (got {self.target_port!r})")
        if not isinstance(self.proto, str):
            raise ValueError("ingress.proto must be 'tcp' or 'udp'")
        self.proto = self.proto.strip().lower()
        if self.proto not in {"tcp", "udp"}:
            raise ValueError(f"ingress.proto must be 'tcp' or 'udp' (got '{self.proto}')")
        if not isinstance(self.target_node, str) or not self.target_node.strip():
            raise ValueError("ingress.target_node must be a non-empty node id")
        self.target_node = validate_node_id(self.target_node)
        if not isinstance(self.bind_host, str):
            raise ValueError("ingress.bind_host must be a string")
        self.bind_host = validate_host(self.bind_host) if self.bind_host.strip() else "0.0.0.0"
        if not isinstance(self.app_name, str):
            raise ValueError("ingress.app_name must be a string")
        self.app_name = validate_app_name(self.app_name) if self.app_name.strip() else ""
        if isinstance(self.max_connections, bool) or not isinstance(self.max_connections, int) or not (1 <= self.max_connections <= 1024):
            raise ValueError("ingress.max_connections must be between 1 and 1024")
        if isinstance(self.max_sessions, bool) or not isinstance(self.max_sessions, int) or not (1 <= self.max_sessions <= 2048):
            raise ValueError("ingress.max_sessions must be between 1 and 2048")
        if isinstance(self.idle_timeout_sec, bool) or not isinstance(self.idle_timeout_sec, (int, float)):
            raise ValueError("ingress.idle_timeout_sec must be numeric")
        idle_f = float(self.idle_timeout_sec)
        if not math.isfinite(idle_f) or not (5.0 <= idle_f <= 3600.0):
            raise ValueError("ingress.idle_timeout_sec must be between 5.0 and 3600.0")
        self.idle_timeout_sec = idle_f
        if not isinstance(self.enabled, bool):
            raise ValueError("ingress.enabled must be a boolean")
        if not isinstance(self.tls, bool):
            raise ValueError("ingress.tls must be a boolean")
        if self.tls and self.proto != "tcp":
            raise ValueError("ingress.tls termination is supported only for TCP routes")
        self.allow_from = validate_allow_from(self.allow_from, field_name="ingress.allow_from")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IngressRouteConfig":
        if not isinstance(data, dict):
            raise ValueError("Ingress route entry must be a JSON object")
        lp = _parse_int_field(data.get("listen_port"), 0, "ingress.listen_port")
        tp = _parse_int_field(data.get("target_port"), 0, "ingress.target_port")
        if not (1 <= lp <= 65535):
            raise ValueError(f"ingress.listen_port must be 1..65535 (got {lp})")
        if not (1 <= tp <= 65535):
            raise ValueError(f"ingress.target_port must be 1..65535 (got {tp})")
        raw_proto = data.get("proto", "tcp")
        if not isinstance(raw_proto, str):
            raise ValueError("ingress.proto must be 'tcp' or 'udp'")
        proto = raw_proto.strip().lower()
        if proto not in {"tcp", "udp"}:
            raise ValueError(f"ingress.proto must be 'tcp' or 'udp' (got '{proto}')")
        raw_tn = data.get("target_node")
        if not isinstance(raw_tn, str) or not raw_tn.strip():
            raise ValueError("ingress.target_node must be a non-empty node id")
        target_node = validate_node_id(raw_tn)
        raw_bind = data.get("bind_host")
        if raw_bind is not None and not isinstance(raw_bind, str):
            raise ValueError("ingress.bind_host must be a string")
        bind_host = validate_host(raw_bind) if (raw_bind and raw_bind.strip()) else "0.0.0.0"
        raw_app = data.get("app_name")
        if raw_app is not None and not isinstance(raw_app, str):
            raise ValueError("ingress.app_name must be a string")
        app_name = validate_app_name(raw_app) if (raw_app and raw_app.strip()) else ""
        mc = _parse_int_field(data.get("max_connections"), 128, "ingress.max_connections")
        ms = _parse_int_field(data.get("max_sessions"), 256, "ingress.max_sessions")
        if not (1 <= mc <= 1024):
            raise ValueError("ingress.max_connections must be between 1 and 1024")
        if not (1 <= ms <= 2048):
            raise ValueError("ingress.max_sessions must be between 1 and 2048")
        idle_to = _parse_float_field(data.get("idle_timeout_sec"), 60.0, "ingress.idle_timeout_sec")
        if not (5.0 <= idle_to <= 3600.0):
            raise ValueError("ingress.idle_timeout_sec must be between 5.0 and 3600.0")
        raw_en = data.get("enabled")
        if raw_en is not None and not isinstance(raw_en, bool):
            raise ValueError("ingress.enabled must be a boolean")
        raw_tls = data.get("tls")
        if raw_tls is not None and not isinstance(raw_tls, bool):
            raise ValueError("ingress.tls must be a boolean")
        return cls(
            listen_port=lp,
            target_node=target_node,
            target_port=tp,
            proto=proto,
            bind_host=bind_host,
            app_name=app_name,
            max_connections=mc,
            max_sessions=ms,
            idle_timeout_sec=idle_to,
            enabled=True if raw_en is None else raw_en,
            tls=False if raw_tls is None else raw_tls,
            allow_from=validate_allow_from(data.get("allow_from"), field_name="ingress.allow_from"),
        )


VALID_BACKUP_TARGETS = ("both", "master", "worker", "storage_node")
VALID_AUTOUPDATE_SCHEDULES = ("hourly", "daily", "weekly", "manual")
_MAINT_WINDOW_RE = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])$")
DEFAULT_ALLOWED_REMOTE_URL = "https://github.com/andreasNosalSK/phonecluster.git"
DEFAULT_MASTER_BACKUP_DIR = "~/.local/share/phonecluster/backups/pre-update"
DEFAULT_WORKER_BACKUP_DIR = "~/.phonecluster/backups/pre-update"


def validate_maintenance_window(raw: Any) -> str:
    """Validate optional `HH:MM-HH:MM` 24-hour maintenance window (empty disables window gating)."""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError("auto_update.maintenance_window must be a string 'HH:MM-HH:MM' or empty")
    clean = raw.strip()
    if not clean:
        return ""
    if not _MAINT_WINDOW_RE.fullmatch(clean):
        raise ValueError(
            f"auto_update.maintenance_window must match 'HH:MM-HH:MM' (24-hour UTC/local, got {raw!r})"
        )
    return clean


def validate_allowed_remote_url(raw: Any) -> str:
    """Validate pinned HTTPS git remote URL for zero-trust unattended updates."""
    if raw is None:
        return DEFAULT_ALLOWED_REMOTE_URL
    if not isinstance(raw, str):
        raise ValueError("auto_update.allowed_remote_url must be an https:// URL string")
    clean = raw.strip()
    if not clean:
        return DEFAULT_ALLOWED_REMOTE_URL
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in clean):
        raise ValueError("auto_update.allowed_remote_url contains invalid whitespace or control characters")
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("auto_update.allowed_remote_url must be a clean https:// URL without embedded credentials")
    return clean


@dataclass
class AutoUpdateConfig:
    """Opt-in zero-trust canary auto-update and persistent Profile Backup Vault configuration."""

    enabled: bool = False
    schedule: str = "daily"  # "hourly" | "daily" | "weekly" | "manual"
    maintenance_window: str = "03:00-05:00"
    require_signed_tags: bool = True
    allowed_signers_file: str = ""
    allowed_remote_url: str = DEFAULT_ALLOWED_REMOTE_URL
    canary_node: str = ""
    defer_if_active_jobs: bool = True
    run_checks_before_sync: bool = True
    sync_workers: bool = True
    restart_workers: bool = True
    verify_profiles_after_update: bool = True
    backup_target: str = "both"  # "both" | "master" | "worker" | "storage_node"
    master_backup_dir: str = DEFAULT_MASTER_BACKUP_DIR
    worker_backup_dir: str = DEFAULT_WORKER_BACKUP_DIR
    backup_storage_node: str = ""
    backup_app_data: bool = True
    max_app_backup_mb: int = 256
    keep_backups: int = 7
    min_free_disk_mb: int = 256
    rollback_on_health_failure: bool = True
    health_timeout_sec: int = 45
    extra_backup_roots: list[str] = field(default_factory=list)
    encrypt_backups: bool = False
    backup_key_file: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("auto_update.enabled must be true or false")
        if not isinstance(self.encrypt_backups, bool):
            raise ValueError("auto_update.encrypt_backups must be true or false")
        sched = str(self.schedule or "daily").strip().lower()
        if sched not in VALID_AUTOUPDATE_SCHEDULES:
            raise ValueError(f"auto_update.schedule must be one of {', '.join(VALID_AUTOUPDATE_SCHEDULES)}")
        self.schedule = sched
        self.maintenance_window = validate_maintenance_window(self.maintenance_window)
        self.allowed_remote_url = validate_allowed_remote_url(self.allowed_remote_url)
        b_target = str(self.backup_target or "both").strip().lower()
        if b_target not in VALID_BACKUP_TARGETS:
            raise ValueError(f"auto_update.backup_target must be one of {', '.join(VALID_BACKUP_TARGETS)}")
        self.backup_target = b_target
        if self.canary_node:
            self.canary_node = validate_node_id(self.canary_node)
        if self.backup_storage_node:
            self.backup_storage_node = validate_node_id(self.backup_storage_node)
        for field_name in ("allowed_signers_file", "master_backup_dir", "worker_backup_dir", "backup_key_file"):
            val = getattr(self, field_name)
            if not isinstance(val, str) or any(c in val for c in ("\x00", "\n", "\r")):
                raise ValueError(f"auto_update.{field_name} contains invalid characters")
            setattr(self, field_name, val.strip())
        if not self.master_backup_dir:
            self.master_backup_dir = DEFAULT_MASTER_BACKUP_DIR
        if not self.worker_backup_dir:
            self.worker_backup_dir = DEFAULT_WORKER_BACKUP_DIR
        max_app = _parse_int_field(self.max_app_backup_mb, 256, "auto_update.max_app_backup_mb")
        if not (1 <= max_app <= 16384):
            raise ValueError("auto_update.max_app_backup_mb must be between 1 and 16384")
        self.max_app_backup_mb = max_app
        keep_b = _parse_int_field(self.keep_backups, 7, "auto_update.keep_backups")
        if not (1 <= keep_b <= 100):
            raise ValueError("auto_update.keep_backups must be between 1 and 100")
        self.keep_backups = keep_b
        min_free = _parse_int_field(self.min_free_disk_mb, 256, "auto_update.min_free_disk_mb")
        if not (1 <= min_free <= 1048576):
            raise ValueError("auto_update.min_free_disk_mb must be between 1 and 1048576")
        self.min_free_disk_mb = min_free
        h_to = _parse_int_field(self.health_timeout_sec, 45, "auto_update.health_timeout_sec")
        if not (5 <= h_to <= 600):
            raise ValueError("auto_update.health_timeout_sec must be between 5 and 600")
        self.health_timeout_sec = h_to
        if not isinstance(self.extra_backup_roots, list):
            self.extra_backup_roots = []
        clean_roots: list[str] = []
        for item in self.extra_backup_roots[:16]:
            if isinstance(item, str):
                s = item.strip()
                if s and "\x00" not in s and "\n" not in s and "\r" not in s and s not in clean_roots:
                    clean_roots.append(s)
        self.extra_backup_roots = clean_roots

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AutoUpdateConfig":
        if not isinstance(data, dict):
            return cls()

        def _b(key: str, default: bool) -> bool:
            val = data.get(key, default)
            if not isinstance(val, bool):
                raise ValueError(f"auto_update.{key} must be true or false")
            return val

        raw_sched = data.get("schedule", "daily")
        if raw_sched is not None and not isinstance(raw_sched, str):
            raise ValueError("auto_update.schedule must be a string")
        raw_bt = data.get("backup_target", "both")
        if raw_bt is not None and not isinstance(raw_bt, str):
            raise ValueError("auto_update.backup_target must be a string")
        raw_cn = data.get("canary_node", "")
        if raw_cn is not None and not isinstance(raw_cn, str):
            raise ValueError("auto_update.canary_node must be a string")
        raw_sn = data.get("backup_storage_node", "")
        if raw_sn is not None and not isinstance(raw_sn, str):
            raise ValueError("auto_update.backup_storage_node must be a string")
        raw_roots = data.get("extra_backup_roots")
        if raw_roots is not None and not isinstance(raw_roots, list):
            raise ValueError("auto_update.extra_backup_roots must be a list of strings")

        return cls(
            enabled=_b("enabled", False),
            schedule=(raw_sched or "daily").strip().lower(),
            maintenance_window=validate_maintenance_window(data.get("maintenance_window", "03:00-05:00")),
            require_signed_tags=_b("require_signed_tags", True),
            allowed_signers_file=str(data.get("allowed_signers_file") or "").strip(),
            allowed_remote_url=validate_allowed_remote_url(data.get("allowed_remote_url")),
            canary_node=(raw_cn or "").strip(),
            defer_if_active_jobs=_b("defer_if_active_jobs", True),
            run_checks_before_sync=_b("run_checks_before_sync", True),
            sync_workers=_b("sync_workers", True),
            restart_workers=_b("restart_workers", True),
            verify_profiles_after_update=_b("verify_profiles_after_update", True),
            backup_target=(raw_bt or "both").strip().lower(),
            master_backup_dir=str(data.get("master_backup_dir") or DEFAULT_MASTER_BACKUP_DIR).strip(),
            worker_backup_dir=str(data.get("worker_backup_dir") or DEFAULT_WORKER_BACKUP_DIR).strip(),
            backup_storage_node=(raw_sn or "").strip(),
            backup_app_data=_b("backup_app_data", True),
            max_app_backup_mb=_parse_int_field(data.get("max_app_backup_mb"), 256, "auto_update.max_app_backup_mb"),
            keep_backups=_parse_int_field(data.get("keep_backups"), 7, "auto_update.keep_backups"),
            min_free_disk_mb=_parse_int_field(data.get("min_free_disk_mb"), 256, "auto_update.min_free_disk_mb"),
            rollback_on_health_failure=_b("rollback_on_health_failure", True),
            health_timeout_sec=_parse_int_field(data.get("health_timeout_sec"), 45, "auto_update.health_timeout_sec"),
            extra_backup_roots=list(raw_roots) if isinstance(raw_roots, list) else [],
            encrypt_backups=_b("encrypt_backups", False),
            backup_key_file=str(data.get("backup_key_file") or "").strip(),
        )


DEFAULT_USB_RECOVER_SOCKET = "/run/phonecluster/usb-recover.sock"


@dataclass
class UsbWatchdogConfig:
    """Opt-in, rate-limited USB freeze watchdog & socket-isolated recovery policy."""

    enabled: bool = False
    usb_fail_threshold: int = 4
    cooldown_sec: int = 300
    max_resets_per_hour: int = 3
    allow_uhubctl: bool = False
    socket_path: str = DEFAULT_USB_RECOVER_SOCKET
    poll_interval_sec: int = 15
    dual_plane_wifi_reconcile: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("usb_watchdog.enabled must be true or false")
        if not isinstance(self.allow_uhubctl, bool):
            raise ValueError("usb_watchdog.allow_uhubctl must be true or false")
        if not isinstance(self.dual_plane_wifi_reconcile, bool):
            raise ValueError("usb_watchdog.dual_plane_wifi_reconcile must be true or false")
        fail_th = _parse_int_field(self.usb_fail_threshold, 4, "usb_watchdog.usb_fail_threshold")
        if not (1 <= fail_th <= 20):
            raise ValueError("usb_watchdog.usb_fail_threshold must be between 1 and 20")
        self.usb_fail_threshold = fail_th
        cd = _parse_int_field(self.cooldown_sec, 300, "usb_watchdog.cooldown_sec")
        if not (10 <= cd <= 86400):
            raise ValueError("usb_watchdog.cooldown_sec must be between 10 and 86400")
        self.cooldown_sec = cd
        mrh = _parse_int_field(self.max_resets_per_hour, 3, "usb_watchdog.max_resets_per_hour")
        if not (1 <= mrh <= 20):
            raise ValueError("usb_watchdog.max_resets_per_hour must be between 1 and 20")
        self.max_resets_per_hour = mrh
        poll = _parse_int_field(self.poll_interval_sec, 15, "usb_watchdog.poll_interval_sec")
        if not (5 <= poll <= 300):
            raise ValueError("usb_watchdog.poll_interval_sec must be between 5 and 300")
        self.poll_interval_sec = poll
        if not isinstance(self.socket_path, str):
            raise ValueError("usb_watchdog.socket_path must be a string")
        sp = self.socket_path.strip() or DEFAULT_USB_RECOVER_SOCKET
        if not sp.startswith("/") or ".." in sp.split("/") or any(c in sp for c in "\x00\n\r"):
            raise ValueError(f"usb_watchdog.socket_path must be a clean absolute path: {sp!r}")
        self.socket_path = sp

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "UsbWatchdogConfig":
        if not isinstance(data, dict):
            return cls()

        def _b(key: str, default: bool) -> bool:
            val = data.get(key, default)
            if not isinstance(val, bool):
                raise ValueError(f"usb_watchdog.{key} must be true or false")
            return val

        raw_sp = data.get("socket_path", DEFAULT_USB_RECOVER_SOCKET)
        if raw_sp is not None and not isinstance(raw_sp, str):
            raise ValueError("usb_watchdog.socket_path must be a string")
        return cls(
            enabled=_b("enabled", False),
            usb_fail_threshold=_parse_int_field(data.get("usb_fail_threshold"), 4, "usb_watchdog.usb_fail_threshold"),
            cooldown_sec=_parse_int_field(data.get("cooldown_sec"), 300, "usb_watchdog.cooldown_sec"),
            max_resets_per_hour=_parse_int_field(data.get("max_resets_per_hour"), 3, "usb_watchdog.max_resets_per_hour"),
            allow_uhubctl=_b("allow_uhubctl", False),
            socket_path=(raw_sp or DEFAULT_USB_RECOVER_SOCKET).strip(),
            poll_interval_sec=_parse_int_field(data.get("poll_interval_sec"), 15, "usb_watchdog.poll_interval_sec"),
            dual_plane_wifi_reconcile=_b("dual_plane_wifi_reconcile", True),
        )


VALID_ALERT_SEVERITIES: tuple[str, ...] = ("info", "warning", "critical")


@dataclass
class AlertsConfig:
    """Opt-in zero-dependency Master alerting channels & dead-man's switch heartbeat."""

    enabled: bool = False
    min_severity: str = "warning"  # "info" | "warning" | "critical"
    cooldown_sec: int = 300
    ntfy_url: str = ""
    ntfy_token: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    discord_webhook_url: str = ""
    webhook_url: str = ""
    webhook_hmac_secret: str = ""
    deadman_ping_url: str = ""
    deadman_interval_sec: int = 300

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("alerts.enabled must be true or false")
        sev = str(self.min_severity or "warning").strip().lower()
        if sev not in VALID_ALERT_SEVERITIES:
            raise ValueError(f"alerts.min_severity must be one of {', '.join(VALID_ALERT_SEVERITIES)}")
        self.min_severity = sev
        cd = _parse_int_field(self.cooldown_sec, 300, "alerts.cooldown_sec")
        if not (0 <= cd <= 86400):
            raise ValueError("alerts.cooldown_sec must be between 0 and 86400")
        self.cooldown_sec = cd
        dm_iv = _parse_int_field(self.deadman_interval_sec, 300, "alerts.deadman_interval_sec")
        if not (30 <= dm_iv <= 86400):
            raise ValueError("alerts.deadman_interval_sec must be between 30 and 86400")
        self.deadman_interval_sec = dm_iv
        for fname in (
            "ntfy_url",
            "ntfy_token",
            "telegram_bot_token",
            "telegram_chat_id",
            "discord_webhook_url",
            "webhook_url",
            "webhook_hmac_secret",
            "deadman_ping_url",
        ):
            val = getattr(self, fname)
            if not isinstance(val, str):
                raise ValueError(f"alerts.{fname} must be a string")
            if any(c in val for c in ("\x00", "\n", "\r")):
                raise ValueError(f"alerts.{fname} contains disallowed control characters")
            setattr(self, fname, val.strip())
        if self.telegram_bot_token and not re.fullmatch(r"[0-9]{5,16}:[A-Za-z0-9_-]{8,128}", self.telegram_bot_token):
            raise ValueError(
                "alerts.telegram_bot_token must match '<digits>:<token>' with alphanumeric/_/- characters only"
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AlertsConfig":
        if not isinstance(data, dict):
            return cls()
        en = data.get("enabled", False)
        if not isinstance(en, bool):
            raise ValueError("alerts.enabled must be true or false")

        def _s(key: str) -> str:
            v = data.get(key, "")
            if v is not None and not isinstance(v, str):
                raise ValueError(f"alerts.{key} must be a string")
            return str(v or "").strip()

        return cls(
            enabled=en,
            min_severity=_s("min_severity") or "warning",
            cooldown_sec=_parse_int_field(data.get("cooldown_sec"), 300, "alerts.cooldown_sec"),
            ntfy_url=_s("ntfy_url"),
            ntfy_token=_s("ntfy_token"),
            telegram_bot_token=_s("telegram_bot_token"),
            telegram_chat_id=_s("telegram_chat_id"),
            discord_webhook_url=_s("discord_webhook_url"),
            webhook_url=_s("webhook_url"),
            webhook_hmac_secret=_s("webhook_hmac_secret"),
            deadman_ping_url=_s("deadman_ping_url"),
            deadman_interval_sec=_parse_int_field(data.get("deadman_interval_sec"), 300, "alerts.deadman_interval_sec"),
        )


@dataclass
class ClusterConfig:
    """Top-level PhoneCluster configuration."""

    cluster_name: str
    auth_token: str
    nodes: list[NodeConfig]
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    gateway: GatewayConfig = field(default_factory=GatewayConfig)
    network: NetworkHardeningConfig = field(default_factory=NetworkHardeningConfig)
    default_job_timeout_sec: int = 600
    health_timeout_sec: float = 3.0
    dashboard_port: int = 8080
    dashboard_require_auth: bool = False
    custom_services: dict[str, str] = field(default_factory=dict)
    transport: TransportConfig = field(default_factory=TransportConfig)
    ingress_routes: list[IngressRouteConfig] = field(default_factory=list)
    # Master-only key that app credentials are derived from (see phonecluster/appsecrets.py).
    # Generated on the first deploy that needs it; never copied to workers by `pc sync`.
    app_secret_key: str = ""
    auto_update: AutoUpdateConfig = field(default_factory=AutoUpdateConfig)
    usb_watchdog: UsbWatchdogConfig = field(default_factory=UsbWatchdogConfig)
    alerts: AlertsConfig = field(default_factory=AlertsConfig)
    ups_guard: dict[str, Any] = field(default_factory=dict)
    charge_loop: dict[str, Any] = field(default_factory=dict)
    wan_failover: dict[str, Any] = field(default_factory=dict)
    power_monitor: dict[str, Any] = field(default_factory=dict)
    hostname_https_port: int = 9443
    cluster_domain: str = "home.arpa"
    hostname_routes: list[dict[str, Any]] = field(default_factory=list)
    standby: dict[str, Any] = field(default_factory=dict)
    cron_enabled: bool = False
    backups: dict[str, Any] = field(default_factory=dict)  # Scheduled app backups (see app_backups.py)
    failover: dict[str, Any] = field(default_factory=dict)  # Automatic app failover (see failover.py)
    # Goes up when a Master is restored from a copy. Phones refuse a Master with a lower term (see master_recovery.py).
    master_term: int = 0
    _source: tuple[Path, str] | None = field(default=None, init=False, repr=False, compare=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ClusterConfig":
        if not isinstance(data, dict):
            raise ValueError("Configuration root must be a JSON object.")
        raw_nodes = data.get("nodes", [])
        if not isinstance(raw_nodes, list) or not raw_nodes or not all(isinstance(item, dict) for item in raw_nodes):
            raise ValueError("Configuration must contain a non-empty 'nodes' list of node objects.")
        nodes = [NodeConfig.from_dict(item) for item in raw_nodes]
        seen_ids: set[str] = set()
        for node in nodes:
            if node.id in seen_ids:
                raise ValueError(f"Duplicate node id '{node.id}' in configuration.")
            seen_ids.add(node.id)
        raw_token = data.get("auth_token")
        if raw_token is not None and not isinstance(raw_token, str):
            raise ValueError("Configuration 'auth_token' must be a string.")
        token = _validate_auth_token(raw_token or "", "auth_token", allow_empty=False)
        raw_safety = data.get("safety")
        safety = SafetyConfig.from_dict(raw_safety if isinstance(raw_safety, dict) else {})
        gateway = GatewayConfig.from_dict(data.get("gateway"))
        network = NetworkHardeningConfig.from_dict(data.get("network"))
        transport = TransportConfig.from_dict(data.get("transport"))
        auto_update = AutoUpdateConfig.from_dict(data.get("auto_update"))
        usb_watchdog = UsbWatchdogConfig.from_dict(data.get("usb_watchdog"))
        alerts = AlertsConfig.from_dict(data.get("alerts"))
        raw_ingress = data.get("ingress_routes")
        ingress_routes: list[IngressRouteConfig] = []
        if isinstance(raw_ingress, list):
            seen_keys: set[tuple[str, int]] = set()
            for item in raw_ingress[:64]:
                route = IngressRouteConfig.from_dict(item)
                key = (route.proto, route.listen_port)
                if key not in seen_keys:
                    seen_keys.add(key)
                    ingress_routes.append(route)
        raw_svcs = data.get("custom_services") or {}
        custom_services: dict[str, str] = {}
        if isinstance(raw_svcs, dict):
            for k, v in raw_svcs.items():
                if k is None or v is None:
                    continue
                k_clean = re.sub(r"[\x00-\x1f\x7f]", "", str(k)).strip()
                v_clean = re.sub(r"[\x00-\x1f\x7f]", "", str(v)).strip()
                if k_clean and v_clean:
                    custom_services[k_clean] = v_clean
        default_timeout = _parse_int_field(data.get("default_job_timeout_sec"), 600, "default_job_timeout_sec")
        health_timeout = _parse_float_field(data.get("health_timeout_sec"), 3.0, "health_timeout_sec")
        dash_port = _parse_int_field(data.get("dashboard_port"), 8080, "dashboard_port")
        if default_timeout <= 0:
            raise ValueError("default_job_timeout_sec must be > 0")
        if health_timeout <= 0:
            raise ValueError("health_timeout_sec must be a finite number > 0")
        if not (0 <= dash_port <= 65535):
            raise ValueError("dashboard_port must be between 0 and 65535")
        hostname_https_port = _parse_int_field(data.get("hostname_https_port"), 9443, "hostname_https_port")
        if hostname_https_port != 0 and (not (1024 <= hostname_https_port <= 65535) or hostname_https_port == 8443):
            raise ValueError("hostname_https_port must be 0 or an unprivileged port 1024..65535 (excluding 8443)")
        raw_domain = str(data.get("cluster_domain") or "home.arpa").strip().lower().rstrip(".")
        if not raw_domain or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,126}[a-z0-9])?", raw_domain):
            raise ValueError(f"Invalid cluster_domain: {raw_domain!r}")
        raw_hroutes = data.get("hostname_routes")
        hostname_routes: list[dict[str, Any]] = []
        if isinstance(raw_hroutes, list):
            for item in raw_hroutes[:64]:
                if isinstance(item, dict):
                    hostname_routes.append(dict(item))
        return cls(
            cluster_name=str(data.get("cluster_name") or "phonecluster"),
            auth_token=token,
            nodes=nodes,
            safety=safety,
            gateway=gateway,
            network=network,
            default_job_timeout_sec=default_timeout,
            health_timeout_sec=health_timeout,
            dashboard_port=dash_port,
            dashboard_require_auth=bool(data.get("dashboard_require_auth", False)),
            custom_services=custom_services,
            transport=transport,
            ingress_routes=ingress_routes,
            app_secret_key=validate_app_secret_key(data.get("app_secret_key")),
            auto_update=auto_update,
            usb_watchdog=usb_watchdog,
            alerts=alerts,
            ups_guard=dict(data.get("ups_guard")) if isinstance(data.get("ups_guard"), dict) else {},
            charge_loop=dict(data.get("charge_loop")) if isinstance(data.get("charge_loop"), dict) else {},
            wan_failover=dict(data.get("wan_failover")) if isinstance(data.get("wan_failover"), dict) else {},
            power_monitor=dict(data.get("power_monitor")) if isinstance(data.get("power_monitor"), dict) else {},
            hostname_https_port=hostname_https_port,
            cluster_domain=raw_domain,
            hostname_routes=hostname_routes,
            standby=dict(data.get("standby")) if isinstance(data.get("standby"), dict) else {},
            cron_enabled=bool(data.get("cron_enabled", False)),
            backups=dict(data.get("backups")) if isinstance(data.get("backups"), dict) else {},
            failover=dict(data.get("failover")) if isinstance(data.get("failover"), dict) else {},
            master_term=max(0, _parse_int_field(data.get("master_term"), 0, "master_term")),
        )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        del data["_source"]
        return data

    def token_for_node(self, node: NodeConfig) -> str:
        """Return the least-privilege per-node token if set, else the cluster token."""
        return node.auth_token or self.auth_token

    def get_node(self, node_id: str) -> NodeConfig:
        for node in self.nodes:
            if node.id == node_id:
                return node
        raise KeyError(f"Unknown node id: {node_id}")

    def workers_needing_tokens(self) -> list[NodeConfig]:
        """Find workers whose credential is missing or also grants access to another node."""
        counts = Counter(n.auth_token for n in self.nodes)
        return [
            n for n in self.nodes
            if n.role == "worker"
            and (not n.auth_token or n.auth_token == self.auth_token or counts[n.auth_token] > 1)
        ]


def resolve_config_path(path: str | Path | None = None) -> Path:
    """Resolve the config file path from explicit arg, env var, or default."""
    if path:
        return Path(path)
    env_path = os.environ.get("PHONECLUSTER_CONFIG")
    if env_path:
        return Path(env_path)
    return DEFAULT_CONFIG_PATH


class ConfigConflictError(OSError):
    """Another writer changed the config after the caller read it."""


def _canonical_config_path(path: Path) -> Path:
    """Resolve parent directory without following a symlink on the target config filename itself."""
    expanded = path.expanduser()
    if not expanded.name or expanded.name in {".", ".."}:
        raise ValueError(f"Invalid config file path: {path}")
    parent = expanded.parent.resolve()
    candidate = parent / expanded.name
    if candidate.is_symlink():
        raise ValueError(f"Refusing to read or overwrite symlink config path: {candidate}")
    return candidate


def config_revision(path: Path) -> str:
    """Read the revision for an intentional replacement, including an absent file."""
    target = _canonical_config_path(path)
    try:
        return hashlib.sha256(target.read_bytes()).hexdigest()
    except FileNotFoundError:
        return ""


def load_config(path: str | Path | None = None) -> ClusterConfig:
    """Load and validate a ClusterConfig from JSON."""
    cfg_path = resolve_config_path(path)
    target = _canonical_config_path(cfg_path)
    try:
        raw = target.read_bytes()
    except FileNotFoundError:
        raise FileNotFoundError(
            f"Cluster config not found at '{target}'. "
            f"Run `python3 phonecluster_cli.py init-config --output {target}` first."
        ) from None
    config = ClusterConfig.from_dict(json.loads(raw.decode("utf-8")))
    config._source = (target, hashlib.sha256(raw).hexdigest())
    return config


def create_default_config(
    cluster_name: str = "redmi-cluster",
    master_host: str = "192.168.1.201",
    worker_hosts: list[str] | None = None,
    ssh_user: str = "",
    ssh_port: int = DEFAULT_SSH_PORT,
    master_has_battery: bool | None = None,
) -> ClusterConfig:
    """Generate a validated default cluster config with a fresh secret token."""
    clean_master = validate_host(master_host)
    clean_user = validate_ssh_user(ssh_user)
    clean_ssh_port = _parse_int_field(ssh_port, DEFAULT_SSH_PORT, "ssh_port")
    if not (1 <= clean_ssh_port <= 65535):
        raise ValueError(f"ssh_port must be between 1 and 65535 (got {ssh_port})")
    if master_has_battery is None:
        from .telemetry import detect_has_battery, detect_os_environment, is_ubuntu_touch_os

        local_os = detect_os_environment()
        if local_os != "termux" and not is_ubuntu_touch_os(local_os):
            master_has_battery = detect_has_battery()
        else:
            master_has_battery = True
    master_thermal_override = dict(SBC_DEFAULT_THERMAL_OVERRIDE) if master_has_battery is False else {}
    raw_workers = worker_hosts if worker_hosts is not None else [
        "192.168.1.202",
        "192.168.1.203",
    ]
    workers: list[str] = []
    for w in raw_workers:
        if w is None:
            continue
        if not isinstance(w, str):
            raise ValueError(f"Worker host must be a string (got {type(w).__name__})")
        if w.strip():
            workers.append(validate_host(w))
    nodes: list[NodeConfig] = [
        NodeConfig(
            id="node0",
            host=clean_master,
            role="master",
            ssh_port=clean_ssh_port,
            ssh_user=clean_user,
            max_concurrency=2,
            weight=1.2,
            tags=["master", "ufs", "5g"],
            notes="Master phone (highest RAM + UFS storage, e.g., Redmi Note 9T / 9 5G)",
            thermal_override=master_thermal_override,
        )
    ]
    for idx, host in enumerate(workers, start=1):
        nodes.append(
            NodeConfig(
                id=f"node{idx}",
                host=host,
                role="worker",
                auth_token=generate_auth_token(),
                ssh_port=clean_ssh_port,
                ssh_user=clean_user,
                max_concurrency=2,
                weight=1.0,
                tags=["worker"],
                notes=f"Worker phone {idx}",
            )
        )
    return ClusterConfig(
        cluster_name=str(cluster_name or "phonecluster").strip() or "phonecluster",
        auth_token=generate_auth_token(),
        nodes=nodes,
        safety=SafetyConfig(),
        ups_guard={"enabled": True},
    )


def generate_auth_token() -> str:
    """Return a cryptographically strong URL-safe cluster bearer token."""
    return secrets.token_urlsafe(32)


def save_config(config: ClusterConfig, path: str | Path, *, expected_revision: str | None = None) -> Path:
    """Save if the file still matches the version read, or is absent for a new config."""
    out = _canonical_config_path(Path(path))
    if expected_revision is None:
        expected_revision = config._source[1] if config._source and config._source[0] == out else ""
    payload = (json.dumps(config.to_dict(), indent=2, allow_nan=False) + "\n").encode("utf-8")
    revision = replace_config_file(out, payload, expected_revision)
    config._source = (out, revision)
    return Path(path)


@contextlib.contextmanager
def exclusive_file_lock(lock_path: Path) -> Iterator[BinaryIO]:
    """Lock a private, regular file for the lifetime of the returned stream."""
    lock_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    lock_fd = os.open(lock_path, lock_flags, 0o600)
    try:
        st = os.fstat(lock_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular lockfile: {lock_path}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise PermissionError(f"Lockfile owned by unexpected UID: {lock_path}")
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(lock_fd, 0o600)
            except OSError:
                pass
    except BaseException:
        os.close(lock_fd)
        raise
    with os.fdopen(lock_fd, "r+b") as lock:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        yield lock


def replace_config_file(out: Path, payload: bytes, expected_revision: str) -> str:
    """Compare and atomically replace validated JSON, retaining the bytes sent by a sync."""
    out = _canonical_config_path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # Lock a stable sibling without following symlinks. Locking the config inode itself loses the lock on replace.
    lock_path = out.with_name(f".{out.name}.lock")
    with exclusive_file_lock(lock_path):
        if out.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink config path: {out}")
        if config_revision(out) != expected_revision:
            raise ConfigConflictError(f"Config '{out}' changed on disk. Reload the config and retry.")
        _write_config(out, payload)
    return hashlib.sha256(payload).hexdigest()


def _write_config(out: Path, payload: bytes) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=f".{out.name}.", suffix=".tmp", dir=str(out.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(fh.fileno(), 0o600)
                except OSError:
                    pass
            fh.write(payload)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, out)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


# Two writes inside one tick of the filesystem's clock can leave the same times behind. A file is only
# taken as unchanged from its metadata once it has been left alone for this long.
CONFIG_SETTLE_SEC = 2.0


class ConfigAutoReloader:
    """Track `(mtime_ns, size, sha256_revision)` of `cluster.json` and hot-reload changes safely."""

    def __init__(
        self,
        controller: Any,
        config_path: str | Path | None,
        on_reload: Callable[[ClusterConfig], None] | None = None,
        prepare: Callable[[ClusterConfig], None] | None = None,
    ) -> None:
        self.controller = controller
        self.config_path: Path | None = Path(config_path) if config_path is not None else None
        self.on_reload = on_reload
        # Runs on the new config before it replaces the live one (e.g. to keep `--require-auth` on).
        self.prepare = prepare
        self._lock = threading.Lock()
        self._last_sig: tuple[int, int, str] | None = self._read_signature()
        # Metadata of the file whose content is known to be `_last_sig`, or None to read it again.
        self._settled_stat: tuple[int, ...] | None = None
        self._stat_path = os.path.expanduser(str(config_path or ""))

    def _file_stat(self) -> tuple[int, ...] | None:
        """Identity, size and times of the config file, in one system call. None if it needs a closer look."""
        try:
            st = os.lstat(self._stat_path)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    def _remember_unchanged(self, seen: tuple[int, ...] | None) -> None:
        """Skip reading the file next time if it still has the metadata `seen` had before the last read."""
        settled = seen is not None and time.time() - max(seen[3], seen[4]) / 1e9 >= CONFIG_SETTLE_SEC
        self._settled_stat = seen if settled else None

    def _read_signature(self) -> tuple[int, int, str] | None:
        if self.config_path is None:
            return None
        try:
            target = _canonical_config_path(self.config_path)
            st = target.stat()
            rev = hashlib.sha256(target.read_bytes()).hexdigest()
            return (int(st.st_mtime_ns), int(st.st_size), rev)
        except (OSError, ValueError):
            return None

    @property
    def last_signature(self) -> tuple[int, int, str] | None:
        with self._lock:
            return self._last_sig

    def _apply_to_controller(self, new_cfg: ClusterConfig) -> None:
        self.controller.config = new_cfg
        headers = getattr(self.controller, "headers", None)
        if isinstance(headers, dict):
            self.controller.headers = {**headers, "Authorization": f"Bearer {new_cfg.auth_token}"}

    def check_and_reload(self) -> bool:
        """Reload `config_path` via `load_config()` under `controller.config_lock` if changed on disk."""
        if self.config_path is None:
            return False
        reloaded_cfg: ClusterConfig | None = None
        with self._lock:
            # Asked on every dashboard request, so an unchanged file must not be read and hashed each time.
            seen = self._file_stat()
            if seen is not None and seen == self._settled_stat:
                return False
            self._settled_stat = None
            sig = self._read_signature()
            if sig is None:
                return False
            if self._last_sig is not None:
                if sig == self._last_sig:
                    self._remember_unchanged(seen)
                    return False
                if sig[2] == self._last_sig[2]:
                    # Only metadata changed (identical SHA-256 content) — update signature without reload
                    self._last_sig = sig
                    self._remember_unchanged(seen)
                    return False
            try:
                new_cfg = load_config(self.config_path)
            except (OSError, ValueError, TypeError, KeyError):
                # Swallow transient partial-write or invalid JSON errors without crashing
                return False
            if self.prepare is not None:
                self.prepare(new_cfg)
            loaded_rev = new_cfg._source[1] if new_cfg._source else sig[2]
            try:
                target = _canonical_config_path(self.config_path)
                st_after = target.stat()
                new_sig = (int(st_after.st_mtime_ns), int(st_after.st_size), loaded_rev)
            except (OSError, ValueError):
                new_sig = (sig[0], sig[1], loaded_rev)

            cfg_lock = getattr(self.controller, "config_lock", None)
            if cfg_lock is not None:
                with cfg_lock:
                    self._apply_to_controller(new_cfg)
            else:
                self._apply_to_controller(new_cfg)
            self._last_sig = new_sig
            reloaded_cfg = new_cfg

        if reloaded_cfg is not None and self.on_reload is not None:
            try:
                self.on_reload(reloaded_cfg)
            except Exception:
                pass
        return reloaded_cfg is not None
