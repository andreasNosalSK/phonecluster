"""Zero-config UDP LAN discovery so phones find each other automatically on Wi-Fi.

Security model:
- Discovery packets announce ONLY non-sensitive presence metadata (node_id, role,
  ports, OS, CPU cores, RAM).
- Secrets (`auth_token`) are NEVER broadcast over UDP. Command execution still
  requires the shared Bearer token distributed over SSH or config/cluster.json.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import selectors
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any

from .config import normalize_host, validate_ssh_user
from .telemetry import detect_os_environment, read_memory_info

LOG = logging.getLogger("phonecluster.discovery")

DISCOVERY_PORT = 8766
PROBE_TYPE = "phonecluster_discover_v1"
REPLY_TYPE = "phonecluster_announce_v1"
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_DISCOVERED_NODES = 128

_SIOCGIFADDR = 0x8915


def _detect_ipv4_via_sys_net() -> str | None:
    """Linux zero-dependency fallback using `SIOCGIFADDR` for air-gapped LANs without a default route."""
    try:
        import fcntl
    except ImportError:
        return None
    net_dir = Path("/sys/class/net")
    if not os.path.exists(net_dir):  # Path.exists raises where Android denies /sys (before Python 3.14)
        return None
    try:
        ifaces = sorted(p.name for p in net_dir.iterdir() if p.is_dir())
    except OSError:
        return None

    def _iface_priority(name: str) -> tuple[int, str]:
        if name.startswith(("wlan", "wl", "eth", "en")):
            return (0, name)
        if name.startswith(("tailscale", "wg", "usb", "rndis")):
            return (1, name)
        if name.startswith(("docker", "br-", "veth", "virbr", "cni", "flannel")):
            return (3, name)
        return (2, name)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for name in sorted(ifaces, key=_iface_priority):
            if name == "lo" or name.startswith("dummy"):
                continue
            try:
                oper = (net_dir / name / "operstate").read_text(encoding="utf-8", errors="ignore").strip().lower()
                if oper == "down":
                    continue
            except OSError:
                pass
            try:
                req = struct.pack("256s", name[:15].encode("utf-8"))
                res = fcntl.ioctl(sock.fileno(), _SIOCGIFADDR, req)
                ip = socket.inet_ntoa(res[20:24])
                if ip and not ip.startswith(("127.", "169.254.", "0.")):
                    return ip
            except OSError:
                continue
    finally:
        sock.close()
    return None


def detect_local_ip() -> str:
    """Best-effort detection of this device's LAN IPv4 address (works even on air-gapped LANs)."""
    for probe_ip in ("192.0.2.1", "192.168.0.1", "10.0.0.1", "172.16.0.1"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((probe_ip, 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith(("127.", "169.254.", "0.")):
                return ip
        except OSError:
            pass
        finally:
            sock.close()
    iface_ip = _detect_ipv4_via_sys_net()
    if iface_ip:
        return iface_ip
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith(("127.", "169.254.")):
            return ip
    except OSError:
        pass
    return "127.0.0.1"


_SIOCGIFBRDADDR = 0x8919


def _detect_interface_broadcasts() -> list[str]:
    """Enumerate exact IPv4 broadcast addresses across all UP non-container NICs (handles /16-/23 & multi-NIC)."""
    try:
        import fcntl
    except ImportError:
        return []
    net_dir = Path("/sys/class/net")
    if not os.path.isdir(net_dir):
        return []
    try:
        ifaces = sorted(p.name for p in net_dir.iterdir())
    except OSError:
        return []
    out: list[str] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for name in ifaces:
            if name == "lo" or name.startswith(("dummy", "docker", "br-", "veth", "virbr", "cni", "flannel")):
                continue
            try:
                oper = (net_dir / name / "operstate").read_text(encoding="utf-8", errors="ignore").strip().lower()
                if oper == "down":
                    continue
            except OSError:
                pass
            try:
                req = struct.pack("256s", name[:15].encode("utf-8"))
                res = fcntl.ioctl(sock.fileno(), _SIOCGIFBRDADDR, req)
                bcast = socket.inet_ntoa(res[20:24])
                if bcast and not bcast.startswith(("0.", "127.")) and bcast not in out:
                    out.append(bcast)
            except OSError:
                continue
    finally:
        sock.close()
    return out


def _candidate_broadcast_addresses(local_ip: str) -> list[str]:
    """Return broadcast targets across all UP NICs, /24 fallback, and 255.255.255.255."""
    targets: list[str] = []
    for bcast in _detect_interface_broadcasts():
        if bcast not in targets:
            targets.append(bcast)
    parts = local_ip.split(".")
    if len(parts) == 4 and not local_ip.startswith(("127.", "0.")):
        subnet_bcast = f"{parts[0]}.{parts[1]}.{parts[2]}.255"
        if subnet_bcast not in targets:
            targets.append(subnet_bcast)
    if "255.255.255.255" not in targets:
        targets.append("255.255.255.255")
    return targets


class DiscoveryResponder(threading.Thread):
    """Lightweight UDP daemon running on each phone to answer LAN discovery probes."""

    def __init__(
        self,
        node_id: str,
        role: str,
        worker_port: int,
        ssh_port: int = 8022,
        ssh_user: str = "",
        listen_host: str = "0.0.0.0",
        discovery_port: int = DISCOVERY_PORT,
    ) -> None:
        super().__init__(name="lan-discovery", daemon=True)
        self.node_id = node_id
        self.role = role
        self.worker_port = worker_port
        self.ssh_port = ssh_port
        self.ssh_user = ssh_user or _current_user()
        self.listen_host = listen_host
        self.discovery_port = discovery_port
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self.bound_port: int = discovery_port

    def _build_reply(self) -> bytes:
        mem = read_memory_info()
        payload = {
            "type": REPLY_TYPE,
            "node_id": self.node_id,
            "role": self.role,
            "hostname": socket.gethostname(),
            "worker_port": self.worker_port,
            "ssh_port": self.ssh_port,
            "ssh_user": self.ssh_user,
            "os_env": detect_os_environment(),
            "cpu_cores": os.cpu_count() or 1,
            "mem_total_mb": mem["total_mb"],
            "timestamp": int(time.time()),
        }
        return json.dumps(payload).encode("utf-8")

    def bind(self) -> bool:
        """Bind the UDP socket before starting the thread."""
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        # On Linux/Android, binding a unicast LAN IP drops IPv4 broadcasts; bind 0.0.0.0 unless loopback.
        lh = normalize_host(self.listen_host)
        if lh and ":" not in lh and lh.startswith("127."):
            bind_addr = lh
        elif lh and (lh.lower().rstrip(".") == "localhost" or lh == "::1"):
            bind_addr = "127.0.0.1"
        else:
            bind_addr = "0.0.0.0"
        try:
            sock.bind((bind_addr, self.discovery_port))
            sock.settimeout(0.5)
            self._sock = sock
            self.bound_port = sock.getsockname()[1]
            return True
        except OSError as exc:
            LOG.warning(
                "LAN discovery listener could not bind UDP port %d: %s",
                self.discovery_port,
                exc,
            )
            sock.close()
            return False

    def stop(self) -> None:
        self._stop_event.set()
        if not self.is_alive() and self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def run(self) -> None:
        if self._sock is None and not self.bind():
            return
        sock = self._sock
        assert sock is not None
        LOG.info("LAN discovery responder listening on UDP %s:%d", self.listen_host, self.bound_port)
        win_start = time.monotonic()
        replies = 0
        per_ip_replies: dict[str, int] = {}
        try:
            while not self._stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if self._stop_event.is_set():
                    break
                if not addr or addr[1] <= 0:
                    continue
                now_m = time.monotonic()
                if now_m - win_start >= 1.0:
                    win_start = now_m
                    replies = 0
                    per_ip_replies.clear()
                src_ip = str(addr[0])
                if replies >= 40 or per_ip_replies.get(src_ip, 0) >= 6:
                    continue
                try:
                    msg = json.loads(data.decode("utf-8"), parse_constant=lambda _c: None)
                except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
                    continue
                if isinstance(msg, dict) and msg.get("type") == PROBE_TYPE:
                    try:
                        sock.sendto(self._build_reply(), addr)
                        replies += 1
                        if len(per_ip_replies) < 256 or src_ip in per_ip_replies:
                            per_ip_replies[src_ip] = per_ip_replies.get(src_ip, 0) + 1
                    except OSError:
                        pass
        finally:
            self._stop_event.set()
            try:
                sock.close()
            except OSError:
                pass
            if self._sock is sock:
                self._sock = None


def _parse_udp_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        if isinstance(val, float) and (not math.isfinite(val) or not val.is_integer()):
            return None
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return None


def discover_lan_nodes(
    timeout_sec: float = 2.0,
    discovery_port: int = DISCOVERY_PORT,
    targets: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Broadcast a discovery probe on Wi-Fi/LAN and return discovered phones."""
    if isinstance(discovery_port, bool) or not (1 <= int(discovery_port) <= 65535):
        raise ValueError(f"discovery_port must be between 1 and 65535 (got {discovery_port})")
    discovery_port = int(discovery_port)
    probe = json.dumps({"type": PROBE_TYPE, "ts": int(time.time())}).encode("utf-8")
    local_ip = detect_local_ip()
    dests = targets if targets is not None else _candidate_broadcast_addresses(local_ip)

    def _open_probe_sock() -> socket.socket:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.setblocking(False)
            return s
        except OSError:
            s.close()
            raise

    socks: list[socket.socket] = []
    sel = selectors.DefaultSelector()
    found: dict[tuple[str, int], dict[str, Any]] = {}
    per_ip_count: dict[str, int] = {}
    try:
        def _add_and_probe() -> None:
            s = _open_probe_sock()
            socks.append(s)
            sel.register(s, selectors.EVENT_READ)
            for dest in dests:
                try:
                    s.sendto(probe, (dest, discovery_port))
                except (OSError, OverflowError) as exc:
                    LOG.debug("Broadcast to %s:%d failed: %s", dest, discovery_port, exc)

        # Probe across multiple ephemeral source ports to defeat SO_REUSEPORT pinning
        for _ in range(4):
            try:
                _add_and_probe()
            except OSError:
                if not socks:
                    raise
                break

        started = time.monotonic()
        deadline = started + max(0.2, timeout_sec)
        resent = False
        while time.monotonic() < deadline:
            if not resent and timeout_sec >= 0.8 and (time.monotonic() - started) >= (timeout_sec * 0.45):
                for _ in range(2):
                    try:
                        _add_and_probe()
                    except OSError:
                        break
                resent = True
            rem_t = max(0.02, min(0.25, deadline - time.monotonic()))
            try:
                events = sel.select(timeout=rem_t)
            except (OSError, ValueError):
                break
            for key, _mask in events:
                rs: socket.socket = key.fileobj  # type: ignore[assignment]
                try:
                    data, addr = rs.recvfrom(4096)
                except OSError:
                    continue
                try:
                    msg = json.loads(data.decode("utf-8"), parse_constant=lambda _c: None)
                except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
                    continue
                if not isinstance(msg, dict) or msg.get("type") != REPLY_TYPE:
                    continue
                worker_port = _parse_udp_int(msg.get("worker_port", 8765))
                ssh_port = _parse_udp_int(msg.get("ssh_port", 8022))
                raw_cores = _parse_udp_int(msg.get("cpu_cores", 1))
                raw_mem = _parse_udp_int(msg.get("mem_total_mb", 0))
                if None in (worker_port, ssh_port, raw_cores, raw_mem):
                    continue
                assert worker_port is not None and ssh_port is not None and raw_cores is not None and raw_mem is not None
                if not (1 <= worker_port <= 65535 and 1 <= ssh_port <= 65535):
                    continue
                cpu_cores = max(1, min(1024, raw_cores))
                mem_total_mb = max(0, min(16 * 1024 * 1024, raw_mem))
                host_ip = str(addr[0])
                key_pair = (host_ip, worker_port)
                if key_pair not in found and len(found) < _MAX_DISCOVERED_NODES and per_ip_count.get(host_ip, 0) < 8:
                    per_ip_count[host_ip] = per_ip_count.get(host_ip, 0) + 1
                    role_raw = _CTRL_RE.sub("", str(msg.get("role") or "worker")).strip().lower()
                    raw_ssh_u = _CTRL_RE.sub("", str(msg.get("ssh_user") or "")).strip()[:64]
                    try:
                        safe_ssh_u = validate_ssh_user(raw_ssh_u)
                    except ValueError:
                        safe_ssh_u = ""
                    found[key_pair] = {
                        "host": host_ip,
                        "node_id": _CTRL_RE.sub("", str(msg.get("node_id") or "")).strip()[:40],
                        "role": role_raw if role_raw in {"master", "worker"} else "worker",
                        "hostname": _CTRL_RE.sub("", str(msg.get("hostname") or "")).strip()[:64],
                        "worker_port": worker_port,
                        "ssh_port": ssh_port,
                        "ssh_user": safe_ssh_u,
                        "os_env": _CTRL_RE.sub("", str(msg.get("os_env") or "unknown")).strip()[:32] or "unknown",
                        "cpu_cores": cpu_cores,
                        "mem_total_mb": mem_total_mb,
                    }
    finally:
        sel.close()
        for s in socks:
            try:
                s.close()
            except OSError:
                pass

    return sorted(found.values(), key=lambda x: (x["host"], x["worker_port"]))


def _current_user() -> str:
    env_u = os.environ.get("USER") or os.environ.get("LOGNAME") or ""
    if env_u:
        return env_u
    try:
        return os.getlogin()
    except OSError:
        pass
    try:
        import pwd

        return pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError, AttributeError, OSError):
        return ""
