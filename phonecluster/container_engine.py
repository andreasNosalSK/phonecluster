"""Which container engine runs `tier3_docker` apps on this phone, and Podman for rooted Tier 2 phones.

Tier 3 phones (Ubuntu Touch, postmarketOS, Linux) run Docker. A rooted Tier 2 phone runs Debian in a
chroot; with Podman installed in that chroot (`scripts/10_tier2_podman_setup.sh`) it can run the same
container apps. The Master still places an app on a Tier 3 phone whenever one fits, and on a Tier 2
phone with Podman only when none does, and only for apps without a native Debian (`tier2_debian`)
version (`select_node_for_app`).

Podman on a phone depends on its kernel (namespaces, cgroups, veth/bridge, netfilter, ideally
OverlayFS), which many Android kernels leave out. So a phone only counts as ready after the setup
script has run a real test container on it: it writes `etc/phonecluster/podman-ready.json` inside the
chroot with the kernel release that passed. A kernel update clears readiness until the script runs
again. `kernel_container_report` explains what is missing, for `pc doctor` and the worker's health.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import gzip
import json
import os
import shlex
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DOCKER_SOCKET = "/var/run/docker.sock"
READY_MARKER_REL = "etc/phonecluster/podman-ready.json"

# Kernel options Podman needs, and what each is for (shown when one is missing).
REQUIRED_KERNEL_OPTIONS: dict[str, str] = {
    "CONFIG_NAMESPACES": "container namespaces",
    "CONFIG_PID_NS": "PID namespace (the app sees only its own processes)",
    "CONFIG_NET_NS": "network namespace (the app's own network)",
    "CONFIG_IPC_NS": "IPC namespace",
    "CONFIG_UTS_NS": "UTS namespace (own hostname)",
    "CONFIG_CGROUPS": "control groups",
    "CONFIG_MEMCG": "memory limits (the app's RAM cap)",
    "CONFIG_CGROUP_PIDS": "process limits (pids_limit)",
    "CONFIG_VETH": "virtual network cables for container networking",
    "CONFIG_BRIDGE": "the container network bridge",
    "CONFIG_NF_NAT": "port publishing (NAT)",
    "CONFIG_SECCOMP": "system-call filtering",
}
OPTIONAL_KERNEL_OPTIONS: dict[str, str] = {
    "CONFIG_OVERLAY_FS": "OverlayFS (without it images use several times more disk space)",
    "CONFIG_USER_NS": "user namespaces (only needed for rootless Podman)",
}

_CACHE_TTL_SEC = 300.0
_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def _read_kernel_config() -> tuple[dict[str, str], str]:
    """(options, source) from /proc/config.gz or /boot/config-<release>; ({}, "") when neither is readable."""
    release = os.uname().release if hasattr(os, "uname") else ""
    sources = [Path("/proc/config.gz"), Path(f"/boot/config-{release}")]
    for src in sources:
        try:
            if src.name.endswith(".gz"):
                with gzip.open(src, "rt", encoding="utf-8", errors="replace") as fh:
                    text = fh.read(4 * 1024 * 1024)
            else:
                text = src.read_text(encoding="utf-8", errors="replace")[: 4 * 1024 * 1024]
        except (OSError, EOFError, ValueError):
            continue
        opts: dict[str, str] = {}
        for line in text.splitlines():
            if line.startswith("CONFIG_") and "=" in line:
                key, _, val = line.partition("=")
                opts[key.strip()] = val.strip()
        return opts, str(src)
    return {}, ""


def _filesystems() -> set[str]:
    try:
        text = Path("/proc/filesystems").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    return {line.split()[-1] for line in text.splitlines() if line.strip()}


def kernel_container_report(*, config: dict[str, str] | None = None, source: str = "",
                            filesystems: set[str] | None = None) -> dict[str, Any]:
    """What this kernel offers containers: missing required/optional options and the storage driver."""
    if config is None:
        config, source = _read_kernel_config()
    fs = _filesystems() if filesystems is None else filesystems
    checked = bool(config)
    missing = [k for k in REQUIRED_KERNEL_OPTIONS if config.get(k) not in {"y", "m"}] if checked else []
    missing_optional = [k for k in OPTIONAL_KERNEL_OPTIONS if config.get(k) not in {"y", "m"}] if checked else []
    overlay = "overlay" in fs or (checked and config.get("CONFIG_OVERLAY_FS") in {"y", "m"})
    if "CONFIG_OVERLAY_FS" in missing_optional and "overlay" in fs:
        missing_optional.remove("CONFIG_OVERLAY_FS")
    return {
        "checked": checked,
        "source": source,
        "missing": missing,
        "missing_optional": missing_optional,
        "overlay": overlay,
        "storage_driver": "overlay" if overlay else "vfs",
        "likely_ok": checked and not missing,
    }


def describe_missing(report: dict[str, Any]) -> list[str]:
    """Human lines for the missing kernel options."""
    if not report.get("checked"):
        return ["the kernel configuration is not readable (/proc/config.gz); only the setup script's test container can tell"]
    lines = [f"{k}: {REQUIRED_KERNEL_OPTIONS[k]}" for k in report.get("missing", []) if k in REQUIRED_KERNEL_OPTIONS]
    lines += [f"{k} (optional): {OPTIONAL_KERNEL_OPTIONS[k]}" for k in report.get("missing_optional", []) if k in OPTIONAL_KERNEL_OPTIONS]
    return lines


def _read_marker(path: Path) -> dict[str, Any] | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8")[:8192])
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def tier2_podman_status(chroot_path: str = "", *, use_cache: bool = True, find: Any = None) -> dict[str, Any]:
    """Podman readiness for a Tier 2 phone (inside its Debian chroot, or on PATH when the worker runs inside).

    `ready` is true only when Podman is installed and the setup script's test container passed on the
    kernel that is running now.
    """
    from .supervisor import resolve_chroot_path
    from .telemetry import find_executable

    find_executable = find or find_executable
    key = chroot_path or "-"
    now = time.monotonic()
    if use_cache and key in _cache and now - _cache[key][0] < _CACHE_TTL_SEC:
        return dict(_cache[key][1])

    where = ""
    marker: dict[str, Any] | None = None
    podman_on_path = find_executable("podman")
    if podman_on_path:
        where = "path"
        marker = _read_marker(Path("/") / READY_MARKER_REL)
    else:
        try:
            root = Path(resolve_chroot_path(chroot_path))
        except ValueError:
            root = None
        if root is not None and not root.is_symlink():
            for cand in ("usr/bin/podman", "usr/local/bin/podman"):
                if (root / cand).is_file():
                    where = "chroot"
                    marker = _read_marker(root / READY_MARKER_REL)
                    break
    release = os.uname().release if hasattr(os, "uname") else ""
    kernel = kernel_container_report()
    ready = bool(where and marker and str(marker.get("kernel") or "") == release and marker.get("ok") is True)
    if not where:
        reason = "Podman is not installed (run scripts/10_tier2_podman_setup.sh on the phone)"
    elif not marker:
        reason = "Podman is installed but its test container has not passed yet (run scripts/10_tier2_podman_setup.sh)"
    elif str(marker.get("kernel") or "") != release:
        reason = f"the kernel changed since Podman was tested ({marker.get('kernel')} -> {release}); run the setup script again"
    elif marker.get("ok") is not True:
        reason = "the setup script's test container failed: " + str(marker.get("error") or "see its output")[:160]
    else:
        reason = "ready"
    status = {
        "installed": bool(where),
        "where": where,
        "ready": ready,
        "reason": reason,
        "storage_driver": str((marker or {}).get("storage_driver") or kernel["storage_driver"]),
        "kernel": {k: kernel[k] for k in ("checked", "missing", "missing_optional", "overlay")},
    }
    _cache[key] = (now, status)
    return dict(status)


@dataclass(frozen=True)
class ContainerEngine:
    """How to run a docker-compatible CLI command on this phone."""

    kind: str  # "docker" | "podman" | "chroot-podman"
    binary: str = ""
    chroot_path: str = ""
    bind_paths: tuple[str, ...] = ()

    @property
    def label(self) -> str:
        return {"docker": "Docker", "podman": "Podman", "chroot-podman": "Podman (Tier 2 Debian chroot)"}[self.kind]

    @property
    def passes_process_env(self) -> bool:
        """False when the CLI runs behind `su` + `chroot env -i`, which drops the caller's environment."""
        return self.kind != "chroot-podman"

    def argv(self, args: list[str]) -> list[str]:
        if self.kind != "chroot-podman":
            return [self.binary, *args]
        from .supervisor import build_chroot_argv

        inner = "exec podman " + " ".join(shlex.quote(str(a)) for a in args)
        return build_chroot_argv(self.chroot_path, inner, bind_paths=list(self.bind_paths), mount_cgroup=True)

    @property
    def socket_path(self) -> str:
        """The socket the Docker CLI would talk to, or "" when it is not the usual one (or not Docker)."""
        if self.kind != "docker" or os.environ.get("DOCKER_HOST") or os.environ.get("DOCKER_CONTEXT"):
            return ""
        try:
            cfg_dir = Path(os.environ.get("DOCKER_CONFIG") or Path.home() / ".docker")
            context = json.loads((cfg_dir / "config.json").read_text(encoding="utf-8")).get("currentContext")
        except FileNotFoundError:
            context = ""
        except (OSError, ValueError, AttributeError, RuntimeError):
            return ""
        return DOCKER_SOCKET if context in (None, "", "default") and os.path.exists(DOCKER_SOCKET) else ""


def _engine_connection(socket_path: str, timeout_sec: float) -> Any:
    import http.client

    class Connection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(self.timeout)
            self.sock.connect(socket_path)

    return Connection("localhost", timeout=max(0.05, timeout_sec))


def inspect_over_socket(socket_path: str, containers: list[str], timeout_sec: float) -> dict[str, str]:
    """`{container: "status|restart count|id"}` from the engine itself, without starting its CLI.

    A container the engine does not know is left out. Raises OSError (socket.timeout when the engine
    hangs) or ValueError when it cannot be asked this way.
    """
    import http.client

    deadline = time.monotonic() + timeout_sec
    out: dict[str, str] = {}
    conn = _engine_connection(socket_path, timeout_sec)
    try:
        for name in containers:
            conn.timeout = max(0.05, deadline - time.monotonic())
            if conn.sock is not None:
                conn.sock.settimeout(conn.timeout)
            conn.request("GET", f"/containers/{name}/json")
            resp = conn.getresponse()
            body = resp.read()
            if resp.status == 404:
                continue
            if resp.status != 200:
                raise ValueError(f"the container engine answered HTTP {resp.status}")
            try:
                info = json.loads(body)
                out[name] = f"{info['State']['Status']}|{int(info['RestartCount'])}|{info['Id']}"
            except (KeyError, TypeError) as exc:
                raise ValueError("unexpected answer from the container engine") from exc
    except http.client.HTTPException as exc:
        raise ValueError(f"unexpected answer from the container engine: {exc!r}") from exc
    finally:
        conn.close()
    return out


def request_over_socket(socket_path: str, method: str, path: str, timeout_sec: float) -> int:
    """The HTTP status of one engine request without a body (stop, remove, does an image exist).

    Raises OSError (socket.timeout when the engine hangs) or ValueError when it cannot be asked this way.
    """
    import http.client

    conn = _engine_connection(socket_path, timeout_sec)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        resp.read()
        return int(resp.status)
    except http.client.HTTPException as exc:
        raise ValueError(f"unexpected answer from the container engine: {exc!r}") from exc
    finally:
        conn.close()


def logs_over_socket(socket_path: str, container: str, tail: int, timeout_sec: float, max_bytes: int) -> str:
    """The last `tail` log lines of a container (stdout and stderr in the order they were written).

    Keeps at most about `max_bytes` in memory. Raises OSError or ValueError when the engine cannot tell.
    """
    import http.client

    conn = _engine_connection(socket_path, timeout_sec)
    try:
        conn.request("GET", f"/containers/{container}/logs?stdout=1&stderr=1&tail={int(tail)}")
        resp = conn.getresponse()
        if resp.status != 200:
            raise ValueError(f"the container engine answered HTTP {resp.status}")
        deadline = time.monotonic() + timeout_sec
        out = bytearray()
        # Our containers have no terminal, so the text comes in frames: stream number, three zeros, length.
        while True:
            head = resp.read(8)
            if not head:
                break
            if len(head) != 8 or head[0] > 2 or head[1:4] != b"\0\0\0":
                raise ValueError("unexpected log format from the container engine")
            size = int.from_bytes(head[4:], "big")
            while size > 0:
                chunk = resp.read(min(size, 65536))
                if not chunk:
                    raise ValueError("the container engine cut the log short")
                out += chunk
                size -= len(chunk)
                if len(out) > 4 * max_bytes:
                    del out[:-max_bytes]
            if time.monotonic() > deadline:
                raise socket.timeout("the container engine sends its log too slowly")
        start = max(0, len(out) - max_bytes)
        while start and start < len(out) and out[start] & 0xC0 == 0x80:  # not from the middle of a character
            start += 1
        return bytes(out[start:]).decode("utf-8", errors="replace")
    except http.client.HTTPException as exc:
        raise ValueError(f"unexpected answer from the container engine: {exc!r}") from exc
    finally:
        conn.close()


def read_podman_log(path: Path, tail: int, max_bytes: int) -> str:
    """The last `tail` lines of a log file Podman keeps (`<time> stdout|stderr F|P <text>`; P = the line goes on).

    Raises OSError or ValueError when the file cannot be read or is not of this kind.
    """
    with open(path, "rb") as fh:
        size = fh.seek(0, os.SEEK_END)
        window = 64 * 1024
        while True:  # usually the last piece holds enough lines; a chatty app with long ones needs more
            start = max(0, size - window)
            fh.seek(start)
            raw = fh.read(size - start)
            if start == 0 or window >= 2 * max_bytes or raw.count(b" stdout F ") + raw.count(b" stderr F ") > tail:
                break
            window *= 4
    rows = raw.split(b"\n")
    if start:
        rows = rows[1:]
    lines: list[bytes] = []
    open_lines: dict[bytes, bytes] = {}
    for row in rows:
        if not row:
            continue
        parts = row.split(b" ", 3)
        if len(parts) != 4 or parts[1] not in (b"stdout", b"stderr") or parts[2] not in (b"F", b"P"):
            if row is rows[-1]:
                break  # still being written
            raise ValueError("not a Podman log file")
        text = open_lines.pop(parts[1], b"") + parts[3]
        if parts[2] == b"P":
            open_lines[parts[1]] = text
        else:
            lines.append(text)
    lines += open_lines.values()
    return b"\n".join(lines[-tail:])[-max_bytes:].decode("utf-8", errors="replace")


def resolve_container_engine(*, chroot_path: str = "", data_root: Path | str | None = None,
                             find: Any = None) -> ContainerEngine | None:
    """Docker if installed; else Podman on PATH; else Podman in the Tier 2 chroot once it is ready."""
    from .telemetry import find_executable

    find_executable = find or find_executable
    dk = find_executable("docker")
    if dk:
        return ContainerEngine("docker", dk)
    pm = find_executable("podman")
    if pm:
        return ContainerEngine("podman", pm)
    status = tier2_podman_status(chroot_path, find=find_executable)
    if status["where"] == "chroot" and status["ready"]:
        from .supervisor import resolve_chroot_path

        binds = (str(Path(data_root).resolve()),) if data_root else ()
        return ContainerEngine("chroot-podman", "podman", resolve_chroot_path(chroot_path), binds)
    return None


def clear_cache() -> None:
    _cache.clear()


__all__ = [
    "ContainerEngine",
    "READY_MARKER_REL",
    "REQUIRED_KERNEL_OPTIONS",
    "clear_cache",
    "describe_missing",
    "inspect_over_socket",
    "kernel_container_report",
    "logs_over_socket",
    "read_podman_log",
    "request_over_socket",
    "resolve_container_engine",
    "tier2_podman_status",
]
